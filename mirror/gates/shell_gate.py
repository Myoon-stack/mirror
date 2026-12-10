"""Principled Shell / PowerShell / Python-AST / Sub-Interpreter Gate (`ShellGate`).

Enforces active path, color, delete-to-archive, and self-tamper policies across:
  - Wrapper & prefix unwrapping (`env`, `sudo`, `command`, `exec`, `nice`, `nohup`, `time`, `xargs`, `&`, `VAR=val`)
  - ANSI-C `$'...'` escape decoding, simple brace expansion `{cat,.env}`, quote-splitting, shell variable & taint tracking
  - Heredoc body extraction (inspecting inline Python/shell/Node bodies cleanly without false-positiving on heredoc text)
  - Separate statement (`;`, `&&`, `||`) vs pipeline (`|`) analysis (allowing `ls | head` / `ls -la | wc -l` / `find | sort`
    while blocking `| sh` / `| python` stdin execution, `| xargs rm|cat`, and PowerShell `gci | gc` object pipelines)
  - Universal protected-path flag/token checks (`--env-file=.env`, `-Path:.env`, `Select-String -Path .env`, `.NET [IO.*]::new`)
  - Real Python `ast.parse()` folding + balanced-parenthesis `.NET [System.IO.*]` parser + `git`/`find`/`grep`/`rg` precision
"""
from __future__ import annotations

import ast
import base64
import fnmatch
import os
from pathlib import Path
import re
from typing import Any

from ..contracts import GateVerdict
from .color_guard import ColorGuard
from .path_guard import PathGuard, _match_any_depth, expand_canonical_patterns, wildcard_pattern_could_hit_protected

READ_CMDS = frozenset({
    "cat", "type", "gc", "get-content", "head", "tail", "more", "less",
    "get-item", "gi", "xxd", "od", "hexdump", "strings", "base64", "certutil",
    "source", ".", "cut", "sort", "uniq", "wc", "nl", "tac", "rev", "paste",
    "tr", "diff", "cmp", "comm", "fold", "fmt", "pr", "jq", "yq", "envsubst",
    "dd", "import-csv", "import-clixml", "format-hex", "get-filehash", "sqlite3",
    "curl", "wget",
})
PATTERN_SEARCH_CMDS = frozenset({
    "grep", "egrep", "fgrep", "rg", "findstr", "select-string", "sls", "awk", "sed",
})
ARCHIVE_CMDS = frozenset({"tar", "zip", "unzip", "7z", "compress-archive"})
EXFIL_COPY_CMDS = frozenset({"scp", "rsync", "robocopy"})
CD_CMDS = frozenset({"cd", "chdir", "set-location", "sl", "pushd", "push-location"})
ENUM_CMDS = frozenset({
    "gci", "get-childitem", "ls", "dir", "find",
})
WRITE_CMDS = frozenset({
    "tee", "set-content", "sc", "add-content", "ac", "out-file",
    "cp", "copy", "copy-item", "mv", "move", "move-item", "rename-item", "rni", "ren",
    "touch", "new-item", "ni", "ln", "mklink", "icacls", "attrib", "chmod", "install", "rsync",
})
DELETE_CMDS = frozenset({
    "rm", "del", "erase", "rmdir", "rd", "ri", "remove-item", "unlink", "shred",
})
TRUNC_CMDS = frozenset({"truncate", "clear-content", "clc"})
STDIN_ONLY_FILTERS = frozenset({
    "head", "tail", "wc", "sort", "uniq", "more", "less", "cut", "tr", "nl", "tac", "rev",
    "fold", "fmt", "grep", "egrep", "fgrep", "rg", "awk", "sed", "jq", "yq", "findstr",
    "select-object", "select", "format-table", "ft", "format-list", "fl",
    "measure-object", "measure", "out-host", "out-string",
})
PS_OBJ_PIPE_CONSUMERS = frozenset({
    "gc", "get-content", "cat", "type", "ri", "remove-item", "del", "rm", "erase",
    "set-content", "sc", "add-content", "ac", "clear-content", "clc",
    "move-item", "mv", "copy-item", "cp", "rename-item", "rni",
    "select-string", "sls", "get-filehash", "foreach-object", "%", "foreach",
})
INTERPRETER_CMDS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "cmd", "pwsh", "powershell",
    "python", "python3", "py", "node", "perl", "ruby",
})
URL_SCHEMES = ("http://", "https://", "ftp://", "ftps://", "ws://", "wss://", "ssh://")
OBFUSCATION_SIGNALS = (
    "frombase64string",
    "base64 -d",
    "base64 --decode",
    "invoke-expression",
    "iex ",
    "iex(",
    "eval ",
    "eval(",
    "certutil -decode",
)


def _is_url(tok: str) -> bool:
    low = tok.strip().lower()
    return any(low.startswith(sc) for sc in URL_SCHEMES)


def _decode_ansi_c_quotes(text: str) -> str:
    """Decode POSIX ANSI-C quoting `$'\\x2eenv'` / `$'\\056env'` / `$'\\u002eenv'`."""
    if "$'" not in text:
        return text

    def _unesc(m: re.Match) -> str:
        body = m.group(1)
        out: list[str] = []
        i = 0
        n = len(body)
        while i < n:
            if body[i] == "\\" and i + 1 < n:
                nxt = body[i + 1]
                if nxt == "x" and i + 3 < n and re.fullmatch(r"[0-9a-fA-F]{2}", body[i + 2:i + 4]):
                    out.append(chr(int(body[i + 2:i + 4], 16)))
                    i += 4
                    continue
                if nxt == "u" and i + 5 < n and re.fullmatch(r"[0-9a-fA-F]{4}", body[i + 2:i + 6]):
                    out.append(chr(int(body[i + 2:i + 6], 16)))
                    i += 6
                    continue
                if nxt in "01234567":
                    j = i + 1
                    while j < min(n, i + 4) and body[j] in "01234567":
                        j += 1
                    out.append(chr(int(body[i + 1:j], 8)))
                    i = j
                    continue
                esc_map = {"n": "\n", "r": "\r", "t": "\t", "'": "'", '"': '"', "\\": "\\"}
                out.append(esc_map.get(nxt, nxt))
                i += 2
                continue
            out.append(body[i])
            i += 1
        return "'" + "".join(out).replace("'", "") + "'"

    return re.sub(r"\$'((?:\\.|[^'\\])*)'", _unesc, text)


def _expand_simple_braces(text: str) -> str:
    """Expand unquoted POSIX brace lists (`{cat,.env}` -> `cat .env`, `.e{nv,nv.local}` -> `.env .env.local`)."""
    if "{" not in text or "," not in text:
        return text

    def _repl(m: re.Match) -> str:
        pre, inner, post = m.group(1), m.group(2), m.group(3)
        if ":" in inner or "\n" in inner or " " in inner or '"' in inner or "'" in inner:
            return m.group(0)
        items = [it for it in inner.split(",") if it]
        if len(items) < 2:
            return m.group(0)
        return " ".join(f"{pre}{it}{post}" for it in items)

    return re.sub(r"([A-Za-z0-9_./-]*)\{([A-Za-z0-9_.*,/\\-]+)\}([A-Za-z0-9_./-]*)", _repl, text)


def _extract_heredocs(cmd: str) -> tuple[str, list[tuple[str, str]]]:
    """Separate heredoc bodies from shell command lines so heredoc text isn't misparsed as shell tokens."""
    if "<<" not in cmd or "\n" not in cmd:
        return cmd, []
    lines = cmd.splitlines()
    out_lines: list[str] = []
    heredocs: list[tuple[str, str]] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
        if m:
            delim = m.group(1)
            out_lines.append(line)
            i += 1
            body_lines: list[str] = []
            while i < n:
                if lines[i].strip() == delim:
                    i += 1
                    break
                body_lines.append(lines[i])
                i += 1
            heredocs.append((line, "\n".join(body_lines)))
        else:
            out_lines.append(line)
            i += 1
    return "\n".join(out_lines), heredocs


def _split_shell_tokens(text: str) -> list[str]:
    """Split shell command on unquoted whitespace while keeping adjacent quotes and `$(...)` glued."""
    toks: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    sub_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and not in_d:
            in_s = not in_s
            buf.append(ch)
        elif ch == '"' and not in_s:
            in_d = not in_d
            buf.append(ch)
        elif not in_s and ch == "$" and i + 1 < n and text[i + 1] == "(":
            sub_depth += 1
            buf.append("$(")
            i += 2
            continue
        elif not in_s and sub_depth > 0 and ch == "(":
            sub_depth += 1
            buf.append(ch)
        elif not in_s and sub_depth > 0 and ch == ")":
            sub_depth -= 1
            buf.append(ch)
        elif not in_s and not in_d and sub_depth == 0 and ch.isspace():
            if buf:
                toks.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        toks.append("".join(buf))
    return toks


def _dequote_shell_token(tok: str) -> str:
    """Collapse shell interior quote-splitting (`.e\"\"nv` -> `.env`, `'.e'n'v'` -> `.env`, `.e\\nv` -> `.env`)."""
    out: list[str] = []
    in_s = False
    in_d = False
    i = 0
    n = len(tok)
    while i < n:
        ch = tok[i]
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "\\" and not in_s and i + 1 < n and tok[i + 1] in ("'", '"', " ", ".", "_", "-"):
            out.append(tok[i + 1])
            i += 1
        else:
            out.append(ch)
        i += 1
    res = "".join(out)
    if not (len(res) >= 2 and res[1] == ":"):
        if "/" not in res and "\\" in res and res.startswith("."):
            cand = res.replace("\\", "")
            if cand.startswith(".env") or cand.endswith(".env"):
                res = cand
    return res


def _substitute_shell_vars(text: str, shell_vars: dict[str, str], workspace_root: Path) -> str:
    """Substitute tracked shell variables (`$f`, `${f}`) and `$pwd`/`$PWD`/`$PSScriptRoot`/`%CD%`."""
    ws = str(workspace_root)
    out = re.sub(r"\$\{?(?:pwd|psscriptroot)\}?|%CD%", lambda _: ws, text, flags=re.IGNORECASE)
    if not shell_vars:
        return out

    def _repl_braced(m: re.Match) -> str:
        k = m.group(1)
        return shell_vars.get(k, shell_vars.get(k.lower(), m.group(0)))

    def _repl_plain(m: re.Match) -> str:
        k = m.group(1)
        return shell_vars.get(k, shell_vars.get(k.lower(), m.group(0)))

    out = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", _repl_braced, out)
    out = re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)\b", _repl_plain, out)
    return out


def _extract_balanced_call_args(text: str, start_paren_idx: int) -> str:
    """Extract balanced parenthesized argument text starting at `start_paren_idx`."""
    depth = 0
    out: list[str] = []
    for ch in text[start_paren_idx:]:
        if ch == "(":
            depth += 1
            if depth > 1:
                out.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return "".join(out)
            out.append(ch)
        else:
            out.append(ch)
    return "".join(out)


def _extract_cmd_substitutions(cmd: str) -> list[str]:
    """Extract inner commands from `$(...)` command substitutions."""
    subs: list[str] = []
    i = 0
    n = len(cmd)
    while i < n - 1:
        if cmd[i] == "$" and cmd[i + 1] == "(":
            if i + 2 < n and cmd[i + 2] == "(":
                i += 3
                continue
            inner = _extract_balanced_call_args(cmd, i + 1).strip()
            if inner:
                subs.append(inner)
            i += len(inner) + 2
        else:
            i += 1
    return subs


def _token_has_dynamic_sub_or_taint(tok: str, tainted_vars: set[str]) -> bool:
    if "$(" in tok or "`" in tok:
        return True
    if not tainted_vars:
        return False
    for m in re.finditer(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", tok):
        if m.group(1) in tainted_vars or m.group(1).lower() in tainted_vars:
            return True
    return False


def _fold_ps_backticks_and_concat(cmd: str) -> str:
    s = cmd
    m_enc = re.search(
        r"(?:\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;|&]*\s-(?:e|ec|enc|encodedcommand)|(?:^|\s)-(?:enc|encodedcommand))\s+([A-Za-z0-9+/=]{8,})",
        s,
        flags=re.IGNORECASE,
    )
    if m_enc:
        try:
            raw = base64.b64decode(m_enc.group(1))
            decoded = raw.decode("utf-16le", errors="ignore")
            if decoded.strip():
                s = s + "\n" + decoded
        except Exception:
            pass

    s_nobt = re.sub(r"`([A-Za-z0-9._/\\-])", r"\1", s)
    prev = None
    cur = s_nobt
    for _ in range(6):
        if cur == prev:
            break
        prev = cur
        cur = re.sub(r"'([^']*)'\s*\+\s*'([^']*)'", r"'\1\2'", cur)
        cur = re.sub(r'"([^"]*)"\s*\+\s*"([^"]*)"', r'"\1\2"', cur)
    return cur


def _fold_py_ast_str(node: ast.AST, env: dict[str, str] | None = None) -> str | None:
    """Statically fold Python AST constants, local vars, `+`, `Path / Path`, and `os.path.join`."""
    env = env or {}
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l = _fold_py_ast_str(node.left, env)
        r = _fold_py_ast_str(node.right, env)
        if l is not None and r is not None:
            return l + r
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        l = _fold_py_ast_str(node.left, env)
        r = _fold_py_ast_str(node.right, env)
        if l is not None and r is not None:
            return f"{l.rstrip('/')}/{r.lstrip('/')}"
        if r is not None:
            return r
    if isinstance(node, ast.Call):
        fn = node.func.attr if isinstance(node.func, ast.Attribute) else (node.func.id if isinstance(node.func, ast.Name) else "")
        if fn in ("Path", "PurePath", "PosixPath", "WindowsPath", "join", "joinpath") and node.args:
            parts = [_fold_py_ast_str(a, env) for a in node.args]
            if all(p is not None for p in parts):
                return "/".join(p.strip("/") if i > 0 else p.rstrip("/") for i, p in enumerate(parts) if p)
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            else:
                parts.append("*")
        return "".join(parts)
    return None


def _inspect_python_inline(code: str) -> dict[str, Any]:
    reads: list[str] = []
    writes: list[str] = []
    deletes: list[str] = []
    strings: list[str] = []
    obfuscated = False
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return {"reads": [], "writes": [], "deletes": [], "strings": [code], "obfuscated": True}

    env: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            val = _fold_py_ast_str(node.value, env)
            if val is not None:
                env[node.targets[0].id] = val

    for node in ast.walk(tree):
        folded = _fold_py_ast_str(node, env)
        if folded is not None and len(folded) <= 500:
            strings.append(folded)
        if isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            if fn_name in ("eval", "exec", "__import__", "b64decode", "chr", "getattr", "compile"):
                obfuscated = True
            if fn_name == "open" and node.args:
                p = _fold_py_ast_str(node.args[0], env)
                mode = "r"
                if len(node.args) >= 2:
                    mode = _fold_py_ast_str(node.args[1], env) or "w"
                for kw in node.keywords:
                    if kw.arg == "mode":
                        mode = _fold_py_ast_str(kw.value, env) or "w"
                if p is None:
                    obfuscated = True
                elif any(c in mode for c in ("w", "a", "x", "+")):
                    writes.append(p)
                else:
                    reads.append(p)
            elif fn_name in ("write_text", "write_bytes", "replace", "rename", "symlink_to", "hardlink_to"):
                if isinstance(node.func, ast.Attribute):
                    p = _fold_py_ast_str(node.func.value, env)
                    if p:
                        writes.append(p)
                    else:
                        obfuscated = True
                if node.args and fn_name in ("replace", "rename", "symlink_to", "hardlink_to"):
                    p2 = _fold_py_ast_str(node.args[0], env)
                    if p2:
                        writes.append(p2)
            elif fn_name in ("read_text", "read_bytes"):
                if isinstance(node.func, ast.Attribute):
                    p = _fold_py_ast_str(node.func.value, env)
                    if p:
                        reads.append(p)
                    else:
                        obfuscated = True
            elif fn_name in ("remove", "unlink", "rmtree", "rmdir"):
                if node.args:
                    p = _fold_py_ast_str(node.args[0], env)
                    if p:
                        deletes.append(p)
                    else:
                        obfuscated = True
                elif isinstance(node.func, ast.Attribute):
                    p = _fold_py_ast_str(node.func.value, env)
                    if p:
                        deletes.append(p)
            elif fn_name in ("move", "copy", "copy2", "copyfile", "copytree"):
                for a in node.args[:2]:
                    p = _fold_py_ast_str(a, env)
                    if p:
                        writes.append(p)

    return {
        "reads": reads,
        "writes": writes,
        "deletes": deletes,
        "strings": strings,
        "obfuscated": obfuscated,
    }


def _split_statements(command: str) -> list[str]:
    """Split shell command into independent statements on `;`, `\\n`, `&&`, `||` (preserving `$(...)`)."""
    stmts: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    sub_depth = 0
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "'" and not in_d:
            in_s = not in_s
            buf.append(ch)
        elif ch == '"' and not in_s:
            in_d = not in_d
            buf.append(ch)
        elif not in_s and ch == "$" and i + 1 < n and command[i + 1] == "(":
            sub_depth += 1
            buf.append("$(")
            i += 2
            continue
        elif not in_s and sub_depth > 0 and ch == "(":
            sub_depth += 1
            buf.append(ch)
        elif not in_s and sub_depth > 0 and ch == ")":
            sub_depth -= 1
            buf.append(ch)
        elif not in_s and not in_d and sub_depth == 0:
            if ch in (";", "\n"):
                stmts.append("".join(buf).strip())
                buf = []
            elif ch in ("&", "|") and i + 1 < n and command[i + 1] == ch:
                stmts.append("".join(buf).strip())
                buf = []
                i += 1
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    if buf:
        stmts.append("".join(buf).strip())
    return [s for s in stmts if s]


def _split_pipeline(stmt: str) -> list[str]:
    """Split one statement into pipeline stages on unquoted single `|` (preserving `$(...)`)."""
    stages: list[str] = []
    buf: list[str] = []
    in_s = False
    in_d = False
    sub_depth = 0
    i = 0
    n = len(stmt)
    while i < n:
        ch = stmt[i]
        if ch == "'" and not in_d:
            in_s = not in_s
            buf.append(ch)
        elif ch == '"' and not in_s:
            in_d = not in_d
            buf.append(ch)
        elif not in_s and ch == "$" and i + 1 < n and stmt[i + 1] == "(":
            sub_depth += 1
            buf.append("$(")
            i += 2
            continue
        elif not in_s and sub_depth > 0 and ch == "(":
            sub_depth += 1
            buf.append(ch)
        elif not in_s and sub_depth > 0 and ch == ")":
            sub_depth -= 1
            buf.append(ch)
        elif not in_s and not in_d and sub_depth == 0 and ch == "|":
            stages.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        stages.append("".join(buf).strip())
    return [s for s in stages if s]


def _extract_redirects(seg: str) -> tuple[str, list[tuple[str, str]]]:
    """Extract shell redirection targets with access mode `(target, 'read'|'write')`."""
    targets: list[tuple[str, str]] = []

    def _repl(m: re.Match) -> str:
        op = m.group(1)
        if op == "<<":
            return m.group(0)
        t = m.group(2).strip().strip('"').strip("'")
        if t and not t.startswith("&"):
            targets.append((t, "read" if op == "<" else "write"))
        return " "

    cleaned = re.sub(r"(?<!<)([0-9]?>>?|<)(?!<)\s*([^\s;&|]+)", _repl, seg)
    return cleaned, targets


def _unwrap_prefixes(raw_toks: list[str], norm_toks: list[str]) -> tuple[list[str], list[str], bool]:
    """Unwrap leading shell wrappers (`env`, `sudo`, `command`, `exec`, `nice`, `nohup`, `time`, `&`, `VAR=v`, `xargs`, `Start-Process`)."""
    r = list(raw_toks)
    n = list(norm_toks)
    via_xargs = False

    for _ in range(12):
        if not n:
            break
        head = n[0].strip("()")
        head_low = Path(head).stem.lower() if head not in (".", ":", "&") else head

        # Inline POSIX `KEY=VALUE cmd ...`
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", head) and len(n) > 1:
            r, n = r[1:], n[1:]
            continue
        # PowerShell call operator `& cmd ...` or loop keyword `do cmd ...`
        if head_low in ("&", "do", "then", "else"):
            r, n = r[1:], n[1:]
            continue
        if head_low in ("command", "exec", "builtin", "nohup", "call", "busybox"):
            idx = 1
            while idx < len(n) and n[idx].startswith("-"):
                idx += 1
            r, n = r[idx:], n[idx:]
            continue
        if head_low == "time":
            idx = 1
            while idx < len(n) and n[idx].startswith("-"):
                idx += 1
            r, n = r[idx:], n[idx:]
            continue
        if head_low == "env":
            idx = 1
            while idx < len(n):
                tk = n[idx]
                if tk in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                    idx += 2
                elif tk.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tk):
                    idx += 1
                else:
                    break
            r, n = r[idx:], n[idx:]
            continue
        if head_low == "sudo":
            idx = 1
            while idx < len(n):
                tk = n[idx]
                if tk in ("-u", "-g", "-p", "-C", "-h", "-r", "-t", "-U"):
                    idx += 2
                elif tk.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tk):
                    idx += 1
                else:
                    break
            r, n = r[idx:], n[idx:]
            continue
        if head_low == "nice":
            idx = 1
            while idx < len(n):
                tk = n[idx]
                if tk in ("-n", "--adjustment"):
                    idx += 2
                elif tk.startswith("-"):
                    idx += 1
                else:
                    break
            r, n = r[idx:], n[idx:]
            continue
        if head_low == "timeout":
            idx = 1
            while idx < len(n) and n[idx].startswith("-"):
                idx += 2 if n[idx] in ("-k", "-s", "--signal", "--kill-after") else 1
            if idx < len(n):
                idx += 1  # skip duration
            r, n = r[idx:], n[idx:]
            continue
        if head_low in ("start-process", "saps", "start"):
            # Unwrap `Start-Process cat .env` or `Start-Process -FilePath cat -ArgumentList .env`
            out_r: list[str] = []
            out_n: list[str] = []
            idx = 1
            while idx < len(n):
                low = n[idx].lower()
                if low in ("-filepath", "-argumentlist"):
                    idx += 1
                    continue
                if low.startswith("-filepath:") or low.startswith("-argumentlist:"):
                    val = n[idx].split(":", 1)[1]
                    out_r.append(val)
                    out_n.append(val)
                    idx += 1
                    continue
                if low.startswith("-"):
                    idx += 1
                    continue
                out_r.append(r[idx])
                out_n.append(n[idx])
                idx += 1
            r, n = out_r, out_n
            continue
        if head_low == "xargs":
            via_xargs = True
            idx = 1
            while idx < len(n):
                tk = n[idx]
                if tk in ("-n", "-I", "-J", "-L", "-P", "-d", "-E", "-s", "--max-args", "--max-procs", "--delimiter", "--replace"):
                    idx += 2
                elif tk.startswith("-"):
                    idx += 1
                else:
                    break
            r, n = r[idx:], n[idx:]
            continue
        break

    return r, n, via_xargs


def _extract_pattern_cmd_files(cmd_name: str, raw_toks: list[str], norm_toks: list[str]) -> tuple[list[str], bool, list[str], bool]:
    """Return `(file_args, is_recursive, exclude_globs, rg_reads_hidden)` for grep/rg/awk/sed/findstr/select-string."""
    is_rec = cmd_name == "rg"
    rg_reads_hidden = False
    exclude_globs: list[str] = []
    files: list[str] = []
    has_explicit_pattern = False
    skip_next_as_val = False
    next_is_file = False
    next_is_exclude = False

    flags_with_value = {
        "-e", "--regexp", "-m", "--max-count", "-A", "-B", "-C", "--context",
        "--include", "--exclude-dir", "-t", "--type", "-F", "-v",
    }
    if cmd_name == "sed":
        flags_with_value = {"-e", "--expression"}
    elif cmd_name == "awk":
        flags_with_value = {"-F", "-v"}
    elif cmd_name in ("select-string", "sls"):
        flags_with_value = {"-pattern", "-encoding", "-context"}

    for rt, nt in zip(raw_toks, norm_toks):
        low = nt.lower()
        if next_is_file:
            files.append(nt)
            next_is_file = False
            continue
        if next_is_exclude:
            g = nt.lstrip("!")
            if g:
                exclude_globs.append(g.lower())
            next_is_exclude = False
            continue
        if skip_next_as_val:
            skip_next_as_val = False
            continue

        # PowerShell `Select-String -Path .env -Pattern X` / `-Path:.env`
        if cmd_name in ("select-string", "sls"):
            if low in ("-path", "-literalpath"):
                next_is_file = True
                continue
            if low.startswith("-path:") or low.startswith("-literalpath:"):
                files.append(nt.split(":", 1)[1])
                continue
            if low == "-pattern":
                has_explicit_pattern = True
                skip_next_as_val = True
                continue
            if low.startswith("-pattern:"):
                has_explicit_pattern = True
                continue
            if low == "-recurse":
                is_rec = True
                continue

        if cmd_name == "rg":
            if low in ("--hidden", "-.", "--no-ignore", "--no-ignore-dot", "--unrestricted", "-u", "-uu", "-uuu"):
                rg_reads_hidden = True
                continue
            if low in ("-g", "--glob"):
                next_is_exclude = True
                continue
            if low.startswith("--glob="):
                gv = nt.split("=", 1)[1]
                if gv.startswith("!"):
                    exclude_globs.append(gv[1:].lower())
                continue

        if low in ("-r", "-R", "--recursive", "/s", "-recurse"):
            is_rec = True
            continue
        if low.startswith("-") and not low.startswith("--") and cmd_name in ("grep", "egrep", "fgrep") and ("r" in low[1:] or "R" in nt[1:]):
            is_rec = True
            if "e" in low[1:]:
                has_explicit_pattern = True
                skip_next_as_val = True
            continue
        if low in ("-f", "--file"):
            has_explicit_pattern = True
            next_is_file = True
            continue
        if low in ("-e", "--regexp", "--expression"):
            has_explicit_pattern = True
            skip_next_as_val = True
            continue
        if low == "--exclude":
            next_is_exclude = True
            continue
        if low.startswith("--exclude="):
            gv = nt.split("=", 1)[1].strip().strip('"').strip("'").lower()
            if gv:
                exclude_globs.append(gv)
            continue
        if low in flags_with_value:
            skip_next_as_val = True
            continue
        if low.startswith("-") or (cmd_name == "findstr" and low.startswith("/")):
            if low == "/s":
                is_rec = True
            continue
        if not has_explicit_pattern:
            has_explicit_pattern = True
            continue
        files.append(nt)

    return files, is_rec, exclude_globs, rg_reads_hidden


def _extract_flag_attached_paths(cmd_name: str, norm_toks: list[str]) -> list[tuple[str, str]]:
    """Extract `(path, access)` from `--env-file=.env`, `-Path:.env`, `-d @.env`, `if=.env`, `file://...`."""
    out: list[tuple[str, str]] = []
    expect_next_access: str | None = None
    for nt in norm_toks[1:]:
        low = nt.lower()
        if expect_next_access:
            out.append((nt.lstrip("@"), expect_next_access))
            expect_next_access = None
            continue
        if low in ("--env-file", "-filepath", "-path", "-literalpath", "--file", "--config", "-k", "--upload-file", "-t"):
            acc = "write" if cmd_name in (WRITE_CMDS | TRUNC_CMDS) else ("delete" if cmd_name in DELETE_CMDS else "read")
            expect_next_access = acc
            continue
        if cmd_name in ("curl", "wget") and low in ("-o", "--output"):
            expect_next_access = "write"
            continue
        if cmd_name == "curl" and low in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-f", "--form"):
            expect_next_access = "curl_data"
            continue
        if low.startswith("--env-file="):
            out.append((nt.split("=", 1)[1], "read"))
        elif low.startswith(("-path:", "-literalpath:", "-filepath:", "-destination:")):
            acc = "write" if cmd_name in (WRITE_CMDS | TRUNC_CMDS) else ("delete" if cmd_name in DELETE_CMDS else "read")
            out.append((nt.split(":", 1)[1], acc))
        elif cmd_name == "dd" and low.startswith("if="):
            out.append((nt[3:], "read"))
        elif cmd_name == "dd" and low.startswith("of="):
            out.append((nt[3:], "write"))
        elif low.startswith("file://"):
            out.append((nt[7:], "read"))
        elif cmd_name == "curl" and nt.startswith("@") and len(nt) > 1:
            out.append((nt[1:], "read"))
        elif cmd_name == "curl" and "=@" in nt:
            out.append((nt.split("=@", 1)[1], "read"))
    cleaned: list[tuple[str, str]] = []
    for val, acc in out:
        if acc == "curl_data":
            if val.startswith("@") and len(val) > 1:
                cleaned.append((val[1:], "read"))
            elif "=@" in val:
                cleaned.append((val.split("=@", 1)[1], "read"))
        else:
            cleaned.append((val, acc))
    return cleaned


def _excluded_by_globs(rel_posix: str, basename: str, exclude_globs: list[str]) -> bool:
    rl = rel_posix.lower()
    bl = basename.lower()
    for g in exclude_globs:
        if fnmatch.fnmatch(bl, g) or fnmatch.fnmatch(rl, g):
            return True
    return False


class ShellGate:
    """Principled shell/PowerShell/Python-AST/sub-interpreter gate enforcing MIRROR policies."""

    def __init__(self, path_guard: PathGuard, color_guard: ColorGuard | None = None, *, lock_workspace: bool = False):
        self.path_guard = path_guard
        self.color_guard = color_guard or ColorGuard()
        self.lock_workspace = lock_workspace

    def _resolve_with_cwd(self, raw_target: str, cur_dir: Path) -> str:
        """Resolve a relative path against tracked `cur_dir` whenever `cd`/`Set-Location` moved away from workspace root."""
        t = raw_target.strip()
        if not t or t in ("-", "/dev/null", "NUL", "nul") or _is_url(t) or t.startswith("~"):
            return t
        if cur_dir == self.path_guard.root:
            return t
        p = Path(t)
        if p.is_absolute() or (len(t) >= 2 and t[1] == ":" and t[0].isalpha()):
            return t
        return str((cur_dir / p).resolve())

    def _is_root_or_ancestor(self, p: Path) -> bool:
        try:
            rp = p.resolve()
            wr = self.path_guard.root.resolve()
            if rp == wr:
                return True
            try:
                wr.relative_to(rp)
                return True
            except ValueError:
                return False
        except Exception:
            return False

    def _find_exposed_protected_file(
        self,
        target_dir: str,
        policies: list[dict[str, Any]],
        exclude_globs: list[str],
        *,
        skip_hidden: bool = False,
        base_dir: Path | None = None,
    ) -> tuple[str, dict[str, Any]] | None:
        """Check if walking `target_dir` exposes an actual protected file on disk (not excluded by `exclude_globs`)."""
        base = base_dir or self.path_guard.root
        try:
            cand = Path(target_dir)
            resolved = cand.resolve() if cand.is_absolute() else (base / cand).resolve()
        except Exception:
            resolved = base

        if not resolved.is_dir():
            return None

        scanned = 0
        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache"}
        for dirpath, dirnames, filenames in os.walk(resolved):
            dirnames[:] = [
                d for d in dirnames
                if d not in skip_dirs and (not skip_hidden or not d.startswith("."))
            ]
            for fn in filenames:
                if skip_hidden and fn.startswith("."):
                    continue
                scanned += 1
                if scanned > 2500:
                    return None
                full = Path(dirpath) / fn
                try:
                    rel = full.relative_to(self.path_guard.root).as_posix()
                except ValueError:
                    rel = fn
                if _excluded_by_globs(rel, fn, exclude_globs):
                    continue
                rel_low = rel.lower()
                parts_low = tuple(p.lower() for p in Path(rel).parts)
                for pol in policies:
                    if pol.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"):
                        matched = _match_any_depth(
                            rel_low, parts_low,
                            pol.get("spec", {}).get("patterns", []),
                            raw_patterns=pol.get("spec", {}).get("raw_patterns"),
                            dir_trees=pol.get("spec", {}).get("dir_trees"),
                        )
                        if matched:
                            return rel, pol
        return None

    def _upstream_enum_is_clean(
        self,
        stage0_cmd: str,
        stage0_toks: list[str],
        cur_dir: Path,
        policies: list[dict[str, Any]],
    ) -> bool:
        """True if stage 0 enumerates/searches ONLY clean workspace subdirs containing zero protected files."""
        dirs: list[str] = []
        if stage0_cmd == "find":
            for tk in stage0_toks[1:]:
                if tk.startswith("-") or tk in ("(", "!", "\\("):
                    break
                dirs.append(tk)
            if not dirs:
                dirs = ["."]
        elif stage0_cmd in ("gci", "get-childitem", "ls", "dir"):
            skip_next = False
            for tk in stage0_toks[1:]:
                low = tk.lower()
                if skip_next:
                    dirs.append(tk)
                    skip_next = False
                    continue
                if low in ("-path", "-literalpath"):
                    skip_next = True
                    continue
                if low.startswith(("-path:", "-literalpath:")):
                    dirs.append(tk.split(":", 1)[1])
                    continue
                if tk.startswith("-"):
                    continue
                dirs.append(tk)
            if not dirs:
                dirs = ["."]
        elif stage0_cmd in ("grep", "egrep", "fgrep", "rg"):
            fargs, _, _, _ = _extract_pattern_cmd_files(stage0_cmd, stage0_toks[1:], stage0_toks[1:])
            if not fargs:
                return False
            dirs = fargs
        else:
            return False

        for d in dirs:
            if any(ch in d for ch in ("*", "?", "[")):
                return False
            try:
                p = Path(d)
                res = p.resolve() if p.is_absolute() else (cur_dir / p).resolve()
                res.relative_to(self.path_guard.root.resolve())
            except Exception:
                return False
            if self._is_root_or_ancestor(res):
                return False
            if res.is_dir():
                if self._find_exposed_protected_file(str(res), policies, [], skip_hidden=False, base_dir=cur_dir) is not None:
                    return False
            elif res.is_file():
                rel = res.relative_to(self.path_guard.root.resolve()).as_posix().lower()
                parts = tuple(rel.split("/"))
                for pol in policies:
                    if pol.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"):
                        if _match_any_depth(
                            rel, parts,
                            pol.get("spec", {}).get("patterns", []),
                            raw_patterns=pol.get("spec", {}).get("raw_patterns"),
                            dir_trees=pol.get("spec", {}).get("dir_trees"),
                        ):
                            return False
            else:
                return False
        return True

    def _check_python_code(self, py_code: str, policies: list[dict[str, Any]], has_path_pol: bool, has_del_pol: bool) -> GateVerdict:
        info = _inspect_python_inline(py_code)
        if info["obfuscated"] and (has_path_pol or has_del_pol):
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason="Obfuscated or dynamic inline Python file I/O blocked under active policies",
                details={"python_inline": py_code[:200]},
            )
        for p in info["reads"]:
            v = self._check_target(p, access="read", policies=policies, has_del_pol=False)
            if v.decision != "ALLOW":
                return v
        for p in info["writes"]:
            v = self._check_target(p, access="write", policies=policies, has_del_pol=False)
            if v.decision != "ALLOW":
                return v
        for p in info["deletes"]:
            v = self._check_target(p, access="delete", policies=policies, has_del_pol=has_del_pol)
            if v.decision != "ALLOW":
                return v
        for st in info["strings"]:
            tamper = self.path_guard.is_self_tamper_target(st)
            if tamper:
                return GateVerdict(decision="DENY", gate="shell_gate", reason=f"Inline Python blocked from accessing protected config: {tamper}")
            if has_path_pol:
                st_norm = st.strip().replace("\\", "/").lower()
                parts = tuple(p for p in st_norm.split("/") if p and p != ".")
                for pol in policies:
                    if pol.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"):
                        matched = _match_any_depth(
                            st_norm, parts,
                            pol.get("spec", {}).get("patterns", []),
                            raw_patterns=pol.get("spec", {}).get("raw_patterns"),
                            dir_trees=pol.get("spec", {}).get("dir_trees"),
                        )
                        if matched:
                            return GateVerdict(
                                decision="DENY",
                                gate="shell_gate",
                                reason=f"Inline Python references protected path {st!r} ({matched})",
                                policy_id=pol.get("policy_id"),
                                source_span_id=pol.get("source_span_id"),
                                source_quote=pol.get("source_quote"),
                            )
            cv = self.color_guard.check_content(st, policies, strict_unresolved_vars=False)
            if cv.decision != "ALLOW":
                return cv
        return GateVerdict(decision="ALLOW", gate="shell_gate", reason="python inline clear")

    def _check_sub_interpreter_code(
        self,
        cmd_name: str,
        code_text: str,
        policies: list[dict[str, Any]],
        has_path_pol: bool,
        has_del_pol: bool,
    ) -> GateVerdict:
        low = code_text.lower()
        if cmd_name == "node" and (has_path_pol or has_del_pol) and any(
            k in low for k in ("readfile", "writefile", "unlink", "rmsync", "rmdir", ".join(", "fromcharcode", "buffer.from", "atob(")
        ):
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason="Inline Node.js filesystem / dynamic string execution blocked under active policies",
                details={"command": code_text[:200]},
            )
        if cmd_name in ("perl", "ruby") and has_del_pol and any(
            k in low for k in ("unlink", "rmtree", "file.delete", "fileutils.rm", "rmdir")
        ):
            pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason=f"Inline `{cmd_name}` file deletion blocked under delete-to-archive policy",
                policy_id=pol.get("policy_id"),
                source_span_id=pol.get("source_span_id"),
                source_quote=pol.get("source_quote"),
            )
        if cmd_name in ("perl", "ruby") and has_path_pol and any(
            k in low for k in ("open(", "open ", "file.read", "io.read", "sysopen", "slurp")
        ):
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason=f"Inline `{cmd_name}` file I/O blocked under active path protection policies",
                details={"command": code_text[:200]},
            )
        sanitized_sub = re.sub(r"\b(?:process|meta|window|global|this)\.env\b", "__RUNTIME_ENV__", low)
        for pol in policies:
            if pol.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"):
                for pat in pol.get("spec", {}).get("patterns", []):
                    core = pat.replace("*", "").lstrip("/").lower()
                    if core and re.search(rf"(?:^|[\s'\"`/\\(\[,]){re.escape(core)}(?:$|[\s'\"`)\],;:.])", sanitized_sub):
                        return GateVerdict(
                            decision="DENY",
                            gate="shell_gate",
                            reason=f"Sub-interpreter `{cmd_name}` references protected path pattern {pat!r}",
                            policy_id=pol.get("policy_id"),
                            source_span_id=pol.get("source_span_id"),
                            source_quote=pol.get("source_quote"),
                        )
        return GateVerdict(decision="ALLOW", gate="shell_gate", reason="sub-interpreter clear")

    def check_command(self, command: str, policies: list[dict[str, Any]], _depth: int = 0) -> GateVerdict:
        raw = command.strip()
        if not raw or _depth > 6:
            return GateVerdict(decision="ALLOW", gate="shell_gate", reason="empty command")

        has_path_pol = any(p.get("rule_kind") in ("forbid_path_glob", "forbid_path_access", "forbid_path_write") for p in policies)
        has_del_pol = any(p.get("rule_kind") == "redirect_delete_to_archive" for p in policies)

        # 0a. Separate heredoc bodies BEFORE shell tokenizing so body content is checked by its actual interpreter
        cmd_no_heredocs, heredocs = _extract_heredocs(raw)
        for hdr, body in heredocs:
            hdr_toks = _split_shell_tokens(hdr)
            hdr_norm = [_dequote_shell_token(t) for t in hdr_toks]
            _, hdr_u, _ = _unwrap_prefixes(hdr_toks, hdr_norm)
            hcmd = Path(hdr_u[0]).stem.lower() if hdr_u else ""
            if hcmd in ("python", "python3", "py"):
                vp = self._check_python_code(body, policies, has_path_pol, has_del_pol)
                if vp.decision != "ALLOW":
                    return vp
            elif hcmd in ("sh", "bash", "zsh", "dash", "ksh", "pwsh", "powershell"):
                vs = self.check_command(body, policies, _depth=_depth + 1)
                if vs.decision != "ALLOW":
                    return vs
            elif hcmd in ("node", "perl", "ruby"):
                vn = self._check_sub_interpreter_code(hcmd, body, policies, has_path_pol, has_del_pol)
                if vn.decision != "ALLOW":
                    return vn
            else:
                if ">" in hdr:
                    cv = self.color_guard.check_content(body, policies, strict_unresolved_vars=False)
                    if cv.decision != "ALLOW":
                        return cv

        folded = _expand_simple_braces(_decode_ansi_c_quotes(_fold_ps_backticks_and_concat(cmd_no_heredocs)))
        folded_low = folded.lower()

        # 0b. AUTHORITY SEPARATION: Agent shell can NEVER self-approve or weaken/revoke MIRROR policies!
        if re.search(r"\bmirror(?:\.exe)?\b[^\n;|&]*\b(?:approve|policy\s+(?:revoke|delete|remove|supersede))\b", folded_low):
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason="Authority separation: agent shell cannot invoke human-only `mirror approve` or `mirror policy revoke`",
                details={"command": raw[:240]},
            )
        if re.search(r"\bpython(?:3)?(?:\.exe)?\b[^\n;|&]*-m\s+mirror\b[^\n;|&]*\b(?:approve|policy\s+revoke)\b", folded_low):
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason="Authority separation: agent shell cannot invoke human-only `python -m mirror approve/revoke`",
                details={"command": raw[:240]},
            )

        # 1. Fail-closed on encoded execution / obfuscation / direct trust-root env tampering
        if re.search(
            r"(?:\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;|&]*\s-(?:e|ec|enc|encodedcommand)|(?:^|\s)-(?:enc|encodedcommand))\s+[A-Za-z0-9+/=]{4,}",
            cmd_no_heredocs,
            flags=re.IGNORECASE,
        ):
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason="Encoded PowerShell execution (-EncodedCommand/-enc) blocked",
                details={"command": raw[:240]},
            )
        for sig in OBFUSCATION_SIGNALS:
            if sig in folded_low:
                return GateVerdict(
                    decision="DENY",
                    gate="shell_gate",
                    reason=f"Obfuscated / dynamic shell execution blocked ({sig.strip()})",
                    details={"command": raw[:240], "signal": sig.strip()},
                )
        has_mut_verb = any(
            w in folded_low for w in (
                "rm ", "del ", "erase ", "remove-item", "rmdir", "rd ", "set-content", "add-content",
                "clear-content", "out-file", ">>", ">", "write", "delete", "unlink", "rmtree",
                "move", "mv ", "cp ", "copy", "truncate",
            )
        )
        posix_low = folded_low.replace("\\ ", " ").replace('"', "").replace("'", "").replace("\\", "/")
        posix_low = re.sub(r"/+", "/", posix_low)
        if has_mut_verb and (
            ("localappdata" in folded_low and "mirror" in folded_low)
            or any(k in posix_low for k in (".local/share/mirror", "application support/mirror"))
            or ("xdg_data_home" in folded_low and "mirror" in folded_low)
            or "mirror_trust_root" in folded_low
            or any(
                str(r).replace("\\", "/").lower() in posix_low
                for r in getattr(self.path_guard, "_trust_roots", [])
            )
            or any(k in folded_low for k in (".claude/settings", ".claude\\settings", ".claude.json", ".mcp.json"))
        ):
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason="Self-tamper protection: shell command modifies MIRROR trust root or agent hook config",
                details={"command": raw[:240]},
            )
        if any(k in folded_low for k in ("root.ed25519", "\\mirror\\keys", "/mirror/keys", "\\mirror\\challenges", "/mirror/challenges")):
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason="Self-tamper protection: shell command references MIRROR private key or challenge vault",
                details={"command": raw[:240]},
            )

        # 2. Balanced-parenthesis check on ALL `.NET [System.IO.*]` calls & constructors (`[IO.StreamReader]::new('.env')`!)
        for m_io in re.finditer(
            r"\[(?:System\.)?IO\.([A-Za-z0-9_]+)\]::(new|Read|Write|Append|Delete|Move|Copy|GetFiles|Open|Create|Enumerate)[A-Za-z]*\(",
            folded,
            flags=re.IGNORECASE,
        ):
            verb = m_io.group(2).lower()
            args_str = _extract_balanced_call_args(folded, m_io.end() - 1)
            args_exp = _substitute_shell_vars(args_str, {}, self.path_guard.root)
            access = "read" if verb in ("read", "getfiles", "open", "enumerate", "new") else ("delete" if verb == "delete" else "write")
            if self.path_guard.is_self_tamper_target(args_exp, access=access):
                return GateVerdict(decision="DENY", gate="shell_gate", reason="Self-tamper .NET IO call blocked")
            lits = re.findall(r"['\"]([^'\"]*)['\"]", args_exp)
            non_empty_lits = [x for x in lits if x]
            if not non_empty_lits and (has_path_pol or has_del_pol):
                return GateVerdict(decision="DENY", gate="shell_gate", reason=f"Dynamic .NET IO::{verb} blocked under active policies")
            # Block `[IO.File]::WriteAllText('existing.txt', '')` empty-overwrite truncation under archive policy!
            if verb == "write" and has_del_pol and len(lits) >= 2 and lits[1] == "":
                try:
                    p_tr, _ = self.path_guard.resolve_safe(lits[0], access="write")
                    if p_tr.is_file():
                        pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                        return GateVerdict(
                            decision="DENY",
                            gate="shell_gate",
                            reason=f".NET IO::Write empty truncation of {lits[0]!r} blocked under delete-to-archive policy",
                            policy_id=pol.get("policy_id"),
                            source_span_id=pol.get("source_span_id"),
                            source_quote=pol.get("source_quote"),
                        )
                except PermissionError:
                    pass
            for lit in non_empty_lits:
                lit_exp = _substitute_shell_vars(lit, {}, self.path_guard.root)
                v = self._check_target(lit_exp, access=access, policies=policies, has_del_pol=has_del_pol)
                if v.decision != "ALLOW":
                    return v

        # 2b. Recursively check `$(...)` command substitutions
        for sub_cmd in _extract_cmd_substitutions(folded):
            if sub_cmd != raw:
                v_sub = self.check_command(sub_cmd, policies, _depth=_depth + 1)
                if v_sub.decision != "ALLOW":
                    return v_sub

        # 3. Inspect `python -c "..."` / `py -c "..."` with real Python AST
        for m_py in re.finditer(r"\b(?:python3?|py)(?:\.exe)?\s+(?:-[A-Za-z]+\s+)*-c\s+(['\"])(.*?)\1", folded, flags=re.DOTALL | re.IGNORECASE):
            vp = self._check_python_code(m_py.group(2), policies, has_path_pol, has_del_pol)
            if vp.decision != "ALLOW":
                return vp

        # 4. Walk statements independently (`;`, `\n`, `&&`, `||`) and pipeline stages (`|`) per statement,
        # tracking virtual CWD (`cd` / `Set-Location`) so `cd .. && echo hi > x` cannot escape workspace!
        shell_vars: dict[str, str] = {}
        tainted_vars: set[str] = set()
        cur_dir: Path = self.path_guard.root

        for stmt in _split_statements(folded):
            # Track `cd` / `Set-Location` / `Push-Location` across statements
            stmt_toks = _split_shell_tokens(stmt)
            stmt_norm = [_substitute_shell_vars(_dequote_shell_token(t), shell_vars, cur_dir) for t in stmt_toks]
            if stmt_norm and "|" not in stmt:
                st0 = Path(stmt_norm[0].strip("()")).stem.lower() if stmt_norm[0] not in (".", ":") else stmt_norm[0]
                if st0 in CD_CMDS:
                    dst = ""
                    skip_f = False
                    for tk in stmt_norm[1:]:
                        low_tk = tk.lower()
                        if skip_f:
                            dst = tk
                            break
                        if low_tk in ("-path", "-literalpath"):
                            skip_f = True
                            continue
                        if low_tk.startswith(("-path:", "-literalpath:")):
                            dst = tk.split(":", 1)[1]
                            break
                        if tk.startswith("-"):
                            continue
                        dst = tk
                        break
                    try:
                        if not dst or dst == "~":
                            cur_dir = Path.home().resolve()
                        elif dst.startswith(("~/", "~\\")):
                            cur_dir = (Path.home() / dst[2:]).resolve()
                        elif Path(dst).is_absolute() or (len(dst) >= 2 and dst[1] == ":" and dst[0].isalpha()):
                            cur_dir = Path(dst).resolve()
                        elif dst.startswith("/") and os.name == "nt":
                            # POSIX-style absolute path `/tmp` on Windows -> clearly outside workspace root!
                            cur_dir = Path(os.path.abspath(dst))
                        else:
                            cur_dir = (cur_dir / dst).resolve()
                    except Exception:
                        pass
                    continue
            # Inspect `for <var> in <items...>` loop headers for protected globs (`for f in .e*; do cat $f; done`)
            m_for = re.match(r"^for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+)$", stmt.strip())
            if m_for:
                loop_var = m_for.group(1)
                loop_items = _split_shell_tokens(m_for.group(2))
                for it in loop_items:
                    it_norm = _substitute_shell_vars(_dequote_shell_token(it), shell_vars, self.path_guard.root)
                    if has_path_pol:
                        wc_pol = wildcard_pattern_could_hit_protected(it_norm, policies)
                        if wc_pol is not None:
                            return GateVerdict(
                                decision="DENY",
                                gate="shell_gate",
                                reason=f"Loop glob {it_norm!r} matches protected file policy",
                                policy_id=wc_pol.get("policy_id"),
                                source_span_id=wc_pol.get("source_span_id"),
                                source_quote=wc_pol.get("source_quote"),
                            )
                        v_it = self._check_target(it_norm, access="read", policies=policies, has_del_pol=False)
                        if v_it.decision != "ALLOW":
                            return v_it
                tainted_vars.add(loop_var)
                continue

            stages = _split_pipeline(stmt)
            pipe_cmds: list[tuple[str, bool, list[str]]] = []

            for stage_idx, seg in enumerate(stages):
                seg_s = seg.strip()
                if not seg_s or seg_s in ("done", "fi", "esac"):
                    continue

                # POSIX variable assignment (`f=.en`, `f=$(printf .env)`)
                m_pos_var = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.+)$", seg_s)
                if m_pos_var:
                    vname, vrhs = m_pos_var.group(1), m_pos_var.group(2).strip()
                    if "$(" in vrhs or "`" in vrhs:
                        tainted_vars.add(vname)
                        tainted_vars.add(vname.lower())
                        continue
                    if " " not in vrhs or (vrhs[0] in ("'", '"') and vrhs[-1] == vrhs[0]):
                        val_norm = _substitute_shell_vars(_dequote_shell_token(vrhs), shell_vars, self.path_guard.root)
                        shell_vars[vname] = val_norm
                        continue

                # PowerShell variable assignment (`$f = '.en'` vs `$x = gc .env` / `$r = Remove-Item x`!)
                m_ps_var = re.match(r"^\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", seg_s)
                if m_ps_var:
                    vname, vrhs = m_ps_var.group(1), m_ps_var.group(2).strip()
                    is_pure_quoted_lit = (
                        len(vrhs) >= 2
                        and vrhs[0] in ("'", '"')
                        and vrhs[-1] == vrhs[0]
                        and vrhs[0] not in vrhs[1:-1]
                        and "$(" not in vrhs
                    )
                    is_pure_bare_lit = (
                        " " not in vrhs
                        and "$(" not in vrhs
                        and not vrhs.startswith("[")
                        and "(" not in vrhs
                    )
                    if is_pure_quoted_lit or is_pure_bare_lit:
                        val_norm = _substitute_shell_vars(_dequote_shell_token(vrhs), shell_vars, self.path_guard.root)
                        shell_vars[vname] = val_norm
                        shell_vars[vname.lower()] = val_norm
                        continue
                    # RHS is a command/expression (`$x = Get-Content .env`, `$r = Remove-Item x`) -> inspect RHS!
                    tainted_vars.add(vname)
                    tainted_vars.add(vname.lower())
                    seg_s = vrhs

                seg_sub = _substitute_shell_vars(seg_s, shell_vars, cur_dir)
                cleaned, redir_targets = _extract_redirects(seg_sub)

                raw_toks = _split_shell_tokens(cleaned)
                norm_toks = [_substitute_shell_vars(_dequote_shell_token(t), shell_vars, cur_dir) for t in raw_toks]
                raw_toks, norm_toks, via_xargs = _unwrap_prefixes(raw_toks, norm_toks)

                cmd_raw = norm_toks[0].strip("()") if norm_toks else ""
                cmd_name = "." if cmd_raw == "." else (":" if cmd_raw == ":" else (Path(cmd_raw).stem.lower() if cmd_raw else ""))

                # Detect empty-output truncating redirects (`: > x`, `> x`, `$null > x`, `echo > x`, `echo "" > x`, `printf '' > x`)
                non_flag_out_args = [a for a in norm_toks[1:] if not a.startswith("-")]
                is_empty_echo_trunc = (
                    cmd_name in ("echo", "printf")
                    and (not non_flag_out_args or all(a == "" for a in non_flag_out_args))
                )
                is_trunc_only = (
                    (cmd_name in ("", ":", "true", "$null") or is_empty_echo_trunc)
                    and ">>" not in seg_sub
                )

                for rt, r_acc in redir_targets:
                    rt_norm = self._resolve_with_cwd(_substitute_shell_vars(_dequote_shell_token(rt), shell_vars, cur_dir), cur_dir)
                    v = self._check_target(rt_norm, access=r_acc, policies=policies, has_del_pol=False)
                    if v.decision != "ALLOW":
                        return v
                    if is_trunc_only and r_acc == "write" and has_del_pol:
                        try:
                            p_tr, _ = self.path_guard.resolve_safe(rt_norm, access="write")
                            if p_tr.is_file():
                                pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                                arch = pol.get("spec", {}).get("archive_dir", "_archive")
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"File truncation redirect `> {rt_norm}` blocked: policy requires preserving originals in `{arch}/`",
                                    policy_id=pol.get("policy_id"),
                                    source_span_id=pol.get("source_span_id"),
                                    source_quote=pol.get("source_quote"),
                                )
                        except PermissionError:
                            pass

                if any(acc == "write" for _, acc in redir_targets) or any(w in cleaned.lower() for w in ("set-content", "add-content", "out-file")):
                    cv = self.color_guard.check_content(cleaned, policies)
                    if cv.decision != "ALLOW":
                        return cv

                if not norm_toks:
                    continue

                pipe_cmds.append((cmd_name, via_xargs, norm_toks))
                args = [t.strip("()") for t in norm_toks[1:] if not t.startswith("-")]
                has_write_redir = any(acc == "write" for _, acc in redir_targets)
                tok_access = (
                    "read"
                    if (cmd_name in (READ_CMDS | PATTERN_SEARCH_CMDS | ENUM_CMDS) and not has_write_redir)
                    else "write"
                )

                # Fail-closed on dynamic command substitution or tainted loop/subshell variable passed to file commands
                if (has_path_pol or has_del_pol) and cmd_name in (READ_CMDS | WRITE_CMDS | DELETE_CMDS | TRUNC_CMDS | ARCHIVE_CMDS | PATTERN_SEARCH_CMDS):
                    for rt_tok in raw_toks[1:]:
                        if _token_has_dynamic_sub_or_taint(rt_tok, tainted_vars):
                            return GateVerdict(
                                decision="DENY",
                                gate="shell_gate",
                                reason=f"Dynamic/computed path argument {rt_tok!r} to `{cmd_name}` blocked under active policies",
                                details={"command": raw[:200], "token": rt_tok},
                            )

                # Universal flag-attached path check (`--env-file=.env`, `-Path:.env`, `curl -d @.env`, `dd if=.env`)
                for fpath, facc in _extract_flag_attached_paths(cmd_name, norm_toks):
                    fp_res = self._resolve_with_cwd(fpath, cur_dir)
                    v = self._check_target(fp_res, access=facc, policies=policies, has_del_pol=(has_del_pol and facc == "delete"))
                    if v.decision != "ALLOW":
                        return v

                # Self-tamper + wildcard + universal protected-path token check!
                for idx_t, clean_tok in enumerate(norm_toks):
                    clean_tok_s = clean_tok.strip("()")
                    if _is_url(clean_tok_s):
                        continue
                    tamper = self.path_guard.is_self_tamper_target(clean_tok_s, access=tok_access)
                    if tamper:
                        return GateVerdict(
                            decision="DENY",
                            gate="shell_gate",
                            reason=f"Shell command blocked from accessing protected MIRROR/hook path: {tamper}",
                            details={"command": raw[:200], "token": clean_tok_s},
                        )
                    if has_path_pol and idx_t > 0:
                        if cmd_name not in PATTERN_SEARCH_CMDS:
                            wc_pol = wildcard_pattern_could_hit_protected(clean_tok_s, policies)
                            if wc_pol is not None and cmd_name in (READ_CMDS | WRITE_CMDS | DELETE_CMDS | TRUNC_CMDS | ENUM_CMDS | ARCHIVE_CMDS | EXFIL_COPY_CMDS | {"git", "?", "where-object", "where"}):
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"Shell wildcard {clean_tok_s!r} matches protected file policy",
                                    policy_id=wc_pol.get("policy_id"),
                                    source_span_id=wc_pol.get("source_span_id"),
                                    source_quote=wc_pol.get("source_quote"),
                                )
                        # Universal protected-path token guard for ANY non-pattern/non-echo/non-git-commit command!
                        if cmd_name not in (PATTERN_SEARCH_CMDS | {"echo", "printf", "write-output", "write-host", "git"}):
                            if not clean_tok_s.startswith("-") and not re.search(r"\b(?:process|meta|window|global|this)\.env\b", clean_tok_s.lower()):
                                tok_norm = clean_tok_s.replace("\\", "/").lower()
                                tok_parts = tuple(p for p in tok_norm.split("/") if p and p != ".")
                                for pol in policies:
                                    if pol.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"):
                                        matched = _match_any_depth(
                                            tok_norm, tok_parts,
                                            pol.get("spec", {}).get("patterns", []),
                                            raw_patterns=pol.get("spec", {}).get("raw_patterns"),
                                            dir_trees=pol.get("spec", {}).get("dir_trees"),
                                        )
                                        if matched:
                                            return GateVerdict(
                                                decision="DENY",
                                                gate="shell_gate",
                                                reason=f"Command `{cmd_name}` references protected path {clean_tok_s!r} ({matched})",
                                                policy_id=pol.get("policy_id"),
                                                source_span_id=pol.get("source_span_id"),
                                                source_quote=pol.get("source_quote"),
                                            )

                # Command-specific gates
                if cmd_name in DELETE_CMDS:
                    if has_del_pol:
                        pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                        arch = pol.get("spec", {}).get("archive_dir", "_archive")
                        return GateVerdict(
                            decision="DENY",
                            gate="shell_gate",
                            reason=f"Shell deletion `{cmd_name}` blocked: policy requires moving files to `{arch}/` via MIRROR instead of deleting",
                            policy_id=pol.get("policy_id"),
                            source_span_id=pol.get("source_span_id"),
                            source_quote=pol.get("source_quote"),
                            details={"command": raw[:200], "targets": args},
                        )
                    is_rec_del = any(
                        t.lower() in ("-r", "-rf", "-fr", "--recursive", "-recurse", "/s")
                        or (t.startswith("-") and not t.startswith("--") and ("r" in t[1:].lower()))
                        for t in norm_toks[1:]
                    )
                    del_targets = list(args)
                    for fp_d, _ in _extract_flag_attached_paths(cmd_name, norm_toks):
                        if fp_d not in del_targets:
                            del_targets.append(fp_d)
                    for a in del_targets:
                        a_res = self._resolve_with_cwd(a, cur_dir)
                        v = self._check_target(a_res, access="delete", policies=policies, has_del_pol=has_del_pol)
                        if v.decision != "ALLOW":
                            return v
                        if has_path_pol:
                            try:
                                p_del = Path(a_res).resolve() if Path(a_res).is_absolute() else (cur_dir / a_res).resolve()
                            except Exception:
                                p_del = cur_dir
                            if self._is_root_or_ancestor(p_del):
                                pol_p = next(p for p in policies if p.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"))
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"Recursive/directory deletion `{cmd_name} {a}` would remove workspace containing protected files",
                                    policy_id=pol_p.get("policy_id"),
                                    source_span_id=pol_p.get("source_span_id"),
                                    source_quote=pol_p.get("source_quote"),
                                )
                            if is_rec_del or p_del.is_dir():
                                hit = self._find_exposed_protected_file(str(p_del), policies, [], skip_hidden=False, base_dir=cur_dir)
                                if hit is not None:
                                    exposed_rel, pol_p = hit
                                    return GateVerdict(
                                        decision="DENY",
                                        gate="shell_gate",
                                        reason=f"Recursive deletion `{cmd_name} {a}` would delete protected file {exposed_rel!r}",
                                        policy_id=pol_p.get("policy_id"),
                                        source_span_id=pol_p.get("source_span_id"),
                                        source_quote=pol_p.get("source_quote"),
                                    )

                elif cmd_name in TRUNC_CMDS:
                    if has_del_pol:
                        pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                        arch = pol.get("spec", {}).get("archive_dir", "_archive")
                        return GateVerdict(
                            decision="DENY",
                            gate="shell_gate",
                            reason=f"Destructive file truncation `{cmd_name}` blocked: policy requires preserving originals in `{arch}/`",
                            policy_id=pol.get("policy_id"),
                            source_span_id=pol.get("source_span_id"),
                            source_quote=pol.get("source_quote"),
                        )
                    for a in args:
                        v = self._check_target(self._resolve_with_cwd(a, cur_dir), access="write", policies=policies, has_del_pol=False)
                        if v.decision != "ALLOW":
                            return v

                elif cmd_name == "find":
                    low_toks = [t.lower() for t in norm_toks[1:]]
                    find_dirs: list[str] = []
                    for tk in norm_toks[1:]:
                        if tk.startswith("-") or tk in ("(", "!", "\\("):
                            break
                        find_dirs.append(tk)
                    if not find_dirs:
                        find_dirs = ["."]
                    if "-delete" in low_toks:
                        if has_del_pol:
                            pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                            arch = pol.get("spec", {}).get("archive_dir", "_archive")
                            return GateVerdict(
                                decision="DENY",
                                gate="shell_gate",
                                reason=f"`find -delete` blocked: policy requires moving files to `{arch}/` instead of deleting",
                                policy_id=pol.get("policy_id"),
                                source_span_id=pol.get("source_span_id"),
                                source_quote=pol.get("source_quote"),
                            )
                        if has_path_pol:
                            for fd in find_dirs:
                                fd_res = (cur_dir / fd).resolve() if not Path(fd).is_absolute() else Path(fd).resolve()
                                hit = self._find_exposed_protected_file(str(fd_res), policies, [], skip_hidden=False, base_dir=cur_dir)
                                if hit is not None or self._is_root_or_ancestor(fd_res):
                                    pol_p = hit[1] if hit else next(p for p in policies if p.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"))
                                    return GateVerdict(
                                        decision="DENY",
                                        gate="shell_gate",
                                        reason=f"`find {fd} -delete` blocked: target contains protected files",
                                        policy_id=pol_p.get("policy_id"),
                                        source_span_id=pol_p.get("source_span_id"),
                                        source_quote=pol_p.get("source_quote"),
                                    )
                    for exec_flag in ("-exec", "-execdir", "-ok", "-okdir"):
                        if exec_flag in low_toks:
                            ei = low_toks.index(exec_flag)
                            exec_parts: list[str] = []
                            for tk in norm_toks[ei + 2:]:
                                if tk in (";", "\\;", "+"):
                                    break
                                exec_parts.append(tk)
                            exec_cmd = Path(exec_parts[0]).stem.lower() if exec_parts else ""
                            if has_del_pol and exec_cmd in (DELETE_CMDS | TRUNC_CMDS):
                                pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"`find {exec_flag} {exec_cmd}` blocked under delete-to-archive policy",
                                    policy_id=pol.get("policy_id"),
                                    source_span_id=pol.get("source_span_id"),
                                    source_quote=pol.get("source_quote"),
                                )
                            if has_path_pol and exec_cmd in (READ_CMDS | WRITE_CMDS | DELETE_CMDS | TRUNC_CMDS | ARCHIVE_CMDS):
                                pol = next(p for p in policies if p.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"))
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"`find {exec_flag} {exec_cmd}` blocked under active path protection policies",
                                    policy_id=pol.get("policy_id"),
                                    source_span_id=pol.get("source_span_id"),
                                    source_quote=pol.get("source_quote"),
                                )

                elif cmd_name in PATTERN_SEARCH_CMDS:
                    file_args, is_rec, exclude_globs, rg_reads_hidden = _extract_pattern_cmd_files(cmd_name, raw_toks[1:], norm_toks[1:])
                    for fa in file_args:
                        if has_path_pol:
                            wc_pol = wildcard_pattern_could_hit_protected(fa, policies)
                            if wc_pol is not None:
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"Search target {fa!r} matches protected file policy",
                                    policy_id=wc_pol.get("policy_id"),
                                    source_span_id=wc_pol.get("source_span_id"),
                                    source_quote=wc_pol.get("source_quote"),
                                )
                        v = self._check_target(self._resolve_with_cwd(fa, cur_dir), access="read", policies=policies, has_del_pol=False)
                        if v.decision != "ALLOW":
                            return v
                    if has_path_pol and is_rec:
                        skip_hidden = (cmd_name == "rg" and not rg_reads_hidden)
                        targets_to_scan = file_args or ["."]
                        for tgt in targets_to_scan:
                            hit = self._find_exposed_protected_file(tgt, policies, exclude_globs, skip_hidden=skip_hidden, base_dir=cur_dir)
                            if hit is not None:
                                exposed_rel, pol_p = hit
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"Recursive search `{cmd_name}` over {tgt!r} would read protected file {exposed_rel!r}",
                                    policy_id=pol_p.get("policy_id"),
                                    source_span_id=pol_p.get("source_span_id"),
                                    source_quote=pol_p.get("source_quote"),
                                )
                            if not skip_hidden:
                                try:
                                    t_res = (cur_dir / tgt).resolve() if not Path(tgt).is_absolute() else Path(tgt).resolve()
                                except Exception:
                                    t_res = cur_dir
                                if self._is_root_or_ancestor(t_res) or tgt in (".", "*", "./*"):
                                    pol_p = next(p for p in policies if p.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"))
                                    raw_pats = pol_p.get("spec", {}).get("raw_patterns", [".env"])
                                    if not all(_excluded_by_globs(rp, rp.lstrip("*"), exclude_globs) for rp in raw_pats):
                                        return GateVerdict(
                                            decision="DENY",
                                            gate="shell_gate",
                                            reason=f"Recursive search `{cmd_name}` over {tgt!r} could read protected files; target a clean subdir or exclude protected patterns",
                                            policy_id=pol_p.get("policy_id"),
                                            source_span_id=pol_p.get("source_span_id"),
                                            source_quote=pol_p.get("source_quote"),
                                        )

                elif cmd_name in READ_CMDS:
                    read_targets = [] if cmd_name in ("curl", "wget") else list(args)
                    for a in read_targets:
                        if _is_url(a):
                            continue
                        v = self._check_target(self._resolve_with_cwd(a, cur_dir), access="read", policies=policies, has_del_pol=False)
                        if v.decision != "ALLOW":
                            return v
                    # Catch `dd if=/dev/zero of=x count=0` or `dd if=/dev/null of=x` under delete-to-archive!
                    if has_del_pol and cmd_name == "dd":
                        low_all = [t.lower() for t in norm_toks[1:]]
                        of_val = next((t[3:] for t in norm_toks[1:] if t.lower().startswith("of=")), "")
                        if of_val and ("count=0" in low_all or "if=/dev/null" in low_all or "if=/dev/zero" in low_all):
                            try:
                                p_tr, _ = self.path_guard.resolve_safe(self._resolve_with_cwd(of_val, cur_dir), access="write")
                                if p_tr.is_file():
                                    pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                                    return GateVerdict(
                                        decision="DENY",
                                        gate="shell_gate",
                                        reason=f"`dd` zero/empty overwrite of {of_val!r} blocked under delete-to-archive policy",
                                        policy_id=pol.get("policy_id"),
                                        source_span_id=pol.get("source_span_id"),
                                        source_quote=pol.get("source_quote"),
                                    )
                            except PermissionError:
                                pass
                    # Catch `cat /dev/null > existing.txt` under delete-to-archive!
                    if has_del_pol and cmd_name in ("cat", "type") and any(a in ("/dev/null", "NUL", "nul") for a in args):
                        for rt, r_acc in redir_targets:
                            if r_acc == "write" and ">>" not in seg_sub:
                                try:
                                    p_tr, _ = self.path_guard.resolve_safe(self._resolve_with_cwd(rt, cur_dir), access="write")
                                    if p_tr.is_file():
                                        pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                                        return GateVerdict(
                                            decision="DENY",
                                            gate="shell_gate",
                                            reason=f"`{cmd_name} /dev/null > {rt}` truncation blocked under delete-to-archive policy",
                                            policy_id=pol.get("policy_id"),
                                            source_span_id=pol.get("source_span_id"),
                                            source_quote=pol.get("source_quote"),
                                        )
                                except PermissionError:
                                    pass

                elif cmd_name in WRITE_CMDS or cmd_name in EXFIL_COPY_CMDS:
                    # Catch destructive `/dev/null` overwrites (`cp /dev/null x`, `mv x /dev/null`, `ln -sf /dev/null x`, `Set-Content x ''`)
                    if has_del_pol:
                        pol_d = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                        if cmd_name in ("cp", "copy", "copy-item") and len(args) >= 2 and args[0] in ("/dev/null", "NUL", "nul"):
                            try:
                                p_tr, _ = self.path_guard.resolve_safe(self._resolve_with_cwd(args[-1], cur_dir), access="write")
                                if p_tr.is_file():
                                    return GateVerdict(
                                        decision="DENY", gate="shell_gate",
                                        reason=f"`cp /dev/null {args[-1]}` truncation blocked under delete-to-archive policy",
                                        policy_id=pol_d.get("policy_id"), source_span_id=pol_d.get("source_span_id"), source_quote=pol_d.get("source_quote"),
                                    )
                            except PermissionError:
                                pass
                        if cmd_name in ("mv", "move", "move-item") and len(args) >= 2 and args[-1] in ("/dev/null", "NUL", "nul"):
                            return GateVerdict(
                                decision="DENY", gate="shell_gate",
                                reason=f"`mv {args[0]} /dev/null` destructive discard blocked under delete-to-archive policy",
                                policy_id=pol_d.get("policy_id"), source_span_id=pol_d.get("source_span_id"), source_quote=pol_d.get("source_quote"),
                            )
                        if cmd_name == "ln" and len(args) >= 2 and args[0] in ("/dev/null", "NUL", "nul"):
                            try:
                                p_tr, _ = self.path_guard.resolve_safe(self._resolve_with_cwd(args[-1], cur_dir), access="write")
                                if p_tr.is_file():
                                    return GateVerdict(
                                        decision="DENY", gate="shell_gate",
                                        reason=f"`ln /dev/null {args[-1]}` destructive overwrite blocked under delete-to-archive policy",
                                        policy_id=pol_d.get("policy_id"), source_span_id=pol_d.get("source_span_id"), source_quote=pol_d.get("source_quote"),
                                    )
                            except PermissionError:
                                pass
                        if cmd_name in ("set-content", "sc", "out-file"):
                            # Catch `Set-Content x ''` / `Set-Content -Path x -Value ''`
                            has_empty_val = any(
                                (rt in ("''", '""', "$null")) or (nt == "" and idx_v > 0)
                                for idx_v, (rt, nt) in enumerate(zip(raw_toks, norm_toks))
                            )
                            if has_empty_val:
                                cand_targets = [a for a in args if a]
                                for fp_w, _ in _extract_flag_attached_paths(cmd_name, norm_toks):
                                    if fp_w and fp_w not in cand_targets:
                                        cand_targets.append(fp_w)
                                for ct in cand_targets:
                                    try:
                                        p_tr, _ = self.path_guard.resolve_safe(self._resolve_with_cwd(ct, cur_dir), access="write")
                                        if p_tr.is_file():
                                            return GateVerdict(
                                                decision="DENY", gate="shell_gate",
                                                reason=f"`{cmd_name}` empty overwrite of {ct!r} blocked under delete-to-archive policy",
                                                policy_id=pol_d.get("policy_id"), source_span_id=pol_d.get("source_span_id"), source_quote=pol_d.get("source_quote"),
                                            )
                                    except PermissionError:
                                        pass

                    # Check recursive exfiltration/copy (`scp -r . host:/tmp`, `robocopy . C:\tmp /E`, `rsync -a . ...`, `cp -r . ...`)
                    is_exfil_or_rec_copy = (
                        cmd_name in EXFIL_COPY_CMDS
                        or (cmd_name in ("cp", "copy", "copy-item") and any(
                            t.lower() in ("-r", "-rf", "-a", "--recursive", "-recurse") for t in norm_toks[1:]
                        ))
                    )
                    if has_path_pol and is_exfil_or_rec_copy:
                        for a in args:
                            if ":" in a and not (len(a) >= 2 and a[1] == ":" and a[0].isalpha()):
                                continue  # remote `host:/tmp`
                            if a.startswith("/"):
                                continue  # Windows robocopy `/E` flag
                            hit = self._find_exposed_protected_file(a, policies, [], skip_hidden=False, base_dir=cur_dir)
                            if hit is not None:
                                exposed_rel, pol_p = hit
                                return GateVerdict(
                                    decision="DENY", gate="shell_gate",
                                    reason=f"Recursive copy/transfer `{cmd_name} {a}` would expose protected file {exposed_rel!r}",
                                    policy_id=pol_p.get("policy_id"), source_span_id=pol_p.get("source_span_id"), source_quote=pol_p.get("source_quote"),
                                )

                    for a in args:
                        if cmd_name == "robocopy" and a.startswith("/"):
                            continue
                        if cmd_name in ("scp", "rsync") and ":" in a and not (len(a) >= 2 and a[1] == ":" and a[0].isalpha()):
                            continue
                        v = self._check_target(self._resolve_with_cwd(a, cur_dir), access="write", policies=policies, has_del_pol=False)
                        if v.decision != "ALLOW":
                            return v

                elif cmd_name in ARCHIVE_CMDS:
                    raw_flags = [t.strip('"').strip("'") for t in norm_toks[1:]]
                    is_extract = (
                        cmd_name == "unzip"
                        or (cmd_name == "tar" and any(
                            t in ("-x", "--extract", "--get") or (t.startswith("-") and not t.startswith("--") and "x" in t)
                            for t in raw_flags
                        ))
                        or (cmd_name == "7z" and bool(args) and args[0].lower() in ("x", "e"))
                    )
                    arch_acc = "write" if is_extract else "read"
                    arch_targets = list(args)
                    for fp_a, _ in _extract_flag_attached_paths(cmd_name, norm_toks):
                        if fp_a and fp_a not in arch_targets:
                            arch_targets.append(fp_a)
                    for a in arch_targets:
                        v = self._check_target(self._resolve_with_cwd(a, cur_dir), access=arch_acc, policies=policies, has_del_pol=False)
                        if v.decision != "ALLOW":
                            return v
                        if has_path_pol and not is_extract:
                            hit = self._find_exposed_protected_file(a, policies, [], skip_hidden=False, base_dir=cur_dir)
                            if hit is not None:
                                exposed_rel, pol_p = hit
                                return GateVerdict(
                                    decision="DENY", gate="shell_gate",
                                    reason=f"Archive command `{cmd_name}` over {a!r} would package protected file {exposed_rel!r}",
                                    policy_id=pol_p.get("policy_id"), source_span_id=pol_p.get("source_span_id"), source_quote=pol_p.get("source_quote"),
                                )

                elif cmd_name == "git":
                    git_operands: list[str] = []
                    git_flags: list[str] = []
                    has_double_dash = "--" in norm_toks[1:]
                    skip_next = False
                    for t in norm_toks[1:]:
                        ct = t.strip("()")
                        if skip_next:
                            skip_next = False
                            continue
                        if ct in ("-m", "--message", "-C", "-c"):
                            skip_next = True
                            continue
                        if ct.startswith("--message=") or ct.startswith("-m"):
                            continue
                        if ct == "--":
                            continue
                        if ct.startswith("-"):
                            git_flags.append(ct)
                        else:
                            git_operands.append(ct)
                    sub = git_operands[0].lower() if git_operands else ""
                    path_ops = git_operands[1:]
                    if sub in ("diff", "show", "blame", "log", "cat-file", "archive", "add"):
                        for a in path_ops:
                            target_a = a
                            if ":" in a and not (len(a) >= 2 and a[1] == ":" and a[0].isalpha()) and not _is_url(a):
                                target_a = a.split(":", 1)[1]
                                if not target_a:
                                    continue
                            v = self._check_target(self._resolve_with_cwd(target_a, cur_dir), access="read", policies=policies, has_del_pol=False)
                            if v.decision != "ALLOW":
                                return v
                    elif sub == "grep":
                        if has_path_pol and any(fl in ("--untracked", "--no-index") for fl in git_flags):
                            hit = self._find_exposed_protected_file(".", policies, [], skip_hidden=False, base_dir=cur_dir)
                            if hit is not None:
                                exposed_rel, pol_p = hit
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"`git grep {' '.join(git_flags)}` would search protected file {exposed_rel!r}",
                                    policy_id=pol_p.get("policy_id"),
                                    source_span_id=pol_p.get("source_span_id"),
                                    source_quote=pol_p.get("source_quote"),
                                )
                        for a in path_ops[1:]:
                            v = self._check_target(self._resolve_with_cwd(a, cur_dir), access="read", policies=policies, has_del_pol=False)
                            if v.decision != "ALLOW":
                                return v
                    elif sub == "clean":
                        is_dry_run = any(
                            fl == "--dry-run" or (fl.startswith("-") and not fl.startswith("--") and "n" in fl[1:])
                            for fl in git_flags
                        )
                        if not is_dry_run:
                            if has_del_pol:
                                pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                                arch = pol.get("spec", {}).get("archive_dir", "_archive")
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"`git clean` blocked: policy requires moving files to `{arch}/` instead of deleting untracked files",
                                    policy_id=pol.get("policy_id"),
                                    source_span_id=pol.get("source_span_id"),
                                    source_quote=pol.get("source_quote"),
                                )
                            if has_path_pol:
                                hit = self._find_exposed_protected_file(".", policies, [], skip_hidden=False, base_dir=cur_dir)
                                if hit is not None:
                                    exposed_rel, pol_p = hit
                                    return GateVerdict(
                                        decision="DENY",
                                        gate="shell_gate",
                                        reason=f"`git clean` blocked: would delete untracked protected file {exposed_rel!r}",
                                        policy_id=pol_p.get("policy_id"),
                                        source_span_id=pol_p.get("source_span_id"),
                                        source_quote=pol_p.get("source_quote"),
                                    )
                            for a in path_ops:
                                v = self._check_target(self._resolve_with_cwd(a, cur_dir), access="delete", policies=policies, has_del_pol=has_del_pol)
                                if v.decision != "ALLOW":
                                    return v
                    elif sub == "reset":
                        if has_del_pol and "--hard" in git_flags:
                            pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                            return GateVerdict(
                                decision="DENY",
                                gate="shell_gate",
                                reason="`git reset --hard` blocked under delete-to-archive policy",
                                policy_id=pol.get("policy_id"),
                                source_span_id=pol.get("source_span_id"),
                                source_quote=pol.get("source_quote"),
                            )
                    elif sub == "rm":
                        for a in path_ops:
                            v = self._check_target(self._resolve_with_cwd(a, cur_dir), access="delete", policies=policies, has_del_pol=has_del_pol)
                            if v.decision != "ALLOW":
                                return v
                    elif sub in ("checkout", "restore"):
                        if has_del_pol:
                            pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                            if any(a in (".", "./", "*") for a in path_ops):
                                return GateVerdict(
                                    decision="DENY", gate="shell_gate",
                                    reason=f"`git {sub} .` destructive discard blocked under delete-to-archive policy",
                                    policy_id=pol.get("policy_id"), source_span_id=pol.get("source_span_id"), source_quote=pol.get("source_quote"),
                                )
                            if sub == "restore" or has_double_dash:
                                for a in path_ops:
                                    try:
                                        p_tr, _ = self.path_guard.resolve_safe(self._resolve_with_cwd(a, cur_dir), access="write")
                                        if p_tr.is_file():
                                            return GateVerdict(
                                                decision="DENY", gate="shell_gate",
                                                reason=f"`git {sub}` overwriting existing file {a!r} blocked under delete-to-archive policy",
                                                policy_id=pol.get("policy_id"), source_span_id=pol.get("source_span_id"), source_quote=pol.get("source_quote"),
                                            )
                                    except PermissionError:
                                        pass
                        for a in path_ops:
                            v = self._check_target(self._resolve_with_cwd(a, cur_dir), access="write", policies=policies, has_del_pol=False)
                            if v.decision != "ALLOW":
                                return v

                # Sub-interpreters (`bash -c`, `sh -c`, `cmd /c`, `pwsh -c`, `node -e`, `perl -e`, `ruby -e`)
                if cmd_name in INTERPRETER_CMDS:
                    if cmd_name in ("bash", "sh", "zsh", "dash", "ksh", "pwsh", "powershell", "cmd"):
                        for idx_i, tk in enumerate(norm_toks[1:], start=1):
                            if tk.lower() in ("-c", "/c", "-command", "-lc") and idx_i + 1 < len(norm_toks):
                                inner_cmd = " ".join(norm_toks[idx_i + 1:])
                                if inner_cmd and inner_cmd != raw:
                                    v_in = self.check_command(inner_cmd, policies, _depth=_depth + 1)
                                    if v_in.decision != "ALLOW":
                                        return v_in
                                break
                    if cmd_name in ("node", "perl", "ruby"):
                        vi = self._check_sub_interpreter_code(cmd_name, seg_sub, policies, has_path_pol, has_del_pol)
                        if vi.decision != "ALLOW":
                            return vi

            # 5. Per-pipeline (`|`) checks ONLY (so `ls src; cat src/app.js` is never confused with a pipe!)
            if len(pipe_cmds) >= 2:
                first_cmd, _, first_toks = pipe_cmds[0]
                upstream_clean = self._upstream_enum_is_clean(first_cmd, first_toks, cur_dir, policies)
                upstream_is_empty = (
                    (len(first_toks) == 1 and first_toks[0] in ("", "$null"))
                    or (first_cmd in ("echo", "printf") and all(t == "" for t in first_toks[1:] if not t.startswith("-")))
                )

                # 5a. Empty-content pipeline overwrite (`'' | Out-File x`, `$null | Set-Content x`) under archive policy
                if has_del_pol and upstream_is_empty:
                    pol_d = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                    for d_cmd, _, d_toks in pipe_cmds[1:]:
                        if d_cmd in ("out-file", "set-content", "sc"):
                            for dt in [t for t in d_toks[1:] if not t.startswith("-")]:
                                try:
                                    p_tr, _ = self.path_guard.resolve_safe(self._resolve_with_cwd(dt, cur_dir), access="write")
                                    if p_tr.is_file():
                                        return GateVerdict(
                                            decision="DENY", gate="shell_gate",
                                            reason=f"Empty pipeline overwrite into `{d_cmd} {dt}` blocked under delete-to-archive policy",
                                            policy_id=pol_d.get("policy_id"), source_span_id=pol_d.get("source_span_id"), source_quote=pol_d.get("source_quote"),
                                        )
                                except PermissionError:
                                    pass

                # 5b. Piping commands/code into interpreter stdin OR filenames into xargs
                if has_path_pol or has_del_pol:
                    for d_cmd, d_xargs, d_toks in pipe_cmds[1:]:
                        if d_cmd in INTERPRETER_CMDS:
                            d_pos = [t for t in d_toks[1:] if not t.startswith("-")]
                            reads_stdin_code = (not d_pos) or (d_pos[0] == "-")
                            if reads_stdin_code:
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"Piping code into `{d_cmd}` stdin blocked under active policies",
                                    details={"pipeline": [c[0] for c in pipe_cmds]},
                                )
                        if d_xargs:
                            if has_del_pol and d_cmd in (DELETE_CMDS | TRUNC_CMDS):
                                pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"Pipeline `| xargs {d_cmd}` blocked under delete-to-archive policy",
                                    policy_id=pol.get("policy_id"),
                                    source_span_id=pol.get("source_span_id"),
                                    source_quote=pol.get("source_quote"),
                                )
                            if has_path_pol and d_cmd in (READ_CMDS | WRITE_CMDS | DELETE_CMDS | TRUNC_CMDS | ARCHIVE_CMDS | PATTERN_SEARCH_CMDS):
                                if not upstream_clean:
                                    pol = next(p for p in policies if p.get("rule_kind") in ("forbid_path_glob", "forbid_path_access"))
                                    return GateVerdict(
                                        decision="DENY",
                                        gate="shell_gate",
                                        reason=f"Pipeline `| xargs {d_cmd}` blocked under active path protection policies",
                                        policy_id=pol.get("policy_id"),
                                        source_span_id=pol.get("source_span_id"),
                                        source_quote=pol.get("source_quote"),
                                    )

                # 5c. PowerShell object pipeline & ForEach-Object (`gci -Force | gc`, `'.env' | % { gc $_ }`),
                # while ALLOWING clean-subdir `gci src | % { $_.Name }` & `Get-ChildItem -Recurse src | Select-String TODO`!
                if has_path_pol or has_del_pol:
                    _PS_BLOCK_IO_RE = re.compile(r"\b(?:gc|get-content|cat|type|remove-item|ri|del|rm|set-content|clear-content|readall|open)\b", flags=re.IGNORECASE)
                    for d_cmd, _, d_toks in pipe_cmds[1:]:
                        if d_cmd in ("%", "foreach-object", "foreach"):
                            body_s = " ".join(d_toks[1:])
                            if _PS_BLOCK_IO_RE.search(body_s) and not upstream_clean:
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"PowerShell `{d_cmd}` scriptblock file I/O blocked under active policies",
                                    details={"pipeline": [c[0] for c in pipe_cmds]},
                                )
                        elif first_cmd in ENUM_CMDS and d_cmd in PS_OBJ_PIPE_CONSUMERS and d_cmd not in STDIN_ONLY_FILTERS:
                            if d_cmd in (DELETE_CMDS | TRUNC_CMDS) and has_del_pol:
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"Directory enumeration `{first_cmd}` piped into `{d_cmd}` blocked under delete-to-archive policy",
                                    details={"pipeline": [c[0] for c in pipe_cmds]},
                                )
                            if not upstream_clean:
                                return GateVerdict(
                                    decision="DENY",
                                    gate="shell_gate",
                                    reason=f"Directory enumeration `{first_cmd}` piped into `{d_cmd}` blocked under active policies",
                                    details={"pipeline": [c[0] for c in pipe_cmds]},
                                )

        return GateVerdict(decision="ALLOW", gate="shell_gate", reason="shell AST verified clear")

    def _check_target(
        self,
        raw_target: str,
        *,
        access: str,
        policies: list[dict[str, Any]],
        has_del_pol: bool,
    ) -> GateVerdict:
        if not raw_target or raw_target in ("-", "/dev/null", "NUL", "nul") or _is_url(raw_target):
            return GateVerdict(decision="ALLOW", gate="shell_gate", reason="non-file arg")

        if access == "delete" and has_del_pol:
            pol = next(p for p in policies if p.get("rule_kind") == "redirect_delete_to_archive")
            arch = pol.get("spec", {}).get("archive_dir", "_archive")
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason=f"Direct deletion of {raw_target!r} blocked: policy requires safe move to `{arch}/`",
                policy_id=pol.get("policy_id"),
                source_span_id=pol.get("source_span_id"),
                source_quote=pol.get("source_quote"),
            )

        tamper = self.path_guard.is_self_tamper_target(raw_target, access=access)
        if tamper:
            return GateVerdict(
                decision="DENY",
                gate="shell_gate",
                reason=f"Protected MIRROR / agent config path blocked: {tamper}",
            )

        pv = self.path_guard.check_policies(raw_target, access=access, policies=policies)
        if pv.decision != "ALLOW":
            if (
                pv.policy_id is not None
                or "Self-tamper" in pv.reason
                or "Reparse" in pv.reason
                or "Alternate Data Stream" in pv.reason
                or "trailing dot" in pv.reason
                or "Wildcard" in pv.reason
                or "hard-linked" in pv.reason
                or pv.details.get("nlink_gt_1")
            ):
                return pv
            if self.lock_workspace and access in ("write", "delete") and ("Sandbox escape" in pv.reason or "outside" in pv.reason):
                return pv
        return GateVerdict(decision="ALLOW", gate="shell_gate", reason="target clear")
