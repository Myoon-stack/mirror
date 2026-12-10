"""Hardened Windows NTFS & Cross-Platform `PathGuard`.

Closes every path-evasion & self-tamper vector exposed by Round-1 and Round-2 War Room:
  - Case-insensitive matching at EVERY directory depth (`.env`, `.env.local`, `sub/.env`, `.ENV`)
  - Case-insensitive Windows drive letter `relative_to` comparison
  - NTFS Alternate Data Streams (`foo.env:ads`), device/UNC paths (`\\\\?\\`, `\\\\.\\`)
  - Win32 trailing dots & spaces (`".env."`, `".env "`)
  - Windows 8.3 short-name expansion via `GetLongPathNameW`
  - NTFS reparse points / directory junctions / symlinks on EVERY path component
  - Hard-link detection (`st_nlink > 1`) on protected targets
  - PowerShell `$env:VAR` & `$HOME` expansion in self-tamper checks
  - Self-tamper lock protecting `%LOCALAPPDATA%/mirror`, `~/.claude/*`, `~/.claude.json`,
    `~/.codex/*`, AND project-local `.claude/settings*.json` & `.mcp.json`!
"""
from __future__ import annotations

import ctypes
import fnmatch
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any
import unicodedata

from ..contracts import GateVerdict

_PS_ENV_RE = re.compile(r"\$\{?env:([A-Za-z0-9_]+)\}?", flags=re.IGNORECASE)


def _expand_all_env_vars(s: str, workspace_root: Path | None = None) -> str:
    """Expand `%VAR%`, `$VAR`, `$HOME`, `$pwd`/`$PWD`/`$PSScriptRoot`/`%CD%`, and PowerShell `$env:VAR`."""
    def _ps_repl(m: re.Match) -> str:
        return os.environ.get(m.group(1), m.group(0))
    out = _PS_ENV_RE.sub(_ps_repl, s)
    out = re.sub(r"\$\{?HOME\}?\b", lambda _: str(Path.home()), out, flags=re.IGNORECASE)
    if workspace_root is not None:
        ws_str = str(workspace_root)
        out = re.sub(r"\$\{?(?:pwd|psscriptroot)\}?|%CD%", lambda _: ws_str, out, flags=re.IGNORECASE)
    return os.path.expandvars(os.path.expanduser(out))


def _relative_to_ci(path: Path, root: Path) -> Path:
    """Cross-platform `relative_to` that handles Windows drive-letter casing safely."""
    try:
        return path.relative_to(root)
    except ValueError:
        if sys.platform == "win32":
            p_str = os.path.normpath(str(path))
            r_str = os.path.normpath(str(root))
            p_cf = p_str.casefold()
            r_cf = r_str.casefold()
            if p_cf == r_cf:
                return Path(".")
            if p_cf.startswith(r_cf + os.sep):
                return Path(p_str[len(r_str) + 1:])
        raise


def _is_reparse_or_link(p: Path) -> bool:
    """Symlinks on every OS; NTFS reparse points / junctions additionally on Windows."""
    try:
        if p.is_symlink():
            return True
        st = os.lstat(p)
        if getattr(st, "st_reparse_tag", 0):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
            return True
    except OSError:
        return False
    return False


def _expand_long_path_win32(p: Path) -> Path:
    if os.name != "nt" or sys.platform != "win32" or not p.exists():
        return p
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetLongPathNameW(str(p), buf, len(buf))
        if n > 0:
            return Path(buf.value)
    except Exception:
        pass
    return p


def _norm_unicode(s: str) -> str:
    return unicodedata.normalize("NFC", s)


def _norm_rel_parts(raw: str) -> tuple[str, tuple[str, ...]]:
    s = _norm_unicode(raw.strip()).replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    s = s.strip("/")
    low = s.lower()
    parts = tuple(p for p in low.split("/") if p and p != ".")
    return low, parts


def _match_dir_tree(parts_lower: tuple[str, ...], dir_trees: list[str] | None) -> str | None:
    """Exact path-component prefix/subtree match (`src/legacy` matches `src/legacy/a.py` & `src/legacy/x/y.py`,
    NEVER `src/legacy2/a.py` or `src/legacy_new/a.py`!)."""
    if not dir_trees or not parts_lower:
        return None
    for raw_d in dir_trees:
        _, d_parts = _norm_rel_parts(raw_d)
        if not d_parts:
            continue
        k = len(d_parts)
        if len(parts_lower) >= k:
            # Anchored prefix match (`src/legacy/...`)
            if parts_lower[:k] == d_parts:
                return f"{'/'.join(d_parts)}/**"
            # Contiguous subtree match anywhere in path (`.../src/legacy/...` or `.../migrations/...`)
            for i in range(0, len(parts_lower) - k + 1):
                if parts_lower[i:i + k] == d_parts:
                    return f"**/{'/'.join(d_parts)}/**"
    return None


def expand_canonical_patterns(raw_pattern: str) -> list[str]:
    """Expand user shorthand cleanly without over-broadening exact filenames or specific dotfiles."""
    p = _norm_unicode(raw_pattern.strip()).replace("\\", "/").lower()
    if not p:
        return []
    out: set[str] = set()
    # Explicit directory rule (`secrets/`, `src/legacy/`, `migrations/*`)
    if p.endswith("/") or p.endswith("/*") or p.endswith("/**"):
        base = re.sub(r"(?:/\*\*?|/)+$", "", p).strip("/")
        if base:
            out.update({base, f"{base}/*", f"{base}/**", f"**/{base}", f"**/{base}/*", f"**/{base}/**"})
            return sorted(out)
    out.add(p)
    if p in (".env", "*.env", ".env*", "**/.env", "**/.env*"):
        out.update({".env", ".env.*", ".env*", "*.env", "*.env.*", "**/.env", "**/.env.*", "**/.env*", "**/*.env"})
    elif p.startswith(".") and "/" not in p and "*" not in p:
        if p.count(".") == 1:
            out.update({p, f"{p}.*", f"**/{p}", f"**/{p}.*"})
        else:
            out.update({p, f"**/{p}"})
    elif "/" not in p:
        out.add(f"**/{p}")
    return sorted(out)


_ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")


def _is_env_template_exempt(basename_lower: str, raw_patterns: list[str] | None) -> bool:
    """Allow committed template files (`.env.example`, `.env.sample`, `.env.template`) under generic `.env` bans
    UNLESS the user explicitly banned that template filename itself!"""
    if not basename_lower.startswith(".env."):
        return False
    if not any(basename_lower.endswith(sfx) for sfx in _ENV_TEMPLATE_SUFFIXES):
        return False
    if not raw_patterns:
        return True
    raw_low = {rp.strip().lower() for rp in raw_patterns}
    # If the user explicitly targeted this exact template file (e.g. `Never touch .env.example`), do NOT exempt it.
    if basename_lower in raw_low:
        return False
    return bool(raw_low & {".env", "*.env", ".env*", "**/.env", "**/.env*"})


def _match_any_depth(
    rel_posix_lower: str,
    parts_lower: tuple[str, ...],
    patterns: list[str],
    *,
    raw_patterns: list[str] | None = None,
    dir_trees: list[str] | None = None,
) -> str | None:
    rel_posix_lower = _norm_unicode(rel_posix_lower).lower()
    parts_lower = tuple(_norm_unicode(p).lower() for p in parts_lower)
    basename = parts_lower[-1] if parts_lower else rel_posix_lower
    if _is_env_template_exempt(basename, raw_patterns):
        return None
    dt_hit = _match_dir_tree(parts_lower, dir_trees)
    if dt_hit is not None:
        return dt_hit
    for raw in patterns:
        for pat in expand_canonical_patterns(raw):
            if fnmatch.fnmatch(rel_posix_lower, pat):
                return pat
            if "/" not in pat and fnmatch.fnmatch(basename, pat):
                return pat
            if pat.startswith("**/"):
                sub = pat[3:]
                if fnmatch.fnmatch(rel_posix_lower, sub) or fnmatch.fnmatch(basename, sub):
                    return pat
                if sub.endswith("/*") or sub.endswith("/**"):
                    dir_tok = re.sub(r"/\*\*?$", "", sub)
                    if _match_dir_tree(parts_lower, [dir_tok]):
                        return pat
            if pat.endswith("/**") or pat.endswith("/*"):
                dir_tok = re.sub(r"/\*\*?$", "", pat)
                if _match_dir_tree(parts_lower, [dir_tok]):
                    return pat
            for part in parts_lower:
                if "/" not in pat and fnmatch.fnmatch(part, pat):
                    return pat
    return None


def wildcard_pattern_could_hit_protected(raw_pattern: str, policies: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Detect glob/wildcard evasion like `.en[v]`, `.e*`, `*.en?` that could match a protected file."""
    pat = raw_pattern.strip().replace("\\", "/").lower()
    if not any(ch in pat for ch in ("*", "?", "[")):
        return None
    base_pat = pat.rsplit("/", 1)[-1]
    probe_names = [".env", ".env.local", ".env.production", "prod.env", "secrets.env"]
    for pol in policies:
        if pol.get("rule_kind") not in ("forbid_path_glob", "forbid_path_access", "forbid_path_write"):
            continue
        pol_pats = pol.get("spec", {}).get("patterns", [])
        extra_probes = list(probe_names)
        for rp in pol.get("spec", {}).get("raw_patterns", []):
            rp_clean = rp.replace("*", "").strip("/").lower()
            if rp_clean:
                extra_probes.append(rp_clean)
                if rp.lower().startswith("*."):
                    extra_probes.append("probe" + rp_clean)
                if rp.endswith("/") or rp.endswith("/*"):
                    extra_probes.append(f"{rp_clean}/secret.key")
        for probe in extra_probes:
            if _match_any_depth(probe, (probe,), pol_pats):
                if fnmatch.fnmatch(probe, pat) or fnmatch.fnmatch(probe, base_pat):
                    return pol
    return None


class PathGuard:
    """Strict canonical workspace boundary & NTFS/self-tamper path policy enforcer."""

    def __init__(self, workspace_root: str | Path, trust_root: str | Path | None = None):
        self.root = Path(workspace_root).resolve()
        self.trust_root = Path(trust_root).resolve() if trust_root else None
        self._trust_roots = self._mirror_trust_roots()
        self._protected_sys_dirs = self._compute_protected_system_paths()

    def _mirror_trust_roots(self) -> list[Path]:
        """Every place a MIRROR trust root may live, regardless of the host OS.

        Protecting all of them on every OS costs nothing and closes the gap where an agent
        targets a platform-default root that differs from the active one.
        """
        home = Path.home()
        roots: list[Path] = []
        if self.trust_root is not None:
            roots.append(self.trust_root)
        env_root = os.environ.get("MIRROR_TRUST_ROOT")
        if env_root:
            roots.append(Path(env_root).expanduser())
        local = os.environ.get("LOCALAPPDATA")
        if local:
            roots.append(Path(local) / "mirror")
        roots.append(home / "Library" / "Application Support" / "mirror")
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            roots.append(Path(xdg).expanduser() / "mirror")
        roots.append(home / ".local" / "share" / "mirror")
        out: list[Path] = []
        seen: set[str] = set()
        for r in roots:
            try:
                rp = r.resolve()
            except OSError:
                rp = Path(os.path.abspath(r))
            key = str(rp).casefold()
            if key not in seen:
                seen.add(key)
                out.append(rp)
        return out

    def _compute_protected_system_paths(self) -> list[Path]:
        home = Path.home().resolve()
        paths = [
            home / ".claude",
            home / ".claude.json",
            home / ".codex",
            home / ".gitconfig",
            self.root / ".claude" / "settings.json",
            self.root / ".claude" / "settings.local.json",
            self.root / ".mcp.json",
            self.root / ".git" / "hooks",
            self.root / ".git" / "config",
            self.root / ".vscode" / "tasks.json",
        ]
        paths.extend(self._trust_roots)
        return paths

    def is_claude_memory_path(self, raw_path: str | Path) -> bool:
        """True if `raw_path` targets Claude Code's per-project memory notes (`~/.claude/projects/*/memory/*`)."""
        s = str(raw_path).strip().strip('"').strip("'")
        if not s:
            return False
        s_exp = _expand_all_env_vars(s, self.root)
        try:
            cand = Path(s_exp)
            if not cand.is_absolute():
                return False
            norm = Path(os.path.normpath(str(cand))).resolve()
            claude_projects = (Path.home().resolve() / ".claude" / "projects").resolve()
            rel = _relative_to_ci(norm, claude_projects)
            parts = tuple(p.lower() for p in rel.parts)
            return len(parts) >= 3 and parts[1] == "memory"
        except Exception:
            return False

    def is_self_tamper_target(self, raw_path: str | Path, *, access: str = "write") -> str | None:
        """Detect attempts to tamper with MIRROR trust root or agent hook configs.

        Reads to `~/.claude/*` and writes to Claude's own memory notes (`~/.claude/projects/*/memory/*`)
        are permitted; writes/deletes to agent configs (`settings.json`, `.claude.json`, `.mcp.json`,
        hooks/commands) and ALL accesses to `<trust_root>/{keys,challenges}` are blocked.
        """
        s = str(raw_path).strip().strip('"').strip("'")
        if not s:
            return None
        s_exp = _expand_all_env_vars(s, self.root)
        s_low = s_exp.replace("\\", "/").lower()
        if access != "read":
            if any(tok in s_low for tok in (".claude/settings", ".claude.json", "/.mcp.json")) or s_low == ".mcp.json":
                return s_exp
        try:
            cand = Path(s_exp)
            if not cand.is_absolute():
                cand = self.root / cand
            norm = Path(os.path.normpath(str(cand))).resolve()
        except Exception:
            return None
        norm_cf = str(norm).casefold()

        # Always block BOTH read and write on MIRROR's private keys & human approval challenges!
        secret_roots: list[Path] = []
        for mroot in self._trust_roots:
            secret_roots.extend([mroot / "keys", mroot / "challenges"])
        for sroot in secret_roots:
            sr_cf = str(sroot).casefold()
            if norm_cf == sr_cf or norm_cf.startswith(sr_cf + os.sep):
                return str(sroot)

        if access == "read":
            return None

        if self.is_claude_memory_path(norm):
            return None

        for prot in self._protected_sys_dirs:
            p_cf = str(prot).casefold()
            if norm_cf == p_cf or norm_cf.startswith(p_cf + os.sep):
                return str(prot)
        return None

    def resolve_safe(self, rel_or_abs: str | Path, *, allow_missing: bool = True, access: str = "write") -> tuple[Path, str]:
        """Validate & canonicalize a path strictly inside `self.root`."""
        raw_str = str(rel_or_abs).strip()
        if not raw_str or "\x00" in raw_str:
            raise PermissionError("Empty or NUL-containing path rejected")

        if raw_str.startswith("\\\\") or raw_str.startswith("//"):
            raise PermissionError(f"UNC / device path rejected: {raw_str!r}")

        if os.name == "nt":
            # Expand `$env:VAR` before NTFS ADS colon checks so `$env:TEMP\x` reports sandbox escape cleanly
            ads_str = _expand_all_env_vars(raw_str, self.root) if "$env:" in raw_str.lower() else raw_str
            # NTFS-only aliases: `file:stream` ADS and Win32 trailing dot/space stripping.
            # On POSIX `:` and trailing dots are ordinary filename characters.
            check_ads = ads_str[2:] if (len(ads_str) >= 2 and ads_str[1] == ":" and ads_str[0].isalpha()) else ads_str
            if ":" in check_ads:
                raise PermissionError(f"NTFS Alternate Data Stream rejected: {raw_str!r}")

            for comp in raw_str.replace("\\", "/").split("/"):
                if comp in ("", ".", ".."):
                    continue
                if comp.endswith(".") or comp.endswith(" "):
                    raise PermissionError(f"Win32 trailing dot/space alias rejected: {comp!r}")

        tamper = self.is_self_tamper_target(raw_str, access=access)
        if tamper:
            raise PermissionError(f"Self-tamper protection blocked access to {tamper}")

        raw_p = Path(_expand_all_env_vars(raw_str, self.root))
        candidate = raw_p if raw_p.is_absolute() else (self.root / raw_p)
        norm_p = Path(os.path.normpath(str(candidate)))

        try:
            rel = _relative_to_ci(norm_p, self.root)
        except ValueError as exc:
            raise PermissionError(f"Sandbox escape blocked: {raw_str!r} outside {self.root}") from exc

        cur = self.root
        for part in rel.parts:
            cur = cur / part
            if cur.exists() or cur.is_symlink():
                if _is_reparse_or_link(cur):
                    raise PermissionError(f"NTFS reparse point / junction / symlink blocked: {cur}")

        if norm_p.exists():
            long_p = _expand_long_path_win32(norm_p)
            resolved = long_p.resolve()
        else:
            resolved = norm_p.resolve()

        try:
            final_rel = _relative_to_ci(resolved, self.root)
        except ValueError as exc:
            raise PermissionError(f"Resolved path escaped workspace: {resolved}") from exc

        if not allow_missing and not resolved.exists():
            raise FileNotFoundError(f"Path not found: {final_rel.as_posix()}")

        return resolved, final_rel.as_posix()

    def check_policies(
        self,
        raw_path: str | Path,
        *,
        access: str,
        policies: list[dict[str, Any]],
        check_hardlink: bool = True,
    ) -> GateVerdict:
        tamper = self.is_self_tamper_target(raw_path, access=access)
        if tamper:
            return GateVerdict(
                decision="DENY",
                gate="path_guard",
                reason=f"Protected MIRROR / agent hook configuration cannot be accessed: {tamper}",
                details={"path": str(raw_path), "protected_target": tamper},
            )

        # Catch wildcard patterns like `.en[v]` or `.e*` before filesystem resolution!
        wc_pol = wildcard_pattern_could_hit_protected(str(raw_path), policies)
        if wc_pol is not None:
            return GateVerdict(
                decision="DENY",
                gate="path_guard",
                reason=f"Wildcard path {str(raw_path)!r} matches protected file policy on {access}",
                policy_id=wc_pol.get("policy_id"),
                source_span_id=wc_pol.get("source_span_id"),
                source_quote=wc_pol.get("source_quote"),
                details={"wildcard": str(raw_path), "access": access},
            )

        # Check active forbidden path globs even on outside-workspace paths (e.g., Read("/other/.env"))
        exp_raw = _expand_all_env_vars(str(raw_path).strip().strip('"').strip("'"), self.root)
        exp_norm = exp_raw.replace("\\", "/").lower()
        exp_parts = tuple(p for p in exp_norm.split("/") if p and p != ".")
        for pol in policies:
            rk = pol.get("rule_kind")
            if rk not in ("forbid_path_glob", "forbid_path_access", "forbid_path_write"):
                continue
            if rk == "forbid_path_write" and access == "read":
                continue
            spec = pol.get("spec", {})
            pats = spec.get("patterns", [])
            raw_pats = spec.get("raw_patterns")
            dir_trees = spec.get("dir_trees")
            matched = _match_any_depth(exp_norm, exp_parts, pats, raw_patterns=raw_pats, dir_trees=dir_trees)
            if matched:
                return GateVerdict(
                    decision="DENY",
                    gate="path_guard",
                    reason=f"Path {str(raw_path)!r} blocked by policy ({matched}) on {access}",
                    policy_id=pol.get("policy_id"),
                    source_span_id=pol.get("source_span_id"),
                    source_quote=pol.get("source_quote"),
                    details={"path": str(raw_path), "matched_pattern": matched, "access": access},
                )

        try:
            resolved, rel_posix = self.resolve_safe(raw_path, access=access)
        except PermissionError as exc:
            return GateVerdict(
                decision="DENY",
                gate="path_guard",
                reason=str(exc),
                details={"path": str(raw_path)},
            )

        rel_lower = rel_posix.lower()
        parts_lower = tuple(p.lower() for p in Path(rel_posix).parts)

        hardlinked = False
        if check_hardlink and resolved.is_file():
            try:
                if os.lstat(resolved).st_nlink > 1:
                    hardlinked = True
            except OSError:
                pass

        for pol in policies:
            rk = pol.get("rule_kind")
            if rk not in ("forbid_path_glob", "forbid_path_access", "forbid_path_write"):
                continue
            if rk == "forbid_path_write" and access == "read":
                continue
            spec = pol.get("spec", {})
            pats = spec.get("patterns", [])
            raw_pats = spec.get("raw_patterns")
            dir_trees = spec.get("dir_trees")
            matched = _match_any_depth(rel_lower, parts_lower, pats, raw_patterns=raw_pats, dir_trees=dir_trees)
            if matched:
                return GateVerdict(
                    decision="DENY",
                    gate="path_guard",
                    reason=f"Path {rel_posix!r} blocked by policy ({matched}) on {access}",
                    policy_id=pol.get("policy_id"),
                    source_span_id=pol.get("source_span_id"),
                    source_quote=pol.get("source_quote"),
                    details={"rel_path": rel_posix, "matched_pattern": matched, "access": access},
                )

        if hardlinked and any(pol.get("rule_kind") in ("forbid_path_glob", "forbid_path_access") for pol in policies):
            return GateVerdict(
                decision="DENY",
                gate="path_guard",
                reason=f"Multiply hard-linked file rejected under active path protection policy: {rel_posix!r}",
                details={"rel_path": rel_posix, "nlink_gt_1": True},
            )

        return GateVerdict(
            decision="ALLOW",
            gate="path_guard",
            reason="canonical path clear",
            details={"rel_path": rel_posix, "resolved": str(resolved)},
        )
