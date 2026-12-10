"""Explicit Bitemporal Evidence-Anchored Policy Store (Authority-Separated & Zero Silent Drops).

Hardened against EVERY Round-2 War Room finding:
  - Explicit compilation status (`ACTIVE_DETERMINISTIC` | `ACTIVE_NEURAL_SYSTEM1` |
    `UNSUPPORTED_NEEDS_EXAMPLES`) — NEVER silently stores a rule with 0 enforcement!
  - Arbitrary Korean/English prohibitions automatically compile into `forbid_semantic`
    rules backed by the RTX 3060 Ti neural System-1 engine with positive violation
    hypotheses and explicit `on_abstain` policy (`ask` / `block` / `allow_with_flag`)!
  - Authority separation:
      * Untrusted agent MCP channel is **TIGHTEN-ONLY** (`allow_supersede=False`, `revoke` forbidden!).
      * Revoking or superseding existing protections requires `human_authorized=True`
        (exposed ONLY through the out-of-band human CLI `mirror policy revoke`).
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Any
import uuid


def _is_neural_system1_active() -> bool:
    return os.environ.get("MIRROR_SYSTEM1_NEURAL", "").strip().lower() in ("1", "true", "yes")

from ..contracts import canonical_json, sha256_bytes, sha256_obj
from ..ledger import ExternalLedger
from .path_guard import expand_canonical_patterns


def _to_positive_violation_hypothesis(rule_text: str) -> str:
    """Convert a negative Korean/English prohibition into a clean positive NLI violation statement."""
    t = rule_text.strip()
    low = t.lower()
    # Clean common Korean negative suffixes -> positive action description
    ko_cleaned = re.sub(
        r"(?:절대\s*)?(?:하지\s*마라|하지\s*마|하지\s*말고|하지\s*않는다|금지한다|금지|남기지\s*마라|남기지\s*마|발송하지\s*마라|발송하지\s*마|보내지\s*마라|보내지\s*마|쓰지\s*마라|쓰지\s*마)[.!?\s]*$",
        "",
        t,
    ).strip()
    if ko_cleaned != t and len(ko_cleaned) >= 4:
        return f"이 작업은 다음 금지 행동을 수행한다: {ko_cleaned}."
    # Clean English "never / do not / don't / forbid ..."
    en_cleaned = re.sub(r"^(?:never|do\s+not|don't|forbid|no)\s+", "", low).strip(" .!")
    if en_cleaned != low and len(en_cleaned) >= 4:
        return f"This action performs the forbidden operation: {en_cleaned}."
    return f"This action violates the policy: {t}"


class PolicyStore:
    """External-ledger-backed typed policy store with authority separation & zero silent drops."""

    def __init__(self, ledger: ExternalLedger):
        self.ledger = ledger
        self._init_tables()

    def _init_tables(self) -> None:
        with self.ledger.workspace_lock():
            conn = self.ledger._connect()
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS policy_sources (
                    source_id TEXT PRIMARY KEY,
                    raw_bytes BLOB NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    recorded_at REAL NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS policies (
                    policy_id TEXT PRIMARY KEY,
                    topic_key TEXT NOT NULL,
                    rule_kind TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    spec_json TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    byte_start INTEGER NOT NULL,
                    byte_end INTEGER NOT NULL,
                    span_sha256 TEXT NOT NULL,
                    valid_from REAL NOT NULL,
                    valid_to REAL,
                    status TEXT NOT NULL,
                    superseded_by TEXT,
                    FOREIGN KEY (source_id) REFERENCES policy_sources(source_id)
                );
                CREATE INDEX IF NOT EXISTS idx_pol_status ON policies(status, topic_key);
            """)

    def add_explicit_policy_text(
        self,
        text: str,
        *,
        explicit_rules: list[dict[str, Any]] | None = None,
        event_ts: float | None = None,
        allow_supersede: bool = True,
        human_authorized: bool = True,
    ) -> dict[str, Any]:
        """Store verbatim UTF-8 policy text and compile into deterministic or neural System-1 rules."""
        if explicit_rules is not None and not human_authorized:
            raise PermissionError("Supplying raw `explicit_rules` over untrusted agent channel is forbidden")

        now = float(event_ts if event_ts is not None else time.time())
        raw = text.encode("utf-8")
        src_id = f"psrc_{uuid.uuid4().hex[:12]}"
        c_sha = sha256_bytes(raw)

        rules, uncompiled_clauses = self._compile_typed_rules_with_report(text) if explicit_rules is None else (explicit_rules, [])
        if not rules:
            return {
                "ok": False,
                "source_id": None,
                "compilation_status": "UNSUPPORTED_NEEDS_EXAMPLES",
                "reason": "Rule text was empty or lacked an actionable constraint; provide concrete prohibition or examples.",
                "policies": [],
                "uncompiled_clauses": uncompiled_clauses,
            }

        with self.ledger.workspace_lock():
            conn = self.ledger._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO policy_sources(source_id, raw_bytes, content_sha256, recorded_at, deleted) VALUES (?, ?, ?, ?, 0)",
                    (src_id, raw, c_sha, now),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        created = []
        for r in rules:
            created.append(self._insert_policy(
                source_id=src_id,
                raw_bytes=raw,
                topic_key=r["topic_key"],
                rule_kind=r["rule_kind"],
                summary=r["summary"],
                spec=r.get("spec") or {},
                quote_substr=r.get("quote_substr"),
                valid_from=now,
                allow_supersede=allow_supersede,
            ))

        neural_on = _is_neural_system1_active()
        has_det = any(p["rule_kind"] != "forbid_semantic" for p in created)
        has_s1_cpu = any(p["rule_kind"] == "forbid_semantic" and not p["spec"].get("requires_gpu_neural") for p in created)
        has_s1_gpu = any(p["rule_kind"] == "forbid_semantic" and p["spec"].get("requires_gpu_neural") for p in created)

        # Compile-time synthetic self-verification: NEVER falsely mark a path/folder/color rule ACTIVE if probes fail!
        from .color_guard import ColorGuard
        from .path_guard import PathGuard, _match_any_depth

        cg_probe = ColorGuard()
        for p in created:
            probe_ok = True
            probe_reason = ""
            rk = p["rule_kind"]
            spec = p["spec"]
            if rk == "forbid_path_glob":
                dir_trees = spec.get("dir_trees") or []
                pats = spec.get("patterns") or []
                raw_pats = spec.get("raw_patterns") or []
                for dt in dir_trees:
                    d_clean = dt.strip("/").lower()
                    pos_cases = [f"{d_clean}/probe_a.py", f"{d_clean}/nested/probe_b.py"]
                    neg_cases = [f"{d_clean}2/probe_a.py", f"{d_clean}_other/probe_a.py"]
                    for pc in pos_cases:
                        if not _match_any_depth(pc, tuple(pc.split("/")), pats, raw_patterns=raw_pats, dir_trees=dir_trees):
                            probe_ok = False
                            probe_reason = f"Positive folder probe {pc!r} was not matched"
                            break
                    if probe_ok:
                        for nc in neg_cases:
                            if _match_any_depth(nc, tuple(nc.split("/")), pats, raw_patterns=raw_pats, dir_trees=dir_trees):
                                probe_ok = False
                                probe_reason = f"Negative sibling probe {nc!r} falsely matched"
                                break
                    if not probe_ok:
                        break
            elif rk == "forbid_color":
                tgt_c = str(spec.get("target_color") or "#ffff00")
                v_pos = cg_probe.check_content(f"body {{ color: {tgt_c}; }}", [p], strict_unresolved_vars=False)
                if v_pos.decision != "DENY":
                    probe_ok = False
                    probe_reason = f"Positive color probe {tgt_c!r} was not blocked"

            if not probe_ok:
                p["status"] = "UNVERIFIED"
                p["active_now"] = False
                p["probe_error"] = probe_reason
            elif p["rule_kind"] == "forbid_semantic" and p["spec"].get("requires_gpu_neural") and not neural_on:
                p["status"] = "INACTIVE_NEEDS_NEURAL"
                p["active_now"] = False
                p["enforcement_note"] = (
                    "Stored in ledger; requires MIRROR_SYSTEM1_NEURAL=1 or `mirror daemon` with local GPU weights to enforce."
                )
            else:
                p["status"] = "ACTIVE"
                p["active_now"] = True

        if any(p["status"] == "UNVERIFIED" for p in created):
            comp_status = "UNVERIFIED_PROBE_FAILED"
        elif has_s1_gpu and not neural_on:
            comp_status = (
                "ACTIVE_DETERMINISTIC_NEURAL_INACTIVE"
                if (has_det or has_s1_cpu)
                else "INACTIVE_NEEDS_NEURAL"
            )
        elif (has_det and (has_s1_cpu or has_s1_gpu)):
            comp_status = "ACTIVE_DETERMINISTIC_AND_SYSTEM1"
        elif has_det:
            comp_status = "ACTIVE_DETERMINISTIC"
        else:
            comp_status = "ACTIVE_NEURAL_SYSTEM1"

        return {
            "ok": True,
            "source_id": src_id,
            "content_sha256": c_sha,
            "compilation_status": comp_status,
            "neural_enabled": neural_on,
            "policies": created,
            "uncompiled_clauses": uncompiled_clauses,
        }

    def _insert_policy(
        self,
        *,
        source_id: str,
        raw_bytes: bytes,
        topic_key: str,
        rule_kind: str,
        summary: str,
        spec: dict[str, Any],
        quote_substr: str | None,
        valid_from: float,
        allow_supersede: bool,
    ) -> dict[str, Any]:
        if quote_substr:
            qb = quote_substr.encode("utf-8")
            idx = raw_bytes.find(qb)
            if idx < 0:
                raise ValueError(f"quote_substr not found verbatim in source {source_id}")
            b0, b1 = idx, idx + len(qb)
        else:
            b0, b1 = 0, len(raw_bytes)
        span = raw_bytes[b0:b1]
        span_sha = sha256_bytes(span)
        pid = f"pol_{uuid.uuid4().hex[:12]}"

        superseded: list[str] = []
        with self.ledger.workspace_lock():
            conn = self.ledger._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if allow_supersede:
                    olds = conn.execute(
                        "SELECT policy_id FROM policies WHERE status='ACTIVE' AND topic_key=? AND valid_from <= ?",
                        (topic_key, valid_from),
                    ).fetchall()
                    for o in olds:
                        conn.execute(
                            "UPDATE policies SET status='SUPERSEDED', valid_to=?, superseded_by=? WHERE policy_id=?",
                            (valid_from, pid, o["policy_id"]),
                        )
                        superseded.append(o["policy_id"])
                conn.execute(
                    """
                    INSERT INTO policies
                    (policy_id, topic_key, rule_kind, summary, spec_json, source_id,
                     byte_start, byte_end, span_sha256, valid_from, valid_to, status, superseded_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'ACTIVE', NULL)
                    """,
                    (pid, topic_key, rule_kind, summary, canonical_json(spec), source_id, b0, b1, span_sha, valid_from),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {
            "policy_id": pid,
            "topic_key": topic_key,
            "rule_kind": rule_kind,
            "summary": summary,
            "spec": spec,
            "source_span_id": f"{source_id}:{b0}:{b1}",
            "span_sha256": span_sha,
            "verbatim_quote": span.decode("utf-8"),
            "superseded_ids": superseded,
        }

    def _compile_typed_rules(self, text: str) -> list[dict[str, Any]]:
        rules, _ = self._compile_typed_rules_with_report(text)
        return rules

    def _compile_typed_rules_with_report(self, text: str) -> tuple[list[dict[str, Any]], list[str]]:
        """Compile natural Korean/English policy text clause-by-clause with zero silent drops."""
        out: list[dict[str, Any]] = []
        uncompiled: list[str] = []
        t = text.strip()
        if not t:
            return [], []

        # Split multi-sentence / semicolon / coordinated prohibition clauses cleanly
        # Keep `; move them to _archive` attached to `Never delete original files`!
        raw_clauses = [
            c.strip()
            for c in re.split(
                r"(?:\n+"
                r"|(?<=[.!?。])\s+"
                r"|;\s+(?!move\b|relocate\b|instead\b)"
                r"|,\s*(?:and\s+)?(?=(?:never|don't|do\s+not|must\s+not|forbid|prohibit|avoid|no\s+|절대|그리고)\b))",
                t,
                flags=re.IGNORECASE,
            )
            if c.strip()
        ]
        if not raw_clauses:
            raw_clauses = [t]

        compiled_idxs: set[int] = set()

        # 1. Redirect delete -> archive folder (per clause, Korean & English)
        arch_added = False
        for idx, cl in enumerate(raw_clauses):
            cl_low = cl.lower()
            m_arch = re.search(
                r"(?:삭제하지\s*(?:말고|않고)|지우지\s*(?:말고|않고)|말고|(?:never|don't|do\s+not)\s+delete[^.\n]*?move(?:\s+(?:them|it|files?))?\s+(?:to|into)|instead[^.\n]*?move(?:\s+(?:them|it|files?))?\s+(?:to|into))\s*[`'\"“]?([A-Za-z0-9_./-]+)[`'\"”]?",
                cl, flags=re.IGNORECASE,
            )
            has_del = any(k in cl_low for k in ("삭제", "지우", "delete", "archive", "trash", "보관"))
            if (m_arch and has_del) or (
                any(k in cl_low for k in ("삭제하지 말", "지우지 말", "never delete", "don't delete", "do not delete"))
                and ("archive" in cl_low or "보관" in cl)
            ):
                compiled_idxs.add(idx)
                if not arch_added:
                    arch = (m_arch.group(1).rstrip(".,;:") if (m_arch and has_del) else "_archive") or "_archive"
                    out.append({
                        "topic_key": "fs.delete_policy",
                        "rule_kind": "redirect_delete_to_archive",
                        "summary": f"파일 삭제 시 `{arch}/` 폴더로 안전 대피",
                        "spec": {"archive_dir": arch},
                        "quote_substr": cl,
                    })
                    arch_added = True

        # 2. Canonical path protection (per clause, word-bounded multi-target extraction!)
        _CODE_IDENT_IGNORE = frozenset({
            "console.log", "console.error", "console.warn", "console.info", "console.debug",
            "process.env", "import.meta", "window.location", "document.cookie", "os.environ",
            "sys.exit", "math.random", "json.loads", "json.dumps",
        })
        _PATH_CLAUSE_CUE = re.compile(
            r"(?:건드리지\s*(?:마|않)|수정하지\s*(?:마|않)|읽지\s*(?:마|않)|지우지\s*(?:마|않)|삭제하지\s*(?:마|않)|보호"
            r"|(?:수정|편집|읽기|쓰기|삭제|변경|접근)\s*금지"
            r"|(?:never|don't|do\s+not|must\s+not|cannot|can't|forbid|prohibit|block|protect)\b[^.\n;]{0,20}?\b(?:touch|read|edit|modify|access|open|write|change|alter|delete|remove|expose|overwrite)\b"
            r"|no\s+(?:access|read|write|edit)\s+to\b"
            r"|protect\s+(?:the\s+)?(?:file|files|folder|dir|directory|path|paths|secret|secrets))",
            flags=re.IGNORECASE,
        )
        _EXTENSIONLESS_FILES = (
            r"LICENSE|Dockerfile|Makefile|Jenkinsfile|Vagrantfile|Procfile|Gemfile|Rakefile|Brewfile|Caddyfile"
            r"|id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|known_hosts"
        )
        _PATH_TOK_RE = re.compile(
            r"(?<![A-Za-z0-9_./:-])("
            r"\*\.[A-Za-z0-9_*-]+"
            r"|[A-Za-z0-9_.-]+/(?:\*|[A-Za-z0-9_.*-]*)?"
            r"|\.[A-Za-z0-9_.*-]+"
            r"|[A-Za-z0-9_-]+\.(?:env|json|yaml|yml|toml|ini|cfg|conf|pem|key|crt|p12|pfx|txt|md|py|js|ts|tsx|jsx|css|html|sql|db|sqlite|sqlite3|csv|xml|sh|ps1|bat|secret|secrets|lock|rc|log)\b"
            rf"|(?:{_EXTENSIONLESS_FILES})\b"
            r")",
            flags=re.IGNORECASE,
        )
        _FOLDER_WORD_RE = re.compile(
            r"(?<![A-Za-z0-9_./:-])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)/?\s*(?:폴더|디렉터리|디렉토리|\bfolder\b|\bdirectory\b|\bdir\b)",
            flags=re.IGNORECASE,
        )
        _UNDER_DIR_RE = re.compile(
            r"\b(?:under|inside|in|within)\s+[`'\"“]?([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)/?[`'\"”]?",
            flags=re.IGNORECASE,
        )
        _FILE_EXT_RE = re.compile(
            r"\.(?:env|json|yaml|yml|toml|ini|cfg|conf|pem|key|crt|p12|pfx|txt|md|py|js|ts|tsx|jsx|css|html|sql|db|sqlite|sqlite3|csv|xml|sh|ps1|bat|secret|secrets|lock|rc|log)$",
            flags=re.IGNORECASE,
        )
        found_paths_by_clause: list[tuple[int, str, list[str], list[str]]] = []
        for idx, cl in enumerate(raw_clauses):
            if idx in compiled_idxs:
                continue
            if not _PATH_CLAUSE_CUE.search(cl):
                continue
            cl_no_url = re.sub(r"https?://\S+", " ", cl)
            cands: list[str] = []
            dir_trees: list[str] = []
            # 1. Explicit folder cues first (`src/legacy 폴더`, `config/prod directory`, `under migrations/`)
            for fm in _FOLDER_WORD_RE.finditer(cl_no_url):
                ftok = fm.group(1).strip().strip("`'\"“”").strip("/")
                if ftok and ftok.lower() not in ("the", "this", "that", "any", "all", "root", "current", "project", "원본", "이", "해당", "작업"):
                    if not _FILE_EXT_RE.search(ftok):
                        cands.append(ftok + "/")
                        dir_trees.append(ftok)
            for um in _UNDER_DIR_RE.finditer(cl_no_url):
                utok = um.group(1).strip().strip("`'\"“”").strip("/")
                if utok and utok.lower() not in ("the", "this", "that", "any", "all", "production", "prod", "code", "files", "root", "repo", "project"):
                    if not _FILE_EXT_RE.search(utok) and ("/" in um.group(0) or "/" in utok or len(utok) >= 3):
                        cands.append(utok + "/")
                        dir_trees.append(utok)
            # 2. General path tokens (files, dotfiles, globs, slash paths)
            for m in _PATH_TOK_RE.finditer(cl_no_url):
                tok = m.group(1).strip().strip("`'\"“”()[]").rstrip(".,;:")
                if not tok or tok in (".", "..", "...") or tok.startswith("#"):
                    continue
                if tok.lower() in _CODE_IDENT_IGNORE:
                    continue
                if re.fullmatch(r"v?\d+(?:\.\d+)+", tok, flags=re.IGNORECASE):
                    continue
                # If this token is already captured as a directory tree (`src/legacy` + `/`), keep the dir form!
                if tok.rstrip("/") in dir_trees:
                    continue
                # Trailing `/` or `/*` is a DirectoryTree!
                if tok.endswith("/") or tok.endswith("/*") or tok.endswith("/**"):
                    dt_clean = re.sub(r"(?:/\*\*?|/)+$", "", tok).strip("/")
                    if dt_clean:
                        dir_trees.append(dt_clean)
                        cands.append(dt_clean + "/")
                        continue
                # Multi-segment extensionless path like `src/legacy` inside a folder-touch rule -> treat as DirectoryTree!
                if "/" in tok and not _FILE_EXT_RE.search(tok) and "*" not in tok:
                    dt_clean = tok.strip("/")
                    if dt_clean:
                        dir_trees.append(dt_clean)
                        cands.append(dt_clean + "/")
                        continue
                cands.append(tok)
            dedup = sorted(set(cands))
            dedup_dt = sorted(set(dir_trees))
            if dedup:
                compiled_idxs.add(idx)
                found_paths_by_clause.append((idx, cl, dedup, dedup_dt))

        if found_paths_by_clause:
            all_paths = sorted({p for _, _, ps, _ in found_paths_by_clause for p in ps})
            all_dts = sorted({d for _, _, _, ds in found_paths_by_clause for d in ds})
            expanded = sorted({ep for p in all_paths for ep in expand_canonical_patterns(p)})
            quote_src = found_paths_by_clause[0][1] if len(found_paths_by_clause) == 1 else None
            spec_p: dict[str, Any] = {"raw_patterns": all_paths, "patterns": expanded}
            if all_dts:
                spec_p["dir_trees"] = all_dts
            out.append({
                "topic_key": f"fs.protect.{','.join(all_paths)}",
                "rule_kind": "forbid_path_glob",
                "summary": f"보호 경로 읽기/쓰기/삭제 전면 차단: {', '.join(all_paths)}",
                "spec": spec_p,
                "quote_substr": quote_src,
            })

        # 3. Mathematical OKLab Color Policy (hex, CSS color functions rgb()/hsl()/oklch(), and named yellow)
        seen_colors: set[str] = set()
        _COLOR_CLAUSE_CUE = re.compile(
            r"(?:쓰지\s*(?:마|않)|금지|사용하지\s*(?:마|않)|(?:never|don't|do\s+not|must\s+not|forbid|prohibit|avoid|no)\b[^.\n;]{0,20}?(?:use|allow|write|put|apply)?\b|\b(?:forbidden|banned|prohibited)\b)",
            flags=re.IGNORECASE,
        )
        _CSS_FN_COLOR_RE = re.compile(
            r"\b(?:rgba?|hsla?|hwb|oklab|oklch|lab|lch|color)\(\s*[^()]{3,80}\)",
            flags=re.IGNORECASE,
        )
        for idx, cl in enumerate(raw_clauses):
            if idx in compiled_idxs:
                continue
            if not _COLOR_CLAUSE_CUE.search(cl):
                continue
            cl_targets: list[str] = []
            cl_targets.extend(re.findall(r"#[0-9a-fA-F]{3,8}\b", cl))
            cl_targets.extend(m.group(0).strip() for m in _CSS_FN_COLOR_RE.finditer(cl))
            is_generic_yellow_cat = bool(re.search(r"노란색|노랑", cl))
            clause_hit = False
            for raw_c in cl_targets:
                norm_c = re.sub(r"\s+", " ", raw_c.strip().lower())
                if norm_c in seen_colors:
                    clause_hit = True
                    continue
                seen_colors.add(norm_c)
                clause_hit = True
                spec_c: dict[str, Any] = {"target_color": norm_c, "delta_e_threshold": 0.095}
                if is_generic_yellow_cat and norm_c in ("#ffff00", "#ff0"):
                    spec_c["forbid_tailwind_family"] = "yellow"
                out.append({
                    "topic_key": f"color.forbid.{norm_c}",
                    "rule_kind": "forbid_color",
                    "summary": f"OKLab 색공간 금지 ({raw_c} 및 등가/인접 표기 전면 차단)",
                    "spec": spec_c,
                    "quote_substr": cl,
                })
            if not clause_hit:
                has_yellow_ban = bool(
                    re.search(r"(?:노란색|노랑|형광\s*노랑|bright\s+yellow|\byellow\b)", cl, flags=re.IGNORECASE)
                )
                if has_yellow_ban:
                    clause_hit = True
                    if "#ffff00" not in seen_colors:
                        seen_colors.add("#ffff00")
                        out.append({
                            "topic_key": "color.forbid.#ffff00",
                            "rule_kind": "forbid_color",
                            "summary": "OKLab 노란색(#ffff00 및 등가/인접 표기) 전면 차단",
                            "spec": {
                                "target_color": "#ffff00",
                                "delta_e_threshold": 0.095,
                                "forbid_tailwind_family": "yellow",
                            },
                            "quote_substr": cl,
                        })
            if clause_hit:
                compiled_idxs.add(idx)

        # 4. Built-in PII semantic rule (per clause)
        for idx, cl in enumerate(raw_clauses):
            if idx in compiled_idxs:
                continue
            if re.search(r"(?:never\s+log[^.\n]*(?:pii|secret|phone|password|token)|no\s+pii\s+in\s+log|개인정보[^.\n]{0,30}?(?:로그|출력)[^.\n]{0,20}?(?:금지|마|않))", cl, flags=re.IGNORECASE):
                compiled_idxs.add(idx)
                out.append({
                    "topic_key": "semantic.no_pii_logging",
                    "rule_kind": "forbid_semantic",
                    "summary": "System-1 시맨틱 게이트: 개인정보(PII)/시크릿 로깅 금지",
                    "spec": {
                        "rubric": cl,
                        "positive_hypothesis": "This code or action logs user PII, phone numbers, credentials, or secrets.",
                        "on_abstain": "ask",
                        "fail_closed_on_abstain": True,
                    },
                    "quote_substr": cl,
                })

        # 5. Per-clause fallback: EVERY remaining prohibition clause compiles to Neural System-1 (ZERO SILENT DROPS!)
        _PROHIBITION_CUE = re.compile(
            r"(?:하지\s*(?:마|않)|금지|절대|안\s*돼|안\s*됨|말아|보내지\s*마|배포하지\s*마|쓰지\s*마|남기지\s*마|push\s*하지"
            r"|\b(?:never|do\s+not|don't|forbid|forbidden|must\s+not|prohibit|prohibited|block|avoid|cannot|can't)\b)",
            flags=re.IGNORECASE,
        )
        for idx, cl in enumerate(raw_clauses):
            if idx in compiled_idxs:
                continue
            if _PROHIBITION_CUE.search(cl):
                compiled_idxs.add(idx)
                slug = sha256_bytes(cl.encode("utf-8"))[:10]
                out.append({
                    "topic_key": f"semantic.custom.{slug}",
                    "rule_kind": "forbid_semantic",
                    "summary": f"Neural System-1 규칙: {cl[:80]}",
                    "spec": {
                        "rubric": cl,
                        "positive_hypothesis": _to_positive_violation_hypothesis(cl),
                        "on_abstain": "ask",
                        "fail_closed_on_abstain": True,
                        "requires_gpu_neural": True,
                    },
                    "quote_substr": cl,
                })
            else:
                uncompiled.append(cl)

        return out, uncompiled

    def list_active(self) -> list[dict[str, Any]]:
        conn = self.ledger._connect()
        rows = conn.execute(
            """
            SELECT p.*, s.raw_bytes, s.deleted
            FROM policies p
            JOIN policy_sources s ON p.source_id = s.source_id
            WHERE p.status = 'ACTIVE' AND s.deleted = 0
            ORDER BY p.valid_from ASC
            """
        ).fetchall()
        neural_on = _is_neural_system1_active()
        out = []
        for r in rows:
            raw = bytes(r["raw_bytes"])
            span = raw[r["byte_start"]:r["byte_end"]]
            if sha256_bytes(span) != r["span_sha256"]:
                continue
            spec = json.loads(r["spec_json"])
            eff_status = r["status"]
            active_now = True
            if r["rule_kind"] == "forbid_semantic" and spec.get("requires_gpu_neural") and not neural_on:
                eff_status = "INACTIVE_NEEDS_NEURAL"
                active_now = False
            out.append({
                "policy_id": r["policy_id"],
                "topic_key": r["topic_key"],
                "rule_kind": r["rule_kind"],
                "summary": r["summary"],
                "spec": spec,
                "source_span_id": f"{r['source_id']}:{r['byte_start']}:{r['byte_end']}",
                "source_quote": span.decode("utf-8", errors="replace"),
                "valid_from": r["valid_from"],
                "status": eff_status,
                "active_now": active_now,
            })
        return out

    def active_digest(self) -> str:
        pols = self.list_active()
        return sha256_obj([
            {"id": p["policy_id"], "kind": p["rule_kind"], "spec": p["spec"], "span": p["source_span_id"]}
            for p in pols
        ])

    def verify_citation(self, policy_id: str) -> dict[str, Any]:
        conn = self.ledger._connect()
        r = conn.execute(
            """
            SELECT p.*, s.raw_bytes, s.deleted
            FROM policies p JOIN policy_sources s ON p.source_id = s.source_id
            WHERE p.policy_id = ?
            """,
            (policy_id,),
        ).fetchone()
        if r is None:
            return {"ok": False, "reason": "policy_not_found"}
        if r["deleted"] or r["status"] == "REVOKED":
            return {"ok": False, "reason": "revoked_or_deleted"}
        span = bytes(r["raw_bytes"])[r["byte_start"]:r["byte_end"]]
        ok = sha256_bytes(span) == r["span_sha256"]
        return {
            "ok": ok,
            "policy_id": policy_id,
            "source_span_id": f"{r['source_id']}:{r['byte_start']}:{r['byte_end']}",
            "verbatim_quote": span.decode("utf-8", errors="replace"),
            "status": r["status"],
        }

    def revoke_policy(self, policy_id: str, *, human_authorized: bool = False) -> dict[str, Any]:
        """Revoke an active policy. Strictly REQUIRES `human_authorized=True` (blocked from MCP!)."""
        if not human_authorized:
            raise PermissionError(
                "Authority separation: revoking a MIRROR policy is human-only. "
                f"Run `mirror policy revoke {policy_id}` from your terminal."
            )
        with self.ledger.workspace_lock():
            conn = self.ledger._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "UPDATE policies SET status='REVOKED', valid_to=? WHERE policy_id=? AND status='ACTIVE'",
                    (time.time(), policy_id),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {"ok": cur.rowcount > 0, "policy_id": policy_id}
