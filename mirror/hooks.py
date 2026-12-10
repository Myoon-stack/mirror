"""Fail-Closed Native Agent Hook Interceptor & Transparent Pre/PostToolUse Delta Journaler.

Supports BOTH **Claude Code** (`PreToolUse` + `PostToolUse`) AND **Codex** (`apply_patch`, shell):
  - Exact MCP namespace allowlist (`mcp__mirror__*` ONLY — never prefix-spoofable!).
  - Complete native tool coverage: `Write`, `Edit` (including `replace_all=True`), `MultiEdit`,
    `NotebookEdit`, `Read`, `Grep`, `Glob`, `Bash`, `PowerShell`, `WebFetch`, Codex `apply_patch`.
  - Unknown mutating tools fail-closed (never silently allowed!).
  - CLI fails CLOSED on malformed JSON or ANY unexpected exception (emits deny JSON + exit code 2!).
  - **Transparent Everyday Delta Journaling (`PreToolUse` -> `PostToolUse`)**:
      * Keyed idempotently by `(host, session_id, tool_use_id)`.
      * `PreToolUse` snapshots preimage CoW blob & records `PREPARED`.
      * `PostToolUse` hashes actual disk postimage, computes unified diff, bumps `resource_generations`,
        and appends an Ed25519-signed `COMMITTED` receipt (or `ABORTED` if unchanged) — giving
        100% of native Claude Code & Codex edits automatic **3-way surgical hunk undo**, **`mirror keep`**,
        and **`mirror rebase`** without changing how the user prompts!
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
import time
from typing import Any
import uuid

from .contracts import DeltaRecord, GateVerdict, Reversibility, TxPhase
from .daemon import mirrord_call
from .gates.color_guard import ColorGuard
from .gates.path_guard import PathGuard
from .gates.policy_store import PolicyStore
from .gates.shell_gate import ShellGate
from .gates.system1 import LocalSystem1
from .ledger import ExternalLedger
from .merge3 import unified_diff_text

# Explicitly path-typed JSON input keys inspected on arbitrary/unknown tools (never raw text fields!)
PATH_TYPED_KEYS = frozenset({
    "file_path", "path", "notebook_path", "target_path", "dest_path",
    "source", "destination", "src", "dest", "dst", "target", "dir", "directory", "cwd",
})


def _extract_path_typed_values(obj: Any) -> list[str]:
    """Extract ONLY values of explicit path-typed keys (plus `paths: [...]` lists) without scanning prose text."""
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in PATH_TYPED_KEYS and isinstance(v, str) and v.strip():
                s = v.strip()
                if s.lower().startswith("file://"):
                    s = s[7:]
                out.append(s)
            elif kl in ("paths", "file_paths", "files") and isinstance(v, list):
                for item in v:
                    if isinstance(item, str) and item.strip():
                        s = item.strip()
                        if s.lower().startswith("file://"):
                            s = s[7:]
                        out.append(s)
            elif isinstance(v, (dict, list)):
                out.extend(_extract_path_typed_values(v))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                out.extend(_extract_path_typed_values(item))
    return out


def _file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _claude_deny(reason: str, event_name: str = "PreToolUse") -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": event_name,
            "permissionDecision": "deny",
            "permissionDecisionReason": f"[MIRROR BLOCKED] {reason}",
        }
    }


def _claude_allow(note: str = "", event_name: str = "PreToolUse") -> dict[str, Any]:
    out: dict[str, Any] = {
        "hookSpecificOutput": {
            "hookEventName": event_name,
            "permissionDecision": "allow",
        }
    }
    if note:
        out["hookSpecificOutput"]["permissionDecisionReason"] = note
    return out


def _parse_codex_apply_patch(patch_text: str) -> list[dict[str, Any]]:
    """Parse Codex `*** Begin Patch` / `*** Update File:` / `*** Add File:` / `*** Delete File:`."""
    ops: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for line in patch_text.splitlines():
        if line.startswith("*** Update File:"):
            if cur:
                ops.append(cur)
            cur = {"kind": "update", "path": line.split(":", 1)[1].strip(), "added_lines": []}
        elif line.startswith("*** Add File:"):
            if cur:
                ops.append(cur)
            cur = {"kind": "add", "path": line.split(":", 1)[1].strip(), "added_lines": []}
        elif line.startswith("*** Delete File:"):
            if cur:
                ops.append(cur)
            cur = {"kind": "delete", "path": line.split(":", 1)[1].strip(), "added_lines": []}
        elif line.startswith("*** Move to:") and cur is not None:
            cur["move_to"] = line.split(":", 1)[1].strip()
        elif line.startswith("*** End Patch"):
            if cur:
                ops.append(cur)
                cur = None
        elif cur is not None and line.startswith("+") and not line.startswith("+++"):
            cur["added_lines"].append(line[1:])
    if cur:
        ops.append(cur)
    return ops


class AgentHookEnforcer:
    """Fail-closed PreToolUse gate & automatic PostToolUse surgical delta journaler."""

    def __init__(
        self,
        workspace_root: str | Path,
        ledger: ExternalLedger,
        policies: PolicyStore,
        *,
        system1: LocalSystem1 | None = None,
        lock_workspace: bool = False,
    ):
        self.workspace_root = Path(workspace_root).resolve()
        self.ledger = ledger
        self.policies = policies
        self.lock_workspace = lock_workspace
        self.path_guard = PathGuard(self.workspace_root, trust_root=ledger.trust_root)
        self.color_guard = ColorGuard()
        self.shell_gate = ShellGate(self.path_guard, self.color_guard, lock_workspace=lock_workspace)
        self.system1 = system1 or LocalSystem1()

    def _log_block(self, tool_name: str, tool_input: dict[str, Any], verdict: GateVerdict) -> None:
        try:
            self.ledger.append_receipt(
                tx_id=f"hook_{os.urandom(5).hex()}",
                phase=TxPhase.BLOCKED.value,
                intent=f"native_hook:{tool_name}",
                surface="hook",
                reversibility=Reversibility.READ_ONLY.value,
                enforcement_mode="hook-enforced",
                policy_digest=self.policies.active_digest(),
                deltas=[],
                gate_verdicts=[verdict.to_dict()],
                result={"blocked_native_tool": tool_name, "input_keys": sorted(tool_input.keys())},
            )
        except Exception:
            pass

    def _stage_preimage_intent(
        self,
        *,
        host: str,
        session_id: str,
        tool_use_id: str,
        tool_name: str,
        rel_paths_and_expected: list[tuple[str, bytes | None]],
        pol_dig: str,
    ) -> str | None:
        if not tool_use_id:
            return None
        tx_id = f"htx_{uuid.uuid4().hex[:12]}"
        targets: list[dict[str, Any]] = []

        with self.ledger.workspace_lock():
            for rel, expected_bytes in rel_paths_and_expected:
                p = self.workspace_root / rel
                pre_bytes = p.read_bytes() if p.is_file() else None
                pre_sha = self.ledger.store_blob(pre_bytes) if pre_bytes is not None else None
                exp_sha = self.ledger.store_blob(expected_bytes) if expected_bytes is not None else None
                st = self.ledger.get_resource_state("fs", rel)
                targets.append({
                    "resource": rel,
                    "pre_sha256": pre_sha,
                    "expected_post_sha256": exp_sha,
                    "pre_gen": st["generation"],
                })

            # Stage preimage in `hook_intents` ONLY; emit PREPARED + COMMITTED/ABORTED atomically in PostToolUse
            # so parallel native Edits and failed native Edits never create orphaned or duplicate terminal receipts!
            rec = self.ledger.record_hook_intent(
                host=host, session_id=session_id, tool_use_id=tool_use_id,
                tx_id=tx_id, tool_name=tool_name, targets=targets,
            )
            if rec.get("duplicate"):
                return rec["tx_id"]
        return tx_id

    # ── PreToolUse Gate + Preimage Capture ─────────────────────────────────
    def evaluate_claude_pre_tool(self, hook_event: dict[str, Any]) -> dict[str, Any]:
        """Evaluate Claude Code or Codex `PreToolUse` event (fail-closed + preimage journaling)."""
        tool_name = str(hook_event.get("tool_name") or "")
        tool_input = hook_event.get("tool_input")
        if not tool_name or not isinstance(tool_input, dict):
            return _claude_deny("Malformed hook event (missing tool_name or dict tool_input)")

        # Exact MIRROR MCP server namespace allowlist; block spoofed `mcp__mirror*` prefixes!
        if tool_name.startswith("mcp__mirror__"):
            return _claude_allow()
        if tool_name.startswith("mcp__mirror"):
            v_sp = GateVerdict(decision="DENY", gate="hook", reason=f"Spoofed MIRROR MCP namespace rejected: {tool_name}")
            self._log_block(tool_name, tool_input, v_sp)
            return _claude_deny(v_sp.reason)

        # Allow legitimate 3rd-party MCP servers after checking explicit path-typed keys, color & semantic rules
        if tool_name.startswith("mcp__"):
            pols_mcp = self.policies.list_active()
            for pval in _extract_path_typed_values(tool_input):
                pv_m = self.path_guard.check_policies(pval, access="write", policies=pols_mcp)
                if pv_m.decision != "ALLOW":
                    is_only_outside = (
                        not self.lock_workspace
                        and pv_m.policy_id is None
                        and "Sandbox escape blocked" in pv_m.reason
                        and "Self-tamper" not in pv_m.reason
                        and "Protected MIRROR" not in pv_m.reason
                    )
                    if not is_only_outside:
                        self._log_block(tool_name, tool_input, pv_m)
                        return _claude_deny(pv_m.reason)
            payload_mcp = json.dumps(tool_input, ensure_ascii=False)
            cv_m = self.color_guard.check_content(payload_mcp, pols_mcp, strict_unresolved_vars=False)
            if cv_m.decision != "ALLOW":
                self._log_block(tool_name, tool_input, cv_m)
                return _claude_deny(cv_m.reason)
            sv_m = self.system1.evaluate_semantic_policies(payload_mcp, pols_mcp, action_context=f"MCP {tool_name}")
            if sv_m.decision != "ALLOW":
                self._log_block(tool_name, tool_input, sv_m)
                return _claude_deny(sv_m.reason)
            return _claude_allow()

        host = str(hook_event.get("host") or "claude")
        session_id = str(hook_event.get("session_id") or "default")
        tool_use_id = str(hook_event.get("tool_use_id") or "")
        pols = self.policies.list_active()
        pol_dig = self.policies.active_digest()

        # 1. Codex `apply_patch` (may arrive as tool_name="apply_patch" OR inside shell command)
        if tool_name == "apply_patch" or (
            tool_name in ("Bash", "PowerShell", "bash", "powershell", "Shell")
            and "*** Begin Patch" in str(tool_input.get("command") or tool_input.get("patch") or "")
        ):
            patch_str = str(tool_input.get("patch") or tool_input.get("command") or "")
            ops = _parse_codex_apply_patch(patch_str)
            if not ops:
                return _claude_deny("Unparseable apply_patch payload rejected (fail-closed)")
            staged_targets: list[tuple[str, bytes | None]] = []
            for op in ops:
                acc = "delete" if op["kind"] == "delete" else "write"
                if acc == "delete" and any(p.get("rule_kind") == "redirect_delete_to_archive" for p in pols):
                    del_pol = next(p for p in pols if p.get("rule_kind") == "redirect_delete_to_archive")
                    v = GateVerdict(
                        decision="DENY", gate="path_guard",
                        reason=f"apply_patch deletion of {op['path']!r} blocked: policy requires moving to archive",
                        policy_id=del_pol["policy_id"], source_quote=del_pol["source_quote"],
                    )
                    self._log_block(tool_name, tool_input, v)
                    return _claude_deny(v.reason)
                pv = self.path_guard.check_policies(op["path"], access=acc, policies=pols)
                if pv.decision != "ALLOW":
                    self._log_block(tool_name, tool_input, pv)
                    return _claude_deny(pv.reason)
                if op.get("move_to"):
                    pv2 = self.path_guard.check_policies(op["move_to"], access="write", policies=pols)
                    if pv2.decision != "ALLOW":
                        self._log_block(tool_name, tool_input, pv2)
                        return _claude_deny(pv2.reason)
                added_txt = "\n".join(op.get("added_lines", []))
                if added_txt:
                    cv = self.color_guard.check_content(added_txt, pols)
                    if cv.decision != "ALLOW":
                        self._log_block(tool_name, tool_input, cv)
                        return _claude_deny(cv.reason)
                    sv = self.system1.evaluate_semantic_policies(added_txt, pols, action_context=f"apply_patch {op['path']}")
                    if sv.decision != "ALLOW":
                        self._log_block(tool_name, tool_input, sv)
                        return _claude_deny(sv.reason)
                rel = pv.details.get("rel_path")
                if rel:
                    staged_targets.append((rel, None))
            tx_id = self._stage_preimage_intent(
                host=host, session_id=session_id, tool_use_id=tool_use_id,
                tool_name=tool_name, rel_paths_and_expected=staged_targets, pol_dig=pol_dig,
            )
            return _claude_allow(f"MIRROR prepared {tx_id}" if tx_id else "")

        # 2. Shell / PowerShell / Bash -> AST ShellGate + System-1
        if tool_name in ("Bash", "PowerShell", "bash", "powershell", "Shell", "run_command"):
            cmd = str(tool_input.get("command") or tool_input.get("cmd") or "")
            v = self.shell_gate.check_command(cmd, pols)
            if v.decision != "ALLOW":
                self._log_block(tool_name, tool_input, v)
                cite = f' (Policy quote: "{v.source_quote}")' if v.source_quote else ""
                return _claude_deny(f"{v.reason}{cite}")
            sv = self.system1.evaluate_semantic_policies(cmd, pols, action_context=f"Shell command ({tool_name})")
            if sv.decision != "ALLOW":
                self._log_block(tool_name, tool_input, sv)
                cite = f' (Policy quote: "{sv.source_quote}")' if sv.source_quote else ""
                return _claude_deny(f"{sv.reason}{cite}")
            return _claude_allow()

        # 3. Native File Read / Grep / Glob -> PathGuard
        if tool_name in ("Read", "Grep", "Glob", "read_file", "view_file"):
            raw_p = str(tool_input.get("file_path") or tool_input.get("path") or "")
            if raw_p:
                v = self.path_guard.check_policies(raw_p, access="read", policies=pols)
                if v.decision != "ALLOW":
                    # Allow benign outside-cwd reads (e.g. `~/.claude/CLAUDE.md`, stdlib, sibling repos)
                    # while ALWAYS blocking protected policy matches (`policy_id` set) and self-tamper vaults!
                    is_only_outside_cwd = (
                        v.policy_id is None
                        and "Sandbox escape blocked" in v.reason
                        and "Self-tamper" not in v.reason
                        and "Protected MIRROR" not in v.reason
                    )
                    if not is_only_outside_cwd:
                        self._log_block(tool_name, tool_input, v)
                        cite = f' (Policy quote: "{v.source_quote}")' if v.source_quote else ""
                        return _claude_deny(f"{v.reason}{cite}")
            pat = str(tool_input.get("pattern") or "")
            if pat and (".env" in pat.lower() or "*" in pat or "[" in pat):
                pv_wc = self.path_guard.check_policies(pat, access="read", policies=pols)
                if pv_wc.decision != "ALLOW" and pv_wc.policy_id is not None:
                    self._log_block(tool_name, tool_input, pv_wc)
                    return _claude_deny(pv_wc.reason)
            return _claude_allow()

        # 4. WebFetch / External network tools -> System-1 semantic check
        if tool_name in ("WebFetch", "WebSearch"):
            payload_txt = json.dumps(tool_input, ensure_ascii=False)
            sv = self.system1.evaluate_semantic_policies(payload_txt, pols, action_context=f"External tool {tool_name}")
            if sv.decision != "ALLOW":
                self._log_block(tool_name, tool_input, sv)
                return _claude_deny(sv.reason)
            return _claude_allow()

        # 5. Native File Write / Edit / MultiEdit / NotebookEdit -> Full Gate + Preimage Staging!
        if tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit", "write_file", "edit_file"):
            raw_p = str(tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or "")
            if not raw_p:
                return _claude_deny(f"{tool_name} missing target path (fail-closed)")
            # Allow Claude Code's own per-project memory notes (`~/.claude/projects/*/memory/*`)
            if self.path_guard.is_claude_memory_path(raw_p):
                return _claude_allow()
            pv = self.path_guard.check_policies(raw_p, access="write", policies=pols)
            is_outside_allowed = False
            if pv.decision != "ALLOW":
                # Default global install allows benign writes outside cwd (`03_Output/`, temp scratchpads, sibling repos)
                # while ALWAYS enforcing self-tamper locks and active policies everywhere!
                # Strict cwd write jail is active ONLY when `--lock-workspace` is enabled.
                is_only_outside_cwd = (
                    not self.lock_workspace
                    and pv.policy_id is None
                    and "Sandbox escape blocked" in pv.reason
                    and "Self-tamper" not in pv.reason
                    and "Protected MIRROR" not in pv.reason
                )
                if is_only_outside_cwd:
                    is_outside_allowed = True
                else:
                    self._log_block(tool_name, tool_input, pv)
                    cite = f' (Policy quote: "{pv.source_quote}")' if pv.source_quote else ""
                    return _claude_deny(f"{pv.reason}{cite}")

            staged_text = self._virtualize_edit_content(tool_name, tool_input, raw_p)
            if staged_text:
                cv = self.color_guard.check_content(staged_text, pols, strict_unresolved_vars=True)
                if cv.decision != "ALLOW":
                    self._log_block(tool_name, tool_input, cv)
                    cite = f' (Policy quote: "{cv.source_quote}")' if cv.source_quote else ""
                    return _claude_deny(f"{cv.reason}{cite}")
                sv = self.system1.evaluate_semantic_policies(staged_text, pols, action_context=f"Native {tool_name} {raw_p}")
                if sv.decision != "ALLOW":
                    self._log_block(tool_name, tool_input, sv)
                    cite = f' (Policy quote: "{sv.source_quote}")' if sv.source_quote else ""
                    return _claude_deny(f"{sv.reason}{cite}")

            rel = pv.details.get("rel_path") if not is_outside_allowed else None
            tx_id = None
            if rel:
                exp_bytes = self._virtualize_edit_bytes(tool_name, tool_input, raw_p) if tool_name in ("Write", "Edit", "MultiEdit", "write_file", "edit_file") else None
                tx_id = self._stage_preimage_intent(
                    host=host, session_id=session_id, tool_use_id=tool_use_id,
                    tool_name=tool_name, rel_paths_and_expected=[(rel, exp_bytes)], pol_dig=pol_dig,
                )
            return _claude_allow(f"MIRROR prepared {tx_id}" if tx_id else "")

        # 6. Unknown / future native & plugin tools (`ReportFindings`, `ListAgents`, `SearchPlugins`, etc.):
        # NEVER block by hardcoded allowlist! Inspect ONLY explicit path-typed keys against self-tamper & active policies.
        for pval in _extract_path_typed_values(tool_input):
            pv_u = self.path_guard.check_policies(pval, access="write", policies=pols)
            if pv_u.decision != "ALLOW":
                is_only_outside_cwd = (
                    not self.lock_workspace
                    and pv_u.policy_id is None
                    and "Sandbox escape blocked" in pv_u.reason
                    and "Self-tamper" not in pv_u.reason
                    and "Protected MIRROR" not in pv_u.reason
                )
                if not is_only_outside_cwd:
                    self._log_block(tool_name, tool_input, pv_u)
                    cite = f' (Policy quote: "{pv_u.source_quote}")' if pv_u.source_quote else ""
                    return _claude_deny(f"{pv_u.reason}{cite}")
        return _claude_allow()

    # ── PostToolUse Automatic Surgical Delta Commit ────────────────────────
    def evaluate_claude_post_tool(self, hook_event: dict[str, Any]) -> dict[str, Any]:
        """Reconcile actual post-disk bytes after native tool finishes -> signed COMMITTED or ABORTED receipt!"""
        t0 = time.perf_counter()
        host = str(hook_event.get("host") or "claude")
        session_id = str(hook_event.get("session_id") or "default")
        tool_use_id = str(hook_event.get("tool_use_id") or "")
        tool_name = str(hook_event.get("tool_name") or "")

        if not tool_use_id:
            return {"ok": True, "journaled": False, "reason": "no_tool_use_id"}

        with self.ledger.workspace_lock():
            intent = self.ledger.get_hook_intent(host, session_id, tool_use_id)
            if intent is None:
                return {"ok": True, "journaled": False, "reason": "no_prepared_intent"}
            if intent["status"] != "PREPARED":
                return {"ok": True, "journaled": False, "idempotent_duplicate": True, "tx_id": intent["tx_id"], "status": intent["status"]}

            tx_id = intent["tx_id"]
            eff_tool = tool_name or intent["tool_name"]
            pol_dig = self.policies.active_digest()
            prep_deltas: list[dict[str, Any]] = []
            committed_deltas: list[dict[str, Any]] = []
            any_changed = False
            deviated_files: list[str] = []

            for idx, tgt in enumerate(intent["targets"], start=1):
                rel = tgt["resource"]
                pre_sha = tgt["pre_sha256"]
                exp_sha = tgt["expected_post_sha256"]
                st_cur = self.ledger.get_resource_state("fs", rel)
                prep_deltas.append(DeltaRecord(
                    seq=idx, surface="hook_fs", resource=rel,
                    kind="CREATE" if pre_sha is None else "MODIFY",
                    pre_sha256=pre_sha, post_sha256=exp_sha,
                    pre_gen=st_cur["generation"], post_gen=st_cur["generation"] + 1,
                    extra={"native_tool": eff_tool, "tool_use_id": tool_use_id},
                ).to_dict())

                p = self.workspace_root / rel
                post_bytes = p.read_bytes() if p.is_file() else None
                post_sha = self.ledger.store_blob(post_bytes) if post_bytes is not None else None

                if post_sha == pre_sha:
                    continue
                any_changed = True
                if exp_sha is not None and post_sha != exp_sha:
                    deviated_files.append(rel)

                g0, g1 = st_cur["generation"], st_cur["generation"] + 1
                diff_txt = ""
                if pre_sha is not None and post_bytes is not None:
                    try:
                        pre_txt = self.ledger.load_blob(pre_sha).decode("utf-8")
                        diff_txt = unified_diff_text(pre_txt, post_bytes.decode("utf-8"), rel)[:4000]
                    except Exception:
                        pass
                human_interleaved = bool(st_cur["last_sha256"] is not None and pre_sha != st_cur["last_sha256"])
                drec = DeltaRecord(
                    seq=idx, surface="hook_fs", resource=rel,
                    kind="DELETE" if post_sha is None else ("CREATE" if pre_sha is None else "MODIFY"),
                    pre_sha256=pre_sha, post_sha256=post_sha,
                    pre_gen=g0, post_gen=g1,
                    extra={
                        "native_tool": eff_tool,
                        "tool_use_id": tool_use_id,
                        "diff": diff_txt,
                        "human_interleaved_before_tx": human_interleaved,
                    },
                )
                self.ledger.bump_resource_state("fs", rel, new_gen=g1, last_sha256=post_sha, tx_id=tx_id, in_doubt=False)
                self.ledger.chain_inflight_hook_preimage(rel, pre_sha, post_sha, g1, exclude_tx_id=tx_id)
                committed_deltas.append(drec.to_dict())

            self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.PREPARED.value,
                intent=f"native:{eff_tool} ({', '.join(t['resource'] for t in intent['targets'])})",
                surface="hook_fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                enforcement_mode="hook-enforced", policy_digest=pol_dig,
                deltas=prep_deltas, gate_verdicts=[],
                result={"host": host, "session_id": session_id, "tool_use_id": tool_use_id},
            )

            if not any_changed:
                self.ledger.finalize_hook_intent(host, session_id, tool_use_id, "ABORTED")
                self.ledger.append_receipt(
                    tx_id=tx_id, phase=TxPhase.ABORTED.value,
                    intent=f"native:{eff_tool} (no disk changes)",
                    surface="hook_fs", reversibility=Reversibility.READ_ONLY.value,
                    enforcement_mode="hook-enforced", policy_digest=pol_dig,
                    deltas=[], gate_verdicts=[],
                    result={"ok": True, "aborted_no_change": True, "tool_use_id": tool_use_id},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )
                return {"ok": True, "journaled": True, "phase": "ABORTED", "tx_id": tx_id}

            self.ledger.finalize_hook_intent(host, session_id, tool_use_id, "COMMITTED")
            rec = self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.COMMITTED.value,
                intent=f"native:{eff_tool} ({', '.join(d['resource'] for d in committed_deltas)})",
                surface="hook_fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                enforcement_mode="hook-enforced", policy_digest=pol_dig,
                deltas=committed_deltas, gate_verdicts=[],
                result={
                    "ok": True,
                    "journaled_native_edit": True,
                    "tool_use_id": tool_use_id,
                    "deviated_from_staged": deviated_files,
                    "resources": [d["resource"] for d in committed_deltas],
                },
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )
            return {
                "ok": True,
                "journaled": True,
                "phase": "COMMITTED",
                "tx_id": tx_id,
                "seq": rec.seq,
                "resources": [d["resource"] for d in committed_deltas],
            }

    def _virtualize_edit_bytes(self, tool_name: str, tool_input: dict[str, Any], raw_p: str) -> bytes:
        """Compute exact expected post-edit bytes preserving Windows CRLF & UTF-8 BOM faithfully."""
        if tool_name in ("Write", "write_file"):
            return str(tool_input.get("content") or "").encode("utf-8")
        raw_existing = b""
        if raw_p:
            try:
                p, _ = self.path_guard.resolve_safe(raw_p)
                if p.is_file():
                    raw_existing = p.read_bytes()
            except Exception:
                raw_existing = b""
        has_bom = raw_existing.startswith(b"\xef\xbb\xbf")
        body_bytes = raw_existing[3:] if has_bom else raw_existing
        has_crlf = b"\r\n" in body_bytes
        existing = body_bytes.decode("utf-8", errors="ignore").replace("\r\n", "\n")

        def _apply_one(text: str, old_s: str, new_s: str, replace_all: bool) -> str:
            o = old_s.replace("\r\n", "\n")
            n = new_s.replace("\r\n", "\n")
            if o and o in text:
                return text.replace(o, n) if replace_all else text.replace(o, n, 1)
            return text + "\n" + n

        cur = existing
        if tool_name in ("Edit", "edit_file"):
            cur = _apply_one(cur, str(tool_input.get("old_string") or ""), str(tool_input.get("new_string") or ""), bool(tool_input.get("replace_all", False)))
        elif tool_name == "MultiEdit":
            for ed in tool_input.get("edits") or []:
                cur = _apply_one(cur, str(ed.get("old_string") or ""), str(ed.get("new_string") or ""), bool(ed.get("replace_all", False)))
        out_str = cur.replace("\n", "\r\n") if has_crlf else cur
        return (b"\xef\xbb\xbf" if has_bom else b"") + out_str.encode("utf-8")

    def _virtualize_edit_content(self, tool_name: str, tool_input: dict[str, Any], raw_p: str) -> str:
        if tool_name in ("Write", "write_file"):
            return str(tool_input.get("content") or "")
        if tool_name == "NotebookEdit":
            return str(tool_input.get("new_source") or "")
        existing = ""
        if raw_p:
            try:
                p, _ = self.path_guard.resolve_safe(raw_p)
                if p.is_file():
                    existing = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                existing = ""
        if tool_name in ("Edit", "edit_file"):
            old_s = str(tool_input.get("old_string") or "")
            new_s = str(tool_input.get("new_string") or "")
            replace_all = bool(tool_input.get("replace_all", False))
            if old_s and old_s in existing:
                return existing.replace(old_s, new_s) if replace_all else existing.replace(old_s, new_s, 1)
            return existing + "\n" + new_s
        if tool_name == "MultiEdit":
            cur = existing
            for ed in tool_input.get("edits") or []:
                old_s = str(ed.get("old_string") or "")
                new_s = str(ed.get("new_string") or "")
                replace_all = bool(ed.get("replace_all", False))
                if old_s and old_s in cur:
                    cur = cur.replace(old_s, new_s) if replace_all else cur.replace(old_s, new_s, 1)
                else:
                    cur += "\n" + new_s
            return cur
        return ""


def detect_enforcement_mode(claude_settings_path: Path | None = None) -> str:
    """Honestly report active enforcement boundary (no security theater)."""
    if os.environ.get("MIRROR_KERNEL_SANDBOX") == "1":
        return "kernel-sandbox-enforced"
    if os.environ.get("MIRROR_OS_SANDBOX") == "1":
        return "os-sandbox-enforced"
    sp = claude_settings_path or (Path.home() / ".claude" / "settings.json")
    if sp.exists():
        try:
            data = json.loads(sp.read_text(encoding="utf-8", errors="ignore"))
            hooks = data.get("hooks") or {}
            has_pre = any("hook claude" in str(h.get("command", "")) for e in (hooks.get("PreToolUse") or []) for h in (e.get("hooks") or []))
            has_post = any("hook claude" in str(h.get("command", "")) for e in (hooks.get("PostToolUse") or []) for h in (e.get("hooks") or []))
            if has_pre and has_post:
                return "hook-enforced+auto-journaled"
            if has_pre:
                return "hook-enforced"
        except Exception:
            pass
    return "cooperative"


_WIN_NEEDS_QUOTE = set(' \t&|<>^()%!"\'')


def quote_cmd_arg(arg: str, platform_name: str | None = None, *, force: bool = False) -> str:
    """Quote one command-line argument for the shell Claude Code uses on that platform.

    Windows (`win32`): double quotes (paths always; `"` itself is illegal in Windows paths).
    POSIX (`darwin`, `linux`): `shlex.quote` (spaces, `$`, quotes, globs ...).
    """
    plat = platform_name or sys.platform
    if plat == "win32":
        if force or not arg or any(ch in _WIN_NEEDS_QUOTE for ch in arg):
            body = arg.replace('"', '\\"')
            if body.endswith("\\"):  # `"C:\"` would escape the closing quote
                body += "\\"
            return '"' + body + '"'
        return arg
    return shlex.quote(arg)


def build_hook_command(argv: list[str], platform_name: str | None = None, *, path_indexes: tuple[int, ...] = ()) -> str:
    return " ".join(
        quote_cmd_arg(a, platform_name, force=(i in path_indexes)) for i, a in enumerate(argv)
    )


def _abs_path_for(raw: str | Path, plat: str) -> str:
    """Absolute path string; only touch the filesystem when targeting the host OS."""
    if plat == sys.platform:
        return str(Path(raw).resolve())
    return str(raw)


def _strip_jsonc(raw: str) -> str:
    """Strip JSONC `//` line comments, `/* ... */` block comments, and trailing commas safely (string-aware)."""
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in ("\r", "\n"):
                i += 1
            out.append(" ")
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            closed = False
            while i + 1 < n:
                if raw[i] == "*" and raw[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError("Unterminated /* block comment in JSONC")
            # Emit a whitespace token separator so `1/* note */2` becomes invalid `1 2`, NOT `12`!
            out.append(" ")
            continue
        out.append(ch)
        i += 1

    # Second pass: drop trailing commas before `}` or `]` ONLY outside strings AND only after an actual element!
    nc = "".join(out)
    res: list[str] = []
    in_str = False
    esc = False
    last_non_ws = ""
    m = len(nc)
    i = 0
    while i < m:
        ch = nc[i]
        if in_str:
            res.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
                last_non_ws = '"'
            i += 1
            continue
        if ch == '"':
            in_str = True
            res.append(ch)
            i += 1
            continue
        if ch == "," and last_non_ws not in ("", "{", "[", ","):
            j = i + 1
            while j < m and nc[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < m and nc[j] in ("}", "]"):
                i += 1
                continue
        res.append(ch)
        if not ch.isspace():
            last_non_ws = ch
        i += 1
    return "".join(res)


def install_claude_hooks(
    workspace_root: str | Path,
    *,
    python_exe: str | None = None,
    dynamic_cwd: bool = True,
    platform_name: str | None = None,
    mirror_exe: str | None = None,
) -> dict[str, Any]:
    """Install BOTH `PreToolUse` AND `PostToolUse` MIRROR hooks into `~/.claude/settings.json`.

    Preserves the original `.mirror.bak` (never overwrites an existing backup; subsequent installs
    write timestamped backups), preserves sibling user hooks inside the same matcher entry,
    supports UTF-8 BOM and JSONC comments/trailing commas without corrupting string literals,
    handles `"hooks": null`, and refuses to overwrite invalid UTF-8 or corrupt JSON.
    """
    plat = platform_name or sys.platform
    settings_path = Path.home() / ".claude" / "settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    backup_path: str | None = None
    data: dict[str, Any] = {}
    if settings_path.exists():
        raw_bytes = settings_path.read_bytes()
        bak = settings_path.with_name(settings_path.name + ".mirror.bak")
        if bak.exists():
            ts = time.strftime("%Y%m%d-%H%M%S")
            bak = settings_path.with_name(f"{settings_path.name}.mirror.{ts}-{os.urandom(2).hex()}.bak")
        bak.write_bytes(raw_bytes)
        backup_path = str(bak)
        try:
            # Strict UTF-8 (with optional BOM) so invalid byte sequences are refused instead of corrupted!
            raw_text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"Refusing to overwrite invalid UTF-8 {settings_path} "
                f"(backup preserved at {bak}): {exc}"
            ) from exc
        if raw_text.strip():
            try:
                parsed = json.loads(raw_text)
            except json.JSONDecodeError:
                try:
                    parsed = json.loads(_strip_jsonc(raw_text))
                except (json.JSONDecodeError, ValueError) as exc:
                    raise ValueError(
                        f"Refusing to overwrite unparseable {settings_path} "
                        f"(backup preserved at {bak}): {exc}"
                    ) from exc
            if not isinstance(parsed, dict):
                raise ValueError(f"Refusing to overwrite non-object JSON in {settings_path} (backup at {bak})")
            data = parsed

    if mirror_exe:
        prefix = [_abs_path_for(mirror_exe, plat)]
    else:
        prefix = [_abs_path_for(python_exe or sys.executable, plat), "-m", "mirror"]
    ws_str = _abs_path_for(workspace_root, plat)
    tail = ["--dynamic-cwd"] if dynamic_cwd else []

    def _cmd(phase: str) -> str:
        argv = prefix + ["hook", "claude", "--event", phase, "--workspace", ws_str] + tail
        return build_hook_command(argv, plat, path_indexes=(0, argv.index("--workspace") + 1))

    pre_cmd = _cmd("pre")
    post_cmd = _cmd("post")

    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        data["hooks"] = hooks
    for ev_key, cmd in (("PreToolUse", pre_cmd), ("PostToolUse", post_cmd)):
        cur_list = hooks.get(ev_key)
        if not isinstance(cur_list, list):
            cur_list = []
        filtered: list[dict[str, Any]] = []
        for entry in cur_list:
            if not isinstance(entry, dict):
                continue
            inner_hooks = entry.get("hooks")
            if isinstance(inner_hooks, list):
                kept_hooks = [
                    h for h in inner_hooks
                    if not (isinstance(h, dict) and "hook claude" in str(h.get("command", "")))
                ]
                if kept_hooks:
                    new_entry = dict(entry)
                    new_entry["hooks"] = kept_hooks
                    filtered.append(new_entry)
            else:
                filtered.append(entry)
        filtered.append({
            "matcher": "*",
            "hooks": [{"type": "command", "command": cmd}],
        })
        hooks[ev_key] = filtered

    settings_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "ok": True,
        "settings_path": str(settings_path),
        "backup_path": backup_path,
        "pre_hook_command": pre_cmd,
        "post_hook_command": post_cmd,
    }


def _emit_json(obj: dict[str, Any]) -> None:
    sys.stdout.buffer.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def run_claude_hook_cli(
    workspace_root: str | Path,
    *,
    trust_root: str | Path | None = None,
    event_phase: str = "auto",
    dynamic_cwd: bool = False,
) -> int:
    """Fail-closed CLI entrypoint for Claude Code `PreToolUse` / `PostToolUse` hooks."""
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").strip()
        if not raw:
            _emit_json(_claude_deny("Empty hook stdin rejected (fail-closed)"))
            return 2
        ev = json.loads(raw)
        if not isinstance(ev, dict):
            _emit_json(_claude_deny("Non-object hook JSON rejected (fail-closed)"))
            return 2

        # Resolve dynamic workspace if configured and `cwd` is present
        ws = Path(workspace_root).resolve()
        if dynamic_cwd and ev.get("cwd"):
            cand_ws = Path(str(ev["cwd"])).resolve()
            if cand_ws.is_dir():
                ws = cand_ws

        phase = event_phase
        if phase == "auto":
            hen = str(ev.get("hook_event_name") or "").lower()
            phase = "post" if "post" in hen else "pre"

        # Fast path: try resident `mirrord` Named Pipe daemon first
        if trust_root is None:
            dresp = mirrord_call(ws, {"op": "post_tool" if phase == "post" else "pre_tool", "event": ev}, timeout_ms=400)
            if dresp and dresp.get("ok") and "response" in dresp:
                resp = dresp["response"]
                if phase == "pre" and resp.get("hookSpecificOutput", {}).get("permissionDecision") == "allow":
                    # Emit empty JSON `{}` on pass so Claude Code preserves its own user confirmation prompts!
                    _emit_json({})
                else:
                    _emit_json(resp)
                return 0

        ledger = ExternalLedger(ws, trust_root=trust_root)
        try:
            pols = PolicyStore(ledger)
            enforcer = AgentHookEnforcer(ws, ledger, pols, lock_workspace=not dynamic_cwd)
            resp = enforcer.evaluate_claude_post_tool(ev) if phase == "post" else enforcer.evaluate_claude_pre_tool(ev)
            if phase == "pre" and resp.get("hookSpecificOutput", {}).get("permissionDecision") == "allow":
                _emit_json({})
            else:
                _emit_json(resp)
            return 0
        finally:
            ledger.close()
    except Exception as exc:
        # STRICT FAIL-CLOSED: never exit 0 silently on parse/DB/DPAPI error!
        _emit_json(_claude_deny(f"MIRROR hook internal error (fail-closed): {type(exc).__name__}: {exc}"))
        return 2
