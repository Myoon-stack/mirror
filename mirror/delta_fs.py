"""Surgical Per-Resource & 3-Way Hunk Delta Filesystem Engine (`DeltaFS`).

Hardened against EVERY Round-2 War Room finding:
  - Cross-process workspace file lock (`ledger.workspace_lock()`) preventing concurrent
    MCP / Hook / CLI TOCTOU races.
  - Multi-edit same-file in one TX: keeps every intermediate step delta for audit while
    collapsing to `(first_pre, last_post)` for final disk verification & generation bump!
  - Truthful rollback on partial failure: tracks ONLY physically `applied_deltas` (never
    reverts unapplied planned ops that could clobber external edits!), verifies EVERY
    restored resource SHA-256 on disk, and emits `ROLLED_BACK` ONLY if 100% verified —
    otherwise marks `in_doubt=True` and emits `IN_DOUBT`!
  - Explicit `MKDIR` crash recovery (distinguishes absent directory from created empty dir!).
  - CAS preimage & `PathGuard` re-verification immediately before disk replace (defeats
    junction-swap & intervening-editor TOCTOU!).
  - **3-Way Surgical Hunk Undo**:
      * Fast-path exact restore when file matches `post_sha256` AND `generation == post_gen`.
      * When a human or later TX2 edited DIFFERENT lines in the SAME file, computes an
        exact 3-way merge inverse `merge3_text(base=post, ours=current, theirs=pre)` so
        ONLY the target TX's hunk is reverted while the intervening edit survives byte-for-byte!
      * Overlapping conflicting hunks or edit-away/edit-back return `CONFLICT_DETECTED` (0 writes!).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any
import uuid

from .contracts import DeltaRecord, GateVerdict, Reversibility, SignedReceipt, TxPhase
from .gates.color_guard import ColorGuard
from .gates.path_guard import PathGuard
from .gates.policy_store import PolicyStore
from .gates.system1 import LocalSystem1
from .ledger import ExternalLedger
from .merge3 import merge3_text, unified_diff_text

READ_OPS = frozenset({"read_file", "list_dir", "stat", "glob"})
REVERSIBLE_OPS = frozenset({"write_file", "patch_file", "append_file", "json_patch", "move_file", "copy_file", "delete_file", "mkdir"})
IRREVERSIBLE_OPS = frozenset({"purge_permanent"})


def _file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collapse_deltas_by_resource(raw_deltas: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Collapse multiple deltas in ONE TX touching the same resource to `(first pre, last post)`."""
    by_res: dict[str, dict[str, Any]] = {}
    for d in raw_deltas:
        if d.get("surface") not in ("fs", "hook_fs"):
            continue
        r = d["resource"]
        if r not in by_res:
            by_res[r] = {
                "resource": r,
                "kind": d["kind"],
                "pre_sha256": d["pre_sha256"],
                "post_sha256": d["post_sha256"],
                "pre_gen": d["pre_gen"],
                "post_gen": d["post_gen"],
                "created_dirs": list(d.get("extra", {}).get("created_dirs", [])),
            }
        else:
            by_res[r]["post_sha256"] = d["post_sha256"]
            by_res[r]["post_gen"] = d["post_gen"]
            if d["kind"] != "MKDIR":
                by_res[r]["kind"] = d["kind"]
            by_res[r]["created_dirs"].extend(d.get("extra", {}).get("created_dirs", []))
    return by_res


class DeltaFS:
    """Surgical per-resource & 3-way hunk transactional filesystem engine backed by ExternalLedger."""

    def __init__(
        self,
        workspace_root: str | Path,
        ledger: ExternalLedger,
        policies: PolicyStore,
        *,
        enforcement_mode: str = "cooperative",
        system1: LocalSystem1 | None = None,
    ):
        self.root = Path(workspace_root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.ledger = ledger
        self.policies = policies
        self.enforcement_mode = enforcement_mode
        self.path_guard = PathGuard(self.root, trust_root=ledger.trust_root)
        self.color_guard = ColorGuard()
        self.system1 = system1 or LocalSystem1()

    # ── Crash Recovery on Broker Restart ───────────────────────────────────
    def recover_in_doubt(self) -> list[dict[str, Any]]:
        """Reconcile any PREPARED TXs interrupted by a crash before COMMITTED.

        Note: `surface == 'hook_fs'` PREPARED entries come from native Claude Code `PreToolUse`
        where a failed native tool (e.g. `Edit` `old_string` mismatch) never invokes `PostToolUse`.
        Those uncompleted hook intents are cleanly finalized as `ABORTED` so a failed `Edit`
        NEVER poisons `in_doubt` or blocks future `mirror undo` on that file!
        """
        reports: list[dict[str, Any]] = []
        with self.ledger.workspace_lock():
            pol_dig = self.policies.active_digest()
            for prep in self.ledger.get_unfinished_prepared_txs():
                tx_id = prep["tx_id"]
                if prep.get("surface") == "hook_fs":
                    # Legacy safeguard: ignore in-flight hook_fs entries; only abort stale legacy entries (>300s old)
                    age_ns = time.time_ns() - int(prep.get("ts_ns") or 0)
                    if age_ns < 300_000_000_000:
                        continue
                    res_meta = prep.get("result") or {}
                    if res_meta.get("tool_use_id"):
                        self.ledger.finalize_hook_intent(
                            str(res_meta.get("host") or "claude"),
                            str(res_meta.get("session_id") or "default"),
                            str(res_meta["tool_use_id"]),
                            "ABORTED",
                        )
                    self.ledger.append_receipt(
                        tx_id=tx_id, phase=TxPhase.ABORTED.value, intent=prep["intent"],
                        surface="hook_fs", reversibility=Reversibility.READ_ONLY.value,
                        enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                        deltas=[], gate_verdicts=[],
                        result={"recovered": "aborted_stale_native_hook"},
                    )
                    reports.append({"tx_id": tx_id, "resolution": "ABORTED"})
                    continue

                deltas = prep["deltas"]
                collapsed = _collapse_deltas_by_resource(deltas)
                all_pre = True
                all_post = True
                in_doubt_res: list[str] = []

                for rel, info in collapsed.items():
                    p = self.root / rel
                    if info["kind"] == "MKDIR":
                        exists_dir = p.is_dir()
                        if exists_dir:
                            all_pre = False
                        else:
                            all_post = False
                    else:
                        cur_sha = _file_sha256(p) if p.is_file() else None
                        if cur_sha != info["pre_sha256"]:
                            all_pre = False
                        if cur_sha != info["post_sha256"]:
                            all_post = False
                        if cur_sha not in (info["pre_sha256"], info["post_sha256"]):
                            in_doubt_res.append(rel)

                pol_dig = self.policies.active_digest()
                if all_post and collapsed:
                    for rel, info in collapsed.items():
                        self.ledger.bump_resource_state(
                            "fs", rel, new_gen=info["post_gen"], last_sha256=info["post_sha256"],
                            tx_id=tx_id, in_doubt=False,
                        )
                    self.ledger.append_receipt(
                        tx_id=tx_id, phase=TxPhase.COMMITTED.value, intent=prep["intent"],
                        surface="fs", reversibility=prep["reversibility"],
                        enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                        deltas=deltas, gate_verdicts=[], result={"recovered": "completed_postimage"},
                    )
                    reports.append({"tx_id": tx_id, "resolution": "COMMITTED"})
                elif all_pre:
                    self.ledger.append_receipt(
                        tx_id=tx_id, phase=TxPhase.ROLLED_BACK.value, intent=prep["intent"],
                        surface="fs", reversibility=prep["reversibility"],
                        enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                        deltas=deltas, gate_verdicts=[], result={"recovered": "untouched_preimage"},
                    )
                    reports.append({"tx_id": tx_id, "resolution": "ROLLED_BACK"})
                else:
                    touched = sorted(collapsed.keys())
                    for rel in touched:
                        st = self.ledger.get_resource_state("fs", rel)
                        self.ledger.bump_resource_state(
                            "fs", rel, new_gen=st["generation"] + 1, last_sha256=st["last_sha256"],
                            tx_id=tx_id, in_doubt=True,
                        )
                    self.ledger.append_receipt(
                        tx_id=tx_id, phase=TxPhase.IN_DOUBT.value, intent=prep["intent"],
                        surface="fs", reversibility=prep["reversibility"],
                        enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                        deltas=deltas, gate_verdicts=[], result={"in_doubt_resources": in_doubt_res or touched},
                    )
                    reports.append({"tx_id": tx_id, "resolution": "IN_DOUBT", "resources": in_doubt_res or touched})
        return reports

    # ── Main Surgical Transactional Execution ──────────────────────────────
    def execute_steps(
        self,
        intent: str,
        steps: list[dict[str, Any]],
        *,
        out_of_band_approved: bool = False,
        crash_hook: Any | None = None,
    ) -> SignedReceipt:
        """Execute 1+ FS steps atomically with mathematical/System-1 gating & surgical delta journal."""
        t0 = time.perf_counter()
        tx_id = f"tx_{uuid.uuid4().hex[:12]}"
        pols = self.policies.list_active()
        pol_dig = self.policies.active_digest()
        verdicts: list[GateVerdict] = []

        with self.ledger.workspace_lock():
            rewritten_steps: list[dict[str, Any]] = []
            irreversible_steps: list[dict[str, Any]] = []
            has_write = False

            for st in steps:
                op = st["op"]
                args = dict(st.get("args") or {})
                rewritten_meta: dict[str, Any] = {}

                if op not in READ_OPS and op not in REVERSIBLE_OPS and op not in IRREVERSIBLE_OPS:
                    verdicts.append(GateVerdict(decision="DENY", gate="path_guard", reason=f"Unsupported fs op: {op}"))
                    return self.ledger.append_receipt(
                        tx_id=tx_id, phase=TxPhase.BLOCKED.value, intent=intent, surface="fs",
                        reversibility=Reversibility.IRREVERSIBLE.value, enforcement_mode=self.enforcement_mode,
                        policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                        result={"ok": False, "error": f"Unsupported fs op: {op}"},
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )

                if op == "delete_file":
                    del_pol = next((p for p in pols if p.get("rule_kind") == "redirect_delete_to_archive"), None)
                    if del_pol is not None:
                        arch = del_pol["spec"].get("archive_dir", "_archive").strip("/")
                        src_raw = args.get("path", "")
                        if not src_raw.replace("\\", "/").startswith(arch + "/"):
                            fname = Path(src_raw).name
                            dst = f"{arch}/{fname}"
                            try:
                                cand, _ = self.path_guard.resolve_safe(dst)
                                if cand.exists():
                                    dst = f"{arch}/{Path(fname).stem}_{uuid.uuid4().hex[:4]}{Path(fname).suffix}"
                            except Exception:
                                pass
                            verdicts.append(GateVerdict(
                                decision="REWRITE",
                                gate="policy",
                                reason=f"Redirected delete_file({src_raw}) -> move_file({dst})",
                                policy_id=del_pol["policy_id"],
                                source_span_id=del_pol["source_span_id"],
                                source_quote=del_pol["source_quote"],
                            ))
                            op = "move_file"
                            args = {"src": src_raw, "dst": dst, "overwrite": False}
                            rewritten_meta = {"rewritten_from": "delete_file", "actual_op": "move_file", "dst": dst}

                path_checks: list[tuple[str, str]] = []
                if op in READ_OPS:
                    if args.get("path"):
                        path_checks.append((args["path"], "read"))
                elif op in ("write_file", "patch_file", "append_file", "json_patch", "mkdir"):
                    has_write = True
                    path_checks.append((args["path"], "write"))
                elif op in ("move_file", "copy_file"):
                    has_write = True
                    path_checks.append((args["src"], "write" if op == "move_file" else "read"))
                    path_checks.append((args["dst"], "write"))
                elif op in ("delete_file", "purge_permanent"):
                    has_write = True
                    path_checks.append((args["path"], "delete"))

                for p_raw, acc in path_checks:
                    pv = self.path_guard.check_policies(p_raw, access=acc, policies=pols)
                    verdicts.append(pv)
                    if pv.decision != "ALLOW":
                        return self.ledger.append_receipt(
                            tx_id=tx_id, phase=TxPhase.BLOCKED.value, intent=intent, surface="fs",
                            reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                            policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                            result={"ok": False, "blocked_by": pv.to_dict()},
                            total_ms=(time.perf_counter() - t0) * 1000.0,
                        )
                    rel = pv.details.get("rel_path")
                    if rel and acc != "read":
                        rst = self.ledger.get_resource_state("fs", rel)
                        if rst["in_doubt"]:
                            return self.ledger.append_receipt(
                                tx_id=tx_id, phase=TxPhase.IN_DOUBT.value, intent=intent, surface="fs",
                                reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                                policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                                result={"ok": False, "error": f"Resource {rel!r} is IN_DOUBT from an incomplete prior TX"},
                                total_ms=(time.perf_counter() - t0) * 1000.0,
                            )

                if op in IRREVERSIBLE_OPS:
                    irreversible_steps.append({"op": op, "args": args})
                rewritten_steps.append({"op": op, "args": args, "meta": rewritten_meta})

            # 2. Bound Out-of-Band Tier-2 Approval Gate (nonce NEVER returned to LLM!)
            if irreversible_steps and not out_of_band_approved:
                pending = self.ledger.create_pending_approval(
                    tx_id=tx_id,
                    intent=intent,
                    surface="fs",
                    payload={"steps": steps},
                    reason="Transaction contains physically irreversible Tier-2 operation(s). Out-of-band human approval required.",
                    blast_radius={"irreversible_ops": irreversible_steps, "total_steps": len(steps)},
                    policy_digest=pol_dig,
                )
                return self.ledger.append_receipt(
                    tx_id=tx_id, phase=TxPhase.AWAITING_APPROVAL.value, intent=intent, surface="fs",
                    reversibility=Reversibility.IRREVERSIBLE.value, enforcement_mode=self.enforcement_mode,
                    policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                    result={"ok": False, "status": "AWAITING_APPROVAL", **pending},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            # 3. Pure read-only fast path
            if not has_write:
                read_results = [self._exec_read(st["op"], st["args"]) for st in rewritten_steps]
                return self.ledger.append_receipt(
                    tx_id=tx_id, phase=TxPhase.COMMITTED.value, intent=intent, surface="fs",
                    reversibility=Reversibility.READ_ONLY.value, enforcement_mode=self.enforcement_mode,
                    policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                    result={"ok": True, "steps": read_results},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            # 4. Stage COMPLETE proposed post-effects in memory & run ColorGuard + System-1!
            virtual_files: dict[str, bytes | None] = {}
            planned_ops: list[dict[str, Any]] = []
            deltas: list[DeltaRecord] = []
            gen_map: dict[str, int] = {}

            def _read_virtual(rel: str) -> bytes | None:
                if rel in virtual_files:
                    return virtual_files[rel]
                p = self.root / rel
                if p.is_file():
                    data = p.read_bytes()
                    virtual_files[rel] = data
                    return data
                return None

            def _next_gen(rel: str) -> tuple[int, int]:
                if rel not in gen_map:
                    gen_map[rel] = self.ledger.get_resource_state("fs", rel)["generation"]
                pre_g = gen_map[rel]
                gen_map[rel] = pre_g + 1
                return pre_g, pre_g + 1

            def _missing_parent_dirs(abs_p: Path) -> list[str]:
                created = []
                cur = abs_p.parent
                while cur != self.root and not cur.exists():
                    created.append(cur.relative_to(self.root).as_posix())
                    cur = cur.parent
                return list(reversed(created))

            seq_i = 0
            for st in rewritten_steps:
                op = st["op"]
                args = st["args"]
                meta = st["meta"]

                if op in READ_OPS:
                    planned_ops.append({"op": op, "args": args, "meta": meta, "deltas": []})
                    continue

                if op in ("write_file", "patch_file", "append_file", "json_patch"):
                    abs_p, rel = self.path_guard.resolve_safe(args["path"])
                    pre_bytes = _read_virtual(rel)
                    pre_sha = self.ledger.store_blob(pre_bytes) if pre_bytes is not None else None
                    try:
                        new_bytes = self._compute_new_bytes(op, args, pre_bytes, rel)
                    except Exception as exc:
                        return self._fail_receipt(tx_id, intent, pol_dig, verdicts, f"{type(exc).__name__}: {exc}", t0)

                    new_text = new_bytes.decode("utf-8", errors="ignore")
                    cv = self.color_guard.check_content(new_text, pols, strict_unresolved_vars=bool(args.get("strict_color_vars", True)))
                    verdicts.append(cv)
                    if cv.decision != "ALLOW":
                        return self._block_receipt(tx_id, intent, pol_dig, verdicts, cv, t0)

                    sv = self.system1.evaluate_semantic_policies(new_text, pols, action_context=f"Write file {rel}")
                    verdicts.append(sv)
                    if sv.decision != "ALLOW":
                        return self._block_receipt(tx_id, intent, pol_dig, verdicts, sv, t0)

                    post_sha = self.ledger.store_blob(new_bytes)
                    virtual_files[rel] = new_bytes
                    pre_g, post_g = _next_gen(rel)
                    seq_i += 1
                    diff_preview = ""
                    if pre_bytes is not None:
                        try:
                            diff_preview = unified_diff_text(
                                pre_bytes.decode("utf-8"), new_bytes.decode("utf-8"), rel
                            )[:4000]
                        except UnicodeDecodeError:
                            diff_preview = ""
                    drec = DeltaRecord(
                        seq=seq_i, surface="fs", resource=rel,
                        kind="CREATE" if pre_bytes is None else "MODIFY",
                        pre_sha256=pre_sha, post_sha256=post_sha,
                        pre_gen=pre_g, post_gen=post_g,
                        extra={"created_dirs": _missing_parent_dirs(abs_p), "diff": diff_preview, **meta},
                    )
                    deltas.append(drec)
                    planned_ops.append({"op": "apply_blob", "rel": rel, "pre_sha": pre_sha, "blob": post_sha, "meta": meta, "deltas": [drec]})

                elif op == "move_file":
                    abs_s, rel_s = self.path_guard.resolve_safe(args["src"])
                    abs_d, rel_d = self.path_guard.resolve_safe(args["dst"])
                    src_bytes = _read_virtual(rel_s)
                    if src_bytes is None:
                        return self._fail_receipt(tx_id, intent, pol_dig, verdicts, f"FileNotFoundError: {rel_s}", t0)
                    dst_bytes = _read_virtual(rel_d)
                    if dst_bytes is not None and not args.get("overwrite", False):
                        return self._fail_receipt(tx_id, intent, pol_dig, verdicts, f"FileExistsError: {rel_d}", t0)
                    src_sha = self.ledger.store_blob(src_bytes)
                    dst_pre_sha = self.ledger.store_blob(dst_bytes) if dst_bytes is not None else None
                    virtual_files[rel_s] = None
                    virtual_files[rel_d] = src_bytes
                    sg0, sg1 = _next_gen(rel_s)
                    dg0, dg1 = _next_gen(rel_d)
                    seq_i += 1
                    d_src = DeltaRecord(
                        seq=seq_i, surface="fs", resource=rel_s, kind="DELETE",
                        pre_sha256=src_sha, post_sha256=None, pre_gen=sg0, post_gen=sg1,
                        extra={"rename_to": rel_d, **meta},
                    )
                    seq_i += 1
                    d_dst = DeltaRecord(
                        seq=seq_i, surface="fs", resource=rel_d, kind="CREATE" if dst_bytes is None else "MODIFY",
                        pre_sha256=dst_pre_sha, post_sha256=src_sha, pre_gen=dg0, post_gen=dg1,
                        extra={"rename_from": rel_s, "created_dirs": _missing_parent_dirs(abs_d), **meta},
                    )
                    deltas.extend([d_src, d_dst])
                    planned_ops.append({"op": "apply_move", "src": rel_s, "dst": rel_d, "src_pre_sha": src_sha, "dst_pre_sha": dst_pre_sha, "blob": src_sha, "meta": meta, "deltas": [d_src, d_dst]})

                elif op == "copy_file":
                    abs_s, rel_s = self.path_guard.resolve_safe(args["src"])
                    abs_d, rel_d = self.path_guard.resolve_safe(args["dst"])
                    src_bytes = _read_virtual(rel_s)
                    if src_bytes is None:
                        return self._fail_receipt(tx_id, intent, pol_dig, verdicts, f"FileNotFoundError: {rel_s}", t0)
                    dst_bytes = _read_virtual(rel_d)
                    if dst_bytes is not None and not args.get("overwrite", False):
                        return self._fail_receipt(tx_id, intent, pol_dig, verdicts, f"FileExistsError: {rel_d}", t0)
                    src_sha = self.ledger.store_blob(src_bytes)
                    dst_pre_sha = self.ledger.store_blob(dst_bytes) if dst_bytes is not None else None
                    virtual_files[rel_d] = src_bytes
                    dg0, dg1 = _next_gen(rel_d)
                    seq_i += 1
                    drec = DeltaRecord(
                        seq=seq_i, surface="fs", resource=rel_d, kind="CREATE" if dst_bytes is None else "MODIFY",
                        pre_sha256=dst_pre_sha, post_sha256=src_sha, pre_gen=dg0, post_gen=dg1,
                        extra={"copied_from": rel_s, "created_dirs": _missing_parent_dirs(abs_d)},
                    )
                    deltas.append(drec)
                    planned_ops.append({"op": "apply_blob", "rel": rel_d, "pre_sha": dst_pre_sha, "blob": src_sha, "meta": meta, "deltas": [drec]})

                elif op in ("delete_file", "purge_permanent"):
                    abs_p, rel = self.path_guard.resolve_safe(args["path"])
                    pre_bytes = _read_virtual(rel)
                    if pre_bytes is None:
                        return self._fail_receipt(tx_id, intent, pol_dig, verdicts, f"FileNotFoundError: {rel}", t0)
                    pre_sha = self.ledger.store_blob(pre_bytes)
                    virtual_files[rel] = None
                    g0, g1 = _next_gen(rel)
                    seq_i += 1
                    drec = DeltaRecord(
                        seq=seq_i, surface="fs", resource=rel, kind="DELETE",
                        pre_sha256=pre_sha, post_sha256=None, pre_gen=g0, post_gen=g1,
                        extra={"permanent": op == "purge_permanent"},
                    )
                    deltas.append(drec)
                    planned_ops.append({"op": "apply_delete", "rel": rel, "pre_sha": pre_sha, "meta": meta, "deltas": [drec]})

                elif op == "mkdir":
                    abs_p, rel = self.path_guard.resolve_safe(args["path"])
                    g0, g1 = _next_gen(rel)
                    seq_i += 1
                    drec = DeltaRecord(
                        seq=seq_i, surface="fs", resource=rel, kind="MKDIR",
                        pre_sha256=None, post_sha256=None, pre_gen=g0, post_gen=g1,
                        extra={"created_dirs": _missing_parent_dirs(abs_p) + ([] if abs_p.exists() else [rel])},
                    )
                    deltas.append(drec)
                    planned_ops.append({"op": "apply_mkdir", "rel": rel, "meta": meta, "deltas": [drec]})

            # 5. PHASE 1 (PREPARED)
            delta_dicts = [d.to_dict() for d in deltas]
            rev_class = Reversibility.IRREVERSIBLE.value if irreversible_steps else Reversibility.CONDITIONAL_INVERSE.value
            self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.PREPARED.value, intent=intent, surface="fs",
                reversibility=rev_class, enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=delta_dicts, gate_verdicts=[v.to_dict() for v in verdicts],
                result={"staged_ops": len(planned_ops)},
            )
            if crash_hook is not None:
                crash_hook("after_prepared", tx_id)

            # 6. PHASE 2 (APPLY ONLY WITH CAS + RE-VALIDATED PATHGUARD + TRACKED APPLIED DELTAS!)
            applied_steps: list[dict[str, Any]] = []
            applied_deltas: list[DeltaRecord] = []
            try:
                for idx_op, pop in enumerate(planned_ops):
                    kind = pop["op"]
                    if kind in READ_OPS:
                        applied_steps.append(self._exec_read(kind, pop["args"]))
                    elif kind == "apply_blob":
                        p, _ = self.path_guard.resolve_safe(pop["rel"])
                        cur_sha = _file_sha256(p) if p.is_file() else None
                        if cur_sha != pop["pre_sha"]:
                            raise RuntimeError(f"CAS_CONFLICT on {pop['rel']}: concurrent external modification before write")
                        p.parent.mkdir(parents=True, exist_ok=True)
                        data = self.ledger.load_blob(pop["blob"])
                        tmp = p.with_suffix(p.suffix + f".mirror_tmp_{uuid.uuid4().hex[:6]}")
                        with open(tmp, "wb") as f:
                            f.write(data)
                            f.flush()
                            os.fsync(f.fileno())
                        os.replace(tmp, p)
                        applied_deltas.extend(pop["deltas"])
                        applied_steps.append({"op": "write", "path": pop["rel"], "sha256": pop["blob"], **pop["meta"]})
                    elif kind == "apply_move":
                        src_p, _ = self.path_guard.resolve_safe(pop["src"])
                        dst_p, _ = self.path_guard.resolve_safe(pop["dst"])
                        cur_s = _file_sha256(src_p) if src_p.is_file() else None
                        cur_d = _file_sha256(dst_p) if dst_p.is_file() else None
                        if cur_s != pop["src_pre_sha"] or cur_d != pop["dst_pre_sha"]:
                            raise RuntimeError(f"CAS_CONFLICT on move {pop['src']} -> {pop['dst']}")
                        dst_p.parent.mkdir(parents=True, exist_ok=True)
                        os.replace(src_p, dst_p)
                        applied_deltas.extend(pop["deltas"])
                        applied_steps.append({"op": "move", "src": pop["src"], "dst": pop["dst"], "sha256": pop["blob"], **pop["meta"]})
                    elif kind == "apply_delete":
                        p, _ = self.path_guard.resolve_safe(pop["rel"])
                        cur_sha = _file_sha256(p) if p.is_file() else None
                        if cur_sha != pop["pre_sha"]:
                            raise RuntimeError(f"CAS_CONFLICT on delete {pop['rel']}")
                        p.unlink()
                        applied_deltas.extend(pop["deltas"])
                        applied_steps.append({"op": "delete", "path": pop["rel"], **pop["meta"]})
                    elif kind == "apply_mkdir":
                        p, _ = self.path_guard.resolve_safe(pop["rel"])
                        p.mkdir(parents=True, exist_ok=True)
                        applied_deltas.extend(pop["deltas"])
                        applied_steps.append({"op": "mkdir", "path": pop["rel"]})
                    if crash_hook is not None:
                        crash_hook(f"after_op_{idx_op}", tx_id)

                # Verify FINAL collapsed postimage per resource (handles multi-edit same file in 1 TX cleanly!)
                collapsed = _collapse_deltas_by_resource(delta_dicts)
                for rel, info in collapsed.items():
                    p = self.root / rel
                    if info["kind"] == "MKDIR":
                        assert p.is_dir(), f"Postimage mkdir missing: {rel}"
                    elif info["post_sha256"] is None:
                        assert not p.exists(), f"Postimage expected absent: {rel}"
                    else:
                        assert p.is_file() and _file_sha256(p) == info["post_sha256"], f"Postimage SHA mismatch: {rel}"
                    self.ledger.bump_resource_state(
                        "fs", rel, new_gen=info["post_gen"], last_sha256=info["post_sha256"], tx_id=tx_id, in_doubt=False
                    )

                return self.ledger.append_receipt(
                    tx_id=tx_id, phase=TxPhase.COMMITTED.value, intent=intent, surface="fs",
                    reversibility=rev_class, enforcement_mode=self.enforcement_mode,
                    policy_digest=pol_dig, deltas=delta_dicts, gate_verdicts=[v.to_dict() for v in verdicts],
                    result={"ok": True, "steps": applied_steps, "rewritten": any(v.decision == "REWRITE" for v in verdicts)},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )
            except Exception as exc:
                # ONLY invert deltas that were ACTUALLY applied, and VERIFY every single restoration!
                revert_ok, revert_errors = self._apply_verified_inverse(applied_deltas)
                if revert_ok:
                    return self.ledger.append_receipt(
                        tx_id=tx_id, phase=TxPhase.ROLLED_BACK.value, intent=intent, surface="fs",
                        reversibility=rev_class, enforcement_mode=self.enforcement_mode,
                        policy_digest=pol_dig, deltas=[d.to_dict() for d in applied_deltas],
                        gate_verdicts=[v.to_dict() for v in verdicts],
                        result={"ok": False, "error": f"{type(exc).__name__}: {exc}", "rolled_back": True, "verified_restored": len(applied_deltas)},
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                # Honest IN_DOUBT if rollback itself could not verify restoration!
                for d in applied_deltas:
                    st = self.ledger.get_resource_state("fs", d.resource)
                    self.ledger.bump_resource_state("fs", d.resource, new_gen=st["generation"] + 1, last_sha256=st["last_sha256"], tx_id=tx_id, in_doubt=True)
                return self.ledger.append_receipt(
                    tx_id=tx_id, phase=TxPhase.IN_DOUBT.value, intent=intent, surface="fs",
                    reversibility=rev_class, enforcement_mode=self.enforcement_mode,
                    policy_digest=pol_dig, deltas=[d.to_dict() for d in applied_deltas],
                    gate_verdicts=[v.to_dict() for v in verdicts],
                    result={"ok": False, "error": f"{type(exc).__name__}: {exc}", "rolled_back": False, "revert_errors": revert_errors},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

    # ── Causal Undo Plan & Transitive Cascade Unwind (Pillar 4) ────────────
    def _find_causal_closure(self, target_tx_id: str) -> dict[str, Any]:
        """Compute exact transitive closure of subsequent MIRROR TXs colliding with `target_tx_id`."""
        target = self.ledger.get_committed_tx(target_tx_id)
        if target is None:
            return {"ok": False, "error": f"No committed TX found: {target_tx_id}"}

        target_seq = int(target["seq"])
        target_res = _collapse_deltas_by_resource(target["deltas"])

        # Collect all later committed FS/hook_fs TXs in ascending seq order (skipping already-undone TXs)
        conn = self.ledger._connect()
        rows = conn.execute(
            """
            SELECT seq, tx_id, surface, deltas_json, inverse_of_tx_id
            FROM receipts
            WHERE phase = 'COMMITTED' AND seq > ? AND surface IN ('fs', 'hook_fs')
            ORDER BY seq ASC
            """,
            (target_seq,),
        ).fetchall()

        later_txs: list[dict[str, Any]] = []
        for r in rows:
            tid = r["tx_id"]
            if self.ledger.get_undo_record(tid) is not None:
                continue
            deltas = json.loads(r["deltas_json"])
            if not deltas:
                continue
            later_txs.append({
                "seq": int(r["seq"]),
                "tx_id": tid,
                "by_res": _collapse_deltas_by_resource(deltas),
            })

        # Compute transitive closure of dependent subsequent TXs sharing any touched resource
        touched: set[str] = set(target_res.keys())
        dep_txs: list[dict[str, Any]] = []
        changed = True
        dep_ids: set[str] = set()
        while changed:
            changed = False
            for ltx in later_txs:
                if ltx["tx_id"] in dep_ids:
                    continue
                if touched & set(ltx["by_res"].keys()):
                    dep_ids.add(ltx["tx_id"])
                    dep_txs.append(ltx)
                    touched.update(ltx["by_res"].keys())
                    changed = True

        dep_txs.sort(key=lambda x: x["seq"])
        cascade_order = [x["tx_id"] for x in reversed(dep_txs)] + [target_tx_id]

        # Check every affected file on disk for unrecorded human edits since the last MIRROR TX
        human_interleaved: list[dict[str, Any]] = []
        for rel in sorted(touched):
            p = self.root / rel
            cur_sha = _file_sha256(p) if p.is_file() else None
            st = self.ledger.get_resource_state("fs", rel)
            if cur_sha != st["last_sha256"]:
                human_interleaved.append({
                    "resource": rel,
                    "ledger_last_sha256": st["last_sha256"],
                    "disk_sha256": cur_sha,
                })

        return {
            "ok": True,
            "target_tx_id": target_tx_id,
            "target_resources": sorted(target_res.keys()),
            "dependent_tx_ids": [x["tx_id"] for x in dep_txs],
            "cascade_tx_order": cascade_order,
            "cascade_affected_files": sorted(touched),
            "human_interleaved_files": human_interleaved,
            "can_cascade": len(human_interleaved) == 0,
            "_dep_txs": dep_txs,
            "_target_res": target_res,
        }

    def plan_undo(self, target_tx_id: str) -> dict[str, Any]:
        """Non-destructive dry-run preview of direct undo, conflicts, and `--cascade` transitive impact."""
        with self.ledger.workspace_lock():
            existing_undo = self.ledger.get_undo_record(target_tx_id)
            if existing_undo is not None:
                return {"ok": False, "code": "ALREADY_UNDONE", "previous_undo_tx_id": existing_undo["undo_tx_id"]}
            closure = self._find_causal_closure(target_tx_id)
            if not closure.get("ok"):
                return closure

            target_res = closure["_target_res"]
            direct_conflicts: list[dict[str, Any]] = []
            direct_modes: dict[str, str] = {}
            for rel, info in target_res.items():
                p = self.root / rel
                cur_sha = _file_sha256(p) if p.is_file() else None
                st = self.ledger.get_resource_state("fs", rel)
                if st["generation"] == info["post_gen"] and cur_sha == info["post_sha256"]:
                    direct_modes[rel] = "exact"
                elif cur_sha is not None and info["pre_sha256"] is not None and info["post_sha256"] is not None:
                    try:
                        m3 = merge3_text(
                            self.ledger.load_blob(info["post_sha256"]).decode("utf-8"),
                            p.read_bytes().decode("utf-8"),
                            self.ledger.load_blob(info["pre_sha256"]).decode("utf-8"),
                        )
                        if m3.ok:
                            direct_modes[rel] = "three_way_hunk_merge"
                        else:
                            direct_modes[rel] = "conflict"
                            direct_conflicts.append({"resource": rel, "hunk_conflicts": m3.conflicts})
                    except Exception:
                        direct_modes[rel] = "conflict"
                        direct_conflicts.append({"resource": rel, "reason": "binary_or_unmergeable"})
                else:
                    direct_modes[rel] = "conflict"
                    direct_conflicts.append({"resource": rel, "reason": "generation_or_content_mismatch"})

            return {
                "ok": True,
                "target_tx_id": target_tx_id,
                "target_resources": closure["target_resources"],
                "can_direct_undo": len(direct_conflicts) == 0,
                "direct_modes": direct_modes,
                "direct_conflicts": direct_conflicts,
                "dependent_tx_ids": closure["dependent_tx_ids"],
                "cascade_tx_order": closure["cascade_tx_order"],
                "cascade_affected_files": closure["cascade_affected_files"],
                "human_interleaved_files": closure["human_interleaved_files"],
                "can_cascade": closure["can_cascade"],
            }

    def undo_tx_cascade(self, target_tx_id: str) -> SignedReceipt:
        """Atomically unwind `target_tx_id` AND its colliding subsequent MIRROR TX closure in ONE signed TX."""
        t0 = time.perf_counter()
        undo_tx_id = f"undo_{uuid.uuid4().hex[:10]}"
        pol_dig = self.policies.active_digest()

        with self.ledger.workspace_lock():
            existing_undo = self.ledger.get_undo_record(target_tx_id)
            if existing_undo is not None:
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.CONFLICT.value, intent=f"undo --cascade {target_tx_id}",
                    surface="fs", reversibility=Reversibility.READ_ONLY.value,
                    enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                    deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": False, "code": "ALREADY_UNDONE", "previous_undo_tx_id": existing_undo["undo_tx_id"]},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            closure = self._find_causal_closure(target_tx_id)
            if not closure.get("ok"):
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.FAILED.value, intent=f"undo --cascade {target_tx_id}",
                    surface="fs", reversibility=Reversibility.READ_ONLY.value,
                    enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                    deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": False, "error": closure.get("error")},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            if closure["human_interleaved_files"]:
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.CONFLICT.value, intent=f"undo --cascade {target_tx_id}",
                    surface="fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                    enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                    deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={
                        "ok": False,
                        "code": "HUMAN_INTERLEAVED_EDIT",
                        "writes_performed": 0,
                        "human_interleaved_files": closure["human_interleaved_files"],
                        "reason": "Refusing cascade undo: unrecorded human edits detected on affected files",
                    },
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            # Earliest TX in `[target, *dep_txs]` touching each resource determines its exact restore preimage!
            tx_chain = [{"tx_id": target_tx_id, "by_res": closure["_target_res"]}] + closure["_dep_txs"]
            restore_map: dict[str, dict[str, Any]] = {}
            for item in tx_chain:
                for rel, info in item["by_res"].items():
                    if rel not in restore_map:
                        restore_map[rel] = info

            inv_deltas: list[DeltaRecord] = []
            for idx, (rel, info) in enumerate(sorted(restore_map.items()), start=1):
                p, _ = self.path_guard.resolve_safe(rel)
                cur_sha = _file_sha256(p) if p.is_file() else None
                st = self.ledger.get_resource_state("fs", rel)
                pre_g = st["generation"]
                target_sha = info["pre_sha256"]
                kind = "DELETE" if target_sha is None else ("CREATE" if cur_sha is None else "MODIFY")
                inv_deltas.append(DeltaRecord(
                    seq=idx, surface="fs", resource=rel, kind=kind,
                    pre_sha256=cur_sha, post_sha256=target_sha,
                    pre_gen=pre_g, post_gen=pre_g + 1,
                    extra={"undo_mode": "causal_cascade_undo"},
                ))

            inv_dicts = [d.to_dict() for d in inv_deltas]
            self.ledger.append_receipt(
                tx_id=undo_tx_id, phase=TxPhase.PREPARED.value, intent=f"undo --cascade {target_tx_id}",
                surface="fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                deltas=inv_dicts, gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                result={"cascade_tx_order": closure["cascade_tx_order"]},
            )

            for d in inv_deltas:
                p, _ = self.path_guard.resolve_safe(d.resource)
                if d.post_sha256 is None:
                    if p.is_file():
                        p.unlink()
                else:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    data = self.ledger.load_blob(d.post_sha256)
                    tmp = p.with_suffix(p.suffix + f".mirror_undo_{uuid.uuid4().hex[:6]}")
                    with open(tmp, "wb") as f:
                        f.write(data)
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(tmp, p)
                self.ledger.bump_resource_state("fs", d.resource, new_gen=d.post_gen, last_sha256=d.post_sha256, tx_id=undo_tx_id, in_doubt=False)

            for tid in closure["cascade_tx_order"]:
                if self.ledger.get_undo_record(tid) is None:
                    self.ledger.mark_undone(tid, undo_tx_id)

            return self.ledger.append_receipt(
                tx_id=undo_tx_id, phase=TxPhase.COMMITTED.value, intent=f"undo --cascade {target_tx_id}",
                surface="fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                deltas=inv_dicts, gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                result={
                    "ok": True,
                    "mode": "causal_cascade_undo",
                    "undone_tx_ids": closure["cascade_tx_order"],
                    "restored_resources": [d.resource for d in inv_deltas],
                },
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )

    # ── Selective + 3-Way Surgical Hunk Undo ───────────────────────────────
    def undo_tx(self, target_tx_id: str, *, allow_three_way: bool = True) -> SignedReceipt:
        """Selectively invert `target_tx_id`, supporting clean 3-way hunk undo when later edits touched other lines."""
        t0 = time.perf_counter()
        undo_tx_id = f"undo_{uuid.uuid4().hex[:10]}"
        pols = self.policies.list_active()
        pol_dig = self.policies.active_digest()

        with self.ledger.workspace_lock():
            existing_undo = self.ledger.get_undo_record(target_tx_id)
            if existing_undo is not None:
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.CONFLICT.value, intent=f"undo {target_tx_id}",
                    surface="fs", reversibility=Reversibility.READ_ONLY.value,
                    enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                    deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": False, "code": "ALREADY_UNDONE", "previous_undo_tx_id": existing_undo["undo_tx_id"]},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            target = self.ledger.get_committed_tx(target_tx_id)
            if target is None:
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.FAILED.value, intent=f"undo {target_tx_id}",
                    surface="fs", reversibility=Reversibility.READ_ONLY.value,
                    enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                    deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": False, "error": f"No committed TX found: {target_tx_id}"},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            if target["reversibility"] == Reversibility.IRREVERSIBLE.value:
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.BLOCKED.value, intent=f"undo {target_tx_id}",
                    surface="fs", reversibility=Reversibility.IRREVERSIBLE.value,
                    enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                    deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": False, "error": f"TX {target_tx_id} is IRREVERSIBLE and cannot be undone"},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            by_res = _collapse_deltas_by_resource(target["deltas"])

            # 1. PREFLIGHT ENTIRE INVERSE BEFORE WRITING A SINGLE BYTE!
            conflicts: list[dict[str, Any]] = []
            planned_restores: list[dict[str, Any]] = []
            used_three_way = False

            for rel, info in reversed(list(by_res.items())):
                try:
                    p, _ = self.path_guard.resolve_safe(rel)
                except PermissionError as exc:
                    conflicts.append({"resource": rel, "reason": f"path_guard_rejected: {exc}"})
                    continue

                st = self.ledger.get_resource_state("fs", rel)
                if st["in_doubt"]:
                    conflicts.append({"resource": rel, "reason": "resource_in_doubt", "last_tx_id": st["last_tx_id"]})
                    continue

                if info["kind"] == "MKDIR":
                    if not p.is_dir():
                        conflicts.append({"resource": rel, "reason": "dir_missing"})
                        continue
                    planned_restores.append({
                        "resource": rel, "mode": "exact_mkdir_undo", "kind": "MKDIR_UNDO",
                        "pre_sha": None, "target_sha": None, "created_dirs": info["created_dirs"],
                    })
                    continue

                cur_sha = _file_sha256(p) if p.is_file() else None

                # Exact fast-path: both generation AND live bytes match TX postimage!
                if st["generation"] == info["post_gen"] and cur_sha == info["post_sha256"]:
                    inv_kind = "DELETE" if info["pre_sha256"] is None else ("CREATE" if info["post_sha256"] is None else "MODIFY")
                    planned_restores.append({
                        "resource": rel, "mode": "exact", "kind": inv_kind,
                        "pre_sha": cur_sha, "target_sha": info["pre_sha256"],
                        "created_dirs": info["created_dirs"],
                    })
                    continue

                # Edit-away / edit-back caught strictly: same bytes on disk, but generation moved!
                if cur_sha == info["post_sha256"] and st["generation"] != info["post_gen"]:
                    conflicts.append({
                        "resource": rel,
                        "reason": "generation_mismatch",
                        "expected_gen": info["post_gen"],
                        "current_gen": st["generation"],
                        "conflicting_tx_id": st["last_tx_id"],
                    })
                    continue

                # 3-Way Surgical Hunk Undo when a later human or agent edited DIFFERENT lines of the SAME text file!
                if (
                    allow_three_way
                    and cur_sha is not None
                    and info["pre_sha256"] is not None
                    and info["post_sha256"] is not None
                ):
                    try:
                        base_txt = self.ledger.load_blob(info["post_sha256"]).decode("utf-8")
                        theirs_txt = self.ledger.load_blob(info["pre_sha256"]).decode("utf-8")
                        cur_raw_bytes = p.read_bytes()
                        ours_txt = cur_raw_bytes.decode("utf-8")
                        m3 = merge3_text(base_txt, ours_txt, theirs_txt)
                    except (UnicodeDecodeError, FileNotFoundError):
                        cur_raw_bytes = b""
                        m3 = None
                    if m3 is not None and m3.ok:
                        # Ensure merged output still respects ColorGuard + System-1!
                        cv = self.color_guard.check_content(m3.merged_text, pols)
                        sv = self.system1.evaluate_semantic_policies(m3.merged_text, pols, action_context=f"3-way undo {rel}")
                        if cv.decision == "ALLOW" and sv.decision == "ALLOW":
                            # Persist the human's pre-undo disk bytes as a CoW blob so undo itself is 100% verifiable & reversible!
                            pre_undo_blob = self.ledger.store_blob(cur_raw_bytes)
                            merged_blob = self.ledger.store_blob(m3.merged_text.encode("utf-8"))
                            used_three_way = True
                            planned_restores.append({
                                "resource": rel, "mode": "three_way_hunk_merge", "kind": "MODIFY",
                                "pre_sha": pre_undo_blob, "target_sha": merged_blob,
                                "created_dirs": [],
                            })
                            continue
                    conflicts.append({
                        "resource": rel,
                        "reason": "three_way_hunk_conflict" if m3 is not None else "external_content_mismatch",
                        "expected_sha256": info["post_sha256"],
                        "current_sha256": cur_sha,
                        "hunk_conflicts": m3.conflicts if m3 is not None else [],
                    })
                    continue

                conflicts.append({
                    "resource": rel,
                    "reason": "external_content_mismatch" if st["generation"] == info["post_gen"] else "generation_mismatch",
                    "expected_gen": info["post_gen"],
                    "current_gen": st["generation"],
                    "expected_sha256": info["post_sha256"],
                    "current_sha256": cur_sha,
                })

            if conflicts:
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.CONFLICT.value, intent=f"undo {target_tx_id}",
                    surface="fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                    enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                    deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": False, "code": "CONFLICT_DETECTED", "writes_performed": 0, "conflicts": conflicts},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            # 2. Build inverse deltas & execute as a new 2-phase signed transaction!
            inv_deltas: list[DeltaRecord] = []
            dirs_to_prune: list[str] = []
            for idx, item in enumerate(planned_restores, start=1):
                rel = item["resource"]
                st = self.ledger.get_resource_state("fs", rel)
                pre_g = st["generation"]
                inv_deltas.append(DeltaRecord(
                    seq=idx, surface="fs", resource=rel, kind=item["kind"],
                    pre_sha256=item["pre_sha"], post_sha256=item["target_sha"],
                    pre_gen=pre_g, post_gen=pre_g + 1,
                    extra={"undo_mode": item["mode"]},
                ))
                dirs_to_prune.extend(item["created_dirs"])

            inv_dicts = [d.to_dict() for d in inv_deltas]
            self.ledger.append_receipt(
                tx_id=undo_tx_id, phase=TxPhase.PREPARED.value, intent=f"undo {target_tx_id}",
                surface="fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                deltas=inv_dicts, gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                result={"inverse_of": target_tx_id},
            )

            for d in inv_deltas:
                p, _ = self.path_guard.resolve_safe(d.resource)
                if d.kind == "MKDIR_UNDO":
                    pass
                elif d.post_sha256 is None:
                    if p.is_file():
                        p.unlink()
                else:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    data = self.ledger.load_blob(d.post_sha256)
                    tmp = p.with_suffix(p.suffix + f".mirror_undo_{uuid.uuid4().hex[:6]}")
                    with open(tmp, "wb") as f:
                        f.write(data)
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(tmp, p)
                self.ledger.bump_resource_state("fs", d.resource, new_gen=d.post_gen, last_sha256=d.post_sha256, tx_id=undo_tx_id, in_doubt=False)

            for rel_dir in sorted(set(dirs_to_prune), key=lambda s: s.count("/"), reverse=True):
                dp = self.root / rel_dir
                if dp.is_dir():
                    try:
                        if not any(dp.iterdir()):
                            dp.rmdir()
                    except OSError:
                        pass

            self.ledger.mark_undone(target_tx_id, undo_tx_id)
            return self.ledger.append_receipt(
                tx_id=undo_tx_id, phase=TxPhase.COMMITTED.value, intent=f"undo {target_tx_id}",
                surface="fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                enforcement_mode=self.enforcement_mode, policy_digest=pol_dig,
                deltas=inv_dicts, gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                result={
                    "ok": True,
                    "undone_tx_id": target_tx_id,
                    "mode": "three_way_surgical_hunk_undo" if used_three_way else "exact_selective_undo",
                    "restored_resources": [d.resource for d in inv_deltas],
                },
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )

    def approve_out_of_band(
        self,
        tx_id: str,
        *,
        human_nonce: str,
        confirm_code: str | None = None,
        require_windows_hello: bool = False,
    ) -> SignedReceipt:
        """ONLY callable by human out-of-band CLI (`mirror approve <tx_id>`) with valid bound nonce."""
        if require_windows_hello and sys.platform != "win32":
            raise PermissionError("Windows Hello verification is only supported on Windows")
        entry = self.ledger.consume_pending_approval(
            tx_id,
            human_nonce=human_nonce,
            confirm_code=confirm_code,
            current_policy_digest=self.policies.active_digest(),
            require_windows_hello=require_windows_hello,
        )
        return self.execute_steps(
            intent=f"[HUMAN-APPROVED:{entry['confirm_code']}] {entry['intent']}",
            steps=entry["payload"]["steps"],
            out_of_band_approved=True,
        )

    # ── Verified Inverse Rollback Helper ───────────────────────────────────
    def _apply_verified_inverse(self, applied_deltas: list[DeltaRecord]) -> tuple[bool, list[str]]:
        """Invert ONLY actually-applied deltas in reverse order & verify every restored SHA-256."""
        errors: list[str] = []
        created_dirs: list[str] = []
        for d in reversed(applied_deltas):
            created_dirs.extend(d.extra.get("created_dirs", []))
            try:
                p, _ = self.path_guard.resolve_safe(d.resource)
                if d.kind == "MKDIR":
                    continue
                if d.pre_sha256 is None:
                    if p.is_file():
                        p.unlink()
                    if p.exists():
                        errors.append(f"Failed to remove created file {d.resource}")
                else:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    data = self.ledger.load_blob(d.pre_sha256)
                    tmp = p.with_suffix(p.suffix + f".mirror_rb_{uuid.uuid4().hex[:6]}")
                    with open(tmp, "wb") as f:
                        f.write(data)
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(tmp, p)
                    if not p.is_file() or _file_sha256(p) != d.pre_sha256:
                        errors.append(f"Post-rollback SHA mismatch on {d.resource}")
            except Exception as exc:
                errors.append(f"{d.resource}: {type(exc).__name__}: {exc}")

        for rel_dir in sorted(set(created_dirs), key=lambda s: s.count("/"), reverse=True):
            dp = self.root / rel_dir
            if dp.is_dir():
                try:
                    if not any(dp.iterdir()):
                        dp.rmdir()
                except OSError:
                    pass

        return (len(errors) == 0), errors

    def _block_receipt(self, tx_id: str, intent: str, pol_dig: str, verdicts: list[GateVerdict], v: GateVerdict, t0: float) -> SignedReceipt:
        return self.ledger.append_receipt(
            tx_id=tx_id, phase=TxPhase.BLOCKED.value, intent=intent, surface="fs",
            reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
            policy_digest=pol_dig, deltas=[], gate_verdicts=[x.to_dict() for x in verdicts],
            result={"ok": False, "blocked_by": v.to_dict()},
            total_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _fail_receipt(self, tx_id: str, intent: str, pol_dig: str, verdicts: list[GateVerdict], err: str, t0: float) -> SignedReceipt:
        return self.ledger.append_receipt(
            tx_id=tx_id, phase=TxPhase.FAILED.value, intent=intent, surface="fs",
            reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
            policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
            result={"ok": False, "error": err}, total_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _compute_new_bytes(self, op: str, args: dict[str, Any], pre_bytes: bytes | None, rel: str) -> bytes:
        enc = args.get("encoding", "utf-8")
        if op == "write_file":
            if pre_bytes is not None and not args.get("overwrite", True):
                raise FileExistsError(f"File exists and overwrite=False: {rel}")
            return str(args["content"]).encode(enc)
        if op == "append_file":
            old = pre_bytes.decode(enc) if pre_bytes is not None else ""
            return (old + str(args["content"])).encode(enc)
        if op == "patch_file":
            if pre_bytes is None:
                raise FileNotFoundError(f"Cannot patch missing file: {rel}")
            txt = pre_bytes.decode(enc)
            target, repl = args["target"], args["replacement"]
            cnt = txt.count(target)
            if cnt == 0:
                raise ValueError(f"Patch target not found in {rel}")
            if args.get("expected_count") is not None and cnt != args["expected_count"]:
                raise ValueError(f"Expected {args['expected_count']} matches, found {cnt}")
            return txt.replace(target, repl, args.get("max_replacements", -1)).encode(enc)
        if op == "json_patch":
            obj = json.loads(pre_bytes.decode(enc)) if pre_bytes is not None else {}
            if not isinstance(obj, dict):
                raise TypeError("json_patch requires a top-level JSON object")
            for k, v in (args.get("set") or {}).items():
                obj[k] = v
            for k in (args.get("delete") or []):
                obj.pop(k, None)
            return json.dumps(obj, ensure_ascii=False, indent=2).encode(enc)
        raise ValueError(f"Unsupported write op: {op}")

    def _exec_read(self, op: str, args: dict[str, Any]) -> dict[str, Any]:
        if op == "read_file":
            p, rel = self.path_guard.resolve_safe(args["path"], allow_missing=False)
            txt = p.read_text(encoding=args.get("encoding", "utf-8"), errors="replace")
            return {"op": op, "path": rel, "content": txt, "sha256": _file_sha256(p), "size": p.stat().st_size}
        if op == "stat":
            p, rel = self.path_guard.resolve_safe(args["path"])
            exists = p.exists()
            return {"op": op, "path": rel, "exists": exists, "is_file": p.is_file(), "size": p.stat().st_size if p.is_file() else 0}
        if op == "list_dir":
            raw_p = args.get("path", ".")
            p, rel = self.path_guard.resolve_safe(raw_p, allow_missing=False)
            pols = self.policies.list_active()
            items = []
            for c in sorted(p.iterdir(), key=lambda x: x.name.lower()):
                v = self.path_guard.check_policies(c, access="read", policies=pols, check_hardlink=False)
                items.append({
                    "name": c.name,
                    "is_dir": c.is_dir(),
                    "size": c.stat().st_size if c.is_file() else 0,
                    "protected": v.decision != "ALLOW",
                })
            return {"op": op, "path": rel, "items": items}
        if op == "glob":
            pat = args.get("pattern", "**/*")
            pols = self.policies.list_active()
            matches = []
            for p in sorted(self.root.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(self.root).as_posix()
                if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(p.name, pat):
                    v = self.path_guard.check_policies(rel, access="read", policies=pols, check_hardlink=False)
                    if v.decision == "ALLOW":
                        matches.append(rel)
            return {"op": op, "pattern": pat, "matches": matches}
        raise ValueError(f"Unsupported read op: {op}")
