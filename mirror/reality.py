"""MIRROR Speculative Reality Engine (`mirror keep` + `mirror rebase`).

Fuses BOTH War Room Part-4 breakthroughs into ONE mathematically verified control plane:
  1. **`keep_result()` (`mirror keep`)** — Outcome-Directed Surgical Transplant:
       "Keep TX1's card spacing, TX2's typography, Codex's interactive behavior, AND the
       manual copy edit I just made on disk."
       * Synthesizes a minimal surgical CSS/hunk transplant against current live disk bytes.
       * Verifies ALL goals & preserved edits independently in a FRESH headless Chromium session
         via `getComputedStyle`, live DOM text, interactive click verification, and rendered ColorGuard!
       * Enforces `Verified == Landed` SHA-256 binding and strict CAS adoption (`abort` if live
         file moved during verification!).

  2. **`rebase_timeline()` (`mirror rebase`)** — Speculative Timeline Fork & Deterministic Replay:
       "Rewrite step TX_k in a shadow fork, deterministically replay TX_{k+1}..TX_n via 3-way
       hunk merge, tag any overlapping TX as `NEEDS_REPAIR` (zero silent corruption!), run policy
       gates & optional test command inside the fork, and atomically adopt via strict CAS!"
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any

from .contracts import sha256_bytes, sha256_obj
from .delta_fs import DeltaFS, _collapse_deltas_by_resource
from .gates.color_guard import ColorGuard
from .gates.policy_store import PolicyStore
from .gates.system1 import LocalSystem1
from .ledger import ExternalLedger
from .merge3 import merge3_text, unified_diff_text


def _file_sha(p: Path) -> str | None:
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ── Surgical CSS Rule-Block Parser & Property Transplant ─────────────────────
def _find_css_block_span(text: str, selector: str) -> tuple[int, int, int, int] | None:
    """Locate a CSS rule block matching `selector` (inside `<style>` or `.css`).

    Returns `(rule_start, brace_open, brace_close, rule_end)` indices in `text`.
    """
    pat = re.compile(r"(?:^|[}\s>])(" + re.escape(selector.strip()) + r")\s*\{", flags=re.MULTILINE)
    m = pat.search(text)
    if not m:
        return None
    brace_open = text.find("{", m.start(1))
    if brace_open < 0:
        return None
    depth = 0
    for i in range(brace_open, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return (m.start(1), brace_open, i, i + 1)
    return None


def _extract_css_declaration(text: str, selector: str, prop: str) -> str | None:
    """Extract raw CSS property value for `(selector, prop)`."""
    span = _find_css_block_span(text, selector)
    if span is None:
        return None
    _, b0, b1, _ = span
    body = text[b0 + 1:b1]
    m = re.search(r"(?:^|[;\s])" + re.escape(prop.strip()) + r"\s*:\s*([^;]+?)(?:;|$)", body, flags=re.IGNORECASE | re.MULTILINE)
    return m.group(1).strip() if m else None


def _set_css_declaration(text: str, selector: str, prop: str, new_value: str) -> str:
    """Surgically replace (or append) ONE CSS property inside `selector`'s block without touching anything else."""
    span = _find_css_block_span(text, selector)
    if span is None:
        raise ValueError(f"CSS selector block not found in document: {selector!r}")
    _, b0, b1, _ = span
    body = text[b0 + 1:b1]
    pat = re.compile(r"((?:^|[;\s])" + re.escape(prop.strip()) + r"\s*:\s*)([^;]+?)(;|$)", flags=re.IGNORECASE | re.MULTILINE)
    if pat.search(body):
        new_body = pat.sub(lambda m: f"{m.group(1)}{new_value}{m.group(3)}", body, count=1)
    else:
        sep = "" if body.rstrip().endswith(";") or not body.strip() else ";"
        new_body = body.rstrip() + f"{sep}\n      {prop}: {new_value};\n    "
    return text[:b0 + 1] + new_body + text[b1:]


def _launch_fresh_browser(pw: Any) -> Any:
    last_err: Exception | None = None
    for ch in ("msedge", "chrome", None):
        try:
            kw: dict[str, Any] = {"headless": True, "args": ["--disable-blink-features=AutomationControlled"]}
            if ch is not None:
                kw["channel"] = ch
            return pw.chromium.launch(**kw)
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Failed to launch Chromium for independent oracle: {last_err}")


def _measure_html_in_fresh_chromium(
    html_bytes: bytes,
    *,
    style_queries: list[tuple[str, str]],
    text_selectors: list[str],
    interaction: dict[str, Any] | None = None,
    color_policies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Independently render `html_bytes` in a brand-new isolated Chromium session & inspect DOM/styles/clicks."""
    from playwright.sync_api import sync_playwright

    with tempfile.TemporaryDirectory(prefix="mirror_oracle_") as td:
        fp = Path(td) / "candidate.html"
        fp.write_bytes(html_bytes)
        url = fp.as_uri()
        with sync_playwright() as pw:
            browser = _launch_fresh_browser(pw)
            try:
                ctx = browser.new_context(viewport={"width": 1280, "height": 800})
                page = ctx.new_page()
                cdp = ctx.new_cdp_session(page)
                page.goto(url, wait_until="load", timeout=20000)
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")

                styles: dict[str, str | None] = {}
                for sel, prop in style_queries:
                    val = page.evaluate(
                        """([s, p]) => {
                          const el = document.querySelector(s);
                          return el ? getComputedStyle(el).getPropertyValue(p).trim() : null;
                        }""",
                        [sel, prop],
                    )
                    styles[f"{sel}::{prop}"] = val

                texts: dict[str, str | None] = {}
                for sel in text_selectors:
                    tval = page.evaluate(
                        "(s) => { const el = document.querySelector(s); return el ? el.innerText.trim() : null; }",
                        sel,
                    )
                    texts[sel] = tval

                inter_res = None
                if interaction:
                    click_sel = interaction.get("click_selector")
                    obs_sel = interaction.get("observe_selector")
                    before_t = page.evaluate("(s) => { const el = document.querySelector(s); return el ? el.innerText.trim() : null; }", obs_sel)
                    page.locator(click_sel).click(timeout=5000)
                    page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                    after_t = page.evaluate("(s) => { const el = document.querySelector(s); return el ? el.innerText.trim() : null; }", obs_sel)
                    inter_res = {"click": click_sel, "observe": obs_sel, "before": before_t, "after": after_t}

                rendered_color_ok = True
                rendered_color_verdict = None
                if color_policies:
                    cg = ColorGuard()
                    v = cg.verify_rendered_colors_cdp(
                        lambda ex: cdp.send("Runtime.evaluate", {"expression": ex, "returnByValue": True}).get("result", {}).get("value"),
                        color_policies,
                    )
                    rendered_color_ok = (v.decision == "ALLOW")
                    rendered_color_verdict = v.to_dict()

                return {
                    "ok": rendered_color_ok,
                    "styles": styles,
                    "texts": texts,
                    "interaction": inter_res,
                    "rendered_color_verdict": rendered_color_verdict,
                }
            finally:
                browser.close()


class SpeculativeRealityEngine:
    """Unified `mirror keep` (Outcome-Directed Transplant) + `mirror rebase` (Speculative Timeline Replay)."""

    def __init__(
        self,
        workspace_root: str | Path,
        ledger: ExternalLedger,
        policies: PolicyStore,
        delta_fs: DeltaFS,
        *,
        system1: LocalSystem1 | None = None,
    ):
        self.root = Path(workspace_root).resolve()
        self.ledger = ledger
        self.policies = policies
        self.fs = delta_fs
        self.color_guard = ColorGuard()
        self.system1 = system1 or delta_fs.system1

    def _get_tx_resource_bytes(self, tx_id: str, rel: str, *, side: str = "post") -> bytes:
        tx = self.ledger.get_committed_tx(tx_id)
        if tx is None:
            raise KeyError(f"Committed TX not found: {tx_id}")
        collapsed = _collapse_deltas_by_resource(tx["deltas"])
        info = collapsed.get(rel)
        if info is None:
            raise KeyError(f"TX {tx_id} did not touch resource {rel!r}")
        sha = info["pre_sha256"] if side == "pre" else info["post_sha256"]
        if not sha:
            raise FileNotFoundError(f"TX {tx_id} has no {side} blob for {rel!r}")
        return self.ledger.load_blob(sha)

    # ── 1. `mirror keep`: Outcome-Directed Surgical Transplant ─────────────
    def keep_result(
        self,
        *,
        resource: str,
        goals: list[dict[str, Any]],
        verify_in_browser: bool = True,
        adopt: bool = False,
        simulate_concurrent_edit_hook: Any | None = None,
    ) -> dict[str, Any]:
        """Synthesize & independently verify a minimal surgical transplant keeping chosen outcomes from multiple TXs + live disk.

        Supported goal entries:
          - `{"kind": "css_property", "selector": ".card", "property": "padding", "from_tx": "tx_...", "side": "post"|"pre"}`
          - `{"kind": "preserve_text", "selector": ".copy"}` (asserts current live text survives!)
          - `{"kind": "verify_interaction", "click_selector": "#inc", "observe_selector": "#count", "expected_after": "1"}`
        """
        t0 = time.perf_counter()
        abs_p, rel = self.fs.path_guard.resolve_safe(resource, allow_missing=False)
        live_bytes = abs_p.read_bytes()
        live_sha = sha256_bytes(live_bytes)
        live_text = live_bytes.decode("utf-8")

        candidate_text = live_text
        transplanted: list[dict[str, Any]] = []
        style_queries: list[tuple[str, str]] = []
        expected_style_sources: dict[str, tuple[bytes, str, str]] = {}
        text_selectors: list[str] = []
        interaction_goal: dict[str, Any] | None = None

        # 1. Synthesize minimal surgical transplant from live bytes + historical TX CoW blobs!
        for g in goals:
            kind = g.get("kind", "css_property")
            if kind == "css_property":
                sel = str(g["selector"])
                prop = str(g["property"])
                from_tx = str(g["from_tx"])
                side = str(g.get("side", "post"))
                hist_bytes = self._get_tx_resource_bytes(from_tx, rel, side=side)
                hist_text = hist_bytes.decode("utf-8")
                hist_val = _extract_css_declaration(hist_text, sel, prop)
                if hist_val is None:
                    return {
                        "ok": False,
                        "code": "GOAL_DECLARATION_NOT_FOUND",
                        "error": f"Property {prop!r} under {sel!r} not found in {from_tx} ({side})",
                    }
                cur_val = _extract_css_declaration(candidate_text, sel, prop)
                candidate_text = _set_css_declaration(candidate_text, sel, prop, hist_val)
                transplanted.append({
                    "selector": sel, "property": prop, "from_tx": from_tx, "side": side,
                    "before": cur_val, "transplanted": hist_val,
                })
                style_queries.append((sel, prop))
                expected_style_sources[f"{sel}::{prop}"] = (hist_bytes, sel, prop)
            elif kind == "preserve_text":
                text_selectors.append(str(g["selector"]))
            elif kind == "verify_interaction":
                interaction_goal = g

        candidate_bytes = candidate_text.encode("utf-8")
        candidate_sha = sha256_bytes(candidate_bytes)
        diff_txt = unified_diff_text(live_text, candidate_text, rel)

        # 2. Run ALL MIRROR policy gates on candidate BEFORE touching live workspace!
        pols = self.policies.list_active()
        cv = self.color_guard.check_content(candidate_text, pols, strict_unresolved_vars=True)
        if cv.decision != "ALLOW":
            return {"ok": False, "code": "BLOCKED_BY_COLOR_GUARD", "verdict": cv.to_dict(), "diff": diff_txt}
        sv = self.system1.evaluate_semantic_policies(candidate_text, pols, action_context=f"mirror keep {rel}")
        if sv.decision != "ALLOW":
            return {"ok": False, "code": "BLOCKED_BY_SYSTEM1", "verdict": sv.to_dict(), "diff": diff_txt}

        # 3. Independent Fresh Chromium Verification Oracle (Verified == Landed!)
        oracle_report: dict[str, Any] = {"checked": False}
        if verify_in_browser:
            # Measure baseline live texts so we independently prove manual copy survived!
            live_obs = _measure_html_in_fresh_chromium(
                live_bytes, style_queries=style_queries, text_selectors=text_selectors,
            )
            # Measure each historical TX's exact ground-truth computed style in Chromium!
            expected_computed: dict[str, str | None] = {}
            by_hist_sha: dict[str, tuple[bytes, list[tuple[str, str]]]] = {}
            for key, (hb, sel, prop) in expected_style_sources.items():
                hsha = sha256_bytes(hb)
                if hsha not in by_hist_sha:
                    by_hist_sha[hsha] = (hb, [])
                by_hist_sha[hsha][1].append((sel, prop))
            for hb, qs in by_hist_sha.values():
                h_obs = _measure_html_in_fresh_chromium(hb, style_queries=qs, text_selectors=[])
                expected_computed.update(h_obs["styles"])

            # Now measure the candidate in a BRAND-NEW fresh Chromium session!
            cand_obs = _measure_html_in_fresh_chromium(
                candidate_bytes,
                style_queries=style_queries,
                text_selectors=text_selectors,
                interaction=interaction_goal,
                color_policies=pols,
            )

            mismatches: list[dict[str, Any]] = []
            if not cand_obs["ok"]:
                mismatches.append({"kind": "rendered_color_policy_violation", "details": cand_obs["rendered_color_verdict"]})
            for k, exp_v in expected_computed.items():
                got_v = cand_obs["styles"].get(k)
                if got_v != exp_v:
                    mismatches.append({"kind": "computed_style_mismatch", "target": k, "expected": exp_v, "actual": got_v})
            for sel in text_selectors:
                exp_t = live_obs["texts"].get(sel)
                got_t = cand_obs["texts"].get(sel)
                if got_t != exp_t:
                    mismatches.append({"kind": "preserved_text_mismatch", "selector": sel, "expected": exp_t, "actual": got_t})
            if interaction_goal and cand_obs["interaction"]:
                exp_after = interaction_goal.get("expected_after")
                got_after = cand_obs["interaction"]["after"]
                if exp_after is not None and got_after != str(exp_after):
                    mismatches.append({"kind": "interaction_mismatch", "expected": str(exp_after), "actual": got_after})

            oracle_report = {
                "checked": True,
                "passed": len(mismatches) == 0,
                "verified_candidate_sha256": candidate_sha,
                "candidate_computed_styles": cand_obs["styles"],
                "expected_historical_styles": expected_computed,
                "preserved_live_texts": cand_obs["texts"],
                "interaction_check": cand_obs["interaction"],
                "mismatches": mismatches,
            }
            if mismatches:
                return {
                    "ok": False,
                    "code": "ORACLE_VERIFICATION_FAILED",
                    "oracle": oracle_report,
                    "diff": diff_txt,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

        # Optional test hook to verify strict CAS abort if workspace moved during verification!
        if simulate_concurrent_edit_hook is not None:
            simulate_concurrent_edit_hook(abs_p)

        # 4. Strict CAS Adoption (`live_sha == fork_base_sha` AND `Verified == Landed`!)
        receipt_dict = None
        if adopt:
            with self.ledger.workspace_lock():
                now_sha = _file_sha(abs_p)
                if now_sha != live_sha:
                    return {
                        "ok": False,
                        "code": "CAS_BASE_DRIFTED",
                        "reason": "Live file changed on disk during speculative verification; aborted adoption (0 writes).",
                        "expected_base_sha256": live_sha,
                        "actual_live_sha256": now_sha,
                        "oracle": oracle_report,
                    }
                assert sha256_bytes(candidate_bytes) == candidate_sha
                rec = self.fs.execute_steps(
                    intent=f"mirror keep ({rel}): " + ", ".join(f"{t['selector']}.{t['property']}<-{t['from_tx']}" for t in transplanted),
                    steps=[{"op": "write_file", "args": {"path": rel, "content": candidate_text, "overwrite": True}}],
                )
                receipt_dict = rec.to_dict()
                if rec.phase != "COMMITTED":
                    return {"ok": False, "code": f"ADOPT_{rec.phase}", "receipt": receipt_dict, "oracle": oracle_report}

        return {
            "ok": True,
            "adopted": bool(adopt),
            "resource": rel,
            "base_live_sha256": live_sha,
            "verified_candidate_sha256": candidate_sha,
            "transplanted": transplanted,
            "diff": diff_txt,
            "oracle": oracle_report,
            "receipt": receipt_dict,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    # ── 2. `mirror rebase`: Speculative Timeline Fork & 3-Way Replay ───────
    def rebase_timeline(
        self,
        *,
        base_tx_id: str,
        replacement_steps: list[dict[str, Any]],
        test_command: str | None = None,
        adopt: bool = False,
        simulate_concurrent_edit_hook: Any | None = None,
    ) -> dict[str, Any]:
        """Fork workspace at `base_tx_id`, apply `replacement_steps`, deterministically replay all
        subsequent TXs via 3-way hunk merge, tag overlapping TXs `NEEDS_REPAIR`, verify & CAS-adopt!"""
        t0 = time.perf_counter()
        base_tx = self.ledger.get_committed_tx(base_tx_id)
        if base_tx is None:
            return {"ok": False, "code": "BASE_TX_NOT_FOUND", "error": f"Committed TX not found: {base_tx_id}"}

        timeline = self.ledger.list_committed_fs_txs_since(int(base_tx["seq"]))
        # Exclude undo TXs or base_tx itself from the replay tail
        tail_txs = [tx for tx in timeline if tx["tx_id"] != base_tx_id and not tx.get("inverse_of_tx_id")]

        # Determine all resources touched across base_tx + replacement_steps + tail_txs
        touched_resources: set[str] = set()
        for tx in [base_tx] + tail_txs:
            touched_resources.update(_collapse_deltas_by_resource(tx["deltas"]).keys())
        for st in replacement_steps:
            a = st.get("args") or {}
            for k in ("path", "src", "dst"):
                if a.get(k):
                    _, rel = self.fs.path_guard.resolve_safe(a[k])
                    touched_resources.add(rel)

        # 1. Capture strict CAS baseline hash of live workspace for all touched resources!
        live_hashes: dict[str, str | None] = {
            rel: _file_sha(self.root / rel) for rel in sorted(touched_resources)
        }
        fork_base_hash = sha256_obj(live_hashes)

        # 2. Construct isolated shadow workspace rewound cleanly to BEFORE `base_tx_id`!
        with tempfile.TemporaryDirectory(prefix="mirror_rebase_") as shadow_dir:
            shadow_root = Path(shadow_dir)
            # Copy existing touched files (and small workspace context for optional test runs)
            for p in self.root.rglob("*"):
                if p.is_file():
                    rel = p.relative_to(self.root).as_posix()
                    dst = shadow_root / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, dst)

            # Rewind every resource in [base_tx] + tail_txs back to its earliest pre_sha256!
            earliest_pre: dict[str, str | None] = {}
            for tx in [base_tx] + tail_txs:
                for rel, info in _collapse_deltas_by_resource(tx["deltas"]).items():
                    if rel not in earliest_pre:
                        earliest_pre[rel] = info["pre_sha256"]

            for rel, pre_sha in earliest_pre.items():
                sp = shadow_root / rel
                if pre_sha is None:
                    if sp.is_file():
                        sp.unlink()
                else:
                    sp.parent.mkdir(parents=True, exist_ok=True)
                    sp.write_bytes(self.ledger.load_blob(pre_sha))

            # 3. Apply replacement_steps at `base_tx_id` inside shadow fork!
            pols = self.policies.list_active()
            for st in replacement_steps:
                op = st["op"]
                a = st.get("args") or {}
                _, rel = self.fs.path_guard.resolve_safe(a["path"])
                sp = shadow_root / rel
                pre_b = sp.read_bytes() if sp.is_file() else None
                new_b = self.fs._compute_new_bytes(op, a, pre_b, rel)
                new_t = new_b.decode("utf-8", errors="ignore")
                cv = self.color_guard.check_content(new_t, pols, strict_unresolved_vars=True)
                if cv.decision != "ALLOW":
                    return {"ok": False, "code": "REPLACEMENT_BLOCKED_COLOR", "verdict": cv.to_dict()}
                sv = self.system1.evaluate_semantic_policies(new_t, pols, action_context=f"rebase replace {rel}")
                if sv.decision != "ALLOW":
                    return {"ok": False, "code": "REPLACEMENT_BLOCKED_SYSTEM1", "verdict": sv.to_dict()}
                sp.parent.mkdir(parents=True, exist_ok=True)
                sp.write_bytes(new_b)

            # 4. Deterministically replay TX_{k+1}..TX_n via 3-way hunk merge!
            replay_log: list[dict[str, Any]] = []
            needs_repair: list[dict[str, Any]] = []

            for tx in tail_txs:
                tx_id = tx["tx_id"]
                collapsed = _collapse_deltas_by_resource(tx["deltas"])
                tx_conflicts: list[dict[str, Any]] = []
                for rel, info in collapsed.items():
                    sp = shadow_root / rel
                    cur_b = sp.read_bytes() if sp.is_file() else None
                    cur_sha = sha256_bytes(cur_b) if cur_b is not None else None

                    # Case A: Resource matches exact recorded pre_sha -> replay post blob directly!
                    if cur_sha == info["pre_sha256"]:
                        if info["post_sha256"] is None:
                            if sp.is_file():
                                sp.unlink()
                        else:
                            sp.parent.mkdir(parents=True, exist_ok=True)
                            sp.write_bytes(self.ledger.load_blob(info["post_sha256"]))
                        continue

                    # Case B: Resource was altered by replacement at TX_k -> 3-way hunk merge!
                    if cur_b is not None and info["pre_sha256"] is not None and info["post_sha256"] is not None:
                        try:
                            base_t = self.ledger.load_blob(info["pre_sha256"]).decode("utf-8")
                            theirs_t = self.ledger.load_blob(info["post_sha256"]).decode("utf-8")
                            ours_t = cur_b.decode("utf-8")
                            m3 = merge3_text(base_t, ours_t, theirs_t)
                        except Exception:
                            m3 = None
                        if m3 is not None and m3.ok:
                            sp.write_bytes(m3.merged_text.encode("utf-8"))
                            continue
                        tx_conflicts.append({
                            "resource": rel,
                            "reason": "overlapping_hunk_contamination",
                            "conflicts": m3.conflicts if m3 is not None else [],
                        })
                    else:
                        tx_conflicts.append({
                            "resource": rel,
                            "reason": "structural_precondition_mismatch",
                            "expected_pre": info["pre_sha256"],
                            "shadow_current": cur_sha,
                        })

                if tx_conflicts:
                    entry = {"tx_id": tx_id, "intent": tx["intent"], "status": "NEEDS_REPAIR", "conflicts": tx_conflicts}
                    replay_log.append(entry)
                    needs_repair.append(entry)
                else:
                    replay_log.append({"tx_id": tx_id, "intent": tx["intent"], "status": "REPLAYED_CLEAN"})

            # 5. Policy gate EVERY final modified file in shadow fork + run optional test_command!
            final_diffs: dict[str, str] = {}
            adopt_steps: list[dict[str, Any]] = []
            verified_final_hashes: dict[str, str | None] = {}

            for rel in sorted(touched_resources):
                sp = shadow_root / rel
                lp = self.root / rel
                s_bytes = sp.read_bytes() if sp.is_file() else None
                l_bytes = lp.read_bytes() if lp.is_file() else None
                s_sha = sha256_bytes(s_bytes) if s_bytes is not None else None
                verified_final_hashes[rel] = s_sha
                if s_bytes == l_bytes:
                    continue
                if s_bytes is not None:
                    s_txt = s_bytes.decode("utf-8", errors="ignore")
                    cv = self.color_guard.check_content(s_txt, pols, strict_unresolved_vars=True)
                    if cv.decision != "ALLOW":
                        return {"ok": False, "code": "REBASED_STATE_BLOCKED_COLOR", "resource": rel, "verdict": cv.to_dict()}
                    sv = self.system1.evaluate_semantic_policies(s_txt, pols, action_context=f"rebase final {rel}")
                    if sv.decision != "ALLOW":
                        return {"ok": False, "code": "REBASED_STATE_BLOCKED_SYSTEM1", "resource": rel, "verdict": sv.to_dict()}
                    adopt_steps.append({"op": "write_file", "args": {"path": rel, "content": s_bytes.decode("utf-8"), "overwrite": True}})
                    final_diffs[rel] = unified_diff_text((l_bytes or b"").decode("utf-8", errors="ignore"), s_txt, rel)
                else:
                    adopt_steps.append({"op": "delete_file", "args": {"path": rel}})
                    final_diffs[rel] = f"--- a/{rel}\n+++ /dev/null\n"

            test_result = None
            if test_command and not needs_repair:
                r = subprocess.run(
                    test_command, shell=True, cwd=str(shadow_root),
                    capture_output=True, text=True, timeout=60, encoding="utf-8", errors="replace",
                )
                test_result = {"command": test_command, "returncode": r.returncode, "stdout": r.stdout[-800:], "stderr": r.stderr[-400:]}
                if r.returncode != 0:
                    return {
                        "ok": False,
                        "code": "FORK_TESTS_FAILED",
                        "replay_log": replay_log,
                        "test_result": test_result,
                        "diffs": final_diffs,
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    }

            if needs_repair:
                return {
                    "ok": False,
                    "code": "REPLAY_NEEDS_REPAIR",
                    "adopted": False,
                    "fork_base_hash": fork_base_hash,
                    "replay_log": replay_log,
                    "needs_repair": needs_repair,
                    "diffs": final_diffs,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

            if simulate_concurrent_edit_hook is not None:
                simulate_concurrent_edit_hook(self.root)

            # 6. Strict CAS Adoption (`live_tree_hash == fork_base_hash`!)
            receipt_dict = None
            if adopt and adopt_steps:
                with self.ledger.workspace_lock():
                    cur_live = {rel: _file_sha(self.root / rel) for rel in sorted(touched_resources)}
                    cur_hash = sha256_obj(cur_live)
                    if cur_hash != fork_base_hash:
                        return {
                            "ok": False,
                            "code": "CAS_BASE_DRIFTED",
                            "reason": "Workspace changed during speculative rebase; aborted adoption (0 writes).",
                            "expected_fork_base_hash": fork_base_hash,
                            "actual_live_hash": cur_hash,
                        }
                    rec = self.fs.execute_steps(
                        intent=f"mirror rebase from {base_tx_id} (replayed {len(tail_txs)} TXs)",
                        steps=adopt_steps,
                    )
                    receipt_dict = rec.to_dict()
                    if rec.phase != "COMMITTED":
                        return {"ok": False, "code": f"ADOPT_{rec.phase}", "receipt": receipt_dict}

            return {
                "ok": True,
                "adopted": bool(adopt),
                "base_tx_id": base_tx_id,
                "replayed_count": len(tail_txs),
                "replay_log": replay_log,
                "fork_base_hash": fork_base_hash,
                "verified_tree_hash": sha256_obj(verified_final_hashes),
                "diffs": final_diffs,
                "test_result": test_result,
                "receipt": receipt_dict,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
