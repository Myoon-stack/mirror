"""Exact 3-Way Line/Hunk Merge Engine (`merge3`) for Surgical Hunk Undo, Keep & Rebase.

Computes a deterministic 3-way merge of `(base, ours, theirs)`:
  - Non-overlapping changes in `ours` and `theirs` merge cleanly (zero silent drops!).
  - Identical changes on both sides coalesce cleanly.
  - True overlapping divergent edits produce structured conflict regions and `ok=False`.
"""
from __future__ import annotations

from dataclasses import dataclass
import difflib
from typing import Any


@dataclass
class Merge3Result:
    ok: bool
    merged_text: str
    conflicts: list[dict[str, Any]]


def _diff_regions(base: list[str], side: list[str]) -> list[tuple[int, int, list[str]]]:
    """Return non-equal edit regions `(base_start, base_end, replacement_lines)`."""
    sm = difflib.SequenceMatcher(None, base, side, autojunk=False)
    regions: list[tuple[int, int, list[str]]] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            regions.append((i1, i2, side[j1:j2]))
    return regions


def merge3_text(base_text: str, ours_text: str, theirs_text: str) -> Merge3Result:
    """Three-way line merge: combine changes (base->ours) and (base->theirs), normalizing CRLF/LF cleanly."""
    prefer_crlf = "\r\n" in ours_text
    b_norm = base_text.replace("\r\n", "\n")
    o_norm = ours_text.replace("\r\n", "\n")
    t_norm = theirs_text.replace("\r\n", "\n")

    def _finish(txt: str, ok: bool, conflicts: list[dict[str, Any]]) -> Merge3Result:
        out_txt = txt.replace("\n", "\r\n") if prefer_crlf else txt
        return Merge3Result(ok=ok, merged_text=out_txt, conflicts=conflicts)

    if o_norm == t_norm:
        return _finish(o_norm, True, [])
    if o_norm == b_norm:
        return _finish(t_norm, True, [])
    if t_norm == b_norm:
        return _finish(o_norm, True, [])

    base = b_norm.splitlines(keepends=True)
    ours = o_norm.splitlines(keepends=True)
    theirs = t_norm.splitlines(keepends=True)

    r_ours = _diff_regions(base, ours)
    r_theirs = _diff_regions(base, theirs)

    # Walk base line index merging non-overlapping change regions cleanly
    out: list[str] = []
    conflicts: list[dict[str, Any]] = []
    idx_o = 0
    idx_t = 0
    pos = 0
    n_base = len(base)

    while idx_o < len(r_ours) or idx_t < len(r_theirs):
        next_o = r_ours[idx_o] if idx_o < len(r_ours) else None
        next_t = r_theirs[idx_t] if idx_t < len(r_theirs) else None

        # Only ours remaining or ours strictly precedes theirs (including pure inserts at earlier pos)
        if next_t is None or (next_o is not None and (
            next_o[1] < next_t[0] or (next_o[1] == next_t[0] and next_o[0] < next_t[0] and next_t[0] < next_t[1])
        )):
            assert next_o is not None
            b0, b1, repl = next_o
            if b0 > pos:
                out.extend(base[pos:b0])
            out.extend(repl)
            pos = b1
            idx_o += 1
            continue

        # Only theirs remaining or theirs strictly precedes ours
        if next_o is None or (
            next_t[1] < next_o[0] or (next_t[1] == next_o[0] and next_t[0] < next_o[0] and next_o[0] < next_o[1])
        ):
            b0, b1, repl = next_t
            if b0 > pos:
                out.extend(base[pos:b0])
            out.extend(repl)
            pos = b1
            idx_t += 1
            continue

        # Overlapping or adjacent-insertion cluster: coalesce full overlapping span
        span_start = min(next_o[0], next_t[0])
        span_end = max(next_o[1], next_t[1])
        o_cluster = [next_o]
        t_cluster = [next_t]
        idx_o += 1
        idx_t += 1

        while True:
            extended = False
            while idx_o < len(r_ours) and r_ours[idx_o][0] <= span_end:
                o_cluster.append(r_ours[idx_o])
                span_end = max(span_end, r_ours[idx_o][1])
                idx_o += 1
                extended = True
            while idx_t < len(r_theirs) and r_theirs[idx_t][0] <= span_end:
                t_cluster.append(r_theirs[idx_t])
                span_end = max(span_end, r_theirs[idx_t][1])
                idx_t += 1
                extended = True
            if not extended:
                break

        if span_start > pos:
            out.extend(base[pos:span_start])

        # Reconstruct each side's view over [span_start, span_end)
        def _apply_cluster(cluster: list[tuple[int, int, list[str]]]) -> list[str]:
            res: list[str] = []
            cpos = span_start
            for b0, b1, repl in cluster:
                if b0 > cpos:
                    res.extend(base[cpos:b0])
                res.extend(repl)
                cpos = b1
            if cpos < span_end:
                res.extend(base[cpos:span_end])
            return res

        o_view = _apply_cluster(o_cluster)
        t_view = _apply_cluster(t_cluster)

        if o_view == t_view:
            out.extend(o_view)
        else:
            conflicts.append({
                "base_line_start": span_start + 1,
                "base_line_end": span_end,
                "base": "".join(base[span_start:span_end]),
                "ours": "".join(o_view),
                "theirs": "".join(t_view),
            })
            out.extend(o_view)
        pos = span_end

    if pos < n_base:
        out.extend(base[pos:n_base])

    return _finish("".join(out), len(conflicts) == 0, conflicts)


def unified_diff_text(before: str, after: str, filename: str = "file") -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
            n=2,
        )
    )
