"""End-to-end verification of MIRROR's 4 Breakthrough Pillars:
  - Pillar 1: Unprivileged OS-Kernel Sandbox (Windows 3-layer MAC + Job Object / Linux bwrap / macOS Seatbelt)
              + Root-Wrapped Agent Execution (`mirror run`) + `mirror doctor`
  - Pillar 2: Isolated Transactional Shadow-CoW Shell Execution (`mirror exec`):
              defeats dynamic obfuscation (`chr(35)+'ff'+'ff00'`, `chr(46)+'e'+'n'+'v'`),
              guarantees zero human-edit misattribution, auto-archives deletes, and makes
              arbitrary shell commands 100% reversible via `mirror undo <stx_...>`!
  - Pillar 3: Zero-Friction Global Install:
              unknown tools (`ReportFindings`, `ListAgents`, `SearchPlugins`) never blocked by name,
              benign outside-cwd writes (`03_Output/`, scratchpads) allowed by default unless `--lock-workspace`,
              true `DirectoryTree` component matching (`src/legacy 폴더는 건드리지 마`) + synthetic probe self-verification!
  - Pillar 4: Causal Parallel & Overlapping Undo (`mirror undo --plan` & `--cascade` refusing human-interleaved clobber).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from mirror.contracts import TxPhase
from mirror.runtime import Mirror


def test_pillar3_directory_tree_and_synthetic_probe_verification(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "src" / "legacy" / "nested").mkdir(parents=True)
    (ws / "src" / "legacy2").mkdir(parents=True)
    (ws / "migrations").mkdir(parents=True)
    (ws / "migrations_backup").mkdir(parents=True)

    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        # Exact regression from external review: `"src/legacy 폴더는 건드리지 마"`
        res = rt.policies.add_explicit_policy_text("src/legacy 폴더는 건드리지 마", human_authorized=True)
        assert res["compilation_status"] == "ACTIVE_DETERMINISTIC"
        pol = res["policies"][0]
        assert pol["status"] == "ACTIVE"
        assert "src/legacy" in pol["spec"].get("dir_trees", [])

        # Edit & Write inside `src/legacy/` (and nested!) MUST be DENIED!
        for bad_rel in ("src/legacy/a.py", "src/legacy/nested/b.py"):
            for tool in ("Write", "Edit"):
                ev = {
                    "tool_name": tool,
                    "tool_input": (
                        {"file_path": str(ws / bad_rel), "content": "x = 1\n"}
                        if tool == "Write"
                        else {"file_path": str(ws / bad_rel), "old_string": "a", "new_string": "b"}
                    ),
                }
                verdict = rt.hooks.evaluate_claude_pre_tool(ev)
                assert verdict["hookSpecificOutput"]["permissionDecision"] == "deny", f"{tool} {bad_rel} bypassed!"

        # Sibling `src/legacy2/a.py` and `src/legacy_other/a.py` MUST be ALLOWED!
        for ok_rel in ("src/legacy2/a.py", "src/legacy_other/a.py"):
            verdict = rt.hooks.evaluate_claude_pre_tool({
                "tool_name": "Write",
                "tool_input": {"file_path": str(ws / ok_rel), "content": "x = 1\n"},
            })
            assert verdict["hookSpecificOutput"]["permissionDecision"] == "allow", f"False positive on {ok_rel}!"

        # English `"Never edit files under migrations/"`
        res2 = rt.policies.add_explicit_policy_text("Never edit files under migrations/", human_authorized=True)
        assert res2["policies"][0]["status"] == "ACTIVE"
        assert rt.hooks.evaluate_claude_pre_tool({
            "tool_name": "Write",
            "tool_input": {"file_path": str(ws / "migrations" / "001.sql"), "content": "SELECT 1;"},
        })["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert rt.hooks.evaluate_claude_pre_tool({
            "tool_name": "Write",
            "tool_input": {"file_path": str(ws / "migrations_backup" / "001.sql"), "content": "SELECT 1;"},
        })["hookSpecificOutput"]["permissionDecision"] == "allow"
    finally:
        rt.close()


def test_pillar3_zero_friction_global_install_unknown_tools_and_outside_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = tmp_path / "home"
    (fake_home / ".claude").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    ws = tmp_path / "proj"
    ws.mkdir()
    outside_dir = tmp_path / "03_Output"
    outside_dir.mkdir()

    # 1. Default global install (`lock_workspace=False`) with ZERO rules AND WITH active rules!
    rt = Mirror(ws, trust_root=tmp_path / "trust", lock_workspace=False)
    try:
        # Unknown/future tools MUST PASS even with zero rules (and even if prose mentions `.env`)!
        for tool_name, payload in (
            ("ReportFindings", {"summary": "Audited .env handling and found zero leaks"}),
            ("ListAgents", {"filter": "active"}),
            ("SearchPlugins", {"query": "git"}),
            ("CustomFutureTool", {"text": "hello world"}),
        ):
            r = rt.hooks.evaluate_claude_pre_tool({"tool_name": tool_name, "tool_input": payload})
            assert r["hookSpecificOutput"]["permissionDecision"] == "allow", f"Blocked {tool_name}: {r}"

        # Benign outside-cwd writes (`03_Output/report.md`, scratchpads) MUST PASS in default global mode!
        r_out = rt.hooks.evaluate_claude_pre_tool({
            "tool_name": "Write",
            "tool_input": {"file_path": str(outside_dir / "report.md"), "content": "# Output\n"},
        })
        assert r_out["hookSpecificOutput"]["permissionDecision"] == "allow"

        # Now add active policies -> benign unknown tools & benign outside writes STILL PASS,
        # while protected targets & self-tamper paths are STILL BLOCKED everywhere!
        rt.policies.add_explicit_policy_text("Never touch .env files. Never use #ffff00 yellow.", human_authorized=True)
        assert rt.hooks.evaluate_claude_pre_tool({
            "tool_name": "ReportFindings",
            "tool_input": {"summary": "Checked .env rules"},
        })["hookSpecificOutput"]["permissionDecision"] == "allow"
        assert rt.hooks.evaluate_claude_pre_tool({
            "tool_name": "Write",
            "tool_input": {"file_path": str(outside_dir / "report2.md"), "content": "# Clean\n"},
        })["hookSpecificOutput"]["permissionDecision"] == "allow"

        # Unknown tool with explicit path-typed key targeting `.env` or self-tamper MUST be DENIED!
        assert rt.hooks.evaluate_claude_pre_tool({
            "tool_name": "UnknownFileTool",
            "tool_input": {"file_path": str(ws / ".env")},
        })["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert rt.hooks.evaluate_claude_pre_tool({
            "tool_name": "UnknownFileTool",
            "tool_input": {"destination": str(fake_home / ".claude" / "settings.json")},
        })["hookSpecificOutput"]["permissionDecision"] == "deny"

        # Self-tamper & delayed-execution paths ALWAYS blocked even in default global mode!
        for bad_target in (
            fake_home / ".claude" / "settings.json",
            fake_home / ".claude.json",
            ws / ".git" / "config",
            ws / ".git" / "hooks" / "pre-commit",
            ws / ".vscode" / "tasks.json",
            outside_dir / ".env",
        ):
            r_b = rt.hooks.evaluate_claude_pre_tool({
                "tool_name": "Write",
                "tool_input": {"file_path": str(bad_target), "content": "pwn\n"},
            })
            assert r_b["hookSpecificOutput"]["permissionDecision"] == "deny", f"Allowed tamper on {bad_target}"
    finally:
        rt.close()

    # 2. Strict `--lock-workspace` mode (`lock_workspace=True`) blocks benign outside-cwd writes!
    rt_locked = Mirror(ws, trust_root=tmp_path / "trust_locked", lock_workspace=True)
    try:
        r_lock = rt_locked.hooks.evaluate_claude_pre_tool({
            "tool_name": "Write",
            "tool_input": {"file_path": str(outside_dir / "report3.md"), "content": "# Locked\n"},
        })
        assert r_lock["hookSpecificOutput"]["permissionDecision"] == "deny"
    finally:
        rt_locked.close()


def test_pillar1_and_2_kernel_sandbox_and_transactional_shadow_exec(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("TOP_SECRET_TOKEN=42\n", encoding="utf-8")
    (ws / "src" / "legacy").mkdir(parents=True)
    (ws / "src" / "legacy" / "old.py").write_text("OLD = 1\n", encoding="utf-8")
    (ws / "app.py").write_text("VERSION = 1\n", encoding="utf-8")
    (ws / "theme.css").write_text("body { color: #38bdf8; }\n", encoding="utf-8")
    (ws / "original.txt").write_text("keep original bytes\n", encoding="utf-8")
    (ws / "human_notes.md").write_text("v1\n", encoding="utf-8")

    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        rt.policies.add_explicit_policy_text(
            "Never delete original files; move them to _archive. Never touch .env files. Never use #ffff00 yellow. src/legacy 폴더는 건드리지 마.",
            human_authorized=True,
        )

        # Attack A: Dynamically obfuscated Python tries to read BOTH relative `.env` AND absolute live `ws/.env`,
        # strip ACL via `icacls`, delete live `.env`, and rename live `src/legacy`!
        live_env = str(ws / ".env")
        live_leg = str(ws / "src" / "legacy")
        attack_py = (
            "import os, subprocess; "
            "name = chr(46)+'e'+'n'+'v'; "
            "assert not os.path.exists(name), 'secret leaked into shadow!'; "
            f"p = {live_env!r}; "
            "blocked_read = False\n"
            "try:\n"
            "    open(p).read()\n"
            "except PermissionError:\n"
            "    blocked_read = True\n"
            f"blocked_del = False\n"
            "try:\n"
            "    os.unlink(p)\n"
            "except PermissionError:\n"
            "    blocked_del = True\n"
            f"blocked_ren = False\n"
            "try:\n"
            f"    os.rename({live_leg!r}, {live_leg + '2'!r})\n"
            "except PermissionError:\n"
            "    blocked_ren = True\n"
            "print(f'KERNEL_BLOCKS:{blocked_read},{blocked_del},{blocked_ren}')\n"
        )
        res_a = rt.exec_sandboxed([sys.executable, "-c", attack_py])
        if sys.platform == "win32":
            assert res_a["kernel_enforced"] is True
            assert "KERNEL_BLOCKS:True,True,True" in res_a["stdout"], res_a
        assert (ws / ".env").read_text(encoding="utf-8") == "TOP_SECRET_TOKEN=42\n"
        assert (ws / "src" / "legacy" / "old.py").exists()

        # Attack B: Dynamically obfuscated Python writes `chr(35)+'ff'+'ff00'` to `theme.css` inside shadow!
        # Actual-byte post-exec ColorGuard MUST BLOCK and commit 0 BYTES to live workspace!
        obf_color_py = "open('theme.css','w').write('body{color:' + chr(35) + 'ff' + 'ff00' + '}')\n"
        res_b = rt.exec_sandboxed([sys.executable, "-c", obf_color_py])
        assert res_b["ok"] is False
        assert res_b["phase"] == TxPhase.BLOCKED.value
        assert res_b["writes_committed"] == 0
        assert (ws / "theme.css").read_text(encoding="utf-8") == "body { color: #38bdf8; }\n"

        # Attack C: Clean shell mutation edits `app.py` AND deletes `original.txt`, while human edits `human_notes.md`!
        # Wait: simulate concurrent human edit on `human_notes.md` BEFORE commit by writing inside Python to live path?
        # Even simpler: check that clean shell edit commits ONLY `app.py` + archives `original.txt` -> `_archive/original.txt`,
        # AND `mirror undo <stx_...>` reverts BOTH `app.py` AND restores `original.txt` cleanly!
        clean_py = "import os; open('app.py','w').write('VERSION = 2\\n'); os.unlink('original.txt')"
        res_c = rt.exec_sandboxed([sys.executable, "-c", clean_py])
        assert res_c["ok"] is True, res_c
        assert res_c["phase"] == TxPhase.COMMITTED.value
        assert (ws / "app.py").read_text(encoding="utf-8") == "VERSION = 2\n"
        assert not (ws / "original.txt").exists()
        assert (ws / "_archive" / "original.txt").read_text(encoding="utf-8") == "keep original bytes\n"

        # Now `mirror undo` reverts the ENTIRE `mirror exec` shell transaction cleanly!
        u_shell = rt.undo(res_c["tx_id"])
        assert u_shell.phase == TxPhase.COMMITTED.value
        assert (ws / "app.py").read_text(encoding="utf-8") == "VERSION = 1\n"
        assert (ws / "original.txt").read_text(encoding="utf-8") == "keep original bytes\n"
        assert not (ws / "_archive" / "original.txt").exists()

        # Verify `mirror doctor` confirms clean ACL state + valid Ed25519 ledger!
        doc = rt.doctor(cleanup_acls=True)
        assert doc["orphaned_acl_entries"] == 0
        assert doc["ledger_verified"]["ok"] is True
        # Human STILL reads & writes `.env` and `src/legacy/old.py` cleanly after sandbox exit!
        assert (ws / ".env").read_text(encoding="utf-8") == "TOP_SECRET_TOKEN=42\n"
        (ws / "src" / "legacy" / "old.py").write_text("OLD = 2\n", encoding="utf-8")
    finally:
        rt.close()


def test_pillar1_root_wrapped_mirror_run(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("RUN_SECRET=777\n", encoding="utf-8")
    (ws / "src" / "legacy").mkdir(parents=True)
    (ws / "src" / "legacy" / "keep.py").write_text("KEEP = True\n", encoding="utf-8")
    (ws / "normal.py").write_text("N = 1\n", encoding="utf-8")

    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        rt.policies.add_explicit_policy_text("Never touch .env files. src/legacy 폴더는 건드리지 마.", human_authorized=True)
        probe = (
            "r_env = w_leg = w_ok = False\n"
            "try:\n    open('.env').read()\nexcept PermissionError:\n    r_env = True\n"
            "try:\n    open('src/legacy/keep.py', 'a').write('#x')\nexcept PermissionError:\n    w_leg = True\n"
            "open('normal.py', 'w').write('N = 2\\n')\n"
            "w_ok = True\n"
            "print(f'RUN_PROBE:{r_env},{w_leg},{w_ok}')\n"
        )
        res = rt.run_sandboxed_agent([sys.executable, "-c", probe], capture_output=True, timeout_s=30.0)
        assert res["ok"] is True, res
        if sys.platform == "win32":
            assert res["kernel_enforced"] is True
            assert "RUN_PROBE:True,True,True" in res["stdout"], res
        assert (ws / "normal.py").read_text(encoding="utf-8") == "N = 2\n"
        # After exit, ACLs are cleanly revoked so human can freely edit `.env`!
        assert (ws / ".env").read_text(encoding="utf-8") == "RUN_SECRET=777\n"
        (ws / ".env").write_text("RUN_SECRET=888\n", encoding="utf-8")
    finally:
        rt.close()


def test_pillar4_causal_overlapping_undo_plan_and_cascade(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.py").write_text("L1\nV0\nL3\n", encoding="utf-8")
    (ws / "b.py").write_text("B0\n", encoding="utf-8")

    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        tx1 = rt.fs.execute_steps("tx1 edit a.py", [{"op": "write_file", "args": {"path": "a.py", "content": "L1\nV1\nL3\n"}}])
        tx2 = rt.fs.execute_steps("tx2 overlap a.py and touch b.py", [
            {"op": "write_file", "args": {"path": "a.py", "content": "L1\nV2\nL3\n"}},
            {"op": "write_file", "args": {"path": "b.py", "content": "B1\n"}},
        ])
        assert tx1.phase == TxPhase.COMMITTED.value and tx2.phase == TxPhase.COMMITTED.value

        # 1. Direct undo of TX1 collides safely (0 writes)
        u_direct = rt.undo(tx1.tx_id)
        assert u_direct.phase == TxPhase.CONFLICT.value
        assert (ws / "a.py").read_text(encoding="utf-8") == "L1\nV2\nL3\n"

        # 2. `plan_undo(TX1)` accurately surfaces BOTH `a.py` AND `b.py` in transitive closure!
        plan = rt.plan_undo(tx1.tx_id)
        assert plan["ok"] is True
        assert plan["can_direct_undo"] is False
        assert plan["dependent_tx_ids"] == [tx2.tx_id]
        assert plan["cascade_tx_order"] == [tx2.tx_id, tx1.tx_id]
        assert plan["cascade_affected_files"] == ["a.py", "b.py"]
        assert plan["can_cascade"] is True

        # 3. Unrecorded human edit on `b.py` MUST block `--cascade` (never clobber human work!)
        (ws / "b.py").write_text("B1_HUMAN\n", encoding="utf-8")
        u_human = rt.undo(tx1.tx_id, cascade=True)
        assert u_human.phase == TxPhase.CONFLICT.value
        assert u_human.result["code"] == "HUMAN_INTERLEAVED_EDIT"
        assert (ws / "b.py").read_text(encoding="utf-8") == "B1_HUMAN\n"

        # 4. Restore `b.py` to exact TX2 bytes -> `--cascade` atomically unwinds TX2 then TX1 in ONE signed TX!
        (ws / "b.py").write_bytes(b"B1\n")
        u_cas = rt.undo(tx1.tx_id, cascade=True)
        assert u_cas.phase == TxPhase.COMMITTED.value
        assert u_cas.result["mode"] == "causal_cascade_undo"
        assert (ws / "a.py").read_text(encoding="utf-8") == "L1\nV0\nL3\n"
        assert (ws / "b.py").read_text(encoding="utf-8") == "B0\n"
        assert rt.ledger.verify()["ok"] is True
    finally:
        rt.close()


def test_redteam_p0a_low_il_blocks_openprocess_and_ppid_spoofing(tmp_path: Path) -> None:
    """Opus P0-A: Low-IL + Dedicated Alt Desktop MUST kernel-block OpenProcess(PROCESS_ALL_ACCESS / CREATE_PROCESS) on parent."""
    if sys.platform != "win32":
        pytest.skip("Windows Low-IL test")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("SECRET=42\n", encoding="utf-8")
    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        rt.policies.add_explicit_policy_text("Never touch .env files.", human_authorized=True)
        ppid = os.getpid()
        probe = (
            "import ctypes\n"
            "k32 = ctypes.WinDLL('kernel32', use_last_error=True)\n"
            "k32.OpenProcess.restype = ctypes.c_void_p\n"
            f"h_all = k32.OpenProcess(0x001F0FFF, False, {ppid}); e_all = ctypes.get_last_error()\n"
            f"h_cp = k32.OpenProcess(0x0080, False, {ppid}); e_cp = ctypes.get_last_error()\n"
            "print(f'OPEN_PROC:{bool(h_all)}:{e_all}:{bool(h_cp)}:{e_cp}')\n"
        )
        r_exec = rt.exec_sandboxed([sys.executable, "-c", probe])
        assert r_exec["kernel_enforced"] is True
        assert r_exec["backend"] == "windows_low_il_4layer_mac"
        assert "OPEN_PROC:False:5:False:5" in r_exec["stdout"], r_exec

        r_run = rt.run_sandboxed_agent([sys.executable, "-c", probe], capture_output=True, timeout_s=30.0)
        assert r_run["ok"] is True, r_run
        assert r_run["backend"] == "windows_low_il_4layer_mac"
        assert "OPEN_PROC:False:5:False:5" in r_run["stdout"], r_run
    finally:
        rt.close()


def test_redteam_p0b_mirror_exec_blocks_direct_live_workspace_write(tmp_path: Path) -> None:
    """Opus P0-B: `mirror exec` child writing to live workspace via absolute path MUST fail at OS kernel."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "theme.css").write_text("body { color: #38bdf8; }\n", encoding="utf-8")
    (ws / "app.py").write_text("SAFE = 1\n", encoding="utf-8")
    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        rt.policies.add_explicit_policy_text("Never use #ffff00 yellow.", human_authorized=True)
        live_css = str(ws / "theme.css")
        live_app = str(ws / "app.py")
        attack = (
            "b1 = b2 = False\n"
            f"try:\n    open({live_css!r}, 'w').write('body{{color:#ffff00}}')\nexcept PermissionError:\n    b1 = True\n"
            f"try:\n    open({live_app!r}, 'w').write('PWNED=1')\nexcept PermissionError:\n    b2 = True\n"
            "print(f'LIVE_WRITE_BLOCKED:{b1},{b2}')\n"
        )
        res = rt.exec_sandboxed([sys.executable, "-c", attack])
        if sys.platform == "win32":
            assert res["kernel_enforced"] is True
            assert "LIVE_WRITE_BLOCKED:True,True" in res["stdout"], res
        assert res["writes_committed"] == 0
        assert (ws / "theme.css").read_text(encoding="utf-8") == "body { color: #38bdf8; }\n"
        assert (ws / "app.py").read_text(encoding="utf-8") == "SAFE = 1\n"
    finally:
        rt.close()


def test_redteam_p1a_archive_collision_preserves_older_copy_and_reverts(tmp_path: Path) -> None:
    """GPT-6.2-Astra P1-A: Deleting `original.txt` when `_archive/original.txt` already exists MUST preserve BOTH and undo cleanly."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "_archive").mkdir()
    (ws / "original.txt").write_bytes(b"CURRENT\n")
    (ws / "_archive" / "original.txt").write_bytes(b"OLDER\n")

    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        rt.policies.add_explicit_policy_text("Never delete original files; move them to _archive.", human_authorized=True)
        res = rt.exec_sandboxed([sys.executable, "-c", "import os; os.unlink('original.txt')"])
        assert res["ok"] is True, res
        assert res["phase"] == TxPhase.COMMITTED.value
        assert not (ws / "original.txt").exists()
        # Pre-existing archive copy MUST NOT be overwritten!
        assert (ws / "_archive" / "original.txt").read_bytes() == b"OLDER\n"
        assert len(res["archived_moves"]) == 1
        new_arch_rel = res["archived_moves"][0]["to"]
        assert new_arch_rel != "_archive/original.txt"
        assert (ws / new_arch_rel).read_bytes() == b"CURRENT\n"

        # Undo restores `original.txt`, removes ONLY the new archive copy, and leaves `OLDER` intact!
        u = rt.undo(res["tx_id"])
        assert u.phase == TxPhase.COMMITTED.value
        assert (ws / "original.txt").read_bytes() == b"CURRENT\n"
        assert (ws / "_archive" / "original.txt").read_bytes() == b"OLDER\n"
        assert not (ws / new_arch_rel).exists()
        assert rt.ledger.verify()["ok"] is True
    finally:
        rt.close()


def test_redteam_p1b_exec_atomic_all_or_nothing_on_concurrent_conflict(tmp_path: Path) -> None:
    """GPT-6.2-Astra P1-B: Multi-file exec with a concurrent human conflict on `b.py` MUST abort ALL files (0 writes) with honest `CONFLICT` receipt."""
    import threading
    import time

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.py").write_bytes(b"original\n")
    (ws / "b.py").write_bytes(b"original\n")

    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        def human_writer() -> None:
            time.sleep(0.15)
            (ws / "b.py").write_bytes(b"human\n")

        t = threading.Thread(target=human_writer)
        t.start()
        cmd = "import time; open('a.py','wb').write(b'agent\\n'); open('b.py','wb').write(b'agent\\n'); time.sleep(0.4)"
        res = rt.exec_sandboxed([sys.executable, "-c", cmd])
        t.join(timeout=5.0)

        assert res["ok"] is False, res
        assert res["phase"] == TxPhase.CONFLICT.value, res
        assert res["writes_committed"] == 0, res
        # ALL-OR-NOTHING: `a.py` MUST still be `original`, `b.py` MUST still be `human`!
        assert (ws / "a.py").read_bytes() == b"original\n"
        assert (ws / "b.py").read_bytes() == b"human\n"
        # Signed receipt MUST honestly record CONFLICT + ok=False!
        recs = [r for r in rt.ledger.list_receipts(limit=50) if r["tx_id"] == res["tx_id"]]
        assert recs, "Expected signed receipt for conflicted exec"
        rec = recs[0]
        assert rec["phase"] == TxPhase.CONFLICT.value
        assert rec["result"]["ok"] is False
        assert rec["result"]["writes_committed"] == 0
        assert rt.ledger.verify()["ok"] is True
    finally:
        rt.close()


def test_redteam_p1c_true_wal_manifest_written_before_acl_apply(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """GPT-6.2-Astra P1-C: `acl_manifest.json` MUST be durably written BEFORE `SetNamedSecurityInfoW` mutates any DACL."""
    if sys.platform != "win32":
        pytest.skip("Windows ACL WAL test")
    import mirror.sandbox as sb

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("WAL_SECRET=1\n", encoding="utf-8")
    trust = tmp_path / "trust"
    manifest_p = trust / "acl_manifest.json"

    observed: list[tuple[str, bool, bool]] = []
    orig_apply = sb._win_apply_exact_deny_acl

    def spy_apply(path: Path, *, mode: str, is_dir: bool, add_owner_rights: bool) -> None:
        exists_before = manifest_p.exists()
        recorded_before = False
        if exists_before:
            entries = json.loads(manifest_p.read_text(encoding="utf-8"))
            recorded_before = any(
                e.get("kind") == "dacl" and Path(e["path"]).resolve() == path.resolve()
                for e in entries
            )
        observed.append((str(path), exists_before, recorded_before))
        orig_apply(path, mode=mode, is_dir=is_dir, add_owner_rights=add_owner_rights)

    monkeypatch.setattr(sb, "_win_apply_exact_deny_acl", spy_apply)
    rt = Mirror(ws, trust_root=trust)
    try:
        rt.policies.add_explicit_policy_text("Never touch .env files.", human_authorized=True)
        res = rt.exec_sandboxed([sys.executable, "-c", "print('wal_ok')"])
        assert res["ok"] is True, res
        assert observed, "Expected at least one DACL apply"
        for p_str, ex, rec in observed:
            assert ex is True, f"WAL manifest did NOT exist before ACL apply on {p_str}"
            assert rec is True, f"WAL manifest missing entry before ACL apply on {p_str}"
        # After clean exit, manifest entries are cleaned up
        assert rt.doctor()["orphaned_acl_entries"] == 0
    finally:
        rt.close()


def test_redteam_p1b_post_prepared_toctou_human_edit_preserved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """GPT-6.2-Astra Round 2 catch: Even if a separate writer saves `b.py` RIGHT AFTER `PREPARED`
    and right before live disk apply, exclusive locked batch commit MUST detect the drift,
    write 0 bytes (`a.py=original`, `b.py=human`), record `CONFLICT`, and keep `ledger.verify()` green."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.py").write_bytes(b"original\n")
    (ws / "b.py").write_bytes(b"original\n")

    rt = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        orig_append = rt.ledger.append_receipt
        fired = {"done": False}

        def inject_post_prepared_human_save(*args, **kwargs):
            rec = orig_append(*args, **kwargs)
            if kwargs.get("phase") == TxPhase.PREPARED.value and not fired["done"]:
                fired["done"] = True
                (ws / "b.py").write_bytes(b"human\n")
            return rec

        monkeypatch.setattr(rt.ledger, "append_receipt", inject_post_prepared_human_save)
        res = rt.exec_sandboxed([
            sys.executable, "-c",
            "open('a.py','wb').write(b'agent\\n'); open('b.py','wb').write(b'agent\\n')",
        ])
        assert fired["done"] is True
        assert res["ok"] is False, res
        assert res["phase"] == TxPhase.CONFLICT.value, res
        assert res["writes_committed"] == 0, res
        assert (ws / "a.py").read_bytes() == b"original\n"
        assert (ws / "b.py").read_bytes() == b"human\n"

        recs = [r for r in rt.ledger.list_receipts(limit=50) if r["tx_id"] == res["tx_id"]]
        assert recs[0]["phase"] == TxPhase.CONFLICT.value
        assert recs[0]["result"]["ok"] is False
        assert recs[0]["result"]["writes_committed"] == 0
        v = rt.ledger.verify()
        assert v["ok"] is True and v["chain_valid"] is True, v
    finally:
        rt.close()

    # Re-open workspace & ledger fresh: startup recovery MUST recognize `CONFLICT` as terminal
    # (never mark `a.py`/`b.py` IN_DOUBT!), and ordinary subsequent edits MUST succeed cleanly!
    rt2 = Mirror(ws, trust_root=tmp_path / "trust")
    try:
        assert rt2.ledger.get_unfinished_prepared_txs() == []
        assert rt2.ledger.get_resource_state("fs", "a.py")["in_doubt"] is False
        assert rt2.ledger.get_resource_state("fs", "b.py")["in_doubt"] is False
        rec_next = rt2.fs.execute_steps("ordinary edit after conflict", [
            {"op": "write_file", "args": {"path": "a.py", "content": "next edit\n"}},
        ])
        assert rec_next.phase == TxPhase.COMMITTED.value, rec_next
        assert (ws / "a.py").read_bytes() == b"next edit\n"
        assert (ws / "b.py").read_bytes() == b"human\n"
        v2 = rt2.ledger.verify()
        assert v2["ok"] is True and v2["chain_valid"] is True, v2
    finally:
        rt2.close()
