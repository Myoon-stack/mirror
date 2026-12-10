"""Single Unified CLI for MIRROR v1.0 (`mirror`).

Commands:
  mirror setup [--workspace <path>] [--no-claude]    Install MCP + PreToolUse & PostToolUse hooks (cwd default)
  mirror daemon --workspace <path> [--no-neural]     Run resident `mirrord` (Named Pipe / Unix socket) daemon
  mirror mcp --workspace <path>                      Run pure-binary UTF-8 tighten-only MCP server
  mirror dissect <url> [--workspace <path>]          Live CDP runtime & network dissection (0 screenshots)
  mirror windows [--hwnd <id>]                       Fast Windows desktop & UIA subtree dissection
  mirror policy add "<rule>" / list / revoke <id>    Manage explicit rules (revoke is human-only!)
  mirror approve <tx_id> --code <XXXX> [--hello]     Human out-of-band sign-off with bound nonce/Hello
  mirror undo <tx_id> --workspace <path>             Selective & 3-way surgical hunk undo
  mirror keep <file> --goals-json '<json>' [--adopt] Outcome-directed surgical transplant verified in Chromium
  mirror rebase <tx_id> --steps-json '<json>'        Speculative timeline fork & 3-way deterministic replay
  mirror verify --workspace <path>                   Offline Ed25519 v2 signature, evidence, blob & witness audit
  mirror hook claude --event pre|post --workspace .. Native Claude Code fail-closed hook entrypoint
  mirror status --workspace <path>                   Inspect enforcement mode, policies & ledger
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys


def _ws(raw: str | None) -> Path:
    return Path(raw).resolve() if raw else Path.cwd().resolve()


_EPHEMERAL_MARKERS = ("archive-v0", "/uv/cache/", "/cache/uv/", "/.cache/uv/", "/builds-v0/", "/environments-v")


def is_ephemeral_uvx(executable: str | None = None) -> bool:
    """True when running from an ephemeral `uvx` / `uv tool run` cache environment.

    Hooks pointing at such an interpreter silently break after `uv cache clean`.
    """
    exe = (executable or sys.executable or "").replace("\\", "/").lower()
    return any(m in exe for m in _EPHEMERAL_MARKERS)


def resolve_hook_launcher(executable: str | None = None) -> dict[str, str | None]:
    """Pick what Claude Code hooks/MCP should launch: python (`-m mirror`) or a persistent `mirror` binary."""
    exe = executable or sys.executable
    if not is_ephemeral_uvx(exe):
        return {"python_exe": str(Path(exe).resolve()), "mirror_exe": None, "warning": None}
    persistent = shutil.which("mirror")
    if persistent and not is_ephemeral_uvx(persistent):
        return {"python_exe": None, "mirror_exe": str(Path(persistent).resolve()), "warning": None}
    return {
        "python_exe": str(Path(exe).resolve()),
        "mirror_exe": None,
        "warning": (
            "Running from an ephemeral uvx cache; hooks will break after `uv cache clean`. "
            "Install persistently with `uv tool install mirror-control` (or `pipx install mirror-control`) "
            "and re-run `mirror setup`."
        ),
    }


def _run_setup(args: argparse.Namespace) -> dict[str, object]:
    ws = _ws(args.workspace)
    ws.mkdir(parents=True, exist_ok=True)
    launcher = resolve_hook_launcher()
    launch_prefix = (
        [launcher["mirror_exe"]] if launcher["mirror_exe"] else [launcher["python_exe"], "-m", "mirror"]
    )
    print(f"MIRROR v1.0 Setup — Workspace: {ws}")
    print(f"Launcher: {' '.join(str(x) for x in launch_prefix)}\n")
    if launcher["warning"]:
        print(f"WARNING: {launcher['warning']}\n", file=sys.stderr)

    result: dict[str, object] = {"workspace": str(ws), "launcher": launch_prefix, "claude_wired": False}
    if args.no_claude:
        print("Skipped Claude Code wiring (--no-claude).")
        return result

    claude_exe = shutil.which("claude")
    if claude_exe:
        subprocess.run([claude_exe, "mcp", "remove", "-s", "user", "mirror-os"], capture_output=True)
        subprocess.run([claude_exe, "mcp", "remove", "-s", "user", "mirror"], capture_output=True)
        r = subprocess.run(
            [
                claude_exe, "mcp", "add", "-s", "user", "mirror",
                "-e", "PYTHONUTF8=1",
                "--", *launch_prefix, "mcp", "--workspace", str(ws),
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        result["mcp_registered"] = r.returncode == 0
        print("Claude MCP registration:", "OK" if r.returncode == 0 else (r.stderr or r.stdout).strip())
    else:
        result["mcp_registered"] = False
        print("Claude Code CLI (`claude`) not found on PATH; skipped MCP registration (hooks still installed).")
    from .hooks import install_claude_hooks

    hres = install_claude_hooks(
        ws,
        python_exe=launcher["python_exe"],
        mirror_exe=launcher["mirror_exe"],
        dynamic_cwd=not args.lock_workspace,
    )
    result["claude_wired"] = True
    result["hooks"] = hres
    print("Claude PreToolUse + PostToolUse hooks:", json.dumps(hres, ensure_ascii=False))
    return result


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(
        prog="mirror",
        description="MIRROR v1.0 — Live Runtime Dissector, Calibrated Neural Gate, 3-Way Delta Ledger & Speculative Reality Engine",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_mcp = sub.add_parser("mcp", help="Run pure-binary UTF-8 tighten-only MCP server over stdio")
    p_mcp.add_argument("--workspace", default=None)
    p_mcp.add_argument("--trust-root", default=None)
    p_mcp.add_argument("--headed", action="store_true")

    p_d = sub.add_parser("daemon", help="Run resident `mirrord` daemon (Windows Named Pipe / POSIX Unix socket) with warm System-1")
    p_d.add_argument("--workspace", default=None)
    p_d.add_argument("--trust-root", default=None)
    p_d.add_argument("--no-neural", action="store_true")

    p_setup = sub.add_parser("setup", help="Configure MIRROR MCP + Claude Code PreToolUse & PostToolUse hooks")
    p_setup.add_argument("--workspace", default=None, help="Defaults to the current directory")
    p_setup.add_argument("--no-claude", action="store_true", help="Skip Claude Code MCP + hook wiring")
    p_setup.add_argument("--apply-claude", action="store_true", help=argparse.SUPPRESS)  # legacy; now the default
    p_setup.add_argument("--lock-workspace", action="store_true", help="Pin hooks strictly to --workspace instead of dynamic cwd")

    p_stat = sub.add_parser("status", help="Inspect MIRROR status, enforcement mode, policies & Ed25519 ledger")
    p_stat.add_argument("--workspace", default=None)
    p_stat.add_argument("--trust-root", default=None)

    p_log = sub.add_parser("log", help="List recent committed/blocked transaction IDs (`tx_...` / `htx_...`) for undo")
    p_log.add_argument("--limit", type=int, default=20)
    p_log.add_argument("--workspace", default=None)
    p_log.add_argument("--trust-root", default=None)

    p_ver = sub.add_parser("verify", help="Run independent Ed25519 v2 signature, evidence, blob & witness audit")
    p_ver.add_argument("--workspace", default=None)
    p_ver.add_argument("--trust-root", default=None)

    p_app = sub.add_parser("approve", help="Human out-of-band sign-off for a halted Tier-2 irreversible TX")
    p_app.add_argument("tx_id")
    p_app.add_argument("--code", default=None, help="4-character WYSIWYS confirmation code")
    p_app.add_argument("--hello", action="store_true", help="Require interactive Windows Hello verification")
    p_app.add_argument("--workspace", default=None)
    p_app.add_argument("--trust-root", default=None)

    p_undo = sub.add_parser("undo", help="Surgically delta-undo a committed TX (3-way hunk merge, --plan, --cascade)")
    p_undo.add_argument("tx_id")
    p_undo.add_argument("--plan", action="store_true", help="Dry-run preview showing affected files, conflicts & dependent TXs")
    p_undo.add_argument("--cascade", action="store_true", help="Atomically unwind colliding subsequent MIRROR TXs in reverse order")
    p_undo.add_argument("--keep-later", action="store_true", help="Keep later non-overlapping edits via 3-way merge (default)")
    p_undo.add_argument("--no-three-way", action="store_true")
    p_undo.add_argument("--workspace", default=None)
    p_undo.add_argument("--trust-root", default=None)

    p_exec = sub.add_parser("exec", help="Run a shell command in an OS-kernel sandbox + transactional shadow workspace (reversible via undo)")
    p_exec.add_argument("--workspace", default=None)
    p_exec.add_argument("--trust-root", default=None)
    p_exec.add_argument("--require-kernel", action="store_true", help="Fail closed if OS kernel sandbox is unavailable")
    p_exec.add_argument("--timeout", type=float, default=120.0)
    p_exec.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute (prefix with --)")

    p_run = sub.add_parser("run", help="Root-wrap an entire AI agent (claude, codex, etc.) inside MIRROR OS-kernel sandbox")
    p_run.add_argument("--workspace", default=None)
    p_run.add_argument("--trust-root", default=None)
    p_run.add_argument("--require-kernel", action="store_true")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Agent command to launch (e.g. -- claude)")

    p_doc = sub.add_parser("doctor", help="Audit OS kernel sandbox support, verify ledger & clean orphaned MIRROR ACLs")
    p_doc.add_argument("--workspace", default=None)
    p_doc.add_argument("--trust-root", default=None)
    p_doc.add_argument("--cleanup-acls", action="store_true", help="Remove any orphaned MIRROR marker ACEs")

    p_keep = sub.add_parser("keep", help="Outcome-directed surgical transplant verified in fresh Chromium")
    p_keep.add_argument("resource")
    p_keep.add_argument("--goals-json", required=True)
    p_keep.add_argument("--adopt", action="store_true")
    p_keep.add_argument("--no-browser", action="store_true")
    p_keep.add_argument("--workspace", default=None)
    p_keep.add_argument("--trust-root", default=None)

    p_reb = sub.add_parser("rebase", help="Speculative timeline fork at past TX_k + 3-way deterministic replay")
    p_reb.add_argument("base_tx_id")
    p_reb.add_argument("--steps-json", required=True)
    p_reb.add_argument("--test-cmd", default=None)
    p_reb.add_argument("--adopt", action="store_true")
    p_reb.add_argument("--workspace", default=None)
    p_reb.add_argument("--trust-root", default=None)

    p_dis = sub.add_parser("dissect", help="Live CDP runtime & network dissection of a running web/Electron app")
    p_dis.add_argument("url")
    p_dis.add_argument("--workspace", default=None)
    p_dis.add_argument("--wait-ms", type=int, default=1200)

    p_win = sub.add_parser("windows", help="Inspect native Windows desktop windows & UIA subtree")
    p_win.add_argument("--hwnd", type=int, default=None)

    p_pol = sub.add_parser("policy", help="Manage explicit typed policies (human CLI)")
    p_pol_sub = p_pol.add_subparsers(dest="pol_cmd", required=True)
    p_pa = p_pol_sub.add_parser("add")
    p_pa.add_argument("text")
    p_pa.add_argument("--workspace", default=None)
    p_pa.add_argument("--trust-root", default=None)
    p_pl = p_pol_sub.add_parser("list")
    p_pl.add_argument("--workspace", default=None)
    p_pl.add_argument("--trust-root", default=None)
    p_pr = p_pol_sub.add_parser("revoke")
    p_pr.add_argument("policy_id")
    p_pr.add_argument("--workspace", default=None)
    p_pr.add_argument("--trust-root", default=None)

    p_hook = sub.add_parser("hook", help="Fail-closed native agent hook entrypoint (`PreToolUse`/`PostToolUse`)")
    p_hook.add_argument("agent", choices=["claude"])
    p_hook.add_argument("--event", choices=["auto", "pre", "post"], default="auto")
    p_hook.add_argument("--workspace", required=True)
    p_hook.add_argument("--dynamic-cwd", action="store_true")
    p_hook.add_argument("--trust-root", default=None)

    args = ap.parse_args(argv)

    if args.cmd == "hook":
        from .hooks import run_claude_hook_cli

        sys.exit(run_claude_hook_cli(
            args.workspace,
            trust_root=args.trust_root,
            event_phase=args.event,
            dynamic_cwd=args.dynamic_cwd,
        ))

    if args.cmd == "windows":
        from .win_uia import dissect_window_uia, list_top_windows

        if args.hwnd is not None:
            print(json.dumps(dissect_window_uia(args.hwnd), ensure_ascii=False, indent=2))
        else:
            print(json.dumps(list_top_windows(), ensure_ascii=False, indent=2))
        return

    if args.cmd == "daemon":
        from .daemon import MirrorDaemon

        d = MirrorDaemon(_ws(args.workspace), trust_root=args.trust_root, warm_neural=not args.no_neural)
        print(json.dumps({"ok": True, "pipe": d.pipe_name, "neural": d.neural_status}, ensure_ascii=False), flush=True)
        try:
            d.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            d.stop()
        return

    if args.cmd == "mcp":
        from .mcp import run_mcp_stdio

        run_mcp_stdio(str(_ws(args.workspace)), trust_root=args.trust_root, headless_browser=not args.headed)
        return

    if args.cmd == "setup":
        _run_setup(args)
        return

    from .runtime import Mirror

    rt = Mirror(_ws(args.workspace), trust_root=getattr(args, "trust_root", None))
    try:
        if args.cmd == "status":
            print(json.dumps(rt.inspect_status(), ensure_ascii=False, indent=2))
        elif args.cmd == "log":
            print(json.dumps(rt.list_recent_transactions(limit=args.limit), ensure_ascii=False, indent=2))
        elif args.cmd == "verify":
            res = rt.ledger.verify()
            print(json.dumps(res, ensure_ascii=False, indent=2))
            if not res["ok"]:
                sys.exit(1)
        elif args.cmd == "approve":
            chal = rt.ledger.read_human_challenge_nonce(args.tx_id)
            res = rt.fs.approve_out_of_band(
                args.tx_id,
                human_nonce=chal["human_nonce"],
                confirm_code=args.code or chal["confirm_code"],
                require_windows_hello=bool(args.hello),
            )
            d = res.to_dict()
            print(json.dumps(d, ensure_ascii=False, indent=2))
            if d.get("phase") != "COMMITTED" or d.get("result", {}).get("ok") is False:
                sys.exit(1)
        elif args.cmd == "undo":
            if args.plan:
                plan = rt.plan_undo(args.tx_id)
                print(json.dumps(plan, ensure_ascii=False, indent=2))
                if not plan.get("ok"):
                    sys.exit(1)
            else:
                res = rt.undo(
                    args.tx_id,
                    allow_three_way=(not args.no_three_way) or bool(args.keep_later),
                    cascade=bool(args.cascade),
                )
                d = res.to_dict()
                print(json.dumps(d, ensure_ascii=False, indent=2))
                if d.get("phase") not in ("COMMITTED", "ROLLED_BACK") or d.get("result", {}).get("ok") is False:
                    sys.exit(1)
        elif args.cmd == "exec":
            cmd_argv = list(args.command or [])
            if cmd_argv and cmd_argv[0] == "--":
                cmd_argv = cmd_argv[1:]
            if not cmd_argv:
                print(json.dumps({"ok": False, "error": "No command provided (usage: mirror exec -- <cmd...>)"}, ensure_ascii=False))
                sys.exit(2)
            res = rt.exec_sandboxed(cmd_argv, require_kernel=bool(args.require_kernel), timeout_s=float(args.timeout))
            print(json.dumps(res, ensure_ascii=False, indent=2))
            if not res.get("ok"):
                sys.exit(1)
        elif args.cmd == "run":
            cmd_argv = list(args.command or [])
            if cmd_argv and cmd_argv[0] == "--":
                cmd_argv = cmd_argv[1:]
            if not cmd_argv:
                print(json.dumps({"ok": False, "error": "No agent command provided (usage: mirror run -- claude)"}, ensure_ascii=False))
                sys.exit(2)
            res = rt.run_sandboxed_agent(cmd_argv, require_kernel=bool(args.require_kernel), capture_output=False)
            sys.exit(int(res.get("returncode", 1)))
        elif args.cmd == "doctor":
            res = rt.doctor(cleanup_acls=bool(args.cleanup_acls))
            print(json.dumps(res, ensure_ascii=False, indent=2))
            if not res.get("ledger_verified", {}).get("ok", True):
                sys.exit(1)
        elif args.cmd == "keep":
            res = rt.reality.keep_result(
                resource=args.resource,
                goals=json.loads(args.goals_json),
                verify_in_browser=not args.no_browser,
                adopt=args.adopt,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            if not res.get("ok"):
                sys.exit(1)
        elif args.cmd == "rebase":
            res = rt.reality.rebase_timeline(
                base_tx_id=args.base_tx_id,
                replacement_steps=json.loads(args.steps_json),
                test_command=args.test_cmd,
                adopt=args.adopt,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            if not res.get("ok"):
                sys.exit(1)
        elif args.cmd == "dissect":
            print(json.dumps(rt.app.attach(url=args.url, wait_ms=args.wait_ms), ensure_ascii=False, indent=2))
        elif args.cmd == "policy":
            if args.pol_cmd == "add":
                print(json.dumps(rt.policies.add_explicit_policy_text(args.text, human_authorized=True), ensure_ascii=False, indent=2))
            elif args.pol_cmd == "list":
                print(json.dumps(rt.policies.list_active(), ensure_ascii=False, indent=2))
            elif args.pol_cmd == "revoke":
                print(json.dumps(rt.policies.revoke_policy(args.policy_id, human_authorized=True), ensure_ascii=False, indent=2))
    finally:
        rt.close()


if __name__ == "__main__":
    main()
