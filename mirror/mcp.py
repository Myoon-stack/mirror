"""Authority-Separated Pure-Binary UTF-8 LF MCP JSON-RPC 2.0 Server for MIRROR v1.0.

Security properties (hardened per Round-2 War Room):
  - Pure binary UTF-8 + LF framing (`sys.stdin.buffer` / `sys.stdout.buffer`): immune to Windows CP949.
  - **Authority Separation**: `mirror_policy` over MCP is STRICTLY **TIGHTEN-ONLY** (`add` new rules,
    `list` active rules). `revoke`, `supersede`, and raw caller-supplied `explicit_rules` are
    FORBIDDEN over MCP — only human out-of-band CLI (`mirror policy revoke <id>`) can relax rules!
  - Out-of-band Tier-2 approval: secret nonce NEVER returned in MCP JSON!
  - Exposes MIRROR's Speculative Reality primitives (`mirror_keep` & `mirror_rebase`) alongside
    live app dissection, surgical 3-way hunk undo, and independent offline verification!
"""
from __future__ import annotations

import json
import sys
from typing import Any

from .runtime import Mirror

PROTOCOL_VERSION = "2024-11-05"

MCP_INSTRUCTIONS = """You are connected to MIRROR v1.0 — a live runtime dissector, calibrated semantic gate, surgical 3-way delta ledger, and Speculative Reality Engine.

Operating Contract:
1. `mirror_inspect`: Check active policies, enforcement mode, ledger verification status, receipts, or live app state.
2. `mirror_policy`: **TIGHTEN-ONLY** (`add` new user rules or `list` active rules). You CANNOT revoke or weaken existing rules via MCP; only the user can run `mirror policy revoke <id>` out-of-band.
3. `mirror_dissect`: Attach CDP to a live web/Electron app (0 screenshots, strict-CSP safe), dissect React Fiber / Redux / Vue / Shadow DOM / Network APIs, compile demonstrated gestures (`begin_demo` -> `compile_demo`), or run a **speculative network dry-run** (`speculative_dry_run`).
4. `mirror_invoke`: Execute policy-gated, Ed25519-signed transactions on `fs` or `app`.
   - If `phase == "AWAITING_APPROVAL"`: STOP. Never attempt to run `mirror approve` yourself. Show the user the exact out-of-band command and 4-char WYSIWYS confirm code.
   - If `phase == "BLOCKED"` or `"UNCERTAIN"`: Read `gate_verdicts` (OKLab ΔEOK / PathGuard / Neural System-1) and adjust cleanly.
5. `mirror_undo`: Surgically delta-undo a committed TX (`fs`, `hook_fs`, or `app`). Supports **3-way surgical hunk undo** preserving non-overlapping human edits in the same file!
6. `mirror_reality`: Speculative Reality Engine:
   - `keep`: Outcome-directed surgical transplant ("keep spacing from TX1, typography from TX2, and current human copy") verified in a fresh Chromium session with strict CAS adoption!
   - `rebase`: Fork workspace at TX_k, apply revised edit, deterministically replay TX_{k+1}..TX_n via 3-way hunk merge, verify in shadow fork, and preview or adopt atomically!
7. `mirror_verify`: Run independent offline Ed25519 signature, evidence completeness, CoW blob, and witness head audit.
"""

TOOLS: list[dict[str, Any]] = [
    {
        "name": "mirror_inspect",
        "description": "Inspect MIRROR status, active policies, enforcement mode, Ed25519 ledger health, receipts, pending approvals, or attached live app state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "enum": ["status", "receipts", "app_state", "app_export", "desktop_windows"], "default": "status"},
                "limit": {"type": "integer", "default": 20},
            },
        },
    },
    {
        "name": "mirror_dissect",
        "description": "Attach CDP to a live web/Electron app (0 screenshots, strict-CSP safe), dissect React/Redux/Vue/Shadow-DOM/Network internals, compile demonstrated gestures, or run a speculative network dry-run.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["attach", "dissect", "begin_demo", "compile_demo", "speculative_dry_run"], "default": "attach"},
                "url": {"type": "string"},
                "cdp_url": {"type": "string"},
                "wait_ms": {"type": "integer", "default": 1200},
                "command_name": {"type": "string"},
                "url_pattern": {"type": "string"},
                "mock_response": {"type": "object"},
                "trigger_selector": {"type": "string"},
            },
        },
    },
    {
        "name": "mirror_invoke",
        "description": "Execute a policy-gated, Ed25519-signed, delta-journaled transaction on `fs` or `app`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "surface": {"type": "string", "enum": ["fs", "app"]},
                "intent": {"type": "string"},
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "op": {"type": "string"},
                            "args": {"type": "object"},
                        },
                        "required": ["op"],
                    },
                },
                "command": {"type": "string"},
                "args": {"type": "object"},
            },
            "required": ["surface", "intent"],
        },
    },
    {
        "name": "mirror_undo",
        "description": "Surgically delta-undo a committed FS, native-hook, or Live App TX by `tx_id` (supports 3-way surgical hunk merge preserving unrelated human edits in the same file).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tx_id": {"type": "string"},
                "allow_three_way": {"type": "boolean", "default": True},
            },
            "required": ["tx_id"],
        },
    },
    {
        "name": "mirror_reality",
        "description": "Speculative Reality Engine: `keep` (outcome-directed surgical transplant verified in fresh Chromium) or `rebase` (fork at past TX_k, revise, deterministically replay TX_{k+1}..TX_n, verify & adopt with CAS).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["keep", "rebase"]},
                "resource": {"type": "string"},
                "goals": {"type": "array", "items": {"type": "object"}},
                "base_tx_id": {"type": "string"},
                "replacement_steps": {"type": "array", "items": {"type": "object"}},
                "adopt": {"type": "boolean", "default": False},
                "verify_in_browser": {"type": "boolean", "default": True},
            },
            "required": ["action"],
        },
    },
    {
        "name": "mirror_verify",
        "description": "Independently verify Ed25519 v2 signatures, complete evidence digests, CoW blobs, witness head, or a policy's UTF-8 byte-span citation.",
        "inputSchema": {
            "type": "object",
            "properties": {"policy_id": {"type": "string"}},
        },
    },
    {
        "name": "mirror_policy",
        "description": "TIGHTEN-ONLY policy interface (`add` or `list`). Revoking or weakening policies is forbidden over MCP and requires human out-of-band CLI.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["add", "list"], "default": "list"},
                "text": {"type": "string"},
            },
        },
    },
]

PROMPTS: list[dict[str, Any]] = [
    {
        "name": "mirror_operating_guide",
        "description": "Load the MIRROR v1.0 operating contract (dissect, tighten-only policy, invoke, 3-way undo, keep/rebase, verify).",
        "arguments": [],
    }
]


class MirrorMCPDispatcher:
    def __init__(self, rt: Mirror):
        self.rt = rt

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        if method == "notifications/initialized" or (req_id is None and str(method).startswith("notifications/")):
            return None

        try:
            if method == "initialize":
                c_proto = params.get("protocolVersion")
                result = {
                    "protocolVersion": c_proto if isinstance(c_proto, str) and c_proto else PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}, "prompts": {"listChanged": False}},
                    "serverInfo": {"name": "mirror", "version": "1.0.0"},
                    "instructions": MCP_INSTRUCTIONS,
                }
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                data = self._call_tool(params["name"], params.get("arguments") or {})
                result = {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}]}
            elif method == "prompts/list":
                result = {"prompts": PROMPTS}
            elif method == "prompts/get":
                if params.get("name") != "mirror_operating_guide":
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Unknown prompt"}}
                result = {
                    "description": PROMPTS[0]["description"],
                    "messages": [{"role": "user", "content": {"type": "text", "text": MCP_INSTRUCTIONS}}],
                }
            elif method == "resources/list":
                result = {"resources": []}
            elif method == "resources/templates/list":
                result = {"resourceTemplates": []}
            elif method == "ping":
                result = {}
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown method: {method}"}}
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": f"{type(exc).__name__}: {exc}"}}

    def _call_tool(self, name: str, args: dict[str, Any]) -> Any:
        if name == "mirror_inspect":
            tgt = args.get("target", "status")
            if tgt == "status":
                return self.rt.inspect_status()
            if tgt == "receipts":
                return self.rt.ledger.list_receipts(limit=int(args.get("limit", 20)))
            if tgt == "app_state":
                return self.rt.app.project_state()
            if tgt == "app_export":
                return self.rt.app.export_scene_independent()
            if tgt == "desktop_windows":
                from .win_uia import list_top_windows
                return list_top_windows()
            raise ValueError(f"Unknown inspect target: {tgt}")

        if name == "mirror_dissect":
            act = args.get("action", "attach")
            if act == "attach":
                return self.rt.app.attach(url=args.get("url"), cdp_url=args.get("cdp_url"), wait_ms=int(args.get("wait_ms", 1200)))
            if act == "dissect":
                return self.rt.app.dissect()
            if act == "begin_demo":
                return self.rt.app.begin_demo()
            if act == "compile_demo":
                return self.rt.app.compile_demo(command_name=args.get("command_name"))
            if act == "speculative_dry_run":
                return self.rt.app.speculative_network_dry_run(
                    url_pattern=str(args.get("url_pattern", "*")),
                    mock_response=args.get("mock_response") or {"status": 200, "body": {"ok": True, "speculative": True}},
                    trigger_selector=args.get("trigger_selector"),
                )
            raise ValueError(f"Unknown dissect action: {act}")

        if name == "mirror_invoke":
            surf = args["surface"]
            intent = args["intent"]
            if surf == "fs":
                return self.rt.fs.execute_steps(intent=intent, steps=args.get("steps") or []).to_dict()
            if surf == "app":
                return self.rt.app.invoke(args["command"], args.get("args") or {}, intent=intent).to_dict()
            raise ValueError(f"Unknown surface: {surf}")

        if name == "mirror_undo":
            return self.rt.undo(args["tx_id"], allow_three_way=bool(args.get("allow_three_way", True))).to_dict()

        if name == "mirror_reality":
            act = args["action"]
            if act == "keep":
                return self.rt.reality.keep_result(
                    resource=str(args["resource"]),
                    goals=args.get("goals") or [],
                    verify_in_browser=bool(args.get("verify_in_browser", True)),
                    adopt=bool(args.get("adopt", False)),
                )
            if act == "rebase":
                return self.rt.reality.rebase_timeline(
                    base_tx_id=str(args["base_tx_id"]),
                    replacement_steps=args.get("replacement_steps") or [],
                    adopt=bool(args.get("adopt", False)),
                )
            raise ValueError(f"Unknown reality action: {act}")

        if name == "mirror_verify":
            if args.get("policy_id"):
                return self.rt.policies.verify_citation(args["policy_id"])
            return self.rt.ledger.verify()

        if name == "mirror_policy":
            act = args.get("action", "list")
            if act == "list":
                return {"policies": self.rt.policies.list_active()}
            if act == "add":
                # STRICTLY TIGHTEN-ONLY over MCP!
                return self.rt.policies.add_explicit_policy_text(
                    args["text"],
                    explicit_rules=None,
                    allow_supersede=False,
                    human_authorized=False,
                )
            if act == "revoke":
                raise PermissionError(
                    "Authority separation: `mirror_policy(action='revoke')` is FORBIDDEN over MCP. "
                    "Only the human can revoke policies via out-of-band CLI: `mirror policy revoke <policy_id>`."
                )
            raise ValueError(f"Unknown policy action: {act}")

        raise ValueError(f"Unknown MCP tool: {name}")


def run_mcp_stdio(workspace: str, trust_root: str | None = None, *, headless_browser: bool = True) -> None:
    rt = Mirror(workspace, trust_root=trust_root, headless_browser=headless_browser)
    disp = MirrorMCPDispatcher(rt)
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer
    try:
        while True:
            raw_line = stdin_buf.readline()
            if not raw_line:
                break
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                req = json.loads(text)
            except Exception as exc:
                sys.stderr.write(f"[MIRROR MCP] Ignored invalid JSON: {exc}\n")
                sys.stderr.flush()
                continue
            resp = disp.handle_request(req)
            if resp is not None:
                stdout_buf.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                stdout_buf.flush()
    finally:
        rt.close()
