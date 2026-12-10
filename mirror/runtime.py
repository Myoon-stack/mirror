"""Unified `Mirror` Runtime wiring ExternalLedger, PolicyStore, DeltaFS, LiveAppDissector & SpeculativeRealityEngine."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .contracts import SignedReceipt
from .delta_fs import DeltaFS
from .dissector import LiveAppDissector
from .exec_engine import TransactionalShellExecutor
from .gates.policy_store import PolicyStore
from .gates.system1 import LocalSystem1
from .hooks import AgentHookEnforcer, detect_enforcement_mode
from .ledger import ExternalLedger
from .reality import SpeculativeRealityEngine
from .sandbox import doctor_audit_and_cleanup


class Mirror:
    """Single clean control plane: External Ed25519 Ledger + Policies + DeltaFS + Kernel Sandbox + Dissector + Reality Engine."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        trust_root: str | Path | None = None,
        headless_browser: bool = True,
        use_neural_system1: bool | None = None,
        lock_workspace: bool = False,
    ):
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.enforcement_mode = detect_enforcement_mode()

        self.ledger = ExternalLedger(self.workspace_root, trust_root=trust_root)
        self.policies = PolicyStore(self.ledger)
        self.system1 = LocalSystem1(use_neural=use_neural_system1)
        self.fs = DeltaFS(
            self.workspace_root,
            self.ledger,
            self.policies,
            enforcement_mode=self.enforcement_mode,
            system1=self.system1,
        )
        self.app = LiveAppDissector(
            self.ledger,
            self.policies,
            headless=headless_browser,
            enforcement_mode=self.enforcement_mode,
            system1=self.system1,
        )
        self.hooks = AgentHookEnforcer(
            self.workspace_root, self.ledger, self.policies, system1=self.system1, lock_workspace=lock_workspace,
        )
        self.executor = TransactionalShellExecutor(
            self.workspace_root, self.ledger, self.policies, system1=self.system1,
        )
        self.reality = SpeculativeRealityEngine(
            self.workspace_root, self.ledger, self.policies, self.fs, system1=self.system1
        )
        # Reconcile any interrupted PREPARED transactions on startup
        self.startup_recovery = self.fs.recover_in_doubt()

    def close(self) -> None:
        self.app.close()
        self.ledger.close()

    def undo(
        self,
        tx_id: str,
        *,
        allow_three_way: bool = True,
        cascade: bool = False,
    ) -> SignedReceipt:
        """Route surgical selective / 3-way hunk / causal cascade undo cleanly."""
        target = self.ledger.get_committed_tx(tx_id)
        if target is not None and target.get("surface") == "app":
            return self.app.undo_app_tx(tx_id)
        if cascade:
            return self.fs.undo_tx_cascade(tx_id)
        return self.fs.undo_tx(tx_id, allow_three_way=allow_three_way)

    def plan_undo(self, tx_id: str) -> dict[str, Any]:
        return self.fs.plan_undo(tx_id)

    def exec_sandboxed(self, argv: list[str], *, require_kernel: bool = False, timeout_s: float = 120.0) -> dict[str, Any]:
        return self.executor.exec_command(argv, require_kernel=require_kernel, timeout_s=timeout_s)

    def run_sandboxed_agent(self, argv: list[str], *, require_kernel: bool = False, capture_output: bool = False, timeout_s: float = 0.0) -> dict[str, Any]:
        return self.executor.run_agent(argv, require_kernel=require_kernel, capture_output=capture_output, timeout_s=timeout_s)

    def doctor(self, *, cleanup_acls: bool = False) -> dict[str, Any]:
        res = doctor_audit_and_cleanup(self.workspace_root, self.ledger.trust_root, cleanup=cleanup_acls)
        res["ledger_verified"] = self.ledger.verify()
        return res

    def list_recent_transactions(self, limit: int = 15) -> list[dict[str, Any]]:
        rows = self.ledger.list_receipts(limit=limit * 3)
        out = []
        for r in rows:
            if r["phase"] in ("COMMITTED", "BLOCKED", "CONFLICT"):
                out.append({
                    "seq": r["seq"],
                    "tx_id": r["tx_id"],
                    "phase": r["phase"],
                    "surface": r["surface"],
                    "intent": r["intent"],
                    "resources": [d["resource"] for d in r.get("deltas", [])],
                    "inverse_of": r.get("inverse_of_tx_id"),
                })
            if len(out) >= limit:
                break
        return out

    def inspect_status(self) -> dict[str, Any]:
        return {
            "product": "MIRROR",
            "version": "1.0.0",
            "workspace": str(self.workspace_root),
            "trust_root": str(self.ledger.trust_root),
            "enforcement_mode": self.enforcement_mode,
            "key_fingerprint": self.ledger.key_fingerprint,
            "public_key_b64": self.ledger.pub_key_b64,
            "ledger_verified": self.ledger.verify(),
            "active_policies": self.policies.list_active(),
            "recent_transactions": self.list_recent_transactions(limit=10),
            "pending_out_of_band_approvals": self.ledger.list_pending_approvals(),
            "app_attached": self.app.page is not None,
            "app_origin": self.app.origin_key or None,
            "compiled_app_commands": list(self.app.compiled_commands.keys()),
            "startup_recovery": self.startup_recovery,
        }
