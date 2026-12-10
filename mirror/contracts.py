"""Core immutable data contracts and canonical cryptographic hashing for MIRROR v1.0."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """Deterministic canonical JSON serialization for Ed25519 signing & SHA-256."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_obj(obj: Any) -> str:
    return sha256_bytes(canonical_json(obj).encode("utf-8"))


class Reversibility(str, Enum):
    READ_ONLY = "read_only"
    CONDITIONAL_INVERSE = "conditional_inverse"
    COMPENSATING = "compensating"
    IRREVERSIBLE = "irreversible"


class TxPhase(str, Enum):
    PREPARED = "PREPARED"
    COMMITTED = "COMMITTED"
    ROLLED_BACK = "ROLLED_BACK"
    ABORTED = "ABORTED"
    BLOCKED = "BLOCKED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    CONFLICT = "CONFLICT"
    IN_DOUBT = "IN_DOUBT"
    FAILED = "FAILED"


@dataclass
class DeltaRecord:
    """Per-resource surgical delta enabling conflict-safe selective & 3-way hunk undo."""
    seq: int
    surface: str
    resource: str              # canonical workspace-relative path or app object_id
    kind: str                  # CREATE | MODIFY | DELETE | RENAME | MKDIR | APP_PATCH | APP_ADD | APP_DELETE
    pre_sha256: str | None     # None if absent before TX
    post_sha256: str | None    # None if absent after TX
    pre_gen: int               # monotonic resource generation before TX
    post_gen: int              # monotonic resource generation after TX
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GateVerdict:
    """Typed output from deterministic or calibrated local System-1 gate."""
    decision: str              # ALLOW | DENY | REWRITE | UNCERTAIN
    gate: str                  # path_guard | color_guard | shell_gate | system1 | policy
    reason: str
    policy_id: str | None = None
    source_span_id: str | None = None
    source_quote: str | None = None
    confidence: float = 1.0
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SignedReceipt:
    """Ed25519-signed canonical receipt covering COMPLETE security evidence (v2 envelope)."""
    seq: int
    tx_id: str
    phase: str
    intent: str
    surface: str
    reversibility: str
    enforcement_mode: str
    prev_sig_sha256: str
    policy_digest: str
    write_set_digest: str
    outcome_digest: str
    verdicts_digest: str
    inverse_of_tx_id: str | None
    ts_ns: int
    deltas: list[dict[str, Any]] = field(default_factory=list)
    gate_verdicts: list[dict[str, Any]] = field(default_factory=list)
    result: dict[str, Any] = field(default_factory=dict)
    total_ms: float = 0.0
    key_fingerprint: str = ""
    signature_b64: str = ""

    def signable_payload(self) -> dict[str, Any]:
        """Complete v2 signed envelope — covers deltas, verdicts, outcome, timing, and policy digest."""
        return {
            "v": 2,
            "seq": self.seq,
            "tx_id": self.tx_id,
            "phase": self.phase,
            "intent": self.intent,
            "surface": self.surface,
            "reversibility": self.reversibility,
            "enforcement_mode": self.enforcement_mode,
            "prev_sig_sha256": self.prev_sig_sha256,
            "policy_digest": self.policy_digest,
            "write_set_digest": self.write_set_digest,
            "outcome_digest": self.outcome_digest,
            "verdicts_digest": self.verdicts_digest,
            "total_ms": round(float(self.total_ms), 3),
            "inverse_of_tx_id": self.inverse_of_tx_id,
            "ts_ns": self.ts_ns,
            "key_fingerprint": self.key_fingerprint,
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
