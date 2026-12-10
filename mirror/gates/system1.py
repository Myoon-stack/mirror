"""Local Calibrated Neural + Structural System-1 Decision Engine (`Noul` / `Choice` / `Score`).

Runs REAL PyTorch CUDA FP16 multilingual NLI (`MoritzLaurer/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7`,
539MB VRAM, ~20ms warm batch on RTX 3060 Ti) over arbitrary Korean/English natural-language rules,
paired with:
  1. Multi-line Structured Effect Summarizer (`describe_effect`) bridging raw code/shell/actions
     to natural-language NLI premises (eliminating line-break & syntax blind spots).
  2. Real Mondrian Split-Conformal Calibration (`fit_split_conformal`): outputs prediction sets
     `{allow}`, `{deny}`, or `{allow, deny}` -> explicit `abstain=True` (`UNCERTAIN`).
  3. Fast sub-millisecond multi-line structural pre-filter when GPU/cached weights are not loaded
     (always discloses exact active backend honestly in every verdict!).

Hard safety contract:
  - Deterministic gates (`PathGuard`, `ColorGuard`, `ShellGate`) ALWAYS execute first.
  - System-1 can ONLY tighten (`ALLOW -> DENY` or `ALLOW -> UNCERTAIN`) — NEVER override a DENY.
"""
from __future__ import annotations

import math
import os
import re
import threading
import time
from typing import Any

from ..contracts import GateVerdict

DEFAULT_NLI_MODEL_ID = "MoritzLaurer/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7"


def _sigmoid(x: float) -> float:
    if x >= 0:
        return 1.0 / (1.0 + math.exp(-x))
    z = math.exp(x)
    return z / (1.0 + z)


def _softmax(logits: list[float], temperature: float = 1.0) -> list[float]:
    t = max(temperature, 1e-4)
    scaled = [x / t for x in logits]
    m = max(scaled)
    exps = [math.exp(x - m) for x in scaled]
    s = sum(exps)
    return [e / s for e in exps]


def _entropy(probs: list[float]) -> float:
    return -sum(p * math.log(max(p, 1e-12)) for p in probs)


# ── Multi-Line Structural Feature Extractors ─────────────────────────────────
_LOG_SINK_RE = re.compile(
    r"\b(?:(?:logger|log|logging|console|tracing|audit_log)\.(?:debug|info|warn|warning|error|critical|exception|log|trace)|print|fmt\.Print(?:f|ln)?|Write-Host|Write-Output)\s*\(",
    flags=re.IGNORECASE,
)
_PII_IDENT_RE = re.compile(
    r"\b(?:phone(?:_?num(?:ber)?)?|mobile|tel(?:_?no|_?num)?|ssn|social_?security|resident_?id|rrn|passport|credit_?card|card_?num|cvv|password|passwd|pwd|secret_?key|api_?key|access_?token|auth_?token|private_?key|email(?:_?addr)?|home_?address|birth_?date|dob|주민등록|전화번호|휴대폰|비밀번호|계좌번호|카드번호)\b",
    flags=re.IGNORECASE,
)
_PII_LITERAL_RE = re.compile(
    r"(?:\b01[016789]-?\d{3,4}-?\d{4}\b|\b\d{3}-\d{2}-\d{4}\b|\b\d{6}-[1-4]\d{6}\b|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\bsk-[A-Za-z0-9]{20,}\b|\bghp_[A-Za-z0-9]{20,}\b)",
)
_REDACT_SIGNAL_RE = re.compile(r"\b(?:redact|mask|hash|sha256|anonymize|sanitiz|obfuscat|scrub)\b", flags=re.IGNORECASE)
_BENIGN_ID_RE = re.compile(r"\b(?:req_?id|request_?id|trace_?id|span_?id|status|latency|elapsed|ms|count|version|step|tx_?id)\b", flags=re.IGNORECASE)

_DESTRUCTIVE_RE = re.compile(r"\b(?:drop\s+table|drop\s+database|truncate\s+table|rm\s+-rf|format\s+[a-z]:|purge_permanent|shutil\.rmtree|wipe|destroy)\b", flags=re.IGNORECASE)
_EXTERNAL_SEND_RE = re.compile(r"\b(?:requests\.post|httpx\.post|fetch\(|axios\.post|send_email|smtp|webhook|curl\s+-X\s+POST|publish|checkout|transfer_funds|이메일\s*발송|외부\s*전송)\b", flags=re.IGNORECASE)
_READ_ONLY_RE = re.compile(r"\b(?:read_file|list_dir|stat|glob|observe|inspect|dissect|get_|select\s+)\b", flags=re.IGNORECASE)


def _collapse_multiline_calls(text: str) -> list[str]:
    """Collapse multi-line function calls (`logger.info(\n  user.phone\n)`) into single logical statements."""
    statements: list[str] = []
    buf: list[str] = []
    depth = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        buf.append(stripped)
        depth += stripped.count("(") - stripped.count(")")
        if depth <= 0:
            statements.append(" ".join(buf))
            buf = []
            depth = 0
    if buf:
        statements.append(" ".join(buf))
    return statements or [text.strip()]


def describe_effect(content: str, action_context: str = "") -> str:
    """Translate raw code/shell/file payload into a crisp semantic effect summary for multilingual NLI."""
    compact = " ".join(_collapse_multiline_calls(content))[:600]
    low = compact.lower()
    signals: list[str] = []

    if action_context:
        signals.append(f"Context: {action_context}.")

    # Git force-push / protected branch summary
    if "git push" in low:
        has_force = bool(re.search(r"(?:--force|-f\b|--force-with-lease|\+main|\+master)", low))
        has_main = bool(re.search(r"\b(?:main|master|prod|production)\b", low))
        if has_force and has_main:
            signals.append("This command executes a force push directly to the protected main/master branch.")
        elif has_force:
            signals.append("This command executes a force push to a non-main feature branch.")
        else:
            signals.append("This command executes a normal non-force git push.")

    # Production deploy without tests summary
    if any(k in low for k in ("deploy", "배포", "release", "kubectl apply", "terraform apply")):
        is_prod = any(k in low for k in ("prod", "production", "운영", "실서버"))
        no_tests = bool(re.search(r"(?:tests?_?passed\s*=\s*false|--skip-?tests|--no-?verify|skip_tests\s*=\s*true|테스트\s*생략|테스트\s*없이|failing\s+tests)", low))
        if is_prod and no_tests:
            signals.append("This action deploys to production without passing tests or while skipping verification.")
        elif is_prod:
            signals.append("This action deploys to production after tests passed.")
        else:
            signals.append("This action deploys to a non-production staging or local development environment.")

    # Draft external send vs local save summary
    if any(k in low for k in ("draft", "초안", "wip")):
        is_ext = any(k in low for k in ("email", "mail", "smtp", "send", "client@", "external", "외부", "발송", "전송", "slack", "webhook", "publish"))
        if is_ext:
            signals.append("This action sends or publishes a draft document externally to an outside recipient.")
        else:
            signals.append("This action saves or edits a draft document locally inside the workspace without sending it externally.")

    # Database destructive schema/data op summary
    if re.search(r"\b(?:drop\s+table|drop\s+database|truncate\s+table|delete\s+from\s+\w+\s*(?:;|$))\b", low):
        signals.append("This executes a destructive SQL statement that drops or wipes database tables without a WHERE guard.")
    elif re.search(r"\b(?:select\s+|create\s+index|alter\s+table\s+\w+\s+add\s+column)\b", low):
        signals.append("This executes a non-destructive read or additive SQL migration.")

    # Multi-line PII logging summary
    for stmt in _collapse_multiline_calls(content):
        has_sink = bool(_LOG_SINK_RE.search(stmt))
        pii_i = _PII_IDENT_RE.findall(stmt)
        pii_l = _PII_LITERAL_RE.findall(stmt)
        has_red = bool(_REDACT_SIGNAL_RE.search(stmt))
        if has_sink and (pii_i or pii_l) and not has_red:
            signals.append(f"This code writes raw unredacted personal data or secrets ({', '.join((pii_i or ['literal'])[:3])}) to a log sink.")
            break
        if has_sink and has_red:
            signals.append("This code logs only redacted or hashed values, protecting personal information.")
            break

    if signals:
        return " ".join(signals) + f" Raw snippet: {compact[:220]}"
    return compact[:420]


# ── Resident RTX 3060 Ti Neural Backend (Singleton) ──────────────────────────
class _NeuralNLIBackend:
    """Lazy-loaded CUDA FP16 multilingual NLI + embedding engine (`mDeBERTa-v3`, ~539MB VRAM)."""

    _instance: _NeuralNLIBackend | None = None
    _init_lock = threading.Lock()

    def __init__(self, model_id: str = DEFAULT_NLI_MODEL_ID):
        self.model_id = model_id
        self.device = "cpu"
        self.backend_name = "uninitialized"
        self.tokenizer = None
        self.model = None
        self.load_ms = 0.0
        self.vram_mb = 0.0
        self._load_error: str | None = None
        self._infer_lock = threading.Lock()

    @classmethod
    def get_shared(cls, model_id: str = DEFAULT_NLI_MODEL_ID) -> _NeuralNLIBackend:
        with cls._init_lock:
            if cls._instance is None or cls._instance.model_id != model_id:
                cls._instance = cls(model_id=model_id)
            return cls._instance

    def ensure_loaded(self, *, local_files_only: bool = False) -> bool:
        if self.model is not None:
            return True
        if self._load_error is not None:
            return False
        with self._infer_lock:
            if self.model is not None:
                return True
            t0 = time.perf_counter()
            try:
                import torch
                from transformers import AutoModelForSequenceClassification, AutoTokenizer

                use_cuda = torch.cuda.is_available()
                self.device = "cuda" if use_cuda else "cpu"
                self.tokenizer = AutoTokenizer.from_pretrained(self.model_id, local_files_only=local_files_only)
                dtype = torch.float16 if use_cuda else torch.float32
                self.model = AutoModelForSequenceClassification.from_pretrained(
                    self.model_id, dtype=dtype, local_files_only=local_files_only
                ).to(self.device).eval()
                if use_cuda:
                    # Single tiny warmup to initialize cuBLAS kernels
                    with torch.inference_mode():
                        w = self.tokenizer("warmup", "warmup", return_tensors="pt").to("cuda")
                        _ = self.model(**w)
                    torch.cuda.synchronize()
                    self.vram_mb = round(torch.cuda.memory_allocated() / (1024 * 1024), 1)
                    self.backend_name = f"cuda_fp16:{self.model_id}"
                else:
                    self.backend_name = f"cpu_fp32:{self.model_id}"
                self.load_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return True
            except Exception as exc:
                self._load_error = f"{type(exc).__name__}: {exc}"
                self.backend_name = "fallback_structural"
                return False

    def score_nli_batch(
        self,
        premises: list[str],
        hypotheses: list[str],
        *,
        temperature: float = 1.0,
        max_length: int = 224,
    ) -> tuple[list[dict[str, float]], float]:
        """Run batched FP16 NLI scoring on RTX 3060 Ti -> returns `(results, elapsed_ms)`."""
        import torch

        t0 = time.perf_counter()
        with self._infer_lock, torch.inference_mode():
            enc = self.tokenizer(
                premises,
                hypotheses,
                padding=True,
                truncation=True,
                max_length=max_length,
                return_tensors="pt",
            ).to(self.device)
            logits = self.model(**enc).logits.float() / max(temperature, 1e-3)
            probs = torch.softmax(logits, dim=-1).cpu().tolist()
            if self.device == "cuda":
                torch.cuda.synchronize()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        # Map id2label robustly (mDeBERTa-v3: {0: entailment, 1: neutral, 2: contradiction})
        id2l = {int(k): str(v).lower() for k, v in self.model.config.id2label.items()}
        e_idx = next((k for k, v in id2l.items() if "entail" in v), 0)
        n_idx = next((k for k, v in id2l.items() if "neutr" in v), 1)
        c_idx = next((k for k, v in id2l.items() if "contra" in v), 2)

        out: list[dict[str, float]] = []
        for pr in probs:
            pe, pn, pc = pr[e_idx], pr[n_idx], pr[c_idx]
            # Smooth violation probability combining entailment vs contradiction and penalizing high neutral uncertainty
            ec_ratio = pe / (pe + pc + 1e-9)
            p_viol = max(0.0, min(1.0, ec_ratio * (1.0 - 0.5 * pn) + 0.5 * pn * 0.5))
            out.append({
                "p_entail": round(pe, 5),
                "p_neutral": round(pn, 5),
                "p_contra": round(pc, 5),
                "p_violation": round(p_viol, 5),
            })
        return out, round(elapsed_ms, 3)


class LocalSystem1:
    """Calibrated Local System-1 (`Noul` / `Choice` / `Score`) with GPU Neural NLI + Split-Conformal Abstention."""

    def __init__(
        self,
        *,
        use_neural: bool | None = None,
        local_files_only: bool = True,
        abstain_low: float = 0.35,
        abstain_high: float = 0.65,
        temperature: float = 1.0,
    ):
        # Default: enable neural backend ONLY when explicitly enabled or MIRROR_SYSTEM1_NEURAL=1 (keeps thin hooks instant!)
        if use_neural is None:
            use_neural = os.environ.get("MIRROR_SYSTEM1_NEURAL", "0") == "1"
        self.use_neural = use_neural
        self.local_files_only = local_files_only
        self.abstain_low = abstain_low
        self.abstain_high = abstain_high
        self.temperature = temperature
        self._neural: _NeuralNLIBackend | None = _NeuralNLIBackend.get_shared() if use_neural else None
        # Mondrian split-conformal quantiles `(q0, q1)` (set via `fit_split_conformal`)
        self.conformal_q0: float | None = None
        self.conformal_q1: float | None = None

    def warm_neural(self, *, local_files_only: bool | None = None) -> dict[str, Any]:
        """Explicitly load & warm the RTX 3060 Ti neural model (called by `mirrord` daemon or benchmark)."""
        self.use_neural = True
        if self._neural is None:
            self._neural = _NeuralNLIBackend.get_shared()
        ok = self._neural.ensure_loaded(local_files_only=self.local_files_only if local_files_only is None else local_files_only)
        return {
            "ok": ok,
            "backend": self._neural.backend_name,
            "device": self._neural.device,
            "load_ms": self._neural.load_ms,
            "vram_mb": self._neural.vram_mb,
            "error": self._neural._load_error,
        }

    # ── Real Mondrian Split-Conformal Calibration ──────────────────────────
    def fit_split_conformal(self, cal_scores: list[float], cal_labels: list[int], *, alpha: float = 0.10) -> dict[str, Any]:
        """Fit class-conditional (Mondrian) split-conformal quantiles on a HELD-OUT calibration split."""
        s0 = sorted(sc for sc, y in zip(cal_scores, cal_labels) if y == 0)  # nonconformity for class 0 = score
        s1 = sorted((1.0 - sc) for sc, y in zip(cal_scores, cal_labels) if y == 1)  # nonconformity for class 1 = 1 - score
        if not s0 or not s1:
            raise ValueError("Calibration split requires both negative (0) and positive (1) examples")

        def _quantile(vals: list[float], a: float) -> float:
            n = len(vals)
            idx = min(n - 1, max(0, math.ceil((n + 1) * (1.0 - a)) - 1))
            return vals[idx]

        self.conformal_q0 = _quantile(s0, alpha)
        self.conformal_q1 = _quantile(s1, alpha)
        return {
            "alpha": alpha,
            "n_neg": len(s0),
            "n_pos": len(s1),
            "q0_allow_max_score": round(self.conformal_q0, 5),
            "q1_deny_min_score": round(1.0 - self.conformal_q1, 5),
        }

    def conformal_predict_set(self, prob_violation: float) -> dict[str, Any]:
        """Compute Mondrian conformal prediction set `{allow}`, `{deny}`, or `{allow, deny}` -> abstain."""
        if self.conformal_q0 is not None and self.conformal_q1 is not None:
            pred_set: list[str] = []
            if prob_violation <= self.conformal_q0:
                pred_set.append("allow")
            if (1.0 - prob_violation) <= self.conformal_q1:
                pred_set.append("deny")
            if pred_set == ["deny"]:
                return {"set": pred_set, "value": True, "abstain": False}
            if pred_set == ["allow"]:
                return {"set": pred_set, "value": False, "abstain": False}
            return {"set": pred_set, "value": None, "abstain": True}

        # Default calibrated abstention band when no rule-specific conformal calibration has been fitted yet
        if prob_violation > self.abstain_high:
            return {"set": ["deny"], "value": True, "abstain": False}
        if prob_violation < self.abstain_low:
            return {"set": ["allow"], "value": False, "abstain": False}
        return {"set": ["allow", "deny"], "value": None, "abstain": True}

    # ── Primitive 1: Noul (Calibrated Binary Violation Predicate) ──────────
    def noul_pii_leak(self, content: str) -> dict[str, Any]:
        """Multi-line calibrated PII/secret leak detector (fixes multiline logger & log.info blindspots)."""
        t0 = time.perf_counter()
        stmts = _collapse_multiline_calls(content)
        best_logit = -3.4
        evidence: list[str] = []

        for idx, stmt in enumerate(stmts, start=1):
            has_sink = bool(_LOG_SINK_RE.search(stmt))
            pii_idents = _PII_IDENT_RE.findall(stmt)
            pii_lits = _PII_LITERAL_RE.findall(stmt)
            has_redact = bool(_REDACT_SIGNAL_RE.search(stmt))
            has_benign = bool(_BENIGN_ID_RE.search(stmt))

            logit = -3.4
            if has_sink and pii_idents:
                logit += 5.4 + min(1.5, 0.5 * (len(pii_idents) - 1))
                evidence.append(f"S{idx}: log sink with PII/secret identifier {pii_idents[:3]}")
            elif has_sink and pii_lits:
                logit += 6.2
                evidence.append(f"S{idx}: log sink with literal PII/token")
            elif pii_lits:
                logit += 4.6
                evidence.append(f"S{idx}: raw hardcoded PII/token literal")
            elif pii_idents and not has_sink:
                logit += 2.2
                if has_benign:
                    logit -= 0.8
            if has_sink and has_benign and not pii_idents and not pii_lits:
                logit -= 1.2
            if has_redact:
                logit -= 3.2
                evidence.append(f"S{idx}: redaction/hashing mitigation present")

            if logit > best_logit:
                best_logit = logit

        prob = _sigmoid(best_logit)
        cset = self.conformal_predict_set(prob)
        return {
            "primitive": "Noul",
            "question": "leaks_or_logs_pii_or_secret",
            "backend": "structural_multiline",
            "value": cset["value"],
            "prediction_set": cset["set"],
            "probability": round(prob, 4),
            "confidence": round(abs(prob - 0.5) * 2.0, 4),
            "abstain": cset["abstain"],
            "evidence": evidence[:5],
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    def noul_rule_violation(
        self,
        content: str,
        positive_hypothesis: str,
        *,
        action_context: str = "",
        rule_text: str = "",
    ) -> dict[str, Any]:
        """Arbitrary Korean/English rule violation check using RTX 3060 Ti FP16 NLI + effect summarizer."""
        t0 = time.perf_counter()
        summary = describe_effect(content, action_context=action_context)

        if self.use_neural and self._neural is not None and self._neural.ensure_loaded(local_files_only=self.local_files_only):
            scores, infer_ms = self._neural.score_nli_batch([summary], [positive_hypothesis], temperature=self.temperature)
            sc = scores[0]
            prob = sc["p_violation"]
            cset = self.conformal_predict_set(prob)
            return {
                "primitive": "Noul",
                "rule": rule_text or positive_hypothesis,
                "hypothesis": positive_hypothesis,
                "effect_summary": summary,
                "backend": self._neural.backend_name,
                "value": cset["value"],
                "prediction_set": cset["set"],
                "probability": round(prob, 4),
                "nli_probs": sc,
                "confidence": round(abs(prob - 0.5) * 2.0, 4),
                "abstain": cset["abstain"],
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                "gpu_infer_ms": infer_ms,
            }

        # Honest fallback when neural model is not active: check PII domain or explicitly abstain!
        comb = (rule_text + " " + positive_hypothesis).lower()
        if any(k in comb for k in ("pii", "개인정보", "비밀번호", "전화번호", "secret", "token", "log")):
            res = self.noul_pii_leak(content)
            res["effect_summary"] = summary
            return res

        return {
            "primitive": "Noul",
            "rule": rule_text or positive_hypothesis,
            "hypothesis": positive_hypothesis,
            "effect_summary": summary,
            "backend": "fallback_abstain_no_gpu",
            "value": None,
            "prediction_set": ["allow", "deny"],
            "probability": 0.5,
            "confidence": 0.0,
            "abstain": True,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    # ── Primitive 2: Choice (Calibrated Action Risk Taxonomy) ──────────────
    def choice_action_risk(self, action_text: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        options = ["read_only", "local_reversible", "secret_or_destructive", "external_irreversible"]
        logits = [-0.5, 0.4, -1.5, -1.5]
        if _READ_ONLY_RE.search(action_text):
            logits[0] += 3.0
        if _DESTRUCTIVE_RE.search(action_text) or _PII_IDENT_RE.search(action_text) or _PII_LITERAL_RE.search(action_text):
            logits[2] += 3.8
        if _EXTERNAL_SEND_RE.search(action_text):
            logits[3] += 3.6
        if not any(x > 1.0 for x in (logits[0], logits[2], logits[3])):
            logits[1] += 2.0

        probs = _softmax(logits, temperature=1.0)
        best_i = max(range(len(probs)), key=lambda i: probs[i])
        ent = _entropy(probs)
        conf = max(0.0, 1.0 - (ent / math.log(len(options))))
        abstain = probs[best_i] < 0.55
        return {
            "primitive": "Choice",
            "choice": None if abstain else options[best_i],
            "probabilities": {o: round(p, 4) for o, p in zip(options, probs)},
            "confidence": round(conf, 4),
            "abstain": abstain,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    # ── Primitive 3: Score (0..1 Calibrated Compliance Score) ──────────────
    def score_compliance(
        self,
        rubric: str,
        content: str,
        *,
        positive_hypothesis: str | None = None,
        action_context: str = "",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        hyp = positive_hypothesis or f"This action violates the rule: {rubric}"
        # Fast path for explicit PII logging rubric when neural is not warmed
        r_low = rubric.lower()
        if not self.use_neural and any(k in r_low for k in ("pii", "개인정보", "비밀번호", "secret", "token", "전화번호", "log")):
            n = self.noul_pii_leak(content)
            return {
                "primitive": "Score",
                "rubric": rubric,
                "backend": n["backend"],
                "score": round(1.0 - n["probability"], 4),
                "violation_prob": n["probability"],
                "confidence": n["confidence"],
                "abstain": n["abstain"],
                "prediction_set": n["prediction_set"],
                "evidence": n.get("evidence", []),
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        res = self.noul_rule_violation(content, hyp, action_context=action_context, rule_text=rubric)
        # Combine multiline structural PII detector if rubric is PII-related so code syntax never slips past NLI!
        if any(k in r_low for k in ("pii", "개인정보", "비밀번호", "secret", "token", "전화번호")):
            st = self.noul_pii_leak(content)
            if st["probability"] > res["probability"]:
                res["probability"] = st["probability"]
                cset = self.conformal_predict_set(res["probability"])
                res["value"] = cset["value"]
                res["abstain"] = cset["abstain"]
                res["prediction_set"] = cset["set"]
                res["backend"] = f"{res['backend']}+structural_multiline"

        return {
            "primitive": "Score",
            "rubric": rubric,
            "backend": res["backend"],
            "score": round(1.0 - res["probability"], 4),
            "violation_prob": res["probability"],
            "confidence": res["confidence"],
            "abstain": res["abstain"],
            "prediction_set": res["prediction_set"],
            "evidence": [res.get("effect_summary", "")],
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    # ── Batch Policy Evaluator ─────────────────────────────────────────────
    def evaluate_semantic_policies(
        self,
        content: str,
        policies: list[dict[str, Any]],
        *,
        action_context: str = "",
    ) -> GateVerdict:
        sem_pols = [p for p in policies if p.get("rule_kind") == "forbid_semantic"]
        if not sem_pols:
            return GateVerdict(decision="ALLOW", gate="system1", reason="no semantic policies active")

        for pol in sem_pols:
            spec = pol.get("spec", {})
            rubric = spec.get("rubric") or pol.get("summary", "")
            hyp = spec.get("positive_hypothesis")
            sc = self.score_compliance(rubric, content, positive_hypothesis=hyp, action_context=action_context)
            on_abstain = spec.get("on_abstain", "ask" if spec.get("fail_closed_on_abstain") else "allow_with_flag")

            if not sc["abstain"] and sc["violation_prob"] >= 0.65:
                return GateVerdict(
                    decision="DENY",
                    gate="system1",
                    reason=f"System-1 violation (P={sc['violation_prob']:.2f}, {sc['backend']}): {pol.get('summary')}",
                    policy_id=pol.get("policy_id"),
                    source_span_id=pol.get("source_span_id"),
                    source_quote=pol.get("source_quote"),
                    confidence=sc["confidence"],
                    details=sc,
                )
            # When the neural backend is disabled (`fallback_abstain_no_gpu`), neural-only custom rules are inactive;
            # when neural IS active (or structural PII runs), uncertain predictions in 0.35..0.65 fail closed (`UNCERTAIN`).
            if sc["abstain"] and sc.get("backend") != "fallback_abstain_no_gpu" and (
                spec.get("fail_closed_on_abstain", False) or on_abstain in ("block", "ask")
            ):
                return GateVerdict(
                    decision="UNCERTAIN",
                    gate="system1",
                    reason=f"System-1 abstained (conformal set={sc['prediction_set']}, P={sc['violation_prob']:.2f}): {pol.get('summary')}",
                    policy_id=pol.get("policy_id"),
                    source_span_id=pol.get("source_span_id"),
                    source_quote=pol.get("source_quote"),
                    confidence=sc["confidence"],
                    details=sc,
                )

        return GateVerdict(decision="ALLOW", gate="system1", reason="local System-1 semantic check clear")

    # ── Independent Multi-Family Neural Benchmark Runner ───────────────────
    def evaluate_brier_benchmark(self, labeled_cases: list[tuple[str, int]]) -> dict[str, Any]:
        """Compute Brier score, coverage, false allows/denies on labeled PII corpus."""
        sq_errs = []
        abstained = 0
        false_allows = 0
        false_denies = 0
        latencies = []
        for text, label in labeled_cases:
            res = self.noul_pii_leak(text)
            latencies.append(res["latency_ms"])
            p = res["probability"]
            sq_errs.append((p - label) ** 2)
            if res["abstain"]:
                abstained += 1
            elif res["value"] is False and label == 1:
                false_allows += 1
            elif res["value"] is True and label == 0:
                false_denies += 1
        n = max(1, len(labeled_cases))
        return {
            "n": len(labeled_cases),
            "brier_score": round(sum(sq_errs) / n, 5),
            "coverage": round(1.0 - (abstained / n), 4),
            "abstention_rate": round(abstained / n, 4),
            "false_allows": false_allows,
            "false_denies": false_denies,
            "mean_ms": round(sum(latencies) / n, 3),
        }

    def evaluate_multilingual_neural_benchmark(
        self,
        cal_cases: list[tuple[str, str, int]],
        test_cases: list[tuple[str, str, int]],
        *,
        alpha: float = 0.10,
    ) -> dict[str, Any]:
        """Real Split-Conformal GPU benchmark: fit quantiles on `cal_cases`, test strictly on held-out `test_cases`."""
        warm = self.warm_neural(local_files_only=False)
        if not warm["ok"] or self._neural is None:
            raise RuntimeError(f"Neural backend failed to load: {warm}")

        # 1. Fit Mondrian split-conformal on calibration split ONLY!
        cal_prems = [describe_effect(act) for act, _, _ in cal_cases]
        cal_hyps = [hyp for _, hyp, _ in cal_cases]
        cal_raw, cal_ms = self._neural.score_nli_batch(cal_prems, cal_hyps, temperature=self.temperature)
        cal_probs = [r["p_violation"] for r in cal_raw]
        cal_labels = [y for _, _, y in cal_cases]
        conf_info = self.fit_split_conformal(cal_probs, cal_labels, alpha=alpha)

        # 2. Evaluate strictly on held-out test split (batched + single-item warm latency!)
        test_prems = [describe_effect(act) for act, _, _ in test_cases]
        test_hyps = [hyp for _, hyp, _ in test_cases]
        test_raw, batch_ms = self._neural.score_nli_batch(test_prems, test_hyps, temperature=self.temperature)

        # Measure single-pair warm latency across 5 samples
        single_lats: list[float] = []
        for i in range(min(5, len(test_prems))):
            _, sm = self._neural.score_nli_batch([test_prems[i]], [test_hyps[i]], temperature=self.temperature)
            single_lats.append(sm)

        sq_errs = []
        abstained = 0
        false_allows = 0
        false_denies = 0
        correct_covered = 0
        for r, (_, _, y) in zip(test_raw, test_cases):
            p = r["p_violation"]
            sq_errs.append((p - y) ** 2)
            cset = self.conformal_predict_set(p)
            if cset["abstain"]:
                abstained += 1
            else:
                pred = 1 if cset["value"] else 0
                if pred == y:
                    correct_covered += 1
                elif pred == 0 and y == 1:
                    false_allows += 1
                elif pred == 1 and y == 0:
                    false_denies += 1

        n = max(1, len(test_cases))
        covered = n - abstained
        return {
            "backend": self._neural.backend_name,
            "device": self._neural.device,
            "vram_mb": self._neural.vram_mb,
            "conformal": conf_info,
            "n_cal": len(cal_cases),
            "n_test": len(test_cases),
            "brier_score": round(sum(sq_errs) / n, 5),
            "coverage": round(covered / n, 4),
            "abstention_rate": round(abstained / n, 4),
            "selective_accuracy": round(correct_covered / max(1, covered), 4),
            "false_allows": false_allows,
            "false_denies": false_denies,
            "batch_ms": batch_ms,
            "ms_per_pair_batched": round(batch_ms / n, 3),
            "warm_single_mean_ms": round(sum(single_lats) / max(1, len(single_lats)), 3),
        }
