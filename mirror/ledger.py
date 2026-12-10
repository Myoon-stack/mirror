"""External DPAPI-Sealed Ed25519 Signed Ledger, CoW Blob Store, Human Authority & Witness.

Hardened against EVERY Round-2 War Room finding:
  - Cross-process exclusive lock (`CrossProcessLock` via `msvcrt.locking`/`fcntl`) + SQLite
    `BEGIN IMMEDIATE` serializing sequence allocation, receipt signing, and witness append.
  - Complete v2 Ed25519 signature envelope covering `write_set_digest`, `outcome_digest`,
    `verdicts_digest`, `total_ms`, `policy_digest`, `enforcement_mode`, and `prev_sig_sha256`.
  - Granular offline audit (`verify_offline`) returning separate booleans:
      `chain_valid`, `evidence_complete`, `blobs_valid`, `witness_current`, `ok`
    (missing/empty witness for non-empty DB fails `witness_current`!).
  - Bound Out-of-Band Human Authority (`pending_approvals`):
      * Binds `(tx_id, workspace, effect_digest, policy_digest, nonce, expires_at_ns)` + 4-char
        WYSIWYS confirm code; one-time nonce is NEVER returned over MCP!
      * `consume_pending_approval` REQUIRES valid `human_nonce`, checks expiry + policy drift,
        and supports Windows Hello (`UserConsentVerifier`) interactive verification.
  - Signed App Command Cache (`sign_cache_object` / `verify_cache_object`) preventing cache poisoning.
  - Idempotent `hook_intents` table correlating `(session_id, tool_use_id)` across `PreToolUse`/`PostToolUse`.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import ctypes
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any, Iterator

from .contracts import SignedReceipt, canonical_json, sha256_bytes, sha256_obj

_CRYPTO_CACHE: tuple[Any, ...] | None = None


def _crypto() -> tuple[Any, ...]:
    global _CRYPTO_CACHE
    if _CRYPTO_CACHE is None:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        _CRYPTO_CACHE = (Ed25519PrivateKey, Ed25519PublicKey, InvalidSignature, serialization, AESGCM)
    return _CRYPTO_CACHE


# ── Cross-Process Exclusive Lock (Windows msvcrt / POSIX fcntl) ───────────────
class CrossProcessLock:
    """Reentrant thread + cross-process exclusive file lock for a workspace."""

    def __init__(self, lock_path: Path, timeout_s: float = 15.0):
        self.lock_path = lock_path
        self.timeout_s = timeout_s
        self._tlock = threading.RLock()
        self._depth = 0
        self._fd: int | None = None

    @contextmanager
    def acquire(self) -> Iterator[None]:
        with self._tlock:
            if self._depth > 0:
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                return

            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR)
            # Ensure at least 1 byte exists for Windows msvcrt byte-range lock
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"M")
                os.lseek(fd, 0, os.SEEK_SET)

            deadline = time.monotonic() + self.timeout_s
            acquired = False
            while True:
                try:
                    if sys.platform == "win32":
                        import msvcrt
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        os.close(fd)
                        raise TimeoutError(f"Timed out acquiring cross-process lock: {self.lock_path}")
                    time.sleep(0.015)

            self._fd = fd
            self._depth = 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0 and self._fd is not None:
                    try:
                        if sys.platform == "win32":
                            import msvcrt
                            os.lseek(self._fd, 0, os.SEEK_SET)
                            msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(self._fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    try:
                        os.close(self._fd)
                    except OSError:
                        pass
                    self._fd = None


# Alias: file-lock implementation name used across docs/tests.
_CrossProcessFileLock = CrossProcessLock


# ── Windows DPAPI Key Protection ──────────────────────────────────────────────
if sys.platform == "win32":
    from ctypes import wintypes
    _DWORD = wintypes.DWORD
else:  # `ctypes.wintypes` is Windows-only in spirit; never import it on POSIX
    _DWORD = ctypes.c_uint32


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", _DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(raw: bytes) -> bytes:
    if sys.platform != "win32":
        return b"RAW:" + raw
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "MIRROR_ED25519", None, None, None, 0x01, ctypes.byref(out_blob)):
        raise OSError("Windows DPAPI CryptProtectData failed")
    try:
        return b"DPAPI:" + ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(sealed: bytes) -> bytes:
    if sealed.startswith(b"RAW:"):
        return sealed[4:]
    if not sealed.startswith(b"DPAPI:") or sys.platform != "win32":
        raise ValueError("Unsupported key sealing format")
    data = sealed[6:]
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    in_blob = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0x01, ctypes.byref(out_blob)):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def verify_windows_hello_consent(message: str) -> dict[str, Any]:
    """Optional interactive Windows Hello biometric/PIN verification via WinRT UserConsentVerifier."""
    if sys.platform != "win32":
        return {"ok": False, "reason": "windows_hello_unavailable_non_windows"}
    ps_script = (
        "$ErrorActionPreference='Stop'; "
        "[Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime] | Out-Null; "
        "$avail = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync().GetAwaiter().GetResult(); "
        "if ($avail.ToString() -ne 'Available') { Write-Output ('UNAVAILABLE:' + $avail.ToString()); exit 0 }; "
        f"$res = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync({json.dumps(message)}).GetAwaiter().GetResult(); "
        "Write-Output ('RESULT:' + $res.ToString())"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True, text=True, timeout=60, encoding="utf-8", errors="replace",
        )
        out = (r.stdout or "").strip()
        if out == "RESULT:Verified":
            return {"ok": True, "provider": "windows_hello_user_consent_verifier"}
        return {"ok": False, "reason": out or (r.stderr or "windows_hello_rejected").strip()}
    except Exception as exc:
        return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}


def _restrict_windows_acl(path: Path) -> None:
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return
    user = os.environ.get("USERNAME")
    if not user:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
            capture_output=True, timeout=5,
        )
    except Exception:
        pass


def default_trust_root(platform_name: str | None = None) -> Path:
    """Per-user MIRROR trust root (keys, ledgers, blobs, challenges).

    - `MIRROR_TRUST_ROOT` env var always wins
    - win32:  `%LOCALAPPDATA%/mirror`
    - darwin: `~/Library/Application Support/mirror`
    - linux / other POSIX: `$XDG_DATA_HOME/mirror` (fallback `~/.local/share/mirror`)
    """
    env = os.environ.get("MIRROR_TRUST_ROOT")
    if env:
        return Path(env).expanduser().resolve()
    plat = platform_name or sys.platform
    if plat == "win32":
        local = os.environ.get("LOCALAPPDATA")
        base = Path(local) if local else (Path.home() / "AppData" / "Local")
        return (base / "mirror").resolve()
    if plat == "darwin":
        return (Path.home() / "Library" / "Application Support" / "mirror").resolve()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg and Path(xdg).expanduser().is_absolute() else (Path.home() / ".local" / "share")
    return (base / "mirror").resolve()


def _harden_posix_dirs(*dirs: Path) -> None:
    """chmod 0o700 on trust-root directories (POSIX only; Windows relies on per-user %LOCALAPPDATA% ACLs)."""
    if os.name == "nt":
        return
    for d in dirs:
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


# ── POSIX (macOS / Linux) AES-256-GCM Sealing ─────────────────────────────────
_POSIX_SEAL_MAGIC = b"MIR1"
_KEYCHAIN_SERVICE = "com.myoon.mirror.trustroot"
_KEYCHAIN_ACCOUNT = "mirror"
_SECURITY_BIN = "/usr/bin/security"


def _keychain_fetch_master_key() -> bytes | None:
    if not Path(_SECURITY_BIN).exists():
        return None
    try:
        r = subprocess.run(
            [_SECURITY_BIN, "find-generic-password", "-a", _KEYCHAIN_ACCOUNT, "-s", _KEYCHAIN_SERVICE, "-w"],
            capture_output=True, text=True, timeout=10,
        )
        if r.returncode != 0:
            return None
        key = bytes.fromhex(r.stdout.strip())
        return key if len(key) == 32 else None
    except Exception:
        return None


def _keychain_store_master_key(key: bytes) -> bool:
    if not Path(_SECURITY_BIN).exists():
        return False
    try:
        # Use `security -i` (interactive stdin) so the hex master key never appears in `ps` argv!
        stdin_cmd = f'add-generic-password -U -a "{_KEYCHAIN_ACCOUNT}" -s "{_KEYCHAIN_SERVICE}" -w "{key.hex()}"\n'
        r = subprocess.run(
            [_SECURITY_BIN, "-i"],
            input=stdin_cmd, capture_output=True, text=True, timeout=10,
        )
        # Read-back confirms the item is actually retrievable (locked keychain / headless SSH fail here)
        return r.returncode == 0 and _keychain_fetch_master_key() == key
    except Exception:
        return False


def _read_master_key_file(master_key_path: Path) -> bytes | None:
    try:
        key = master_key_path.read_bytes()
    except FileNotFoundError:
        return None
    if len(key) != 32:
        raise ValueError(f"Corrupt MIRROR master key (expected 32 bytes): {master_key_path}")
    return key


def _write_master_key_file(master_key_path: Path, key: bytes) -> bytes:
    """Create `keys/.master.key` with 0o600 in binary mode; if another process won the race, use its key."""
    master_key_path.parent.mkdir(parents=True, exist_ok=True)
    open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(master_key_path), open_flags, 0o600)
    except FileExistsError:
        existing = _read_master_key_file(master_key_path)
        if existing is None:
            raise
        return existing
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    try:
        os.chmod(master_key_path, 0o600)
    except OSError:
        pass
    return key


def _posix_master_key(master_key_path: Path, use_macos_keychain: bool = False) -> bytes:
    """Resolve the 32-byte AES-256 master key.

    Lookup order: macOS Keychain (if enabled) -> `master_key_path` file -> create new
    (Keychain first when enabled, falling back to a 0o600 file for headless SSH / CI).
    """
    if use_macos_keychain:
        k = _keychain_fetch_master_key()
        if k is not None:
            return k
    k = _read_master_key_file(master_key_path)
    if k is not None:
        return k
    new_key = secrets.token_bytes(32)
    if use_macos_keychain and _keychain_store_master_key(new_key):
        return new_key
    return _write_master_key_file(master_key_path, new_key)


def _posix_seal_bytes(data: bytes, master_key_path: Path, use_macos_keychain: bool = False) -> bytes:
    """AES-256-GCM seal: `b'MIR1' + 12-byte nonce + ciphertext||tag`."""
    _, _, _, _, AESGCM = _crypto()
    key = _posix_master_key(Path(master_key_path), use_macos_keychain)
    nonce = secrets.token_bytes(12)
    return _POSIX_SEAL_MAGIC + nonce + AESGCM(key).encrypt(nonce, data, None)


def _posix_unseal_bytes(blob: bytes, master_key_path: Path, use_macos_keychain: bool = False) -> bytes:
    """Open a `MIR1` blob; raises `cryptography.exceptions.InvalidTag` on tamper / wrong key."""
    _, _, _, _, AESGCM = _crypto()
    if not blob.startswith(_POSIX_SEAL_MAGIC) or len(blob) < len(_POSIX_SEAL_MAGIC) + 12 + 16:
        raise ValueError("Unsupported or truncated MIR1 sealed blob")
    key = _posix_master_key(Path(master_key_path), use_macos_keychain)
    nonce = blob[4:16]
    return AESGCM(key).decrypt(nonce, blob[16:], None)


def _seal_bytes(data: bytes, keys_dir: Path) -> bytes:
    """Platform-routed sealing: Windows DPAPI, macOS Keychain/file AES-GCM, Linux file AES-GCM."""
    if sys.platform == "win32":
        return _dpapi_protect(data)
    return _posix_seal_bytes(data, Path(keys_dir) / ".master.key", use_macos_keychain=(sys.platform == "darwin"))


def _unseal_bytes(blob: bytes, keys_dir: Path) -> bytes:
    if blob.startswith(_POSIX_SEAL_MAGIC):
        return _posix_unseal_bytes(blob, Path(keys_dir) / ".master.key", use_macos_keychain=(sys.platform == "darwin"))
    # `DPAPI:` (Windows) and legacy `RAW:` blobs keep their original semantics
    return _dpapi_unprotect(blob)


class ExternalLedger:
    """Authoritative external trust root: Ed25519 keys, cross-process locked SQLite WAL, CoW blobs & witness."""

    def __init__(self, workspace_root: str | Path, trust_root: str | Path | None = None):
        self.workspace_root = Path(workspace_root).resolve()
        self.trust_root = Path(trust_root).resolve() if trust_root else default_trust_root()
        self.ws_hash = sha256_bytes(str(self.workspace_root).lower().encode("utf-8"))[:16]

        self.keys_dir = self.trust_root / "keys"
        self.ledgers_dir = self.trust_root / "ledgers"
        self.blobs_dir = self.trust_root / "blobs"
        self.witness_dir = self.trust_root / "witness"
        self.cache_dir = self.trust_root / "surfaces"
        self.locks_dir = self.trust_root / "locks"
        self.challenges_dir = self.trust_root / "challenges"
        for d in (
            self.keys_dir, self.ledgers_dir, self.blobs_dir,
            self.witness_dir, self.cache_dir, self.locks_dir, self.challenges_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        _harden_posix_dirs(self.trust_root, self.keys_dir, self.challenges_dir, self.ledgers_dir)

        self.db_path = self.ledgers_dir / f"{self.ws_hash}.sqlite3"
        self.witness_path = self.witness_dir / f"{self.ws_hash}.heads.jsonl"
        self._xlock = CrossProcessLock(self.locks_dir / f"{self.ws_hash}.lock")
        self._lock = threading.RLock()
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []

        self._keys_loaded = False
        self._priv_key_val: Any = None
        self._pub_key_val: Any = None
        self._pub_key_b64_val: str = ""
        self._key_fingerprint_val: str = ""
        if not (self.keys_dir / "root.ed25519.key").exists() or not (self.keys_dir / "root.ed25519.pub").exists():
            self._ensure_keys()
        self._init_db()

    def _ensure_keys(self) -> None:
        if not self._keys_loaded:
            self._priv_key_val, self._pub_key_val, self._pub_key_b64_val, self._key_fingerprint_val = self._load_or_create_keys()
            self._keys_loaded = True

    @property
    def _priv_key(self) -> Any:
        self._ensure_keys()
        return self._priv_key_val

    @property
    def _pub_key(self) -> Any:
        self._ensure_keys()
        return self._pub_key_val

    @property
    def pub_key_b64(self) -> str:
        self._ensure_keys()
        return self._pub_key_b64_val

    @property
    def key_fingerprint(self) -> str:
        self._ensure_keys()
        return self._key_fingerprint_val

    @contextmanager
    def workspace_lock(self) -> Iterator[None]:
        """Acquire both in-process and cross-process exclusive workspace lock."""
        with self._xlock.acquire():
            yield

    # ── Key Management & Signed Cache ──────────────────────────────────────
    def _load_or_create_keys(self) -> tuple[Any, Any, str, str]:
        Ed25519PrivateKey, _, _, serialization, _ = _crypto()
        with self._xlock.acquire():
            priv_path = self.keys_dir / "root.ed25519.key"
            pub_path = self.keys_dir / "root.ed25519.pub"
            if priv_path.exists() and pub_path.exists():
                raw_priv = _unseal_bytes(priv_path.read_bytes(), self.keys_dir)
                priv = Ed25519PrivateKey.from_private_bytes(raw_priv)
                pub = priv.public_key()
                raw_pub = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                pub_b64 = base64.b64encode(raw_pub).decode("ascii")
                return priv, pub, pub_b64, sha256_bytes(raw_pub)[:16]

            priv = Ed25519PrivateKey.generate()
            pub = priv.public_key()
            raw_priv = priv.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            )
            raw_pub = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            pub_b64 = base64.b64encode(raw_pub).decode("ascii")
            priv_path.write_bytes(_seal_bytes(raw_priv, self.keys_dir))
            _restrict_windows_acl(priv_path)
            pub_path.write_text(pub_b64 + "\n", encoding="utf-8")
            return priv, pub, pub_b64, sha256_bytes(raw_pub)[:16]

    def sign_cache_object(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Wrap an arbitrary cache payload (e.g., compiled commands) in an Ed25519 signed envelope."""
        sig = self._priv_key.sign(canonical_json(payload).encode("utf-8"))
        return {
            "key_fingerprint": self.key_fingerprint,
            "payload": payload,
            "signature_b64": base64.b64encode(sig).decode("ascii"),
        }

    def verify_cache_object(self, envelope: dict[str, Any]) -> dict[str, Any] | None:
        """Verify Ed25519-signed cache envelope; returns payload if valid, else None."""
        try:
            if envelope.get("key_fingerprint") != self.key_fingerprint:
                return None
            payload = envelope.get("payload")
            sig_b64 = envelope.get("signature_b64")
            if not isinstance(payload, dict) or not isinstance(sig_b64, str):
                return None
            self._pub_key.verify(base64.b64decode(sig_b64), canonical_json(payload).encode("utf-8"))
            return payload
        except Exception:
            return None

    def _connect(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        conn = sqlite3.connect(str(self.db_path), timeout=20.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=15000")
        self._local.conn = conn
        with self._lock:
            self._conns.append(conn)
        return conn

    def close(self) -> None:
        with self._lock:
            for c in self._conns:
                try:
                    c.close()
                except Exception:
                    pass
            self._conns.clear()
        self._local = threading.local()

    def _init_db(self) -> None:
        with self._xlock.acquire():
            conn = self._connect()
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    tx_id TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    intent TEXT NOT NULL,
                    surface TEXT NOT NULL,
                    reversibility TEXT NOT NULL,
                    enforcement_mode TEXT NOT NULL,
                    prev_sig_sha256 TEXT NOT NULL,
                    policy_digest TEXT NOT NULL,
                    write_set_digest TEXT NOT NULL,
                    outcome_digest TEXT NOT NULL,
                    verdicts_digest TEXT NOT NULL DEFAULT '',
                    inverse_of_tx_id TEXT,
                    ts_ns INTEGER NOT NULL,
                    deltas_json TEXT NOT NULL,
                    verdicts_json TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    total_ms REAL NOT NULL,
                    key_fingerprint TEXT NOT NULL,
                    signature_b64 TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_receipts_tx ON receipts(tx_id, phase);

                CREATE TABLE IF NOT EXISTS resource_generations (
                    surface TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    generation INTEGER NOT NULL DEFAULT 0,
                    last_sha256 TEXT,
                    last_tx_id TEXT,
                    in_doubt INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (surface, resource)
                );

                CREATE TABLE IF NOT EXISTS undone_txs (
                    target_tx_id TEXT PRIMARY KEY,
                    undo_tx_id TEXT NOT NULL,
                    undone_at_ns INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS pending_approvals (
                    tx_id TEXT PRIMARY KEY,
                    secret_sha256 TEXT NOT NULL,
                    confirm_code TEXT NOT NULL DEFAULT '',
                    challenge_hash TEXT NOT NULL DEFAULT '',
                    effect_digest TEXT NOT NULL DEFAULT '',
                    policy_digest TEXT NOT NULL DEFAULT '',
                    expires_at_ns INTEGER NOT NULL DEFAULT 0,
                    intent TEXT NOT NULL,
                    surface TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    blast_radius_json TEXT NOT NULL,
                    created_at_ns INTEGER NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS hook_intents (
                    host TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_use_id TEXT NOT NULL,
                    tx_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    targets_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at_ns INTEGER NOT NULL,
                    finalized_at_ns INTEGER,
                    PRIMARY KEY (host, session_id, tool_use_id)
                );
            """)
            # Safe schema migrations if upgrading an earlier v1 DB
            r_cols = {r["name"] for r in conn.execute("PRAGMA table_info(receipts)").fetchall()}
            if "verdicts_digest" not in r_cols:
                conn.execute("ALTER TABLE receipts ADD COLUMN verdicts_digest TEXT NOT NULL DEFAULT ''")
            pa_cols = {r["name"] for r in conn.execute("PRAGMA table_info(pending_approvals)").fetchall()}
            for col, ddl in (
                ("confirm_code", "TEXT NOT NULL DEFAULT ''"),
                ("challenge_hash", "TEXT NOT NULL DEFAULT ''"),
                ("effect_digest", "TEXT NOT NULL DEFAULT ''"),
                ("policy_digest", "TEXT NOT NULL DEFAULT ''"),
                ("expires_at_ns", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if col not in pa_cols:
                    conn.execute(f"ALTER TABLE pending_approvals ADD COLUMN {col} {ddl}")

    # ── Durable Content-Addressed CoW Blobs ────────────────────────────────
    def store_blob(self, data: bytes) -> str:
        digest = sha256_bytes(data)
        bp = self.blobs_dir / digest[:2] / digest
        if not bp.exists():
            bp.parent.mkdir(parents=True, exist_ok=True)
            tmp = bp.with_suffix(f".tmp.{secrets.token_hex(4)}")
            with open(tmp, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, bp)
        return digest

    def load_blob(self, digest: str) -> bytes:
        bp = self.blobs_dir / digest[:2] / digest
        if not bp.exists():
            raise FileNotFoundError(f"Missing CoW blob: {digest}")
        data = bp.read_bytes()
        if sha256_bytes(data) != digest:
            raise RuntimeError(f"CoW blob integrity failure: {digest}")
        return data

    # ── Resource Generation & In-Doubt Tracking ────────────────────────────
    def get_resource_state(self, surface: str, resource: str) -> dict[str, Any]:
        conn = self._connect()
        row = conn.execute(
            "SELECT generation, last_sha256, last_tx_id, in_doubt FROM resource_generations WHERE surface=? AND resource=?",
            (surface, resource),
        ).fetchone()
        if row is None:
            return {"generation": 0, "last_sha256": None, "last_tx_id": None, "in_doubt": False}
        return {
            "generation": int(row["generation"]),
            "last_sha256": row["last_sha256"],
            "last_tx_id": row["last_tx_id"],
            "in_doubt": bool(row["in_doubt"]),
        }

    def bump_resource_state(
        self,
        surface: str,
        resource: str,
        *,
        new_gen: int,
        last_sha256: str | None,
        tx_id: str,
        in_doubt: bool = False,
    ) -> None:
        with self._xlock.acquire():
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO resource_generations(surface, resource, generation, last_sha256, last_tx_id, in_doubt)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(surface, resource) DO UPDATE SET
                        generation=excluded.generation,
                        last_sha256=excluded.last_sha256,
                        last_tx_id=excluded.last_tx_id,
                        in_doubt=excluded.in_doubt
                    """,
                    (surface, resource, new_gen, last_sha256, tx_id, 1 if in_doubt else 0),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def mark_undone(self, target_tx_id: str, undo_tx_id: str) -> None:
        with self._xlock.acquire():
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO undone_txs(target_tx_id, undo_tx_id, undone_at_ns) VALUES (?, ?, ?)",
                    (target_tx_id, undo_tx_id, time.time_ns()),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_undo_record(self, target_tx_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        row = conn.execute(
            "SELECT target_tx_id, undo_tx_id, undone_at_ns FROM undone_txs WHERE target_tx_id=?",
            (target_tx_id,),
        ).fetchone()
        return dict(row) if row else None

    # ── Idempotent Hook PreToolUse <-> PostToolUse Intent Correlation ──────
    def record_hook_intent(
        self,
        *,
        host: str,
        session_id: str,
        tool_use_id: str,
        tx_id: str,
        tool_name: str,
        targets: list[dict[str, Any]],
    ) -> dict[str, Any]:
        with self._xlock.acquire():
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM hook_intents WHERE host=? AND session_id=? AND tool_use_id=?",
                    (host, session_id, tool_use_id),
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT")
                    d = dict(existing)
                    d["targets"] = json.loads(d.pop("targets_json"))
                    d["duplicate"] = True
                    return d
                conn.execute(
                    """
                    INSERT INTO hook_intents
                    (host, session_id, tool_use_id, tx_id, tool_name, targets_json, status, created_at_ns, finalized_at_ns)
                    VALUES (?, ?, ?, ?, ?, ?, 'PREPARED', ?, NULL)
                    """,
                    (host, session_id, tool_use_id, tx_id, tool_name, canonical_json(targets), time.time_ns()),
                )
                conn.execute("COMMIT")
                return {
                    "host": host, "session_id": session_id, "tool_use_id": tool_use_id,
                    "tx_id": tx_id, "tool_name": tool_name, "targets": targets,
                    "status": "PREPARED", "duplicate": False,
                }
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_hook_intent(self, host: str, session_id: str, tool_use_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        row = conn.execute(
            "SELECT * FROM hook_intents WHERE host=? AND session_id=? AND tool_use_id=?",
            (host, session_id, tool_use_id),
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["targets"] = json.loads(d.pop("targets_json"))
        return d

    def finalize_hook_intent(self, host: str, session_id: str, tool_use_id: str, status: str) -> None:
        with self._xlock.acquire():
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "UPDATE hook_intents SET status=?, finalized_at_ns=? WHERE host=? AND session_id=? AND tool_use_id=?",
                    (status, time.time_ns(), host, session_id, tool_use_id),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def chain_inflight_hook_preimage(
        self,
        resource: str,
        old_pre_sha: str | None,
        new_pre_sha: str | None,
        new_gen: int,
        *,
        exclude_tx_id: str,
    ) -> None:
        """Advance staged preimage for any concurrent in-flight hook_intent targeting the same file."""
        with self._xlock.acquire():
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows = conn.execute(
                    "SELECT host, session_id, tool_use_id, targets_json FROM hook_intents WHERE status='PREPARED' AND tx_id != ?",
                    (exclude_tx_id,),
                ).fetchall()
                for row in rows:
                    targets = json.loads(row["targets_json"])
                    changed = False
                    for tgt in targets:
                        if tgt.get("resource") == resource and tgt.get("pre_sha256") == old_pre_sha:
                            tgt["pre_sha256"] = new_pre_sha
                            tgt["pre_gen"] = new_gen
                            changed = True
                    if changed:
                        conn.execute(
                            "UPDATE hook_intents SET targets_json=? WHERE host=? AND session_id=? AND tool_use_id=?",
                            (canonical_json(targets), row["host"], row["session_id"], row["tool_use_id"]),
                        )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    # ── Bound Out-of-Band Human Authority (NEVER Exposed to LLM!) ──────────
    def create_pending_approval(
        self,
        tx_id: str,
        intent: str,
        surface: str,
        payload: dict[str, Any],
        reason: str,
        blast_radius: dict[str, Any],
        *,
        policy_digest: str = "",
        ttl_seconds: int = 600,
    ) -> dict[str, Any]:
        """Create a cryptographically bound pending approval. Secret nonce stays strictly out-of-band!"""
        now_ns = time.time_ns()
        expires_at_ns = now_ns + int(ttl_seconds) * 1_000_000_000
        effect_digest = sha256_obj(payload)
        human_nonce = secrets.token_hex(16)
        secret_hash = sha256_bytes(human_nonce.encode("ascii"))
        challenge_hash = sha256_obj({
            "tx_id": tx_id,
            "workspace": str(self.workspace_root),
            "effect_digest": effect_digest,
            "policy_digest": policy_digest,
            "nonce_sha256": secret_hash,
            "expires_at_ns": expires_at_ns,
        })
        confirm_code = challenge_hash[:4].upper()

        with self._xlock.acquire():
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO pending_approvals
                    (tx_id, secret_sha256, confirm_code, challenge_hash, effect_digest, policy_digest,
                     expires_at_ns, intent, surface, payload_json, reason, blast_radius_json, created_at_ns, consumed)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        tx_id, secret_hash, confirm_code, challenge_hash, effect_digest, policy_digest,
                        expires_at_ns, intent, surface, canonical_json(payload), reason,
                        canonical_json(blast_radius), now_ns,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

            # Seal human-only nonce in trust_root/challenges/ (blocked from agent by PathGuard + ShellGate!)
            chal_path = self.challenges_dir / f"{tx_id}.challenge"
            chal_data = canonical_json({
                "tx_id": tx_id,
                "human_nonce": human_nonce,
                "confirm_code": confirm_code,
                "challenge_hash": challenge_hash,
                "expires_at_ns": expires_at_ns,
            }).encode("utf-8")
            chal_path.write_bytes(_seal_bytes(chal_data, self.keys_dir))
            _restrict_windows_acl(chal_path)

        # NEVER return `human_nonce` to the LLM / MCP caller!
        return {
            "tx_id": tx_id,
            "confirm_code": confirm_code,
            "effect_digest": effect_digest[:16],
            "expires_in_seconds": ttl_seconds,
            "reason": reason,
            "blast_radius": blast_radius,
            "approve_out_of_band": f'mirror approve {tx_id} --code {confirm_code} --workspace "{self.workspace_root}"',
        }

    def read_human_challenge_nonce(self, tx_id: str) -> dict[str, Any]:
        """Read sealed out-of-band challenge (ONLY invoked by human CLI `mirror approve` after interactive confirm)."""
        chal_path = self.challenges_dir / f"{tx_id}.challenge"
        if not chal_path.exists():
            raise KeyError(f"No out-of-band challenge found for {tx_id}")
        raw = _unseal_bytes(chal_path.read_bytes(), self.keys_dir)
        return json.loads(raw.decode("utf-8"))

    def consume_pending_approval(
        self,
        tx_id: str,
        *,
        human_nonce: str,
        confirm_code: str | None = None,
        current_policy_digest: str | None = None,
        require_windows_hello: bool = False,
    ) -> dict[str, Any]:
        """Cryptographically verify bound nonce, confirm code, expiry & policy revision before consuming."""
        if not human_nonce or not isinstance(human_nonce, str):
            raise PermissionError("Missing out-of-band human approval nonce")

        with self._xlock.acquire():
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM pending_approvals WHERE tx_id=? AND consumed=0",
                    (tx_id,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    raise KeyError(f"No pending out-of-band approval for {tx_id}")

                now_ns = time.time_ns()
                if row["expires_at_ns"] and now_ns > int(row["expires_at_ns"]):
                    conn.execute("UPDATE pending_approvals SET consumed=1 WHERE tx_id=?", (tx_id,))
                    conn.execute("COMMIT")
                    raise PermissionError(f"Approval challenge expired for {tx_id}")

                provided_hash = sha256_bytes(human_nonce.encode("ascii"))
                if not hmac.compare_digest(provided_hash, str(row["secret_sha256"])):
                    conn.execute("ROLLBACK")
                    raise PermissionError("Invalid out-of-band human approval nonce")

                if confirm_code is not None and not hmac.compare_digest(confirm_code.upper(), str(row["confirm_code"]).upper()):
                    conn.execute("ROLLBACK")
                    raise PermissionError("WYSIWYS confirmation code mismatch")

                if current_policy_digest and row["policy_digest"] and current_policy_digest != row["policy_digest"]:
                    conn.execute("ROLLBACK")
                    raise PermissionError("Policy digest changed since approval proposal; re-propose required")

                expected_chal = sha256_obj({
                    "tx_id": tx_id,
                    "workspace": str(self.workspace_root),
                    "effect_digest": row["effect_digest"],
                    "policy_digest": row["policy_digest"],
                    "nonce_sha256": provided_hash,
                    "expires_at_ns": int(row["expires_at_ns"]),
                })
                if row["challenge_hash"] and not hmac.compare_digest(expected_chal, str(row["challenge_hash"])):
                    conn.execute("ROLLBACK")
                    raise PermissionError("Approval challenge binding integrity mismatch")

                if require_windows_hello:
                    wh = verify_windows_hello_consent(
                        f"MIRROR Approve [{row['confirm_code']}] {row['intent']} ({tx_id})"
                    )
                    if not wh.get("ok"):
                        conn.execute("ROLLBACK")
                        raise PermissionError(f"Windows Hello verification failed: {wh.get('reason')}")

                cur = conn.execute("UPDATE pending_approvals SET consumed=1 WHERE tx_id=? AND consumed=0", (tx_id,))
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise KeyError(f"Approval already consumed: {tx_id}")
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

            # Destroy one-use challenge file after consumption
            chal_path = self.challenges_dir / f"{tx_id}.challenge"
            try:
                if chal_path.exists():
                    chal_path.unlink()
            except OSError:
                pass

        return {
            "tx_id": row["tx_id"],
            "confirm_code": row["confirm_code"],
            "effect_digest": row["effect_digest"],
            "intent": row["intent"],
            "surface": row["surface"],
            "payload": json.loads(row["payload_json"]),
            "reason": row["reason"],
            "blast_radius": json.loads(row["blast_radius_json"]),
        }

    def list_pending_approvals(self) -> list[dict[str, Any]]:
        conn = self._connect()
        rows = conn.execute(
            "SELECT tx_id, confirm_code, effect_digest, intent, surface, reason, blast_radius_json, expires_at_ns, created_at_ns "
            "FROM pending_approvals WHERE consumed=0 ORDER BY created_at_ns DESC"
        ).fetchall()
        now_ns = time.time_ns()
        return [
            {
                "tx_id": r["tx_id"],
                "confirm_code": r["confirm_code"],
                "effect_digest": r["effect_digest"][:16] if r["effect_digest"] else "",
                "intent": r["intent"],
                "surface": r["surface"],
                "reason": r["reason"],
                "expired": bool(r["expires_at_ns"] and now_ns > int(r["expires_at_ns"])),
                "blast_radius": json.loads(r["blast_radius_json"]),
            }
            for r in rows
        ]

    # ── Ed25519 Signed Receipt Append & Independent Witness ────────────────
    def append_receipt(
        self,
        *,
        tx_id: str,
        phase: str,
        intent: str,
        surface: str,
        reversibility: str,
        enforcement_mode: str,
        policy_digest: str,
        deltas: list[dict[str, Any]],
        gate_verdicts: list[dict[str, Any]],
        result: dict[str, Any],
        total_ms: float = 0.0,
        inverse_of_tx_id: str | None = None,
    ) -> SignedReceipt:
        with self._xlock.acquire():
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT seq, signature_b64 FROM receipts ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                next_seq = (int(row["seq"]) + 1) if row else 1
                prev_sig_h = sha256_bytes(row["signature_b64"].encode("ascii")) if row else ("0" * 64)

                write_set_digest = sha256_obj(deltas)
                outcome_digest = sha256_obj(result)
                verdicts_digest = sha256_obj(gate_verdicts)
                rounded_ms = round(float(total_ms), 3)

                rec = SignedReceipt(
                    seq=next_seq,
                    tx_id=tx_id,
                    phase=phase,
                    intent=intent,
                    surface=surface,
                    reversibility=reversibility,
                    enforcement_mode=enforcement_mode,
                    prev_sig_sha256=prev_sig_h,
                    policy_digest=policy_digest,
                    write_set_digest=write_set_digest,
                    outcome_digest=outcome_digest,
                    verdicts_digest=verdicts_digest,
                    inverse_of_tx_id=inverse_of_tx_id,
                    ts_ns=time.time_ns(),
                    deltas=deltas,
                    gate_verdicts=gate_verdicts,
                    result=result,
                    total_ms=rounded_ms,
                    key_fingerprint=self.key_fingerprint,
                )
                payload_bytes = canonical_json(rec.signable_payload()).encode("utf-8")
                sig = self._priv_key.sign(payload_bytes)
                rec.signature_b64 = base64.b64encode(sig).decode("ascii")

                conn.execute(
                    """
                    INSERT INTO receipts
                    (seq, tx_id, phase, intent, surface, reversibility, enforcement_mode,
                     prev_sig_sha256, policy_digest, write_set_digest, outcome_digest, verdicts_digest,
                     inverse_of_tx_id, ts_ns, deltas_json, verdicts_json, result_json,
                     total_ms, key_fingerprint, signature_b64)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec.seq, rec.tx_id, rec.phase, rec.intent, rec.surface, rec.reversibility,
                        rec.enforcement_mode, rec.prev_sig_sha256, rec.policy_digest,
                        rec.write_set_digest, rec.outcome_digest, rec.verdicts_digest,
                        rec.inverse_of_tx_id, rec.ts_ns,
                        canonical_json(rec.deltas), canonical_json(rec.gate_verdicts),
                        canonical_json(rec.result), rec.total_ms, rec.key_fingerprint, rec.signature_b64,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

            # Durable witness head append inside the same cross-process exclusive lock
            witness_rec = {
                "seq": rec.seq,
                "tx_id": rec.tx_id,
                "sig_sha256": sha256_bytes(rec.signature_b64.encode("ascii")),
                "key_fingerprint": rec.key_fingerprint,
                "ts_ns": rec.ts_ns,
            }
            with open(self.witness_path, "ab") as wf:
                wf.write((canonical_json(witness_rec) + "\n").encode("utf-8"))
                wf.flush()
                os.fsync(wf.fileno())

        return rec

    def get_committed_tx(self, tx_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        row = conn.execute(
            "SELECT * FROM receipts WHERE tx_id=? AND phase='COMMITTED' ORDER BY seq DESC LIMIT 1",
            (tx_id,),
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["deltas"] = json.loads(d.pop("deltas_json"))
        d["gate_verdicts"] = json.loads(d.pop("verdicts_json"))
        d["result"] = json.loads(d.pop("result_json"))
        return d

    def list_committed_fs_txs_since(self, min_seq: int) -> list[dict[str, Any]]:
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM receipts WHERE phase='COMMITTED' AND surface IN ('fs', 'hook_fs') AND seq >= ? ORDER BY seq ASC",
            (min_seq,),
        ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["deltas"] = json.loads(d.pop("deltas_json"))
            d["gate_verdicts"] = json.loads(d.pop("verdicts_json"))
            d["result"] = json.loads(d.pop("result_json"))
            out.append(d)
        return out

    def get_unfinished_prepared_txs(self) -> list[dict[str, Any]]:
        """Find PREPARED transactions with no matching terminal phase."""
        conn = self._connect()
        rows = conn.execute(
            """
            SELECT r.* FROM receipts r
            WHERE r.phase = 'PREPARED'
              AND NOT EXISTS (
                  SELECT 1 FROM receipts t
                  WHERE t.tx_id = r.tx_id AND t.phase IN ('COMMITTED','ROLLED_BACK','ABORTED','IN_DOUBT','FAILED','BLOCKED','DENIED','CONFLICT')
              )
            ORDER BY r.seq ASC
            """
        ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["deltas"] = json.loads(d.pop("deltas_json"))
            d["gate_verdicts"] = json.loads(d.pop("verdicts_json"))
            d["result"] = json.loads(d.pop("result_json"))
            out.append(d)
        return out

    def list_receipts(self, limit: int = 30) -> list[dict[str, Any]]:
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM receipts ORDER BY seq DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["deltas"] = json.loads(d.pop("deltas_json"))
            d["gate_verdicts"] = json.loads(d.pop("verdicts_json"))
            d["result"] = json.loads(d.pop("result_json"))
            out.append(d)
        return out

    # ── Independent Offline Adversarial Verifier (Granular Booleans!) ──────
    @staticmethod
    def verify_offline(
        db_path: str | Path,
        pinned_pub_b64: str,
        *,
        blobs_dir: str | Path | None = None,
        witness_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Independently verify Ed25519 v2 signatures, complete evidence digests, blobs & witness head."""
        _, Ed25519PublicKey, InvalidSignature, _, _ = _crypto()
        raw_pub = base64.b64decode(pinned_pub_b64.strip())
        pub_key = Ed25519PublicKey.from_public_bytes(raw_pub)
        pinned_fp = sha256_bytes(raw_pub)[:16]

        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT * FROM receipts ORDER BY rowid ASC").fetchall()
        finally:
            conn.close()

        expected_seq = 1
        expected_prev = "0" * 64
        last_sig_sha = expected_prev
        seq_to_sig: dict[int, str] = {}
        tx_lifecycle: dict[str, str] = {}
        terminal_phases = frozenset({
            "COMMITTED", "ROLLED_BACK", "ABORTED", "IN_DOUBT",
            "FAILED", "BLOCKED", "DENIED", "CONFLICT",
        })
        checked_blobs = 0

        def _fail(invariant: str, **extra: Any) -> dict[str, Any]:
            return {
                "ok": False,
                "invariant": invariant,
                "chain_valid": False if invariant in (
                    "MONOTONIC_SEQ_BROKEN", "KEY_FINGERPRINT_MISMATCH", "CHAIN_LINK_BROKEN",
                    "INVALID_ED25519_SIGNATURE", "DUPLICATE_TX_PREPARED",
                    "DUPLICATE_OR_CONTRADICTORY_TX_TERMINAL",
                ) else True,
                "evidence_complete": False if invariant in ("WRITE_SET_DIGEST_TAMPERED", "OUTCOME_DIGEST_TAMPERED", "VERDICTS_DIGEST_TAMPERED") else True,
                "blobs_valid": False if invariant in ("MISSING_COW_BLOB", "CORRUPTED_COW_BLOB") else True,
                "witness_current": False if invariant in ("MISSING_OR_EMPTY_WITNESS", "TRUNCATED_OR_ROLLED_BACK_DB", "WITNESS_HEAD_DIVERGED") else True,
                **extra,
            }

        for row in rows:
            seq = int(row["seq"])
            tx_id = row["tx_id"]
            phase = row["phase"]
            if seq != expected_seq:
                return _fail("MONOTONIC_SEQ_BROKEN", expected_seq=expected_seq, actual_seq=seq, tx_id=tx_id)
            if row["key_fingerprint"] != pinned_fp:
                return _fail("KEY_FINGERPRINT_MISMATCH", seq=seq, tx_id=tx_id, found_fp=row["key_fingerprint"], pinned_fp=pinned_fp)
            if row["prev_sig_sha256"] != expected_prev:
                return _fail("CHAIN_LINK_BROKEN", seq=seq, tx_id=tx_id)
            prev_phase = tx_lifecycle.get(tx_id)
            if prev_phase in terminal_phases:
                return _fail(
                    "DUPLICATE_OR_CONTRADICTORY_TX_TERMINAL",
                    seq=seq,
                    tx_id=tx_id,
                    prev_phase=prev_phase,
                    new_phase=phase,
                )
            if phase == "PREPARED" and prev_phase is not None:
                return _fail("DUPLICATE_TX_PREPARED", seq=seq, tx_id=tx_id, prev_phase=prev_phase)
            tx_lifecycle[tx_id] = phase

            deltas = json.loads(row["deltas_json"])
            verdicts = json.loads(row["verdicts_json"])
            result = json.loads(row["result_json"])
            if sha256_obj(deltas) != row["write_set_digest"]:
                return _fail("WRITE_SET_DIGEST_TAMPERED", seq=seq, tx_id=tx_id)
            if sha256_obj(result) != row["outcome_digest"]:
                return _fail("OUTCOME_DIGEST_TAMPERED", seq=seq, tx_id=tx_id)

            stored_vdig = row["verdicts_digest"] if "verdicts_digest" in row.keys() else ""
            if stored_vdig and sha256_obj(verdicts) != stored_vdig:
                return _fail("VERDICTS_DIGEST_TAMPERED", seq=seq, tx_id=tx_id)

            signable_v2 = {
                "v": 2,
                "seq": seq,
                "tx_id": tx_id,
                "phase": row["phase"],
                "intent": row["intent"],
                "surface": row["surface"],
                "reversibility": row["reversibility"],
                "enforcement_mode": row["enforcement_mode"],
                "prev_sig_sha256": row["prev_sig_sha256"],
                "policy_digest": row["policy_digest"],
                "write_set_digest": row["write_set_digest"],
                "outcome_digest": row["outcome_digest"],
                "verdicts_digest": stored_vdig,
                "total_ms": round(float(row["total_ms"]), 3),
                "inverse_of_tx_id": row["inverse_of_tx_id"],
                "ts_ns": int(row["ts_ns"]),
                "key_fingerprint": row["key_fingerprint"],
            }
            sig_bytes = base64.b64decode(row["signature_b64"])
            try:
                pub_key.verify(sig_bytes, canonical_json(signable_v2).encode("utf-8"))
            except InvalidSignature:
                return _fail("INVALID_ED25519_SIGNATURE", seq=seq, tx_id=tx_id)

            if blobs_dir is not None:
                bdir = Path(blobs_dir)
                for d in deltas:
                    for fld in ("pre_sha256", "post_sha256"):
                        dig = d.get(fld)
                        if dig and d.get("surface") in ("fs", "hook_fs"):
                            bp = bdir / dig[:2] / dig
                            if not bp.exists():
                                return _fail("MISSING_COW_BLOB", seq=seq, tx_id=tx_id, blob=dig)
                            if sha256_bytes(bp.read_bytes()) != dig:
                                return _fail("CORRUPTED_COW_BLOB", seq=seq, tx_id=tx_id, blob=dig)
                            checked_blobs += 1

            last_sig_sha = sha256_bytes(row["signature_b64"].encode("ascii"))
            seq_to_sig[seq] = last_sig_sha
            expected_prev = last_sig_sha
            expected_seq += 1

        max_seq = expected_seq - 1
        witness_current = True
        witness_status: dict[str, Any] = {"checked": False}
        if witness_path is not None:
            wp = Path(witness_path)
            w_lines = [ln.strip() for ln in wp.read_text(encoding="utf-8").splitlines() if ln.strip()] if wp.exists() else []
            if max_seq > 0 and not w_lines:
                return _fail("MISSING_OR_EMPTY_WITNESS", db_max_seq=max_seq)
            if w_lines:
                last_w = json.loads(w_lines[-1])
                w_seq = int(last_w["seq"])
                w_sig = last_w["sig_sha256"]
                if max_seq < w_seq:
                    return _fail("TRUNCATED_OR_ROLLED_BACK_DB", db_max_seq=max_seq, witnessed_seq=w_seq)
                if seq_to_sig.get(w_seq) != w_sig:
                    return _fail(
                        "WITNESS_HEAD_DIVERGED",
                        witnessed_seq=w_seq,
                        db_sig_at_witnessed_seq=seq_to_sig.get(w_seq),
                        expected_witness_sig=w_sig,
                    )
                witness_current = (w_seq == max_seq)
                witness_status = {
                    "checked": True,
                    "last_witnessed_seq": w_seq,
                    "unwitnessed_suffix_count": max_seq - w_seq,
                }

        return {
            "ok": witness_current,
            "chain_valid": True,
            "evidence_complete": True,
            "blobs_valid": True,
            "witness_current": witness_current,
            "count": max_seq,
            "key_fingerprint": pinned_fp,
            "head_sig_sha256": last_sig_sha,
            "checked_blobs": checked_blobs,
            "witness": witness_status,
        }

    def verify(self) -> dict[str, Any]:
        return self.verify_offline(
            self.db_path,
            self.pub_key_b64,
            blobs_dir=self.blobs_dir,
            witness_path=self.witness_path,
        )
