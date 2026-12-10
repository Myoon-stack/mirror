r"""Resident Local MIRROR Daemon (`mirrord`).

Transport per platform:
  - Windows: native Named Pipe `\\.\pipe\mirrord-<ws_hash>` via `CreateNamedPipeW` with
    `FILE_FLAG_FIRST_PIPE_INSTANCE` (blocks pipe squatting!) and `PIPE_REJECT_REMOTE_CLIENTS`
    (local-only, zero TCP exposure!).
  - macOS / Linux: `AF_UNIX` stream socket at `/tmp/mirror-<uid>/mirrord_<ws_hash>.sock`
    (dir `0o700`, socket `0o600`; short path keeps `sun_path` under macOS's 104-byte limit).

Both transports speak the same framing: 4-byte big-endian length prefix + UTF-8 JSON.

Keeps neural System-1 + `ExternalLedger` + `PolicyStore` resident and warm in memory so thin
hooks communicate in <10ms without cold-importing `torch`. Fail-closed client helper
(`mirrord_call`): if daemon is unreachable or times out it returns `None`, and the caller
falls back to local fail-closed deterministic hook evaluation (never silent allow!).
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import threading
import time
from typing import Any

from .contracts import sha256_bytes

_IS_WIN = sys.platform == "win32"

if _IS_WIN:
    from ctypes import wintypes

# Windows Named Pipe constants
PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value if _IS_WIN else -1
ERROR_PIPE_CONNECTED = 535

_MAX_FRAME = 64 * 1024 * 1024


def _workspace_hash(workspace_root: str | Path) -> str:
    return sha256_bytes(str(Path(workspace_root).resolve()).lower().encode("utf-8"))[:16]


def posix_socket_dir() -> Path:
    uid = os.getuid() if hasattr(os, "getuid") else 0
    return Path("/tmp") / f"mirror-{uid}"


def pipe_name_for_workspace(workspace_root: str | Path, platform_name: str | None = None) -> str:
    """Named Pipe (Windows) or AF_UNIX socket path (POSIX) for a workspace's `mirrord`."""
    ws_h = _workspace_hash(workspace_root)
    if (platform_name or sys.platform) == "win32":
        return rf"\\.\pipe\mirrord-{ws_h}"
    return f"{posix_socket_dir().as_posix()}/mirrord_{ws_h[:16]}.sock"


# ── Windows Named Pipe I/O ────────────────────────────────────────────────────
def _win32_read_exact(handle: int, n: int) -> bytes:
    kernel32 = ctypes.windll.kernel32
    chunks = bytearray()
    while len(chunks) < n:
        rem = n - len(chunks)
        buf = ctypes.create_string_buffer(rem)
        got = wintypes.DWORD(0)
        ok = kernel32.ReadFile(wintypes.HANDLE(handle), buf, rem, ctypes.byref(got), None)
        if not ok or got.value == 0:
            raise EOFError("Named pipe closed while reading")
        chunks.extend(buf.raw[:got.value])
    return bytes(chunks)


def _win32_write_all(handle: int, data: bytes) -> None:
    kernel32 = ctypes.windll.kernel32
    view = memoryview(data)
    sent = 0
    while sent < len(data):
        buf = ctypes.create_string_buffer(bytes(view[sent:]), len(data) - sent)
        written = wintypes.DWORD(0)
        ok = kernel32.WriteFile(wintypes.HANDLE(handle), buf, len(data) - sent, ctypes.byref(written), None)
        if not ok or written.value == 0:
            raise OSError("Named pipe WriteFile failed")
        sent += written.value
    kernel32.FlushFileBuffers(wintypes.HANDLE(handle))


# ── POSIX AF_UNIX I/O ─────────────────────────────────────────────────────────
def _sock_read_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        part = sock.recv(n - len(chunks))
        if not part:
            raise EOFError("Unix socket closed while reading")
        chunks.extend(part)
    return bytes(chunks)


def _sock_read_frame(sock: socket.socket) -> bytes:
    (n,) = struct.unpack(">I", _sock_read_exact(sock, 4))
    if n > _MAX_FRAME:
        raise ValueError(f"mirrord frame too large: {n}")
    return _sock_read_exact(sock, n)


def _sock_write_frame(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _ensure_private_socket_dir(sock_path: Path) -> None:
    """Create the socket parent dir with 0o700 and refuse dirs owned by another user / symlinks."""
    d = sock_path.parent
    try:
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
    except FileExistsError:
        pass
    st = os.lstat(d)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"mirrord socket dir is not a real directory: {d}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise PermissionError(f"mirrord socket dir owned by another user (uid={st.st_uid}): {d}")
    os.chmod(d, 0o700)


def _posix_call(sock_path: str, request: dict[str, Any], timeout_ms: int) -> dict[str, Any] | None:
    if not hasattr(socket, "AF_UNIX"):
        return None
    if not os.path.exists(sock_path):
        return None
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    while True:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.settimeout(max(0.05, deadline - time.monotonic()))
            s.connect(sock_path)
        except (FileNotFoundError, ConnectionRefusedError):
            s.close()
            return None
        except OSError:
            s.close()
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.01)
            continue
        try:
            s.settimeout(max(0.2, deadline - time.monotonic()))
            _sock_write_frame(s, json.dumps(request, ensure_ascii=False).encode("utf-8"))
            return json.loads(_sock_read_frame(s).decode("utf-8"))
        except (OSError, EOFError, ValueError):
            return None
        finally:
            s.close()


def mirrord_call(
    workspace_root: str | Path,
    request: dict[str, Any],
    *,
    pipe_name: str | None = None,
    timeout_ms: int = 1500,
) -> dict[str, Any] | None:
    """Thin client RPC to resident `mirrord` (Named Pipe / Unix socket). `None` if unreachable."""
    pname = pipe_name or pipe_name_for_workspace(workspace_root)
    if not _IS_WIN:
        return _posix_call(pname, request, timeout_ms)

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]

    ERROR_FILE_NOT_FOUND = 2
    ERROR_PIPE_BUSY = 231
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    handle = INVALID_HANDLE_VALUE
    while True:
        handle = kernel32.CreateFileW(
            pname, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None
        )
        if handle != INVALID_HANDLE_VALUE:
            break
        err = kernel32.GetLastError()
        if err == ERROR_FILE_NOT_FOUND:
            # Daemon is not running; fail fast in <0.1ms instead of sleeping the full timeout!
            return None
        if time.monotonic() >= deadline:
            return None
        if err == ERROR_PIPE_BUSY:
            kernel32.WaitNamedPipeW(pname, 50)
        time.sleep(0.005)

    try:
        payload = json.dumps(request, ensure_ascii=False).encode("utf-8")
        _win32_write_all(handle, struct.pack(">I", len(payload)) + payload)
        hdr = _win32_read_exact(handle, 4)
        (resp_len,) = struct.unpack(">I", hdr)
        raw = _win32_read_exact(handle, resp_len)
        return json.loads(raw.decode("utf-8"))
    finally:
        kernel32.CloseHandle(wintypes.HANDLE(handle))


class MirrorDaemon:
    """Resident daemon keeping System-1 + Ledger + Hooks warm (Named Pipe on Windows, AF_UNIX on POSIX)."""

    def __init__(
        self,
        workspace_root: str | Path,
        *,
        trust_root: str | Path | None = None,
        warm_neural: bool = True,
        pipe_name: str | None = None,
    ):
        from .gates.policy_store import PolicyStore
        from .gates.system1 import LocalSystem1
        from .hooks import AgentHookEnforcer
        from .ledger import ExternalLedger

        self.workspace_root = Path(workspace_root).resolve()
        # Windows: pipe name. POSIX: absolute AF_UNIX socket path.
        self.pipe_name = pipe_name or pipe_name_for_workspace(self.workspace_root)
        self.ledger = ExternalLedger(self.workspace_root, trust_root=trust_root)
        self.policies = PolicyStore(self.ledger)
        self.system1 = LocalSystem1(use_neural=warm_neural, local_files_only=True)
        self.neural_status = self.system1.warm_neural(local_files_only=True) if warm_neural else {"ok": False, "backend": "disabled"}
        self.enforcer = AgentHookEnforcer(
            self.workspace_root, self.ledger, self.policies, system1=self.system1
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._first_instance = True
        self._server_sock: socket.socket | None = None

    @property
    def socket_path(self) -> str | None:
        return None if _IS_WIN else self.pipe_name

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        t0 = time.perf_counter()
        op = req.get("op")
        if op == "ping":
            return {
                "ok": True,
                "pid": os.getpid(),
                "pipe": self.pipe_name,
                "platform": sys.platform,
                "neural": self.neural_status,
                "ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
        if op == "pre_tool":
            resp = self.enforcer.evaluate_claude_pre_tool(req.get("event") or {})
            return {"ok": True, "response": resp, "ms": round((time.perf_counter() - t0) * 1000.0, 3)}
        if op == "post_tool":
            resp = self.enforcer.evaluate_claude_post_tool(req.get("event") or {})
            return {"ok": True, "response": resp, "ms": round((time.perf_counter() - t0) * 1000.0, 3)}
        if op == "system1_score":
            res = self.system1.noul_rule_violation(
                str(req.get("content", "")),
                str(req.get("hypothesis", "")),
                action_context=str(req.get("context", "")),
            )
            return {"ok": True, "result": res, "ms": round((time.perf_counter() - t0) * 1000.0, 3)}
        if op == "shutdown":
            self._stop_event.set()
            return {"ok": True, "stopping": True}
        return {"ok": False, "error": f"Unknown daemon op: {op}"}

    def _dispatch_raw(self, raw: bytes) -> bytes:
        try:
            resp = self.handle_request(json.loads(raw.decode("utf-8")))
        except Exception as exc:
            resp = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        return json.dumps(resp, ensure_ascii=False).encode("utf-8")

    # ── Windows Named Pipe server ──────────────────────────────────────────
    def _serve_loop_win32(self) -> None:
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
        open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
        h = kernel32.CreateNamedPipeW(
            self.pipe_name, open_mode, pipe_mode, 8, 65536, 65536, 0, None
        )
        if h == INVALID_HANDLE_VALUE:
            return
        try:
            while not self._stop_event.is_set():
                try:
                    connected = kernel32.ConnectNamedPipe(wintypes.HANDLE(h), None)
                    if not connected and ctypes.GetLastError() != ERROR_PIPE_CONNECTED:
                        time.sleep(0.01)
                        continue
                    hdr = _win32_read_exact(h, 4)
                    (req_len,) = struct.unpack(">I", hdr)
                    raw = _win32_read_exact(h, req_len)
                    out = self._dispatch_raw(raw)
                    _win32_write_all(h, struct.pack(">I", len(out)) + out)
                except Exception:
                    pass
                finally:
                    try:
                        kernel32.DisconnectNamedPipe(wintypes.HANDLE(h))
                    except Exception:
                        pass
        finally:
            kernel32.CloseHandle(wintypes.HANDLE(h))

    # ── POSIX AF_UNIX server ───────────────────────────────────────────────
    def _bind_posix(self) -> None:
        if self._server_sock is not None:
            return
        sock_path = Path(self.pipe_name)
        _ensure_private_socket_dir(sock_path)
        if os.path.lexists(sock_path):
            # Refuse to steal a live daemon's socket (POSIX analogue of FIRST_PIPE_INSTANCE)
            if _posix_call(str(sock_path), {"op": "ping"}, timeout_ms=200) is not None:
                raise RuntimeError(f"mirrord already running on {sock_path}")
            st = os.lstat(sock_path)
            if not stat.S_ISSOCK(st.st_mode):
                raise PermissionError(f"Refusing to unlink non-socket at mirrord path: {sock_path}")
            os.unlink(sock_path)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o177)
        try:
            srv.bind(str(sock_path))
        except Exception:
            srv.close()
            raise
        finally:
            os.umask(old_umask)
        os.chmod(sock_path, 0o600)
        srv.listen(16)
        srv.settimeout(0.25)
        self._server_sock = srv

    def _serve_loop_posix(self) -> None:
        self._bind_posix()
        srv = self._server_sock
        assert srv is not None
        try:
            while not self._stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    time.sleep(0.05)
                    continue
                with conn:
                    try:
                        conn.settimeout(10.0)
                        out = self._dispatch_raw(_sock_read_frame(conn))
                        _sock_write_frame(conn, out)
                    except Exception:
                        pass
        finally:
            self._close_posix_socket()

    def _close_posix_socket(self) -> None:
        srv, self._server_sock = self._server_sock, None
        if srv is None:
            return
        try:
            srv.close()
        except OSError:
            pass
        try:
            if os.path.lexists(self.pipe_name) and stat.S_ISSOCK(os.lstat(self.pipe_name).st_mode):
                os.unlink(self.pipe_name)
        except OSError:
            pass

    def _serve_loop(self) -> None:
        if _IS_WIN:
            self._serve_loop_win32()
        else:
            self._serve_loop_posix()

    def start_background(self) -> None:
        if not _IS_WIN:
            self._bind_posix()  # bind synchronously so clients never race the listener
        self._thread = threading.Thread(target=self._serve_loop, name="mirrord-ipc", daemon=True)
        self._thread.start()
        # Wait briefly until first pipe instance is listening
        time.sleep(0.05)

    def serve_forever(self) -> None:
        self._serve_loop()

    def stop(self) -> None:
        self._stop_event.set()
        # Wake blocked ConnectNamedPipe / accept cleanly
        try:
            mirrord_call(self.workspace_root, {"op": "shutdown"}, pipe_name=self.pipe_name, timeout_ms=200)
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if not _IS_WIN:
            self._close_posix_socket()
        self.ledger.close()
