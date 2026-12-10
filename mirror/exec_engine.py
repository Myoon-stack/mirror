r"""Transactional Shadow-CoW Shell Execution & Root-Wrapped Agent Runner (`mirror/exec_engine.py`).

Solves Rice's Theorem & Write Attribution simultaneously:
  - **`mirror exec`**:
      1. Projects workspace into an isolated per-TX shadow copy (`shadow_dir`) OMITTING secret/read-denied
         files completely so secrets physically do not exist in shadow.
      2. Runs the shell command inside `shadow_dir` under Pillar 1 **OS-Kernel Sandbox + Low-IL + Job Object**
         with ONLY `shadow_dir` (+ per-TX temp) writable:
           * Windows: Low Integrity Level (`S-1-16-4096`) + Dedicated Alternate Low-IL Desktop +
             Marker SID (`S-1-9-38427-77701`) -> `OpenProcess`/PPID spoofing AND direct writes to live
             workspace (`real_ws`), `~/.claude`, or `%LOCALAPPDATA%\mirror` ALL hit kernel `ACCESS_DENIED`!
           * Linux: `bwrap --ro-bind / / --bind <shadow_dir> <shadow_dir> --tmpfs /tmp` -> live workspace
             is kernel `EROFS`!
           * macOS: `sandbox-exec` `(deny file-write*)` + `(allow file-write* (subpath "<shadow_dir>"))`!
      3. Diffs `shadow_dir` against `base_manifest` -> **100% EXACT AGENT-ONLY WRITE SET**
         (concurrent human edits in the live workspace are NEVER misattributed to the agent!).
      4. Enforces `PathGuard` + `ColorGuard` (`OKLab`) + `LocalSystem1` on the **ACTUAL BYTES WRITTEN**
         (defeating `chr(35)+'ff'+'ff00'`, dynamic scripts, obfuscation, and compiled binaries!).
      5. Any violation -> **0 BYTES committed to live workspace**, shadow discarded, signed `BLOCKED` receipt.
      6. **True Two-Phase All-or-Nothing Commit**:
           * Phase 1 validates EVERY created, modified, and deleted path in memory (CAS + 3-way merge +
             collision-free `_archive` slot allocation preserving pre-existing archive copies!).
           * If ANY single file conflicts -> **0 BYTES written to live workspace**, signed `CONFLICT`
             receipt with `ok: False`!
           * Phase 2 stores blobs, appends `PREPARED`, applies all mutations with rollback safety net,
             and writes ONE Ed25519-signed `COMMITTED` `stx_...` receipt reversible via `mirror undo`!
  - **`mirror run`**:
      Root-wraps an entire AI agent (`claude`, `codex`, etc.) inside the OS-Kernel Sandbox + Low-IL +
      Job Object so EVERY Read/Write/Edit/Bash/PowerShell/MCP child process is kernel-enforced!
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import sys
import tempfile
import time
from typing import Any
import uuid

from .contracts import DeltaRecord, GateVerdict, Reversibility, TxPhase, sha256_bytes
from .gates.color_guard import ColorGuard
from .gates.path_guard import PathGuard, _match_any_depth
from .gates.policy_store import PolicyStore
from .gates.system1 import LocalSystem1
from .ledger import ExternalLedger
from .merge3 import merge3_text, unified_diff_text
from .sandbox import ProtectedSpec, run_in_kernel_sandbox

_SKIP_SHADOW_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", "dist", "build",
})
_MAX_SHADOW_FILE_BYTES = 10 * 1024 * 1024  # 10 MB per single projected file


if sys.platform == "win32":
    import ctypes.wintypes as _wt

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _DELETE_ACCESS = 0x00010000
    _FILE_SHARE_READ = 0x00000001  # ZERO FILE_SHARE_WRITE and ZERO FILE_SHARE_DELETE!
    _CREATE_NEW = 1
    _OPEN_EXISTING = 3
    _FILE_ATTRIBUTE_NORMAL = 0x00000080
    _FILE_DISPOSITION_INFO_CLASS = 4

    class _FILE_DISPOSITION_INFO(ctypes.Structure):
        _fields_ = [("DeleteFile", _wt.BOOLEAN)]

    _k32.CreateFileW.argtypes = [_wt.LPCWSTR, _wt.DWORD, _wt.DWORD, ctypes.c_void_p, _wt.DWORD, _wt.DWORD, _wt.HANDLE]
    _k32.CreateFileW.restype = _wt.HANDLE
    _k32.ReadFile.argtypes = [_wt.HANDLE, ctypes.c_void_p, _wt.DWORD, ctypes.POINTER(_wt.DWORD), ctypes.c_void_p]
    _k32.ReadFile.restype = _wt.BOOL
    _k32.WriteFile.argtypes = [_wt.HANDLE, ctypes.c_void_p, _wt.DWORD, ctypes.POINTER(_wt.DWORD), ctypes.c_void_p]
    _k32.WriteFile.restype = _wt.BOOL
    _k32.SetFilePointerEx.argtypes = [_wt.HANDLE, ctypes.c_int64, ctypes.POINTER(ctypes.c_int64), _wt.DWORD]
    _k32.SetFilePointerEx.restype = _wt.BOOL
    _k32.SetEndOfFile.argtypes = [_wt.HANDLE]
    _k32.SetEndOfFile.restype = _wt.BOOL
    _k32.FlushFileBuffers.argtypes = [_wt.HANDLE]
    _k32.FlushFileBuffers.restype = _wt.BOOL
    _k32.SetFileInformationByHandle.argtypes = [_wt.HANDLE, _wt.DWORD, ctypes.c_void_p, _wt.DWORD]
    _k32.SetFileInformationByHandle.restype = _wt.BOOL
    _k32.CloseHandle.argtypes = [_wt.HANDLE]
    _k32.CloseHandle.restype = _wt.BOOL

    def _win_read_handle_all(h: Any) -> bytes:
        chunks: list[bytes] = []
        buf = ctypes.create_string_buffer(65536)
        nr = _wt.DWORD(0)
        while True:
            ok = _k32.ReadFile(h, buf, 65536, ctypes.byref(nr), None)
            if not ok:
                raise OSError(f"ReadFile failed: {ctypes.get_last_error()}")
            if nr.value == 0:
                break
            chunks.append(buf.raw[:nr.value])
        return b"".join(chunks)

    def _win_write_handle_all(h: Any, data: bytes) -> None:
        if not _k32.SetFilePointerEx(h, 0, None, 0):
            raise OSError(f"SetFilePointerEx failed: {ctypes.get_last_error()}")
        view = memoryview(data)
        off = 0
        total = len(data)
        nw = _wt.DWORD(0)
        while off < total:
            chunk = bytes(view[off:off + 65536])
            if not _k32.WriteFile(h, chunk, len(chunk), ctypes.byref(nw), None):
                raise OSError(f"WriteFile failed: {ctypes.get_last_error()}")
            if nw.value == 0:
                raise OSError("WriteFile wrote 0 bytes")
            off += nw.value
        if not _k32.SetEndOfFile(h):
            raise OSError(f"SetEndOfFile failed: {ctypes.get_last_error()}")
        _k32.FlushFileBuffers(h)

    def _win_mark_delete_on_close(h: Any) -> None:
        disp = _FILE_DISPOSITION_INFO(1)
        if not _k32.SetFileInformationByHandle(h, _FILE_DISPOSITION_INFO_CLASS, ctypes.byref(disp), ctypes.sizeof(disp)):
            raise OSError(f"SetFileInformationByHandle(DeleteFile) failed: {ctypes.get_last_error()}")

    def _win_locked_batch_commit(
        workspace_root: Path,
        planned_writes: list[dict[str, Any]],
        planned_deletes: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Acquire exclusive write/delete locks (`FILE_SHARE_READ` only) on ALL batch targets,
        re-verify exact bytes against pre-images AFTER `PREPARED`, and commit atomically.
        Returns non-empty `late_conflicts` with 0 files mutated if ANY target drifted!"""
        write_handles: list[tuple[Any, dict[str, Any], bool]] = []   # (handle, pw, is_new)
        delete_handles: list[tuple[Any, Any | None, dict[str, Any]]] = []  # (src_h, arch_h, pd)
        late_conflicts: list[dict[str, Any]] = []

        try:
            # Step 1: Lock ALL planned write targets & re-verify pre-image bytes under exclusive write lock!
            for pw in planned_writes:
                live_p: Path = pw["live_p"]
                rel = pw["rel"]
                if pw["live_bytes"] is None:
                    live_p.parent.mkdir(parents=True, exist_ok=True)
                    h = _k32.CreateFileW(
                        str(live_p), _GENERIC_READ | _GENERIC_WRITE | _DELETE_ACCESS,
                        _FILE_SHARE_READ, None, _CREATE_NEW, _FILE_ATTRIBUTE_NORMAL, None,
                    )
                    if not h or h == _INVALID_HANDLE_VALUE:
                        late_conflicts.append({"resource": rel, "reason": "concurrent_human_created_after_prepared"})
                        continue
                    write_handles.append((h, pw, True))
                else:
                    h = _k32.CreateFileW(
                        str(live_p), _GENERIC_READ | _GENERIC_WRITE,
                        _FILE_SHARE_READ, None, _OPEN_EXISTING, _FILE_ATTRIBUTE_NORMAL, None,
                    )
                    if not h or h == _INVALID_HANDLE_VALUE:
                        late_conflicts.append({"resource": rel, "reason": "concurrent_modification_after_prepared"})
                        continue
                    write_handles.append((h, pw, False))
                    cur_bytes = _win_read_handle_all(h)
                    if cur_bytes != pw["live_bytes"]:
                        late_conflicts.append({"resource": rel, "reason": "concurrent_human_edit_after_prepared"})

            # Step 2: Lock ALL planned delete targets (and CREATE_NEW archive slots) & re-verify pre-image bytes!
            for pd in planned_deletes:
                live_p = pd["live_p"]
                rel = pd["rel"]
                h_src = _k32.CreateFileW(
                    str(live_p), _GENERIC_READ | _DELETE_ACCESS,
                    _FILE_SHARE_READ, None, _OPEN_EXISTING, _FILE_ATTRIBUTE_NORMAL, None,
                )
                if not h_src or h_src == _INVALID_HANDLE_VALUE:
                    late_conflicts.append({"resource": rel, "reason": "concurrent_modification_after_prepared"})
                    continue
                cur_bytes = _win_read_handle_all(h_src)
                if cur_bytes != pd["live_bytes"]:
                    delete_handles.append((h_src, None, pd))
                    late_conflicts.append({"resource": rel, "reason": "concurrent_human_edit_after_prepared"})
                    continue
                h_arch = None
                if pd["arch_rel"] is not None:
                    arch_p = workspace_root / pd["arch_rel"]
                    arch_p.parent.mkdir(parents=True, exist_ok=True)
                    h_arch = _k32.CreateFileW(
                        str(arch_p), _GENERIC_READ | _GENERIC_WRITE | _DELETE_ACCESS,
                        _FILE_SHARE_READ, None, _CREATE_NEW, _FILE_ATTRIBUTE_NORMAL, None,
                    )
                    if not h_arch or h_arch == _INVALID_HANDLE_VALUE:
                        delete_handles.append((h_src, None, pd))
                        late_conflicts.append({"resource": pd["arch_rel"], "reason": "concurrent_archive_collision_after_prepared"})
                        continue
                delete_handles.append((h_src, h_arch, pd))

            # Step 3: If ANY late conflict occurred -> undo empty CREATE_NEW placeholders & return 0 mutations!
            if late_conflicts:
                for h, _pw, is_new in write_handles:
                    if is_new:
                        try:
                            _win_mark_delete_on_close(h)
                        except Exception:
                            pass
                for _h_src, h_arch, _pd in delete_handles:
                    if h_arch is not None:
                        try:
                            _win_mark_delete_on_close(h_arch)
                        except Exception:
                            pass
                return late_conflicts

            # Step 4: ZERO conflicts while EVERY target is simultaneously write/delete locked -> apply atomically!
            mutated_writes: list[tuple[Any, bytes | None, bool]] = []
            mutated_archives: list[Any] = []
            try:
                for h, pw, is_new in write_handles:
                    _win_write_handle_all(h, pw["final_bytes"])
                    mutated_writes.append((h, pw["live_bytes"], is_new))
                for h_src, h_arch, pd in delete_handles:
                    if h_arch is not None:
                        _win_write_handle_all(h_arch, pd["live_bytes"])
                        mutated_archives.append(h_arch)
                    _win_mark_delete_on_close(h_src)
            except Exception:
                # Roll back every handle BEFORE releasing exclusive locks!
                for h_a in mutated_archives:
                    try:
                        _win_mark_delete_on_close(h_a)
                    except Exception:
                        pass
                for h_w, prev_b, is_new in reversed(mutated_writes):
                    try:
                        if is_new or prev_b is None:
                            _win_mark_delete_on_close(h_w)
                        else:
                            _win_write_handle_all(h_w, prev_b)
                    except Exception:
                        pass
                raise
            return []
        finally:
            for h, _pw, _is_new in write_handles:
                try:
                    _k32.CloseHandle(h)
                except Exception:
                    pass
            for h_src, h_arch, _pd in delete_handles:
                if h_arch is not None:
                    try:
                        _k32.CloseHandle(h_arch)
                    except Exception:
                        pass
                try:
                    _k32.CloseHandle(h_src)
                except Exception:
                    pass


def _posix_locked_batch_commit(
    workspace_root: Path,
    planned_writes: list[dict[str, Any]],
    planned_deletes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """POSIX equivalent: lock (`fcntl.flock`), re-verify exact live bytes AFTER `PREPARED`, and commit atomically."""
    import fcntl

    write_fds: list[tuple[int, dict[str, Any], bool]] = []
    delete_fds: list[tuple[int, int | None, dict[str, Any]]] = []
    late_conflicts: list[dict[str, Any]] = []

    try:
        for pw in planned_writes:
            live_p: Path = pw["live_p"]
            rel = pw["rel"]
            if pw["live_bytes"] is None:
                live_p.parent.mkdir(parents=True, exist_ok=True)
                try:
                    fd = os.open(str(live_p), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o644)
                except FileExistsError:
                    late_conflicts.append({"resource": rel, "reason": "concurrent_human_created_after_prepared"})
                    continue
                write_fds.append((fd, pw, True))
            else:
                try:
                    fd = os.open(str(live_p), os.O_RDWR)
                except OSError:
                    late_conflicts.append({"resource": rel, "reason": "concurrent_modification_after_prepared"})
                    continue
                write_fds.append((fd, pw, False))
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    late_conflicts.append({"resource": rel, "reason": "concurrent_lock_after_prepared"})
                    continue
                os.lseek(fd, 0, os.SEEK_SET)
                chunks: list[bytes] = []
                while True:
                    b = os.read(fd, 65536)
                    if not b:
                        break
                    chunks.append(b)
                if b"".join(chunks) != pw["live_bytes"]:
                    late_conflicts.append({"resource": rel, "reason": "concurrent_human_edit_after_prepared"})

        for pd in planned_deletes:
            live_p = pd["live_p"]
            rel = pd["rel"]
            try:
                fd_s = os.open(str(live_p), os.O_RDWR)
            except OSError:
                late_conflicts.append({"resource": rel, "reason": "concurrent_modification_after_prepared"})
                continue
            try:
                fcntl.flock(fd_s, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                delete_fds.append((fd_s, None, pd))
                late_conflicts.append({"resource": rel, "reason": "concurrent_lock_after_prepared"})
                continue
            os.lseek(fd_s, 0, os.SEEK_SET)
            chunks = []
            while True:
                b = os.read(fd_s, 65536)
                if not b:
                    break
                chunks.append(b)
            if b"".join(chunks) != pd["live_bytes"]:
                delete_fds.append((fd_s, None, pd))
                late_conflicts.append({"resource": rel, "reason": "concurrent_human_edit_after_prepared"})
                continue
            fd_a = None
            if pd["arch_rel"] is not None:
                arch_p = workspace_root / pd["arch_rel"]
                arch_p.parent.mkdir(parents=True, exist_ok=True)
                try:
                    fd_a = os.open(str(arch_p), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o644)
                except FileExistsError:
                    delete_fds.append((fd_s, None, pd))
                    late_conflicts.append({"resource": pd["arch_rel"], "reason": "concurrent_archive_collision_after_prepared"})
                    continue
            delete_fds.append((fd_s, fd_a, pd))

        if late_conflicts:
            for _fd, pw, is_new in write_fds:
                if is_new:
                    try:
                        pw["live_p"].unlink(missing_ok=True)
                    except Exception:
                        pass
            for _fd_s, fd_a, pd in delete_fds:
                if fd_a is not None and pd["arch_rel"] is not None:
                    try:
                        (workspace_root / pd["arch_rel"]).unlink(missing_ok=True)
                    except Exception:
                        pass
            return late_conflicts

        mutated_writes: list[tuple[int, Path, bytes | None, bool]] = []
        mutated_archives: list[Path] = []
        try:
            for fd, pw, is_new in write_fds:
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                if pw["final_bytes"]:
                    os.write(fd, pw["final_bytes"])
                os.fsync(fd)
                mutated_writes.append((fd, pw["live_p"], pw["live_bytes"], is_new))
            for _fd_s, fd_a, pd in delete_fds:
                if fd_a is not None and pd["arch_rel"] is not None:
                    os.lseek(fd_a, 0, os.SEEK_SET)
                    os.ftruncate(fd_a, 0)
                    if pd["live_bytes"]:
                        os.write(fd_a, pd["live_bytes"])
                    os.fsync(fd_a)
                    mutated_archives.append(workspace_root / pd["arch_rel"])
                pd["live_p"].unlink()
        except Exception:
            for ap in mutated_archives:
                try:
                    ap.unlink(missing_ok=True)
                except Exception:
                    pass
            for fd, lp, prev_b, is_new in reversed(mutated_writes):
                try:
                    if is_new or prev_b is None:
                        lp.unlink(missing_ok=True)
                    else:
                        os.lseek(fd, 0, os.SEEK_SET)
                        os.ftruncate(fd, 0)
                        os.write(fd, prev_b)
                        os.fsync(fd)
                except Exception:
                    pass
            raise
        return []
    finally:
        for fd, _pw, _is_new in write_fds:
            try:
                os.close(fd)
            except Exception:
                pass
        for fd_s, fd_a, _pd in delete_fds:
            if fd_a is not None:
                try:
                    os.close(fd_a)
                except Exception:
                    pass
            try:
                os.close(fd_s)
            except Exception:
                pass


def _discover_protected_specs(
    workspace_root: Path,
    trust_root: Path,
    policies: list[dict[str, Any]],
) -> tuple[list[ProtectedSpec], set[str]]:
    """Find every existing protected workspace file/dir + self-tamper path to lock in the OS kernel."""
    specs: list[ProtectedSpec] = []
    omitted_rel_paths: set[str] = set()

    path_pols = [p for p in policies if p.get("rule_kind") in ("forbid_path_glob", "forbid_path_access", "forbid_path_write")]
    if path_pols and workspace_root.exists():
        for dirpath, dirnames, filenames in os.walk(workspace_root):
            cur = Path(dirpath)
            keep_dirs: list[str] = []
            for d in dirnames:
                if d in (".git", "node_modules", "__pycache__", ".venv"):
                    continue
                dp = cur / d
                rel_d = dp.relative_to(workspace_root).as_posix()
                rel_low = rel_d.lower()
                parts_low = tuple(rel_low.split("/"))
                dir_hit_mode: str | None = None
                for pol in path_pols:
                    sp = pol.get("spec", {})
                    if _match_any_depth(rel_low, parts_low, sp.get("patterns", []), raw_patterns=sp.get("raw_patterns"), dir_trees=sp.get("dir_trees")):
                        dir_hit_mode = "read_only" if pol.get("rule_kind") == "forbid_path_write" else "no_access"
                        if sp.get("dir_trees"):
                            dir_hit_mode = "no_access" if any("secret" in x.lower() for x in sp.get("dir_trees", [])) else "read_only"
                        break
                if dir_hit_mode:
                    specs.append(ProtectedSpec(path=dp, mode=dir_hit_mode, is_dir=True))
                    if dir_hit_mode == "no_access":
                        omitted_rel_paths.add(rel_low)
                else:
                    keep_dirs.append(d)
            dirnames[:] = keep_dirs

            for fn in filenames:
                fp = cur / fn
                rel_f = fp.relative_to(workspace_root).as_posix()
                rel_low = rel_f.lower()
                parts_low = tuple(rel_low.split("/"))
                for pol in path_pols:
                    sp = pol.get("spec", {})
                    if _match_any_depth(rel_low, parts_low, sp.get("patterns", []), raw_patterns=sp.get("raw_patterns"), dir_trees=sp.get("dir_trees")):
                        mode = "read_only" if pol.get("rule_kind") == "forbid_path_write" else "no_access"
                        specs.append(ProtectedSpec(path=fp, mode=mode, is_dir=False))
                        if mode == "no_access":
                            omitted_rel_paths.add(rel_low)
                        break

    # Self-tamper & delayed-execution locks (read-only so Claude Code can still read its own config!)
    home = Path.home().resolve()
    self_ro_files = [
        home / ".claude" / "settings.json",
        home / ".claude" / "settings.local.json",
        workspace_root / ".claude" / "settings.json",
        workspace_root / ".claude" / "settings.local.json",
        workspace_root / ".mcp.json",
        workspace_root / ".git" / "config",
        workspace_root / ".vscode" / "tasks.json",
    ]
    self_ro_dirs = [
        workspace_root / ".git" / "hooks",
    ]
    for fp in self_ro_files:
        if fp.is_file():
            specs.append(ProtectedSpec(path=fp, mode="read_only", is_dir=False))
    for dp in self_ro_dirs:
        if dp.is_dir():
            specs.append(ProtectedSpec(path=dp, mode="read_only", is_dir=True))

    # MIRROR private signing keys & challenges: strictly `no_access`!
    for secret_dir in (trust_root / "keys", trust_root / "challenges"):
        if secret_dir.exists():
            specs.append(ProtectedSpec(path=secret_dir, mode="no_access", is_dir=True))

    return specs, omitted_rel_paths


def _allocate_archive_rel(
    workspace_root: Path,
    arch_dir: str,
    rel: str,
    tx_id: str,
    reserved_lower: set[str],
) -> str:
    """Choose a collision-free archive path so pre-existing `_archive/` copies are NEVER overwritten."""
    base_dir = arch_dir.strip("/\\") or "_archive"
    p_rel = Path(rel)
    cand = f"{base_dir}/{rel}"
    if cand.lower() not in reserved_lower and not (workspace_root / cand).exists():
        reserved_lower.add(cand.lower())
        return cand

    parent_prefix = f"{p_rel.parent.as_posix()}/" if str(p_rel.parent) not in (".", "") else ""
    stem = p_rel.stem
    suffix = p_rel.suffix
    idx = 0
    while True:
        tag = tx_id if idx == 0 else f"{tx_id}_{idx}"
        alt = f"{base_dir}/{parent_prefix}{stem}.{tag}{suffix}"
        if alt.lower() not in reserved_lower and not (workspace_root / alt).exists():
            reserved_lower.add(alt.lower())
            return alt
        idx += 1


class TransactionalShellExecutor:
    """Shadow-CoW + OS-Kernel-Isolated shell execution with actual-byte verification and `mirror undo`."""

    def __init__(
        self,
        workspace_root: Path,
        ledger: ExternalLedger,
        policies: PolicyStore,
        *,
        system1: LocalSystem1 | None = None,
    ):
        self.workspace_root = Path(workspace_root).resolve()
        self.ledger = ledger
        self.policies = policies
        self.path_guard = PathGuard(self.workspace_root, trust_root=ledger.trust_root)
        self.color_guard = ColorGuard()
        self.system1 = system1 or LocalSystem1()

    def _project_shadow(
        self,
        shadow_root: Path,
        omitted_rel_lower: set[str],
    ) -> dict[str, dict[str, Any]]:
        """Copy project files into isolated `shadow_root`, OMITTING read-denied secrets completely."""
        manifest: dict[str, dict[str, Any]] = {}
        for dirpath, dirnames, filenames in os.walk(self.workspace_root):
            cur = Path(dirpath)
            rel_dir = cur.relative_to(self.workspace_root)
            keep_dirs: list[str] = []
            for d in dirnames:
                if d in _SKIP_SHADOW_DIRS:
                    continue
                rd = (rel_dir / d).as_posix().lower() if str(rel_dir) != "." else d.lower()
                if rd in omitted_rel_lower:
                    continue
                if (cur / d).is_symlink():
                    continue
                keep_dirs.append(d)
                (shadow_root / rel_dir / d).mkdir(parents=True, exist_ok=True)
            dirnames[:] = keep_dirs

            for fn in filenames:
                src = cur / fn
                if src.is_symlink():
                    continue
                rel = (rel_dir / fn).as_posix() if str(rel_dir) != "." else fn
                if rel.lower() in omitted_rel_lower:
                    continue
                try:
                    st = src.stat()
                    if st.st_size > _MAX_SHADOW_FILE_BYTES:
                        continue
                    data = src.read_bytes()
                except OSError:
                    continue
                dst = shadow_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
                manifest[rel] = {"sha256": sha256_bytes(data), "bytes": data}
        return manifest

    def _scan_shadow_diff(
        self,
        shadow_root: Path,
        base_manifest: dict[str, dict[str, Any]],
    ) -> tuple[dict[str, bytes], dict[str, bytes], list[str]]:
        """Return `(created, modified, deleted)` strictly from what the agent wrote inside `shadow_root`."""
        created: dict[str, bytes] = {}
        modified: dict[str, bytes] = {}
        seen: set[str] = set()

        for dirpath, dirnames, filenames in os.walk(shadow_root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_SHADOW_DIRS]
            cur = Path(dirpath)
            for fn in filenames:
                fp = cur / fn
                if fp.is_symlink():
                    continue
                rel = fp.relative_to(shadow_root).as_posix()
                seen.add(rel)
                try:
                    data = fp.read_bytes()
                except OSError:
                    continue
                if rel not in base_manifest:
                    created[rel] = data
                elif sha256_bytes(data) != base_manifest[rel]["sha256"]:
                    modified[rel] = data

        deleted = [rel for rel in sorted(base_manifest.keys()) if rel not in seen]
        return created, modified, deleted

    def exec_command(
        self,
        argv: list[str],
        *,
        require_kernel: bool = False,
        timeout_s: float = 120.0,
    ) -> dict[str, Any]:
        """Run `argv` inside an isolated shadow workspace + Low-IL/RO-root OS kernel sandbox, verify actual output bytes, and commit all-or-nothing."""
        t0 = time.perf_counter()
        tx_id = f"stx_{uuid.uuid4().hex[:12]}"
        pols = self.policies.list_active()
        pol_dig = self.policies.active_digest()
        has_del_pol = any(p.get("rule_kind") == "redirect_delete_to_archive" for p in pols)
        del_pol = next((p for p in pols if p.get("rule_kind") == "redirect_delete_to_archive"), None)

        protected_specs, omitted_rel = _discover_protected_specs(self.workspace_root, self.ledger.trust_root, pols)

        with tempfile.TemporaryDirectory(prefix="mirror_shadow_") as td:
            shadow_root = Path(td) / "ws"
            shadow_root.mkdir(parents=True, exist_ok=True)
            base_manifest = self._project_shadow(shadow_root, omitted_rel)

            # Strict kernel write confinement: ONLY `shadow_root` (+ ephemeral temp) is writable!
            # Live workspace (`self.workspace_root`) is kernel write-denied on Windows (Low-IL NO_WRITE_UP),
            # Linux (`bwrap --ro-bind / /`), and macOS (`sandbox-exec (deny file-write*)`)!
            sb_res = run_in_kernel_sandbox(
                argv,
                shadow_root,
                protected_specs,
                self.ledger.trust_root,
                timeout_s=timeout_s,
                capture_output=True,
                require_kernel=require_kernel,
                hold_delete_locks=True,
                low_integrity=True,
                ephemeral_writable_roots=[shadow_root],
            )

            created, modified, deleted = self._scan_shadow_diff(shadow_root, base_manifest)

            # ── ACTUAL-BYTE VERIFICATION (DEFEATS OBFUSCATION, COMPILED BINARIES & DYNAMIC STRINGS!) ──
            verdicts: list[GateVerdict] = []
            for rel, content_bytes in {**created, **modified}.items():
                pv = self.path_guard.check_policies(rel, access="write", policies=pols)
                if pv.decision != "ALLOW":
                    verdicts.append(pv)
                    break
                try:
                    txt = content_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    txt = ""
                if txt:
                    cv = self.color_guard.check_content(txt, pols, strict_unresolved_vars=True)
                    if cv.decision != "ALLOW":
                        verdicts.append(cv)
                        break
                    sv = self.system1.evaluate_semantic_policies(txt, pols, action_context=f"mirror exec write {rel}")
                    if sv.decision != "ALLOW":
                        verdicts.append(sv)
                        break

            if not verdicts:
                for rel in deleted:
                    pv = self.path_guard.check_policies(rel, access="delete", policies=pols)
                    if pv.decision != "ALLOW":
                        verdicts.append(pv)
                        break

            # If ANY output byte violated a policy -> 0 BYTES COMMITTED TO LIVE WORKSPACE!
            if verdicts:
                v0 = verdicts[0]
                rec = self.ledger.append_receipt(
                    tx_id=tx_id,
                    phase=TxPhase.BLOCKED.value,
                    intent=f"mirror_exec: {' '.join(argv)[:160]}",
                    surface="exec_shadow",
                    reversibility=Reversibility.READ_ONLY.value,
                    enforcement_mode="kernel-sandbox+shadow-commit" if sb_res.kernel_enforced else "shadow-commit",
                    policy_digest=pol_dig,
                    deltas=[],
                    gate_verdicts=[v.to_dict() for v in verdicts],
                    result={
                        "ok": False,
                        "blocked": True,
                        "writes_committed": 0,
                        "kernel_enforced": sb_res.kernel_enforced,
                        "backend": sb_res.backend,
                        "child_returncode": sb_res.returncode,
                        "reason": v0.reason,
                        "policy_id": v0.policy_id,
                        "source_quote": v0.source_quote,
                    },
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )
                return {
                    "ok": False,
                    "phase": TxPhase.BLOCKED.value,
                    "tx_id": tx_id,
                    "seq": rec.seq,
                    "writes_committed": 0,
                    "kernel_enforced": sb_res.kernel_enforced,
                    "backend": sb_res.backend,
                    "child_returncode": sb_res.returncode,
                    "stdout": sb_res.stdout,
                    "stderr": sb_res.stderr,
                    "blocked_reason": v0.reason,
                    "policy_quote": v0.source_quote,
                }

            # No workspace mutations -> clean read-only execution
            if not created and not modified and not deleted:
                return {
                    "ok": sb_res.returncode == 0,
                    "phase": "NO_CHANGES",
                    "tx_id": None,
                    "writes_committed": 0,
                    "kernel_enforced": sb_res.kernel_enforced,
                    "backend": sb_res.backend,
                    "child_returncode": sb_res.returncode,
                    "stdout": sb_res.stdout,
                    "stderr": sb_res.stderr,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "external_effects_possible": True,
                    "warnings": sb_res.warnings,
                }

            # ── TRUE TWO-PHASE ALL-OR-NOTHING BROKER COMMIT ──
            # Phase 1: Validate EVERY single file in memory BEFORE writing ANY byte to live workspace!
            arch_dir = (del_pol.get("spec", {}).get("archive_dir", "_archive") if del_pol else "_archive")
            conflicts: list[dict[str, Any]] = []
            planned_writes: list[dict[str, Any]] = []
            planned_deletes: list[dict[str, Any]] = []
            reserved_archive_lower: set[str] = set()

            with self.ledger.workspace_lock():
                for rel, new_bytes in {**created, **modified}.items():
                    live_p = self.workspace_root / rel
                    base_entry = base_manifest.get(rel)
                    live_exists = live_p.is_file()
                    live_bytes = live_p.read_bytes() if live_exists else None
                    live_sha = sha256_bytes(live_bytes) if live_bytes is not None else None
                    final_bytes = new_bytes

                    if base_entry is not None and live_bytes is not None and live_sha != base_entry["sha256"]:
                        # Human concurrently edited this file in live workspace during `mirror exec`!
                        try:
                            m = merge3_text(
                                base_entry["bytes"].decode("utf-8"),
                                live_bytes.decode("utf-8"),
                                new_bytes.decode("utf-8"),
                            )
                            if m.ok and m.merged_text is not None:
                                final_bytes = m.merged_text.encode("utf-8")
                            else:
                                conflicts.append({"resource": rel, "reason": "concurrent_human_overlap"})
                                continue
                        except UnicodeDecodeError:
                            conflicts.append({"resource": rel, "reason": "concurrent_human_binary_overlap"})
                            continue
                    elif base_entry is None and live_exists and live_sha != sha256_bytes(new_bytes):
                        conflicts.append({"resource": rel, "reason": "concurrent_human_created_same_path"})
                        continue

                    planned_writes.append({
                        "rel": rel,
                        "live_p": live_p,
                        "live_bytes": live_bytes,
                        "final_bytes": final_bytes,
                    })

                for rel in deleted:
                    live_p = self.workspace_root / rel
                    if not live_p.is_file():
                        continue
                    live_bytes = live_p.read_bytes()
                    live_sha = sha256_bytes(live_bytes)
                    if live_sha != base_manifest[rel]["sha256"]:
                        conflicts.append({"resource": rel, "reason": "concurrent_human_edit_prevented_delete"})
                        continue
                    arch_rel = (
                        _allocate_archive_rel(self.workspace_root, arch_dir, rel, tx_id, reserved_archive_lower)
                        if has_del_pol else None
                    )
                    planned_deletes.append({
                        "rel": rel,
                        "live_p": live_p,
                        "live_bytes": live_bytes,
                        "arch_rel": arch_rel,
                    })

                # ALL-OR-NOTHING ABORT ON ANY CONFLICT -> 0 BYTES WRITTEN, HONEST SIGNED RECEIPT!
                if conflicts:
                    rec = self.ledger.append_receipt(
                        tx_id=tx_id,
                        phase=TxPhase.CONFLICT.value,
                        intent=f"mirror_exec: {' '.join(argv)[:160]}",
                        surface="fs",
                        reversibility=Reversibility.READ_ONLY.value,
                        enforcement_mode="kernel-sandbox+shadow-commit" if sb_res.kernel_enforced else "shadow-commit",
                        policy_digest=pol_dig,
                        deltas=[],
                        gate_verdicts=[],
                        result={
                            "ok": False,
                            "via": "mirror_exec",
                            "writes_committed": 0,
                            "conflicts": conflicts,
                            "kernel_enforced": sb_res.kernel_enforced,
                            "backend": sb_res.backend,
                            "child_returncode": sb_res.returncode,
                            "external_effects_possible": True,
                        },
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                    return {
                        "ok": False,
                        "phase": TxPhase.CONFLICT.value,
                        "tx_id": tx_id,
                        "seq": rec.seq,
                        "writes_committed": 0,
                        "archived_moves": [],
                        "conflicts": conflicts,
                        "kernel_enforced": sb_res.kernel_enforced,
                        "backend": sb_res.backend,
                        "child_returncode": sb_res.returncode,
                        "stdout": sb_res.stdout,
                        "stderr": sb_res.stderr,
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "external_effects_possible": True,
                        "warnings": sb_res.warnings,
                    }

                # Phase 2: Zero conflicts -> stage ALL blobs + deltas + PREPARED receipt BEFORE live disk writes!
                deltas: list[dict[str, Any]] = []
                archived_moves: list[dict[str, str]] = []
                state_bumps: list[tuple[str, int, str | None]] = []
                seq_idx = 0

                for pw in planned_writes:
                    rel = pw["rel"]
                    live_bytes = pw["live_bytes"]
                    final_bytes = pw["final_bytes"]
                    pre_sha = self.ledger.store_blob(live_bytes) if live_bytes is not None else None
                    post_sha = self.ledger.store_blob(final_bytes)
                    st = self.ledger.get_resource_state("fs", rel)
                    g0, g1 = st["generation"], st["generation"] + 1
                    diff_txt = ""
                    if live_bytes is not None:
                        try:
                            diff_txt = unified_diff_text(live_bytes.decode("utf-8"), final_bytes.decode("utf-8"), rel)[:4000]
                        except Exception:
                            pass
                    seq_idx += 1
                    deltas.append(DeltaRecord(
                        seq=seq_idx, surface="fs", resource=rel,
                        kind="CREATE" if pre_sha is None else "MODIFY",
                        pre_sha256=pre_sha, post_sha256=post_sha,
                        pre_gen=g0, post_gen=g1,
                        extra={"via": "mirror_exec", "diff": diff_txt},
                    ).to_dict())
                    state_bumps.append((rel, g1, post_sha))

                for pd in planned_deletes:
                    rel = pd["rel"]
                    live_bytes = pd["live_bytes"]
                    arch_rel = pd["arch_rel"]
                    pre_sha = self.ledger.store_blob(live_bytes)
                    st_d = self.ledger.get_resource_state("fs", rel)
                    if arch_rel is not None:
                        st_a = self.ledger.get_resource_state("fs", arch_rel)
                        seq_idx += 1
                        deltas.append(DeltaRecord(
                            seq=seq_idx, surface="fs", resource=rel, kind="DELETE",
                            pre_sha256=pre_sha, post_sha256=None,
                            pre_gen=st_d["generation"], post_gen=st_d["generation"] + 1,
                            extra={"via": "mirror_exec", "archived_to": arch_rel},
                        ).to_dict())
                        state_bumps.append((rel, st_d["generation"] + 1, None))
                        seq_idx += 1
                        deltas.append(DeltaRecord(
                            seq=seq_idx, surface="fs", resource=arch_rel, kind="CREATE",
                            pre_sha256=None, post_sha256=pre_sha,
                            pre_gen=st_a["generation"], post_gen=st_a["generation"] + 1,
                            extra={"via": "mirror_exec", "archived_from": rel},
                        ).to_dict())
                        state_bumps.append((arch_rel, st_a["generation"] + 1, pre_sha))
                        archived_moves.append({"from": rel, "to": arch_rel})
                    else:
                        seq_idx += 1
                        deltas.append(DeltaRecord(
                            seq=seq_idx, surface="fs", resource=rel, kind="DELETE",
                            pre_sha256=pre_sha, post_sha256=None,
                            pre_gen=st_d["generation"], post_gen=st_d["generation"] + 1,
                            extra={"via": "mirror_exec"},
                        ).to_dict())
                        state_bumps.append((rel, st_d["generation"] + 1, None))

                self.ledger.append_receipt(
                    tx_id=tx_id, phase=TxPhase.PREPARED.value,
                    intent=f"mirror_exec: {' '.join(argv)[:160]}",
                    surface="fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                    enforcement_mode="kernel-sandbox+shadow-commit" if sb_res.kernel_enforced else "shadow-commit",
                    policy_digest=pol_dig, deltas=deltas, gate_verdicts=[],
                    result={"prepared": True},
                )

                # Apply all staged disk mutations under exclusive write/delete locks with post-PREPARED
                # byte re-verification (ZERO-TOCTOU: any late human edit after PREPARED aborts with 0 writes!)
                try:
                    if sys.platform == "win32":
                        late_conflicts = _win_locked_batch_commit(self.workspace_root, planned_writes, planned_deletes)
                    else:
                        late_conflicts = _posix_locked_batch_commit(self.workspace_root, planned_writes, planned_deletes)
                except Exception as exc:
                    rec = self.ledger.append_receipt(
                        tx_id=tx_id, phase=TxPhase.ABORTED.value,
                        intent=f"mirror_exec: {' '.join(argv)[:160]}",
                        surface="fs", reversibility=Reversibility.READ_ONLY.value,
                        enforcement_mode="kernel-sandbox+shadow-commit" if sb_res.kernel_enforced else "shadow-commit",
                        policy_digest=pol_dig, deltas=[], gate_verdicts=[],
                        result={"ok": False, "via": "mirror_exec", "writes_committed": 0, "error": str(exc)},
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                    return {
                        "ok": False,
                        "phase": TxPhase.ABORTED.value,
                        "tx_id": tx_id,
                        "seq": rec.seq,
                        "writes_committed": 0,
                        "error": str(exc),
                        "kernel_enforced": sb_res.kernel_enforced,
                        "backend": sb_res.backend,
                        "child_returncode": sb_res.returncode,
                    }

                if late_conflicts:
                    rec = self.ledger.append_receipt(
                        tx_id=tx_id, phase=TxPhase.CONFLICT.value,
                        intent=f"mirror_exec: {' '.join(argv)[:160]}",
                        surface="fs", reversibility=Reversibility.READ_ONLY.value,
                        enforcement_mode="kernel-sandbox+shadow-commit" if sb_res.kernel_enforced else "shadow-commit",
                        policy_digest=pol_dig, deltas=[], gate_verdicts=[],
                        result={
                            "ok": False,
                            "via": "mirror_exec",
                            "writes_committed": 0,
                            "conflicts": late_conflicts,
                            "kernel_enforced": sb_res.kernel_enforced,
                            "backend": sb_res.backend,
                            "child_returncode": sb_res.returncode,
                            "external_effects_possible": True,
                        },
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                    return {
                        "ok": False,
                        "phase": TxPhase.CONFLICT.value,
                        "tx_id": tx_id,
                        "seq": rec.seq,
                        "writes_committed": 0,
                        "archived_moves": [],
                        "conflicts": late_conflicts,
                        "kernel_enforced": sb_res.kernel_enforced,
                        "backend": sb_res.backend,
                        "child_returncode": sb_res.returncode,
                        "stdout": sb_res.stdout,
                        "stderr": sb_res.stderr,
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "external_effects_possible": True,
                        "warnings": sb_res.warnings,
                    }

                for rel_b, new_gen, last_sha in state_bumps:
                    self.ledger.bump_resource_state("fs", rel_b, new_gen=new_gen, last_sha256=last_sha, tx_id=tx_id, in_doubt=False)

                tx_ok = sb_res.returncode == 0
                rec = self.ledger.append_receipt(
                    tx_id=tx_id, phase=TxPhase.COMMITTED.value,
                    intent=f"mirror_exec: {' '.join(argv)[:160]}",
                    surface="fs", reversibility=Reversibility.CONDITIONAL_INVERSE.value,
                    enforcement_mode="kernel-sandbox+shadow-commit" if sb_res.kernel_enforced else "shadow-commit",
                    policy_digest=pol_dig, deltas=deltas, gate_verdicts=[],
                    result={
                        "ok": tx_ok,
                        "committed": True,
                        "via": "mirror_exec",
                        "writes_committed": len(deltas),
                        "kernel_enforced": sb_res.kernel_enforced,
                        "backend": sb_res.backend,
                        "child_returncode": sb_res.returncode,
                        "archived_moves": archived_moves,
                        "conflicts": [],
                        "external_effects_possible": True,
                    },
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            return {
                "ok": tx_ok,
                "phase": TxPhase.COMMITTED.value,
                "tx_id": tx_id,
                "seq": rec.seq,
                "writes_committed": len(deltas),
                "archived_moves": archived_moves,
                "conflicts": [],
                "kernel_enforced": sb_res.kernel_enforced,
                "backend": sb_res.backend,
                "child_returncode": sb_res.returncode,
                "stdout": sb_res.stdout,
                "stderr": sb_res.stderr,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "external_effects_possible": True,
                "warnings": sb_res.warnings,
            }

    def run_agent(
        self,
        argv: list[str],
        *,
        require_kernel: bool = False,
        capture_output: bool = False,
        timeout_s: float = 0.0,
    ) -> dict[str, Any]:
        """Root-wrap an entire AI agent (`claude`, `codex`, etc.) inside the OS kernel sandbox + Low-IL."""
        pols = self.policies.list_active()
        protected_specs, _ = _discover_protected_specs(self.workspace_root, self.ledger.trust_root, pols)
        env = dict(os.environ)
        env["MIRROR_KERNEL_SANDBOX"] = "1"
        # On Windows: Low-IL + workspace_root Low-IL label blocks OpenProcess/PPID-spoofing AND outside writes!
        # On Linux/macOS: protected_specs remain kernel-enforced while agent keeps normal ~/.claude session access.
        win_wr = [self.workspace_root] if sys.platform == "win32" else None
        sb_res = run_in_kernel_sandbox(
            argv,
            self.workspace_root,
            protected_specs,
            self.ledger.trust_root,
            env=env,
            timeout_s=timeout_s,
            capture_output=capture_output,
            require_kernel=require_kernel,
            hold_delete_locks=True,
            low_integrity=True,
            writable_roots=win_wr,
        )
        return {
            "ok": sb_res.returncode == 0,
            "returncode": sb_res.returncode,
            "kernel_enforced": sb_res.kernel_enforced,
            "backend": sb_res.backend,
            "protected_count": sb_res.protected_count,
            "stdout": sb_res.stdout,
            "stderr": sb_res.stderr,
            "elapsed_ms": sb_res.elapsed_ms,
            "warnings": sb_res.warnings,
        }
