r"""Cross-Platform Unprivileged OS-Kernel Sandbox Engine (`mirror/sandbox.py`).

Enforces direct filesystem & process access policies at the **OS kernel** boundary with ZERO admin privileges:
  - **Windows 10/11**: 4-Layer Unprivileged Kernel Mandatory Access Control:
      1. Custom MIRROR-dedicated Marker SID (`S-1-9-38427-77701`) DENY ACE inserted directly at
         index 0 via `AddAccessDeniedAceEx` with exact bitmasks (NO `SYNCHRONIZE` bit, preserving
         read access on write-protected trees while blocking read+write on secret files), paired
         with `OWNER RIGHTS (S-1-3-4)` ALLOW `READ_CONTROL | WRITE_DAC` so the human broker /
         `mirror doctor` can ALWAYS revoke cleanly while the restricted child CANNOT strip ACLs.
      2. **Windows Mandatory Integrity Control (`Low Integrity Level S-1-16-4096`) + Isolated
         Alternate Low-IL Desktop (`CreateDesktopW`)**:
           * `NO_WRITE_UP` kernel-blocks `OpenProcess(PROCESS_ALL_ACCESS / PROCESS_CREATE_PROCESS)`
             against the parent broker, `explorer.exe`, VS Code, and EVERY Medium-IL process on the
             machine (killing same-user process-handle / PPID-spoofing escapes!).
           * `NO_WRITE_UP` kernel-blocks direct writes to EVERY Medium-IL file outside explicitly
             authorized Low-IL `writable_roots` (so in `mirror exec`, the live workspace,
             `~/.claude/settings.json`, and `%LOCALAPPDATA%\mirror` are ALL kernel write-denied!).
           * Dedicated alternate Low-IL desktop isolates `user32.dll` cleanly and blocks desktop
             UI/keystroke injection against the user's real desktop (`WinSta0\Default`).
      3. Parent-held non-`FILE_SHARE_DELETE` `FILE_READ_DATA` Win32 handles on protected files &
         directories during execution (`WinError 32` blocks `del .env`, `ren src\\legacy legacy2`,
         and `rmdir` at `ntoskrnl.exe` while still allowing human reads/writes!).
      4. Child process tree bound to a **Windows Job Object (`KILL_ON_JOB_CLOSE`)** spawned with
         `CreateRestrictedToken` + `CreateProcessAsUserW` so ZERO orphan/background writers survive!
      5. **True Write-Ahead Log (`<trust_root>/acl_manifest.json`)**: EVERY persistent DACL or SACL
         integrity label mutation is durably persisted (`fsync` + atomic `os.replace`) to
         `acl_manifest.json` **BEFORE** calling `SetNamedSecurityInfoW`, so crash recovery via
         `mirror doctor --cleanup-acls` never misses a single ACL or label.
  - **Linux**: Unprivileged `bwrap --die-with-parent --unshare-pid` mount namespace. When
    `writable_roots` is given (e.g. `mirror exec`), mounts `--ro-bind / /` with ONLY `writable_roots`
    and `/tmp` writable (making the entire live workspace kernel `EROFS`), and masks secrets with an
    unreadable `0000` placeholder (`--ro-bind`) or `--tmpfs` + `--remount-ro`.
  - **macOS**: Built-in `sandbox-exec` Seatbelt SBPL kernel profile. When `writable_roots` is given,
    denies `file-write*` globally and allows writes ONLY under `writable_roots` + `/tmp`, while
    enforcing explicit `(deny ...)` rules on every protected path.

Threat-model honesty: This engine enforces **direct OS filesystem & process syscalls** made by the
sandboxed process tree. Indirect out-of-process brokers (e.g. `schtasks`, already-running IDE
servers, network side effects) remain documented in `THREAT_MODEL.md`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any
import uuid

# Dedicated MIRROR custom Marker SID (never collides with Chrome/Edge S-1-5-12!)
MIRROR_MARKER_SID_STR = "S-1-9-38427-77701"
OWNER_RIGHTS_SID_STR = "S-1-3-4"
LOW_INTEGRITY_SID_STR = "S-1-16-4096"

# Exact Win32 access bitmasks WITHOUT SYNCHRONIZE (0x00100000) so write-deny never breaks read!
FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002
FILE_APPEND_DATA = 0x0004
FILE_READ_EA = 0x0008
FILE_WRITE_EA = 0x0010
FILE_WRITE_ATTRIBUTES = 0x0100
DELETE = 0x00010000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000

WIN_MASK_DENY_READ_WRITE = (
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_READ_EA | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER
)
WIN_MASK_DENY_WRITE_ONLY = (
    FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER
)


@dataclass
class ProtectedSpec:
    """One concrete existing filesystem path to protect at the OS kernel level."""
    path: Path
    mode: str = "no_access"  # "no_access" (deny read+write+del) | "read_only" (deny write+del)
    is_dir: bool = False


@dataclass
class SandboxRunResult:
    returncode: int
    stdout: str
    stderr: str
    kernel_enforced: bool
    backend: str
    elapsed_ms: float
    protected_count: int = 0
    warnings: list[str] = field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════════════
# WINDOWS 10/11 4-LAYER UNPRIVILEGED KERNEL MAC (MARKER SID + LOW-IL + ALT DESKTOP)
# ═══════════════════════════════════════════════════════════════════════════

if sys.platform == "win32":
    import ctypes
    import ctypes.wintypes as wt

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _user32 = ctypes.WinDLL("user32", use_last_error=True)

    _SE_FILE_OBJECT = 1
    _DACL_SECURITY_INFORMATION = 0x00000004
    _LABEL_SECURITY_INFORMATION = 0x00000010
    _ACL_REVISION = 2
    _NO_INHERITANCE = 0
    _OBJ_CONT_INHERIT = 0x3  # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    _ACCESS_ALLOWED_ACE_TYPE = 0
    _ACCESS_DENIED_ACE_TYPE = 1
    _FILE_PERSISTENT_ACLS = 0x00000008
    _SE_GROUP_INTEGRITY = 0x00000020
    _TOKEN_INTEGRITY_LEVEL = 25
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _CREATE_SUSPENDED = 0x00000004
    _CREATE_NO_WINDOW = 0x08000000
    _STARTF_USESTDHANDLES = 0x00000100
    _HANDLE_FLAG_INHERIT = 0x00000001
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JobObjectExtendedLimitInformation = 9

    class _ACL(ctypes.Structure):
        _fields_ = [("AclRevision", wt.BYTE), ("Sbz1", wt.BYTE), ("AclSize", wt.WORD), ("AceCount", wt.WORD), ("Sbz2", wt.WORD)]

    class _ACE_HEADER(ctypes.Structure):
        _fields_ = [("AceType", wt.BYTE), ("AceFlags", wt.BYTE), ("AceSize", wt.WORD)]

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wt.DWORD)]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", _SID_AND_ATTRIBUTES)]

    class _TOKEN_GROUPS(ctypes.Structure):
        _fields_ = [("GroupCount", wt.DWORD), ("Groups", _SID_AND_ATTRIBUTES * 1)]

    class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
        _fields_ = [("Label", _SID_AND_ATTRIBUTES)]

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("nLength", wt.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", wt.BOOL)]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR),
            ("lpTitle", wt.LPWSTR), ("dwX", wt.DWORD), ("dwY", wt.DWORD),
            ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD), ("dwXCountChars", wt.DWORD),
            ("dwYCountChars", wt.DWORD), ("dwFillAttribute", wt.DWORD), ("dwFlags", wt.DWORD),
            ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD), ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE), ("hStdError", wt.HANDLE),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE), ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64), ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64), ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64), ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
            ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _advapi32.ConvertStringSidToSidW.argtypes = [wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.ConvertStringSidToSidW.restype = wt.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wt.LPCWSTR, wt.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wt.BOOL
    _advapi32.GetSecurityDescriptorSacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wt.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.BOOL),
    ]
    _advapi32.GetSecurityDescriptorSacl.restype = wt.BOOL
    _advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    _advapi32.GetLengthSid.restype = wt.DWORD
    _advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _advapi32.EqualSid.restype = wt.BOOL
    _advapi32.InitializeAcl.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD]
    _advapi32.InitializeAcl.restype = wt.BOOL
    _advapi32.GetAce.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    _advapi32.GetAce.restype = wt.BOOL
    _advapi32.AddAce.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    _advapi32.AddAce.restype = wt.BOOL
    _advapi32.AddAccessDeniedAceEx.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.c_void_p]
    _advapi32.AddAccessDeniedAceEx.restype = wt.BOOL
    _advapi32.AddAccessAllowedAceEx.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.c_void_p]
    _advapi32.AddAccessAllowedAceEx.restype = wt.BOOL
    _advapi32.GetNamedSecurityInfoW.argtypes = [
        wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetNamedSecurityInfoW.restype = wt.DWORD
    _advapi32.SetNamedSecurityInfoW.argtypes = [
        wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    _advapi32.SetNamedSecurityInfoW.restype = wt.DWORD
    _advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    _advapi32.OpenProcessToken.restype = wt.BOOL
    _advapi32.GetTokenInformation.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    _advapi32.GetTokenInformation.restype = wt.BOOL
    _advapi32.SetTokenInformation.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    _advapi32.SetTokenInformation.restype = wt.BOOL
    _advapi32.CreateRestrictedToken.argtypes = [
        wt.HANDLE, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p,
        wt.DWORD, ctypes.c_void_p, ctypes.POINTER(wt.HANDLE),
    ]
    _advapi32.CreateRestrictedToken.restype = wt.BOOL
    _advapi32.CreateProcessAsUserW.argtypes = [
        wt.HANDLE, wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL,
        wt.DWORD, ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(_STARTUPINFOW), ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    _advapi32.CreateProcessAsUserW.restype = wt.BOOL

    _user32.CreateDesktopW.argtypes = [
        wt.LPCWSTR, wt.LPCWSTR, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.POINTER(_SECURITY_ATTRIBUTES),
    ]
    _user32.CreateDesktopW.restype = wt.HANDLE
    _user32.CloseDesktop.argtypes = [wt.HANDLE]
    _user32.CloseDesktop.restype = wt.BOOL

    _kernel32.GetCurrentProcess.restype = wt.HANDLE
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.CloseHandle.argtypes = [wt.HANDLE]
    _kernel32.CloseHandle.restype = wt.BOOL
    _kernel32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
    _kernel32.CreateFileW.restype = wt.HANDLE
    _kernel32.CreatePipe.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.POINTER(wt.HANDLE), ctypes.POINTER(_SECURITY_ATTRIBUTES), wt.DWORD]
    _kernel32.CreatePipe.restype = wt.BOOL
    _kernel32.SetHandleInformation.argtypes = [wt.HANDLE, wt.DWORD, wt.DWORD]
    _kernel32.SetHandleInformation.restype = wt.BOOL
    _kernel32.ReadFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
    _kernel32.ReadFile.restype = wt.BOOL
    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wt.HANDLE
    _kernel32.SetInformationJobObject.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    _kernel32.SetInformationJobObject.restype = wt.BOOL
    _kernel32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wt.BOOL
    _kernel32.ResumeThread.argtypes = [wt.HANDLE]
    _kernel32.ResumeThread.restype = wt.DWORD
    _kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    _kernel32.WaitForSingleObject.restype = wt.DWORD
    _kernel32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
    _kernel32.TerminateJobObject.restype = wt.BOOL
    _kernel32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    _kernel32.GetExitCodeProcess.restype = wt.BOOL
    _kernel32.GetVolumeInformationW.argtypes = [
        wt.LPCWSTR, wt.LPWSTR, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(wt.DWORD), wt.LPWSTR, wt.DWORD,
    ]
    _kernel32.GetVolumeInformationW.restype = wt.BOOL

    def _win_to_sid(sid_str: str) -> ctypes.c_void_p:
        p = ctypes.c_void_p()
        if not _advapi32.ConvertStringSidToSidW(sid_str, ctypes.byref(p)):
            raise OSError(f"ConvertStringSidToSidW({sid_str}) failed: {ctypes.get_last_error()}")
        return p

    _MARKER_SID = _win_to_sid(MIRROR_MARKER_SID_STR)
    _OWNER_SID = _win_to_sid(OWNER_RIGHTS_SID_STR)
    _LOW_IL_SID = _win_to_sid(LOW_INTEGRITY_SID_STR)


def volume_supports_persistent_acls(path: str | Path) -> bool:
    """True if the volume hosting `path` supports persistent NTFS ACLs (False on FAT32/exFAT)."""
    if sys.platform != "win32":
        return True
    drive = os.path.splitdrive(str(Path(path).resolve()))[0]
    if not drive:
        return False
    root = drive + "\\"
    flags = wt.DWORD(0)
    fs_buf = ctypes.create_unicode_buffer(64)
    ok = _kernel32.GetVolumeInformationW(root, None, 0, None, None, ctypes.byref(flags), fs_buf, 64)
    return bool(ok and (flags.value & _FILE_PERSISTENT_ACLS))


def _load_manifest(manifest_path: Path) -> list[dict[str, Any]]:
    if not manifest_path.exists():
        return []
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_manifest(manifest_path: Path, entries: list[dict[str, Any]]) -> None:
    """Durably persist WAL manifest (`fsync` + atomic `os.replace`) BEFORE any ACL/SACL mutation."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = manifest_path.with_name(f"{manifest_path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    payload = (json.dumps(entries, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    with open(tmp, "wb") as fh:
        fh.write(payload)
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass
    os.replace(tmp, manifest_path)


def _wal_append(manifest_path: Path, record: dict[str, Any]) -> None:
    """True Write-Ahead Log append: durably flush record to disk BEFORE applying the kernel change."""
    entries = _load_manifest(manifest_path)
    entries.append(record)
    _save_manifest(manifest_path, entries)


def _wal_remove_ids(manifest_path: Path, rec_ids: set[str]) -> None:
    if not rec_ids:
        return
    entries = _load_manifest(manifest_path)
    rem = [e for e in entries if e.get("rec_id") not in rec_ids]
    _save_manifest(manifest_path, rem)


def _win_set_integrity_label(path: Path, sddl: str) -> None:
    """Apply an unprivileged NTFS Mandatory Integrity Label (`S:(ML;...;;;LW/ME)` or `S:` to clear)."""
    p_sd = ctypes.c_void_p()
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(p_sd), None):
        raise OSError(f"ConvertStringSecurityDescriptor({sddl}) failed: {ctypes.get_last_error()}")
    try:
        present, defaulted = wt.BOOL(), wt.BOOL()
        p_sacl = ctypes.c_void_p()
        if not _advapi32.GetSecurityDescriptorSacl(p_sd, ctypes.byref(present), ctypes.byref(p_sacl), ctypes.byref(defaulted)):
            raise OSError(f"GetSecurityDescriptorSacl({sddl}) failed: {ctypes.get_last_error()}")
        rc = _advapi32.SetNamedSecurityInfoW(
            str(path), _SE_FILE_OBJECT, _LABEL_SECURITY_INFORMATION, None, None, None, p_sacl,
        )
        if rc != 0:
            raise OSError(f"SetNamedSecurityInfoW(LABEL {sddl}, {path}) failed with code {rc}")
    finally:
        if p_sd.value:
            _kernel32.LocalFree(p_sd)


def _win_clear_integrity_label(path: Path) -> bool:
    if not path.exists():
        return False
    _win_set_integrity_label(path, "S:")
    return True


def _win_has_owner_rights(path: Path) -> bool:
    """Read-only inspection of whether `OWNER RIGHTS (S-1-3-4)` already exists in `path`'s DACL."""
    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    rc = _advapi32.GetNamedSecurityInfoW(
        str(path), _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION,
        None, None, ctypes.byref(p_dacl), None, ctypes.byref(p_sd),
    )
    if rc != 0:
        raise OSError(f"GetNamedSecurityInfoW({path}) failed with code {rc}")
    try:
        if not p_dacl.value:
            raise OSError(f"Null DACL on {path}; refusing to modify")
        old_acl = ctypes.cast(p_dacl, ctypes.POINTER(_ACL)).contents
        for i in range(old_acl.AceCount):
            p_ace = ctypes.c_void_p()
            if not _advapi32.GetAce(p_dacl, i, ctypes.byref(p_ace)):
                continue
            hdr = ctypes.cast(p_ace, ctypes.POINTER(_ACE_HEADER)).contents
            if hdr.AceType in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                ace_sid = ctypes.c_void_p(p_ace.value + ctypes.sizeof(_ACE_HEADER) + ctypes.sizeof(wt.DWORD))
                if _advapi32.EqualSid(ace_sid, _OWNER_SID):
                    return True
        return False
    finally:
        if p_sd.value:
            _kernel32.LocalFree(p_sd)


def _win_apply_exact_deny_acl(path: Path, *, mode: str, is_dir: bool, add_owner_rights: bool) -> None:
    """Insert index-0 DENY MarkerSID + optional ALLOW OWNER RIGHTS(READ_CONTROL|WRITE_DAC) without reordering user ACEs."""
    p_str = str(path)
    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    rc = _advapi32.GetNamedSecurityInfoW(
        p_str, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION,
        None, None, ctypes.byref(p_dacl), None, ctypes.byref(p_sd),
    )
    if rc != 0:
        raise OSError(f"GetNamedSecurityInfoW({p_str}) failed with code {rc}")
    try:
        if not p_dacl.value:
            raise OSError(f"Null DACL on {p_str}; refusing to modify")
        old_acl = ctypes.cast(p_dacl, ctypes.POINTER(_ACL)).contents
        has_owner_rights = False
        existing_aces: list[tuple[ctypes.c_void_p, int]] = []
        for i in range(old_acl.AceCount):
            p_ace = ctypes.c_void_p()
            if not _advapi32.GetAce(p_dacl, i, ctypes.byref(p_ace)):
                raise OSError(f"GetAce({i}) failed: {ctypes.get_last_error()}")
            hdr = ctypes.cast(p_ace, ctypes.POINTER(_ACE_HEADER)).contents
            ace_sid = ctypes.c_void_p(p_ace.value + ctypes.sizeof(_ACE_HEADER) + ctypes.sizeof(wt.DWORD))
            if hdr.AceType in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                if _advapi32.EqualSid(ace_sid, _MARKER_SID):
                    continue  # idempotent replacement
                if _advapi32.EqualSid(ace_sid, _OWNER_SID):
                    has_owner_rights = True
            existing_aces.append((p_ace, hdr.AceSize))

        mask = WIN_MASK_DENY_READ_WRITE if mode == "no_access" else WIN_MASK_DENY_WRITE_ONLY
        inherit = _OBJ_CONT_INHERIT if is_dir else _NO_INHERITANCE
        new_size = old_acl.AclSize + 256
        buf = ctypes.create_string_buffer(new_size)
        if not _advapi32.InitializeAcl(buf, new_size, _ACL_REVISION):
            raise OSError(f"InitializeAcl failed: {ctypes.get_last_error()}")
        if not _advapi32.AddAccessDeniedAceEx(buf, _ACL_REVISION, inherit, mask, _MARKER_SID):
            raise OSError(f"AddAccessDeniedAceEx failed: {ctypes.get_last_error()}")
        for p_ace, sz in existing_aces:
            if not _advapi32.AddAce(buf, _ACL_REVISION, 0xFFFFFFFF, p_ace, sz):
                raise OSError(f"AddAce copy failed: {ctypes.get_last_error()}")
        if add_owner_rights and not has_owner_rights:
            if not _advapi32.AddAccessAllowedAceEx(buf, _ACL_REVISION, inherit, READ_CONTROL | WRITE_DAC, _OWNER_SID):
                raise OSError(f"AddAccessAllowedAceEx(OWNER_RIGHTS) failed: {ctypes.get_last_error()}")

        rc2 = _advapi32.SetNamedSecurityInfoW(
            p_str, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION, None, None, buf, None,
        )
        if rc2 != 0:
            raise OSError(f"SetNamedSecurityInfoW apply({p_str}) failed with code {rc2}")
    finally:
        if p_sd.value:
            _kernel32.LocalFree(p_sd)


def _win_revoke_exact_deny_acl(path: Path, *, remove_owner_rights: bool = True) -> int:
    """Remove ONLY MIRROR MarkerSID ACE (and OWNER RIGHTS only if MIRROR added it), preserving all user ACEs."""
    if not path.exists():
        return 0
    p_str = str(path)
    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    rc = _advapi32.GetNamedSecurityInfoW(
        p_str, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION,
        None, None, ctypes.byref(p_dacl), None, ctypes.byref(p_sd),
    )
    if rc != 0:
        return 0
    try:
        if not p_dacl.value:
            return 0
        old_acl = ctypes.cast(p_dacl, ctypes.POINTER(_ACL)).contents
        new_size = old_acl.AclSize + 64
        buf = ctypes.create_string_buffer(new_size)
        if not _advapi32.InitializeAcl(buf, new_size, _ACL_REVISION):
            return 0
        removed = 0
        for i in range(old_acl.AceCount):
            p_ace = ctypes.c_void_p()
            if not _advapi32.GetAce(p_dacl, i, ctypes.byref(p_ace)):
                continue
            hdr = ctypes.cast(p_ace, ctypes.POINTER(_ACE_HEADER)).contents
            ace_sid = ctypes.c_void_p(p_ace.value + ctypes.sizeof(_ACE_HEADER) + ctypes.sizeof(wt.DWORD))
            if hdr.AceType in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                if _advapi32.EqualSid(ace_sid, _MARKER_SID):
                    removed += 1
                    continue
                if remove_owner_rights and _advapi32.EqualSid(ace_sid, _OWNER_SID):
                    removed += 1
                    continue
            _advapi32.AddAce(buf, _ACL_REVISION, 0xFFFFFFFF, p_ace, hdr.AceSize)
        if removed > 0:
            _advapi32.SetNamedSecurityInfoW(
                p_str, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION, None, None, buf, None,
            )
        return removed
    finally:
        if p_sd.value:
            _kernel32.LocalFree(p_sd)


def _win_build_restricted_token(*, low_integrity: bool = True) -> tuple[Any, list[Any]]:
    """Build unprivileged restricted token carrying MIRROR_MARKER_SID + optional Low Integrity Level (`S-1-16-4096`)."""
    htok = wt.HANDLE()
    if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), 0x000F01FF, ctypes.byref(htok)):
        raise OSError(f"OpenProcessToken failed: {ctypes.get_last_error()}")
    keep_refs: list[Any] = []
    try:
        need = wt.DWORD(0)
        _advapi32.GetTokenInformation(htok, 1, None, 0, ctypes.byref(need))
        buf_u = ctypes.create_string_buffer(need.value)
        if not _advapi32.GetTokenInformation(htok, 1, buf_u, need.value, ctypes.byref(need)):
            raise OSError(f"GetTokenInformation(User) failed: {ctypes.get_last_error()}")
        keep_refs.append(buf_u)
        user_sid = ctypes.cast(buf_u, ctypes.POINTER(_TOKEN_USER)).contents.User.Sid

        need2 = wt.DWORD(0)
        _advapi32.GetTokenInformation(htok, 28, None, 0, ctypes.byref(need2))
        logon_sid = None
        if need2.value > 0:
            buf_l = ctypes.create_string_buffer(need2.value)
            if _advapi32.GetTokenInformation(htok, 28, buf_l, need2.value, ctypes.byref(need2)):
                keep_refs.append(buf_l)
                tg = ctypes.cast(buf_l, ctypes.POINTER(_TOKEN_GROUPS)).contents
                if tg.GroupCount > 0:
                    logon_sid = tg.Groups[0].Sid

        sids = [user_sid, _MARKER_SID]
        if logon_sid:
            sids.append(logon_sid)
        for s_str in ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-544", "S-1-5-4", "S-1-2-0", "S-1-5-15"):
            ps = _win_to_sid(s_str)
            keep_refs.append(ps)
            sids.append(ps)

        arr = (_SID_AND_ATTRIBUTES * len(sids))()
        for i, sid in enumerate(sids):
            arr[i].Sid = sid
            arr[i].Attributes = 0
        keep_refs.append(arr)

        hres = wt.HANDLE()
        if not _advapi32.CreateRestrictedToken(htok, 0, 0, None, 0, None, len(sids), arr, ctypes.byref(hres)):
            raise OSError(f"CreateRestrictedToken failed: {ctypes.get_last_error()}")

        if low_integrity:
            tml = _TOKEN_MANDATORY_LABEL()
            tml.Label.Sid = _LOW_IL_SID
            tml.Label.Attributes = _SE_GROUP_INTEGRITY
            keep_refs.append(tml)
            sid_len = _advapi32.GetLengthSid(_LOW_IL_SID)
            if not _advapi32.SetTokenInformation(
                hres, _TOKEN_INTEGRITY_LEVEL, ctypes.byref(tml), ctypes.sizeof(tml) + sid_len,
            ):
                _kernel32.CloseHandle(hres)
                raise OSError(f"SetTokenInformation(LowIL) failed: {ctypes.get_last_error()}")

        return hres, keep_refs
    finally:
        _kernel32.CloseHandle(htok)


def _win_open_delete_lock_handle(path: Path, *, is_dir: bool) -> Any | None:
    """Open `FILE_READ_DATA` handle sharing READ|WRITE ONLY (no `FILE_SHARE_DELETE`) to block unlink/rename."""
    flags = 0x02000000 if is_dir else 0  # FILE_FLAG_BACKUP_SEMANTICS for dirs
    h = _kernel32.CreateFileW(str(path), 0x0001, 0x0001 | 0x0002, None, 3, flags, None)
    if h == _INVALID_HANDLE_VALUE or not h:
        return None
    return h


def _win_create_kill_job() -> Any:
    hjob = _kernel32.CreateJobObjectW(None, None)
    if not hjob:
        raise OSError(f"CreateJobObjectW failed: {ctypes.get_last_error()}")
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not _kernel32.SetInformationJobObject(
        hjob, _JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info),
    ):
        _kernel32.CloseHandle(hjob)
        raise OSError(f"SetInformationJobObject failed: {ctypes.get_last_error()}")
    return hjob


def _win_read_pipe_all(h_read: Any) -> bytes:
    chunks: list[bytes] = []
    buf = ctypes.create_string_buffer(8192)
    n_read = wt.DWORD(0)
    while True:
        ok = _kernel32.ReadFile(h_read, buf, 8192, ctypes.byref(n_read), None)
        if not ok or n_read.value == 0:
            break
        chunks.append(buf.raw[:n_read.value])
    return b"".join(chunks)


def _build_win_env_block(env_map: dict[str, str]) -> ctypes.Array:
    items = sorted(env_map.items(), key=lambda kv: kv[0].upper())
    joined = "\x00".join(f"{k}={v}" for k, v in items) + "\x00\x00"
    return ctypes.create_unicode_buffer(joined)


def _is_under_any(path: Path, roots: list[Path]) -> bool:
    try:
        rp = path.resolve()
    except Exception:
        return False
    for r in roots:
        try:
            rr = r.resolve()
            if rp == rr or rr in rp.parents:
                return True
        except Exception:
            continue
    return False


def _run_windows_kernel_sandbox(
    cmdline: str,
    cwd: Path,
    protected: list[ProtectedSpec],
    manifest_path: Path,
    *,
    env: dict[str, str] | None = None,
    timeout_s: float = 120.0,
    capture_output: bool = True,
    hold_delete_locks: bool = True,
    low_integrity: bool = True,
    writable_roots: list[Path] | None = None,
    ephemeral_writable_roots: list[Path] | None = None,
) -> SandboxRunResult:
    t0 = time.perf_counter()
    warnings: list[str] = []
    applied_dacl_records: list[dict[str, Any]] = []
    applied_sacl_records: list[dict[str, Any]] = []
    lock_handles: list[Any] = []
    persistent_roots = [Path(p).resolve() for p in (writable_roots or []) if Path(p).exists()]
    ephemeral_roots = [Path(p).resolve() for p in (ephemeral_writable_roots or []) if Path(p).exists()]

    low_tmp_ctx = tempfile.TemporaryDirectory(prefix="mirror_lowtmp_") if low_integrity else None
    low_tmp_path = Path(low_tmp_ctx.name) if low_tmp_ctx is not None else None

    hres = None
    hjob = None
    hdesk = None
    p_desk_sd = ctypes.c_void_p()
    stdout_text = ""
    stderr_text = ""
    returncode = -1

    try:
        # 1. Under Low-IL, label ONLY authorized writable roots + dedicated temp dir as Low-IL
        if low_integrity:
            if low_tmp_path is not None and volume_supports_persistent_acls(low_tmp_path):
                _win_set_integrity_label(low_tmp_path, "S:(ML;OICI;NW;;;LW)")
            for ewr in ephemeral_roots:
                if volume_supports_persistent_acls(ewr):
                    _win_set_integrity_label(ewr, "S:(ML;OICI;NW;;;LW)")
                else:
                    warnings.append(f"Ephemeral root {ewr} volume lacks NTFS ACLs")
            for pwr in persistent_roots:
                if not volume_supports_persistent_acls(pwr):
                    warnings.append(f"Writable root {pwr} volume lacks NTFS ACLs")
                    continue
                # TRUE WAL: persist recovery entry BEFORE changing SACL label!
                srec = {
                    "rec_id": f"sacl_{uuid.uuid4().hex[:12]}",
                    "kind": "sacl_label",
                    "path": str(pwr),
                    "is_dir": True,
                    "ts": time.time(),
                }
                _wal_append(manifest_path, srec)
                applied_sacl_records.append(srec)
                _win_set_integrity_label(pwr, "S:(ML;OICI;NW;;;LW)")

        # 2. Apply TRUE-WAL MarkerSID DENY ACLs + Medium-IL override (for protected paths inside writable_roots) + delete locks
        seen_paths: set[str] = set()
        for spec in protected:
            p = spec.path
            if not p.exists():
                continue
            key = str(p.resolve()).casefold()
            if key in seen_paths:
                continue
            seen_paths.add(key)
            if not volume_supports_persistent_acls(p):
                warnings.append(f"Volume for {p} does not support NTFS persistent ACLs")
                continue
            try:
                # If protected path sits inside a Low-IL writable root, restore Medium-IL on it FIRST (TRUE WAL!)
                if low_integrity and _is_under_any(p, persistent_roots + ephemeral_roots):
                    sddl_me = "S:(ML;OICI;NW;;;ME)" if spec.is_dir else "S:(ML;;NW;;;ME)"
                    if _is_under_any(p, persistent_roots):
                        srec_p = {
                            "rec_id": f"sacl_{uuid.uuid4().hex[:12]}",
                            "kind": "sacl_label",
                            "path": str(p),
                            "is_dir": spec.is_dir,
                            "ts": time.time(),
                        }
                        _wal_append(manifest_path, srec_p)
                        applied_sacl_records.append(srec_p)
                    _win_set_integrity_label(p, sddl_me)

                # TRUE WAL: inspect OWNER RIGHTS read-only & flush manifest BEFORE calling SetNamedSecurityInfoW!
                has_or = _win_has_owner_rights(p)
                add_or = not has_or
                drec = {
                    "rec_id": f"dacl_{uuid.uuid4().hex[:12]}",
                    "kind": "dacl",
                    "path": str(p),
                    "mode": spec.mode,
                    "is_dir": spec.is_dir,
                    "added_owner_rights": add_or,
                    "ts": time.time(),
                }
                _wal_append(manifest_path, drec)
                applied_dacl_records.append(drec)
                _win_apply_exact_deny_acl(p, mode=spec.mode, is_dir=spec.is_dir, add_owner_rights=add_or)

                if hold_delete_locks:
                    h = _win_open_delete_lock_handle(p, is_dir=spec.is_dir)
                    if h is not None:
                        lock_handles.append(h)
            except Exception as exc:
                warnings.append(f"ACL lock skipped for {p}: {exc}")

        # 3. Build Restricted Token (+ Low Integrity Level) & Job Object
        hres, _keep_refs = _win_build_restricted_token(low_integrity=low_integrity)
        hjob = _win_create_kill_job()

        si = _STARTUPINFOW()
        si.cb = ctypes.sizeof(si)
        pi = _PROCESS_INFORMATION()

        # 4. Under Low-IL, bind child to an Isolated Alternate Low-IL Desktop (headless) or WinSta0\Default (interactive)
        if low_integrity:
            if capture_output:
                dname = f"mirror_sb_{os.getpid()}_{uuid.uuid4().hex[:8]}"
                if _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    "D:(A;;GA;;;WD)S:(ML;;NW;;;LW)", 1, ctypes.byref(p_desk_sd), None,
                ):
                    sa_d = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), p_desk_sd, False)
                    hdesk = _user32.CreateDesktopW(dname, None, None, 0, 0x10000000, ctypes.byref(sa_d))
                if hdesk:
                    si.lpDesktop = f"WinSta0\\{dname}"
                else:
                    si.lpDesktop = "WinSta0\\Default"
            else:
                si.lpDesktop = "WinSta0\\Default"

        h_out_r = h_out_w = h_err_r = h_err_w = None
        inherit_handles = False
        if capture_output:
            sa = _SECURITY_ATTRIBUTES()
            sa.nLength = ctypes.sizeof(sa)
            sa.bInheritHandle = True
            h_out_r, h_out_w = wt.HANDLE(), wt.HANDLE()
            h_err_r, h_err_w = wt.HANDLE(), wt.HANDLE()
            if not _kernel32.CreatePipe(ctypes.byref(h_out_r), ctypes.byref(h_out_w), ctypes.byref(sa), 0):
                raise OSError("CreatePipe(stdout) failed")
            if not _kernel32.CreatePipe(ctypes.byref(h_err_r), ctypes.byref(h_err_w), ctypes.byref(sa), 0):
                raise OSError("CreatePipe(stderr) failed")
            _kernel32.SetHandleInformation(h_out_r, _HANDLE_FLAG_INHERIT, 0)
            _kernel32.SetHandleInformation(h_err_r, _HANDLE_FLAG_INHERIT, 0)
            si.dwFlags = _STARTF_USESTDHANDLES
            si.hStdInput = _kernel32.CreateFileW("NUL", 0x80000000, 3, ctypes.byref(sa), 3, 0, None)
            si.hStdOutput = h_out_w
            si.hStdError = h_err_w
            inherit_handles = True

        run_env = dict(os.environ if env is None else env)
        run_env["MIRROR_KERNEL_SANDBOX"] = "1"
        if low_integrity and low_tmp_path is not None:
            run_env["TEMP"] = str(low_tmp_path)
            run_env["TMP"] = str(low_tmp_path)
        env_block = _build_win_env_block(run_env)
        creation_flags = _CREATE_SUSPENDED | 0x00000400  # CREATE_UNICODE_ENVIRONMENT
        if capture_output:
            creation_flags |= _CREATE_NO_WINDOW

        ok = _advapi32.CreateProcessAsUserW(
            hres, None, cmdline, None, None, inherit_handles,
            creation_flags, env_block, str(cwd), ctypes.byref(si), ctypes.byref(pi),
        )
        if capture_output:
            if h_out_w:
                _kernel32.CloseHandle(h_out_w)
            if h_err_w:
                _kernel32.CloseHandle(h_err_w)
            if si.hStdInput and si.hStdInput != _INVALID_HANDLE_VALUE:
                _kernel32.CloseHandle(si.hStdInput)
        if not ok:
            raise OSError(f"CreateProcessAsUserW failed: {ctypes.get_last_error()}")

        try:
            _kernel32.AssignProcessToJobObject(hjob, pi.hProcess)
            _kernel32.ResumeThread(pi.hThread)

            if capture_output:
                import threading

                out_box: list[bytes] = []
                err_box: list[bytes] = []
                t_o = threading.Thread(target=lambda: out_box.append(_win_read_pipe_all(h_out_r)), daemon=True)
                t_e = threading.Thread(target=lambda: err_box.append(_win_read_pipe_all(h_err_r)), daemon=True)
                t_o.start()
                t_e.start()

                wait_ms = int(timeout_s * 1000) if timeout_s else 0xFFFFFFFF
                wr = _kernel32.WaitForSingleObject(pi.hProcess, wait_ms)
                if wr == 0x00000102:  # WAIT_TIMEOUT
                    _kernel32.TerminateJobObject(hjob, 124)
                    warnings.append(f"Command timed out after {timeout_s}s and entire process tree was killed via Job Object")
                t_o.join(timeout=2.0)
                t_e.join(timeout=2.0)
                stdout_text = (out_box[0] if out_box else b"").decode("utf-8", errors="replace")
                stderr_text = (err_box[0] if err_box else b"").decode("utf-8", errors="replace")
            else:
                wait_ms = int(timeout_s * 1000) if timeout_s else 0xFFFFFFFF
                _kernel32.WaitForSingleObject(pi.hProcess, wait_ms)

            ec = wt.DWORD(1)
            _kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec))
            returncode = int(ec.value)
        finally:
            # Closing the Job Object guarantees ZERO orphan background processes survive!
            _kernel32.TerminateJobObject(hjob, returncode if returncode >= 0 else 1)
            _kernel32.CloseHandle(pi.hThread)
            _kernel32.CloseHandle(pi.hProcess)
            if capture_output:
                if h_out_r:
                    _kernel32.CloseHandle(h_out_r)
                if h_err_r:
                    _kernel32.CloseHandle(h_err_r)
    finally:
        if hjob:
            _kernel32.CloseHandle(hjob)
        if hres:
            _kernel32.CloseHandle(hres)
        if hdesk:
            _user32.CloseDesktop(hdesk)
        if p_desk_sd.value:
            _kernel32.LocalFree(p_desk_sd)
        # Release non-share-delete handles BEFORE revoking ACLs / SACLs
        for h in lock_handles:
            try:
                _kernel32.CloseHandle(h)
            except Exception:
                pass

        revoked_ids: set[str] = set()
        # Revoke DACL MarkerSID ACEs first
        for rec in applied_dacl_records:
            try:
                _win_revoke_exact_deny_acl(Path(rec["path"]), remove_owner_rights=bool(rec.get("added_owner_rights")))
                revoked_ids.add(rec["rec_id"])
            except Exception as exc:
                warnings.append(f"ACL revoke warning for {rec['path']}: {exc}")
        # Clear persistent SACL integrity labels in reverse order (inner protected paths first, then outer root)
        for srec in reversed(applied_sacl_records):
            try:
                _win_clear_integrity_label(Path(srec["path"]))
                revoked_ids.add(srec["rec_id"])
            except Exception as exc:
                warnings.append(f"SACL label clear warning for {srec['path']}: {exc}")
        _wal_remove_ids(manifest_path, revoked_ids)

        if low_tmp_ctx is not None:
            try:
                low_tmp_ctx.cleanup()
            except Exception:
                pass

    return SandboxRunResult(
        returncode=returncode,
        stdout=stdout_text,
        stderr=stderr_text,
        kernel_enforced=True,
        backend="windows_low_il_4layer_mac" if low_integrity else "windows_restricted_token_3layer_mac",
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        protected_count=len(applied_dacl_records),
        warnings=warnings,
    )


# ═══════════════════════════════════════════════════════════════════════════
# LINUX `bwrap` MOUNT NAMESPACE & MACOS `sandbox-exec` SEATBELT
# ═══════════════════════════════════════════════════════════════════════════

def probe_linux_bwrap() -> bool:
    if sys.platform != "linux":
        return False
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False
    try:
        r = subprocess.run([bwrap, "--ro-bind", "/", "/", "--", "true"], capture_output=True, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


def _run_linux_bwrap_sandbox(
    argv: list[str],
    cwd: Path,
    protected: list[ProtectedSpec],
    *,
    env: dict[str, str] | None = None,
    timeout_s: float = 120.0,
    capture_output: bool = True,
    writable_roots: list[Path] | None = None,
) -> SandboxRunResult:
    t0 = time.perf_counter()
    bwrap = shutil.which("bwrap")
    if not bwrap or not probe_linux_bwrap():
        raise RuntimeError("UNSUPPORTED_KERNEL_SANDBOX: unprivileged bwrap user namespace unavailable on this host")

    with tempfile.TemporaryDirectory(prefix="mirror_bwrap_mask_") as mask_dir:
        # Unreadable 0000 placeholder file mounted `--ro-bind` so agent cannot read OR chmod it!
        mask_file = Path(mask_dir) / "denied"
        mask_file.write_bytes(b"")
        os.chmod(mask_file, 0o000)
        bwrap_tmp = Path(mask_dir) / "tmp"
        bwrap_tmp.mkdir(parents=True, exist_ok=True)

        run_env = dict(os.environ if env is None else env)
        run_env["MIRROR_KERNEL_SANDBOX"] = "1"
        if writable_roots:
            # Strict read-only rootfs (`--ro-bind / /`): EVERY host path (including live workspaces in `/tmp` or `$HOME`)
            # is kernel `EROFS`! ONLY `writable_roots` and dedicated `bwrap_tmp` (`TMPDIR`) are writable!
            cmd = [bwrap, "--die-with-parent", "--unshare-pid", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
            cmd.extend(["--bind", str(bwrap_tmp), str(bwrap_tmp)])
            for wr in writable_roots:
                wr_res = Path(wr).resolve()
                if wr_res.exists():
                    cmd.extend(["--bind", str(wr_res), str(wr_res)])
            run_env["TMPDIR"] = str(bwrap_tmp)
        else:
            cmd = [bwrap, "--die-with-parent", "--unshare-pid", "--bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]

        prot_count = 0
        for spec in protected:
            p = spec.path.resolve()
            if not p.exists():
                continue
            if spec.mode == "no_access":
                if spec.is_dir or p.is_dir():
                    cmd.extend(["--tmpfs", str(p), "--remount-ro", str(p)])
                else:
                    cmd.extend(["--ro-bind", str(mask_file), str(p)])
            else:
                cmd.extend(["--ro-bind", str(p), str(p)])
            prot_count += 1
        cmd.extend(["--chdir", str(cwd), "--", *argv])

        try:
            r = subprocess.run(
                cmd, env=run_env, capture_output=capture_output, text=True,
                encoding="utf-8", errors="replace", timeout=timeout_s,
            )
            return SandboxRunResult(
                returncode=r.returncode,
                stdout=r.stdout or "",
                stderr=r.stderr or "",
                kernel_enforced=True,
                backend="linux_bwrap_mount_ns_ro_root" if writable_roots else "linux_bwrap_mount_ns",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                protected_count=prot_count,
            )
        except subprocess.TimeoutExpired as exc:
            return SandboxRunResult(
                returncode=124,
                stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
                stderr=(exc.stderr or "") if isinstance(exc.stderr, str) else "",
                kernel_enforced=True,
                backend="linux_bwrap_mount_ns_ro_root" if writable_roots else "linux_bwrap_mount_ns",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                protected_count=prot_count,
                warnings=[f"Timed out after {timeout_s}s"],
            )


def _sbpl_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _run_macos_seatbelt_sandbox(
    argv: list[str],
    cwd: Path,
    protected: list[ProtectedSpec],
    *,
    env: dict[str, str] | None = None,
    timeout_s: float = 120.0,
    capture_output: bool = True,
    writable_roots: list[Path] | None = None,
) -> SandboxRunResult:
    t0 = time.perf_counter()
    se = shutil.which("sandbox-exec")
    if not se:
        raise RuntimeError("UNSUPPORTED_KERNEL_SANDBOX: sandbox-exec not found on macOS")

    lines = ["(version 1)", "(allow default)"]
    run_env = dict(os.environ if env is None else env)
    run_env["MIRROR_KERNEL_SANDBOX"] = "1"
    tmp_ctx = tempfile.TemporaryDirectory(prefix="mirror_sb_tmp_") if writable_roots else None
    try:
        if writable_roots and tmp_ctx is not None:
            sb_tmp = Path(tmp_ctx.name).resolve()
            # Strict write-deny everywhere except explicitly allowed shadow roots, dedicated TMPDIR, and /dev!
            lines.append("(deny file-write*)")
            for wr in writable_roots:
                lines.append(f'(allow file-write* (subpath "{_sbpl_escape(str(Path(wr).resolve()))}"))')
            lines.append(f'(allow file-write* (subpath "{_sbpl_escape(str(sb_tmp))}"))')
            lines.append('(allow file-write* (subpath "/dev"))')
            run_env["TMPDIR"] = str(sb_tmp)

        prot_count = 0
        for spec in protected:
            p_str = _sbpl_escape(str(spec.path.resolve()))
            op = "file-read* file-write*" if spec.mode == "no_access" else "file-write*"
            pred = f'(subpath "{p_str}")' if spec.is_dir else f'(literal "{p_str}")'
            lines.append(f"(deny {op} {pred})")
            prot_count += 1
        profile = "\n".join(lines)

        r = subprocess.run(
            [se, "-p", profile, *argv],
            cwd=str(cwd), env=run_env, capture_output=capture_output,
            text=True, encoding="utf-8", errors="replace", timeout=timeout_s,
        )
        return SandboxRunResult(
            returncode=r.returncode,
            stdout=r.stdout or "",
            stderr=r.stderr or "",
            kernel_enforced=True,
            backend="macos_seatbelt_sbpl_ro_root" if writable_roots else "macos_seatbelt_sbpl",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            protected_count=prot_count,
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ═══════════════════════════════════════════════════════════════════════════
# UNIFIED PUBLIC SANDBOX DISPATCH & `mirror doctor` ACL/SACL AUDIT/CLEANUP
# ═══════════════════════════════════════════════════════════════════════════

def run_in_kernel_sandbox(
    argv: list[str],
    cwd: Path,
    protected: list[ProtectedSpec],
    trust_root: Path,
    *,
    env: dict[str, str] | None = None,
    timeout_s: float = 120.0,
    capture_output: bool = True,
    require_kernel: bool = False,
    hold_delete_locks: bool = True,
    low_integrity: bool = True,
    writable_roots: list[Path] | None = None,
    ephemeral_writable_roots: list[Path] | None = None,
) -> SandboxRunResult:
    """Execute `argv` inside the host OS's unprivileged kernel sandbox with `protected` enforced."""
    manifest_path = trust_root / "acl_manifest.json"
    if sys.platform == "win32":
        cmdline = subprocess.list2cmdline(argv)
        return _run_windows_kernel_sandbox(
            cmdline, cwd, protected, manifest_path,
            env=env, timeout_s=timeout_s, capture_output=capture_output,
            hold_delete_locks=hold_delete_locks,
            low_integrity=low_integrity,
            writable_roots=writable_roots,
            ephemeral_writable_roots=ephemeral_writable_roots,
        )
    all_wr = list(writable_roots or []) + list(ephemeral_writable_roots or [])
    if sys.platform == "linux":
        if probe_linux_bwrap():
            return _run_linux_bwrap_sandbox(
                argv, cwd, protected, env=env, timeout_s=timeout_s,
                capture_output=capture_output, writable_roots=all_wr or None,
            )
        if require_kernel:
            raise RuntimeError("UNSUPPORTED_KERNEL_SANDBOX: Linux bwrap user namespaces unavailable (AppArmor/container restriction)")
    elif sys.platform == "darwin":
        if shutil.which("sandbox-exec"):
            return _run_macos_seatbelt_sandbox(
                argv, cwd, protected, env=env, timeout_s=timeout_s,
                capture_output=capture_output, writable_roots=all_wr or None,
            )
        if require_kernel:
            raise RuntimeError("UNSUPPORTED_KERNEL_SANDBOX: macOS sandbox-exec unavailable")

    # Honest non-kernel fallback (only when `require_kernel=False`)
    t0 = time.perf_counter()
    r = subprocess.run(
        argv, cwd=str(cwd), env=env, capture_output=capture_output,
        text=True, encoding="utf-8", errors="replace", timeout=timeout_s,
    )
    return SandboxRunResult(
        returncode=r.returncode,
        stdout=r.stdout or "",
        stderr=r.stderr or "",
        kernel_enforced=False,
        backend="shadow_transactional_no_kernel",
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        protected_count=0,
        warnings=["OS kernel sandbox unavailable; running in shadow-transactional verification mode only"],
    )


def doctor_audit_and_cleanup(workspace_root: Path, trust_root: Path, *, cleanup: bool = False) -> dict[str, Any]:
    """Audit host OS kernel sandbox capabilities and clean up any orphaned MIRROR ACLs/labels from crashes."""
    manifest_path = trust_root / "acl_manifest.json"
    entries = _load_manifest(manifest_path)
    report: dict[str, Any] = {
        "platform": sys.platform,
        "workspace": str(workspace_root),
        "trust_root": str(trust_root),
        "orphaned_acl_entries": len(entries),
        "cleaned_acls": 0,
    }
    if sys.platform == "win32":
        report["volume_persistent_acls"] = volume_supports_persistent_acls(workspace_root)
        report["kernel_sandbox_backend"] = "windows_low_il_4layer_mac"
        report["kernel_sandbox_ready"] = bool(report["volume_persistent_acls"])
        if cleanup and entries:
            cleaned = 0
            still: list[dict[str, Any]] = []
            # Clean DACL entries first, then SACL integrity labels in reverse order
            dacl_entries = [e for e in entries if e.get("kind", "dacl") == "dacl"]
            sacl_entries = [e for e in entries if e.get("kind") == "sacl_label"]
            for e in dacl_entries:
                p = Path(str(e.get("path", "")))
                try:
                    n_rem = _win_revoke_exact_deny_acl(p, remove_owner_rights=bool(e.get("added_owner_rights", True)))
                    cleaned += n_rem
                except Exception:
                    still.append(e)
            for e in reversed(sacl_entries):
                p = Path(str(e.get("path", "")))
                try:
                    if _win_clear_integrity_label(p):
                        cleaned += 1
                except Exception:
                    still.append(e)
            _save_manifest(manifest_path, still)
            report["cleaned_acls"] = cleaned
            report["remaining_entries"] = len(still)
    elif sys.platform == "linux":
        bwrap_ok = probe_linux_bwrap()
        report["kernel_sandbox_backend"] = "linux_bwrap_mount_ns" if bwrap_ok else "unavailable"
        report["kernel_sandbox_ready"] = bwrap_ok
    elif sys.platform == "darwin":
        se_ok = bool(shutil.which("sandbox-exec"))
        report["kernel_sandbox_backend"] = "macos_seatbelt_sbpl" if se_ok else "unavailable"
        report["kernel_sandbox_ready"] = se_ok
    return report
