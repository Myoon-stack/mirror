"""Cross-platform (Windows / macOS / Linux) trust root, sealing, IPC, gates & zero-friction CLI setup."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import socket
import sys

from cryptography.exceptions import InvalidTag
import pytest

from mirror import cli as mirror_cli
from mirror import daemon as mirror_daemon
from mirror import ledger as mirror_ledger
from mirror.delta_fs import DeltaFS
from mirror.gates.path_guard import PathGuard
from mirror.gates.shell_gate import ShellGate
from mirror.hooks import install_claude_hooks
from mirror.ledger import (
    ExternalLedger,
    _posix_seal_bytes,
    _posix_unseal_bytes,
    _seal_bytes,
    _unseal_bytes,
    default_trust_root,
)
from mirror import win_uia


@pytest.fixture
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


# ── default_trust_root ───────────────────────────────────────────────────────
def test_default_trust_root_win32(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIRROR_TRUST_ROOT", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "LocalAppData"))
    assert default_trust_root("win32") == (tmp_path / "LocalAppData" / "mirror").resolve()


def test_default_trust_root_win32_without_localappdata(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIRROR_TRUST_ROOT", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert default_trust_root("win32") == (fake_home / "AppData" / "Local" / "mirror").resolve()


def test_default_trust_root_darwin(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIRROR_TRUST_ROOT", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(fake_home / "ignored"))  # must not leak into macOS path
    assert default_trust_root("darwin") == (fake_home / "Library" / "Application Support" / "mirror").resolve()


def test_default_trust_root_linux_xdg(tmp_path: Path, fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIRROR_TRUST_ROOT", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert default_trust_root("linux") == (tmp_path / "xdg" / "mirror").resolve()


def test_default_trust_root_linux_fallback(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIRROR_TRUST_ROOT", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    assert default_trust_root("linux") == (fake_home / ".local" / "share" / "mirror").resolve()
    # Relative XDG_DATA_HOME is invalid per spec -> fallback
    monkeypatch.setenv("XDG_DATA_HOME", "relative/dir")
    assert default_trust_root("freebsd14") == (fake_home / ".local" / "share" / "mirror").resolve()


@pytest.mark.parametrize("plat", ["win32", "darwin", "linux"])
def test_default_trust_root_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, plat: str) -> None:
    monkeypatch.setenv("MIRROR_TRUST_ROOT", str(tmp_path / "custom-root"))
    assert default_trust_root(plat) == (tmp_path / "custom-root").resolve()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_ledger_trust_root_dirs_are_0700_on_posix(tmp_path: Path) -> None:
    trust = tmp_path / "trust"
    led = ExternalLedger(tmp_path / "ws", trust_root=trust)
    try:
        for d in (trust, trust / "keys", trust / "challenges", trust / "ledgers"):
            assert (d.stat().st_mode & 0o777) == 0o700, d
        assert (led.keys_dir / "root.ed25519.key").read_bytes().startswith(b"MIR1")
        assert ((led.keys_dir / ".master.key").stat().st_mode & 0o777) == 0o600
    finally:
        led.close()


# ── POSIX AES-GCM sealing (unit-testable on every OS) ────────────────────────
def test_posix_seal_roundtrip_and_format(tmp_path: Path) -> None:
    mk = tmp_path / "keys" / ".master.key"
    data = b"ed25519-private-key-bytes-32byte" + "한글".encode("utf-8")
    blob = _posix_seal_bytes(data, mk)
    assert blob.startswith(b"MIR1")
    assert len(blob) == 4 + 12 + len(data) + 16
    assert data not in blob
    assert mk.exists() and len(mk.read_bytes()) == 32
    if os.name != "nt":
        assert (mk.stat().st_mode & 0o777) == 0o600
    assert _posix_unseal_bytes(blob, mk) == data
    # Fresh nonce per seal
    assert _posix_seal_bytes(data, mk) != blob


def test_posix_seal_tamper_fails_with_invalid_tag(tmp_path: Path) -> None:
    mk = tmp_path / ".master.key"
    blob = bytearray(_posix_seal_bytes(b"secret-challenge-nonce", mk))
    blob[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        _posix_unseal_bytes(bytes(blob), mk)
    nonce_tampered = bytearray(_posix_seal_bytes(b"secret-challenge-nonce", mk))
    nonce_tampered[5] ^= 0xFF
    with pytest.raises(InvalidTag):
        _posix_unseal_bytes(bytes(nonce_tampered), mk)


def test_posix_unseal_with_wrong_master_key_fails(tmp_path: Path) -> None:
    blob = _posix_seal_bytes(b"payload", tmp_path / "a.key")
    with pytest.raises(InvalidTag):
        _posix_unseal_bytes(blob, tmp_path / "b.key")


def test_posix_unseal_rejects_foreign_or_truncated_blob(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _posix_unseal_bytes(b"DPAPI:whatever", tmp_path / "k")
    with pytest.raises(ValueError):
        _posix_unseal_bytes(b"MIR1short", tmp_path / "k")


def test_macos_keychain_falls_back_to_file_when_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mirror_ledger, "_SECURITY_BIN", str(tmp_path / "no-such-security-binary"))
    mk = tmp_path / "keys" / ".master.key"
    blob = _posix_seal_bytes(b"headless-ssh", mk, use_macos_keychain=True)
    assert mk.exists(), "headless fallback must persist a 0o600 master key file"
    assert _posix_unseal_bytes(blob, mk, use_macos_keychain=True) == b"headless-ssh"


def test_macos_keychain_preferred_when_available(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault: dict[str, bytes] = {}
    monkeypatch.setattr(mirror_ledger, "_keychain_fetch_master_key", lambda: vault.get("k"))

    def _store(key: bytes) -> bool:
        vault["k"] = key
        return True

    monkeypatch.setattr(mirror_ledger, "_keychain_store_master_key", _store)
    mk = tmp_path / "keys" / ".master.key"
    blob = _posix_seal_bytes(b"keychain", mk, use_macos_keychain=True)
    assert "k" in vault and len(vault["k"]) == 32
    assert not mk.exists(), "master key must live only in Keychain when Keychain works"
    assert _posix_unseal_bytes(blob, mk, use_macos_keychain=True) == b"keychain"


def test_seal_routing_by_platform(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    keys = tmp_path / "keys"
    keys.mkdir()
    monkeypatch.setattr(mirror_ledger.sys, "platform", "linux")
    blob = _seal_bytes(b"route-me", keys)
    assert blob.startswith(b"MIR1")
    assert (keys / ".master.key").exists()
    assert _unseal_bytes(blob, keys) == b"route-me"
    # Legacy RAW blobs from older POSIX builds still open
    assert _unseal_bytes(b"RAW:legacy", keys) == b"legacy"


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI compatibility is Windows-only")
def test_windows_still_uses_dpapi_and_reloads_existing_key(tmp_path: Path) -> None:
    trust = tmp_path / "trust"
    a = ExternalLedger(tmp_path / "ws", trust_root=trust)
    fp = a.key_fingerprint
    a.close()
    assert (trust / "keys" / "root.ed25519.key").read_bytes().startswith(b"DPAPI:")
    assert not (trust / "keys" / ".master.key").exists()
    b = ExternalLedger(tmp_path / "ws", trust_root=trust)
    try:
        assert b.key_fingerprint == fp
    finally:
        b.close()


def test_ledger_key_persists_across_instances_any_os(tmp_path: Path) -> None:
    trust = tmp_path / "trust"
    a = ExternalLedger(tmp_path / "ws", trust_root=trust)
    fp = a.key_fingerprint
    a.close()
    b = ExternalLedger(tmp_path / "ws", trust_root=trust)
    try:
        assert b.key_fingerprint == fp
    finally:
        b.close()


# ── install_claude_hooks quoting ─────────────────────────────────────────────
def _settings(home: Path) -> dict:
    return json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))


def test_install_hooks_darwin_quotes_paths_with_spaces(fake_home: Path) -> None:
    py = "/Users/me/Library/Application Support/uv/tools/mirror-control/bin/python"
    ws = "/Users/me/My Projects/it's app"
    res = install_claude_hooks(ws, python_exe=py, platform_name="darwin")
    for phase, key in (("pre", "pre_hook_command"), ("post", "post_hook_command")):
        argv = shlex.split(res[key])
        assert argv == [py, "-m", "mirror", "hook", "claude", "--event", phase, "--workspace", ws, "--dynamic-cwd"]
    assert "hook claude" in res["pre_hook_command"]


def test_install_hooks_linux_with_persistent_mirror_exe(fake_home: Path) -> None:
    exe = "/home/me/.local/bin/mirror"
    ws = "/home/me/work/my repo"
    res = install_claude_hooks(ws, mirror_exe=exe, dynamic_cwd=False, platform_name="linux")
    assert shlex.split(res["pre_hook_command"]) == [exe, "hook", "claude", "--event", "pre", "--workspace", ws]


def test_install_hooks_win32_double_quotes_paths_with_spaces(fake_home: Path) -> None:
    py = r"C:\Program Files\Python311\python.exe"
    ws = r"C:\Users\me\My Projects\app"
    res = install_claude_hooks(ws, python_exe=py, platform_name="win32")
    assert res["pre_hook_command"] == (
        f'"{py}" -m mirror hook claude --event pre --workspace "{ws}" --dynamic-cwd'
    )
    assert res["post_hook_command"].startswith(f'"{py}" -m mirror hook claude --event post')


def test_install_hooks_is_idempotent_and_keeps_foreign_hooks(fake_home: Path) -> None:
    sp = fake_home / ".claude" / "settings.json"
    sp.parent.mkdir(parents=True)
    sp.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool check"}]}
    ]}}), encoding="utf-8")
    for _ in range(3):
        install_claude_hooks("/w s", python_exe="/p y/python", platform_name="darwin")
    data = _settings(fake_home)
    pre = data["hooks"]["PreToolUse"]
    assert len(pre) == 2
    assert pre[0]["hooks"][0]["command"] == "other-tool check"
    assert len(data["hooks"]["PostToolUse"]) == 1


# ── mirror setup (zero-flag) ─────────────────────────────────────────────────
@pytest.fixture
def no_claude_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mirror_cli.shutil, "which", lambda name: None)


def test_setup_zero_flags_uses_cwd_and_wires_hooks(tmp_path: Path, fake_home: Path, no_claude_cli: None,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "my project"
    ws.mkdir()
    monkeypatch.chdir(ws)
    mirror_cli.main(["setup"])
    data = _settings(fake_home)
    pre_cmd = data["hooks"]["PreToolUse"][-1]["hooks"][0]["command"]
    assert "hook claude --event pre" in pre_cmd
    assert str(ws.resolve()) in pre_cmd
    assert "--dynamic-cwd" in pre_cmd


def test_setup_apply_claude_flag_still_accepted(tmp_path: Path, fake_home: Path, no_claude_cli: None) -> None:
    ws = tmp_path / "legacy"
    mirror_cli.main(["setup", "--workspace", str(ws), "--apply-claude", "--lock-workspace"])
    pre_cmd = _settings(fake_home)["hooks"]["PreToolUse"][-1]["hooks"][0]["command"]
    assert str(ws.resolve()) in pre_cmd
    assert "--dynamic-cwd" not in pre_cmd


def test_setup_no_claude_skips_wiring(tmp_path: Path, fake_home: Path, no_claude_cli: None) -> None:
    ws = tmp_path / "skip"
    mirror_cli.main(["setup", "--workspace", str(ws), "--no-claude"])
    assert ws.is_dir()
    assert not (fake_home / ".claude" / "settings.json").exists()


def test_setup_registers_mcp_with_resolved_launcher(tmp_path: Path, fake_home: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    class _R:
        returncode = 0
        stdout = stderr = ""

    monkeypatch.setattr(mirror_cli.shutil, "which", lambda name: "/fake/claude" if name == "claude" else None)
    monkeypatch.setattr(mirror_cli.subprocess, "run", lambda cmd, **kw: (calls.append(list(cmd)), _R())[1])
    mirror_cli.main(["setup", "--workspace", str(tmp_path / "w")])
    add = [c for c in calls if c[1:3] == ["mcp", "add"]]
    assert add, calls
    tail = add[0][add[0].index("--") + 1:]
    assert tail[-4:] == ["mirror", "mcp", "--workspace", str((tmp_path / "w").resolve())]
    assert tail[1] == "-m"


@pytest.mark.parametrize("exe,expected", [
    (r"C:\Users\me\AppData\Local\uv\cache\archive-v0\abc123\Scripts\python.exe", True),
    ("/Users/me/.cache/uv/archive-v0/XyZ/bin/python3", True),
    ("/home/me/.cache/uv/environments-v2/mirror-abc/bin/python", True),
    ("/Users/me/.local/share/uv/tools/mirror-control/bin/python", False),
    (r"C:\Users\me\AppData\Roaming\uv\tools\mirror-control\Scripts\python.exe", False),
    ("/usr/bin/python3", False),
])
def test_is_ephemeral_uvx(exe: str, expected: bool) -> None:
    assert mirror_cli.is_ephemeral_uvx(exe) is expected


def test_resolve_hook_launcher_prefers_persistent_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eph = "/Users/me/.cache/uv/archive-v0/XyZ/bin/python3"
    persistent = tmp_path / "bin" / "mirror"
    monkeypatch.setattr(mirror_cli.shutil, "which", lambda name: str(persistent))
    res = mirror_cli.resolve_hook_launcher(eph)
    assert res["mirror_exe"] == str(persistent.resolve())
    assert res["python_exe"] is None and res["warning"] is None


def test_resolve_hook_launcher_warns_without_persistent_install(monkeypatch: pytest.MonkeyPatch) -> None:
    eph = "/Users/me/.cache/uv/archive-v0/XyZ/bin/python3"
    monkeypatch.setattr(mirror_cli.shutil, "which", lambda name: None)
    res = mirror_cli.resolve_hook_launcher(eph)
    assert res["mirror_exe"] is None
    assert "uv tool install" in res["warning"] and "pipx install" in res["warning"]


def test_resolve_hook_launcher_regular_install_uses_python(tmp_path: Path) -> None:
    res = mirror_cli.resolve_hook_launcher(sys.executable)
    assert res["python_exe"] == str(Path(sys.executable).resolve())
    assert res["mirror_exe"] is None


# ── PathGuard / ShellGate self-tamper on macOS / Linux trust roots ───────────
def test_path_guard_protects_macos_and_linux_trust_roots(tmp_path: Path, fake_home: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    custom = tmp_path / "custom-trust"
    ws = tmp_path / "ws"
    ws.mkdir()
    pg = PathGuard(ws, trust_root=custom)

    mac = fake_home / "Library" / "Application Support" / "mirror"
    lin = fake_home / ".local" / "share" / "mirror"
    xdg = tmp_path / "xdg" / "mirror"
    for root in (mac, lin, xdg, custom):
        # Secret vaults: blocked even for reads
        assert pg.is_self_tamper_target(root / "keys" / "root.ed25519.key", access="read"), root
        assert pg.is_self_tamper_target(root / "keys" / ".master.key", access="read"), root
        assert pg.is_self_tamper_target(root / "challenges" / "tx_1.challenge", access="read"), root
        # Whole trust root: blocked for writes / deletes
        assert pg.is_self_tamper_target(root / "ledgers" / "x.sqlite3", access="write"), root
        assert pg.is_self_tamper_target(root, access="delete"), root

    assert pg.is_self_tamper_target(ws / "src" / "app.py", access="write") is None
    assert pg.is_self_tamper_target(fake_home / "Library" / "Application Support" / "other", access="write") is None
    verdict = pg.check_policies(str(mac / "ledgers" / "x.sqlite3"), access="write", policies=[])
    assert verdict.decision == "DENY"


@pytest.mark.parametrize("cmd", [
    "rm -rf ~/Library/Application\\ Support/mirror",
    "rm -rf \"$HOME/Library/Application Support/mirror/ledgers\"",
    "rm -rf ~/.local/share/mirror",
    "mv ~/.local/share/mirror /tmp/x",
    "rm -rf $XDG_DATA_HOME/mirror",
    "rm -rf \"$MIRROR_TRUST_ROOT\"",
])
def test_shell_gate_blocks_posix_trust_root_tamper(tmp_path: Path, cmd: str) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    gate = ShellGate(PathGuard(ws))
    v = gate.check_command(cmd, [])
    assert v.decision == "DENY", (cmd, v.reason)


def test_path_guard_posix_vs_windows_filename_rules(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    pg = PathGuard(ws)
    if os.name == "nt":
        with pytest.raises(PermissionError):
            pg.resolve_safe("notes.txt:hidden")
        with pytest.raises(PermissionError):
            pg.resolve_safe(".env.")
    else:
        # `:` and trailing dots are ordinary POSIX filename characters
        _, rel = pg.resolve_safe("notes:2024.txt")
        assert rel == "notes:2024.txt"
        _, rel2 = pg.resolve_safe("version.")
        assert rel2 == "version."


def test_path_guard_rejects_symlink_on_every_os(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (tmp_path / "outside").mkdir()
    link = ws / "escape"
    try:
        os.symlink(tmp_path / "outside", link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this host")
    with pytest.raises(PermissionError):
        PathGuard(ws).resolve_safe("escape/file.txt")


# ── Platform guards: win_uia, Windows Hello, daemon socket path ──────────────
def test_win_uia_returns_structured_dict_off_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(win_uia.sys, "platform", "darwin")
    res = win_uia.list_top_windows()
    assert res == {
        "ok": False,
        "platform": "darwin",
        "windows": [],
        "reason": "Win32 UIA is Windows-only; use mirror dissect for web/Electron apps",
    }
    res2 = win_uia.dissect_window_uia(1234)
    assert res2["ok"] is False and res2["platform"] == "darwin" and res2["hwnd"] == 1234


def test_windows_hello_rejected_cleanly_off_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(PermissionError, match="only supported on Windows"):
        DeltaFS.approve_out_of_band(object(), "tx_x", human_nonce="n", require_windows_hello=True)  # type: ignore[arg-type]


def test_posix_socket_path_fits_macos_sun_path(tmp_path: Path) -> None:
    deep = tmp_path / ("very long directory name " * 8)
    p = mirror_daemon.pipe_name_for_workspace(deep, platform_name="darwin")
    assert p.startswith("/tmp/mirror-") and p.endswith(".sock")
    assert "/mirrord_" in p
    assert len(p.encode("utf-8")) < 104
    w = mirror_daemon.pipe_name_for_workspace(deep, platform_name="win32")
    assert w.startswith("\\\\.\\pipe\\mirrord-")


@pytest.mark.skipif(os.name == "nt" or not hasattr(socket, "AF_UNIX"), reason="AF_UNIX daemon is POSIX-only")
def test_posix_unix_socket_daemon_roundtrip(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    sock_path = f"{mirror_daemon.posix_socket_dir()}/mirrord_test_{os.getpid()}.sock"
    d = mirror_daemon.MirrorDaemon(ws, trust_root=tmp_path / "trust", warm_neural=False, pipe_name=sock_path)
    d.start_background()
    try:
        assert d.pipe_name == sock_path
        assert (os.stat(sock_path).st_mode & 0o777) == 0o600
        assert (os.stat(os.path.dirname(sock_path)).st_mode & 0o777) == 0o700
        ping = mirror_daemon.mirrord_call(ws, {"op": "ping"}, pipe_name=sock_path)
        assert ping and ping["ok"] and ping["pipe"] == sock_path
        # Second daemon must refuse to steal the live socket
        d2 = mirror_daemon.MirrorDaemon(ws, trust_root=tmp_path / "trust", warm_neural=False, pipe_name=sock_path)
        with pytest.raises(RuntimeError):
            d2._bind_posix()
        d2.ledger.close()
        pre = mirror_daemon.mirrord_call(ws, {"op": "pre_tool", "event": {
            "hook_event_name": "PreToolUse", "tool_name": "Read",
            "tool_input": {"file_path": str(ws / "a.txt")}, "cwd": str(ws),
        }}, pipe_name=sock_path)
        assert pre and pre["ok"] and "response" in pre
    finally:
        d.stop()
    assert not os.path.exists(sock_path)
    assert mirror_daemon.mirrord_call(ws, {"op": "ping"}, pipe_name=sock_path, timeout_ms=100) is None


def test_mirrord_call_unreachable_returns_none(tmp_path: Path) -> None:
    name = (
        rf"\\.\pipe\mirrord-nonexistent-{os.getpid()}" if sys.platform == "win32"
        else f"/tmp/mirror-none-{os.getpid()}/nope.sock"
    )
    assert mirror_daemon.mirrord_call(tmp_path, {"op": "ping"}, pipe_name=name, timeout_ms=100) is None
