# MIRROR v1.0 Threat Model, Key Storage & Verification Boundaries

**[English](THREAT_MODEL.md) · [한국어](THREAT_MODEL.ko.md)**

This document states what MIRROR v1.0 enforces, proves, and does not claim.

## 1. Key Storage & Cryptographic Trust Root
- **Locations (outside the managed workspace, partitioned by workspace path hash)**:
  - **Windows**: `%LOCALAPPDATA%\mirror\` (`keys/root.ed25519.key` & `challenges/` sealed via Windows DPAPI `CryptProtectData` + restricted ACL `icacls /inheritance:r`)
  - **macOS**: `~/Library/Application Support/mirror/` (`0700` dirs; `MIR1` AES-256-GCM key & challenges backed by macOS Keychain via `security -i`, with `0600` `.master.key` fallback on headless SSH/CI)
  - **Linux / POSIX**: `$XDG_DATA_HOME/mirror/` or `~/.local/share/mirror/` (`0700` dirs; `MIR1` AES-256-GCM key & challenges backed by `0600` `.master.key`)
  - Override on any OS via `MIRROR_TRUST_ROOT`.
- **Vault Layout**:
  - `keys/root.ed25519.key` & `keys/root.ed25519.pub`: Sealed Ed25519 private signing key and pinned public key for offline verification.
  - `ledgers/<ws_hash>.sqlite3`: SQLite WAL (`synchronous=FULL`) ledger serialized with cross-process file locking (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX) and `BEGIN IMMEDIATE`.
  - `blobs/<prefix>/<sha256>`: Content-addressed `fsync` Copy-on-Write blobs referenced by SHA-256 digests in signed receipts.
  - `witness/<ws_hash>.heads.jsonl`: Append-only head hash witness log.
  - `challenges/<tx_id>.challenge`: Sealed one-use out-of-band human approval nonces (never returned over MCP).
- **Signed Evidence Envelope (v2)**: Every receipt signs `(seq, tx_id, phase, intent, surface, reversibility, enforcement_mode, prev_sig_sha256, policy_digest, write_set_digest, outcome_digest, verdicts_digest, total_ms, inverse_of_tx_id, ts_ns, key_fingerprint)`.
- **Offline Verifier (`mirror verify`)**: Reports `chain_valid` (including single-terminal transaction lifecycle invariants), `evidence_complete`, `blobs_valid`, and `witness_current` separately.

## 2. Enforcement Boundary
- **OS-Kernel Sandbox & Transactional Shadow Mode (`mirror run` / `mirror exec`, `kernel-sandbox-enforced`)**:
  - **Windows**: Unprivileged 4-layer kernel MAC combining: (1) dedicated Marker SID (`S-1-9-38427-77701`) index-0 DENY ACE (exact masks without `SYNCHRONIZE`) + `OWNER RIGHTS (S-1-3-4)` broker recovery (`READ_CONTROL | WRITE_DAC`); (2) **Low Integrity Level (`S-1-16-4096`) + Isolated Alternate Low-IL Desktop (`CreateDesktopW`)**, so `NO_WRITE_UP` kernel-blocks both `OpenProcess`/PPID-spoofing against Medium-IL processes (`explorer.exe`, broker, IDE) AND direct writes outside authorized Low-IL roots (live workspace stays Medium-IL during `mirror exec`); (3) parent-held non-`FILE_SHARE_DELETE` `FILE_READ_DATA` handles; (4) Windows Job Object (`KILL_ON_JOB_CLOSE`). Every persistent DACL or SACL integrity-label change is persisted (`fsync` + atomic `os.replace`) to `acl_manifest.json` BEFORE calling `SetNamedSecurityInfoW` (true WAL, recoverable via `mirror doctor --cleanup-acls`). Enforces **direct OS filesystem & process syscalls** on NTFS volumes (`FILE_PERSISTENT_ACLS`).
  - **Linux**: Unprivileged `bwrap --die-with-parent --unshare-pid` mount namespace. In `mirror exec`, mounts `--ro-bind / /` so the entire host and live workspace are kernel `EROFS` while ONLY the per-TX shadow workspace and a dedicated `TMPDIR` are writable; masks protected files (`--ro-bind` `0000` placeholder) and directories (`--tmpfs` + `--remount-ro`). If AppArmor/container policies disable unprivileged user namespaces, `--require-kernel` fails closed (`UNSUPPORTED_KERNEL_SANDBOX`).
  - **macOS**: Built-in `sandbox-exec` Seatbelt SBPL kernel profile. In `mirror exec`, emits `(deny file-write*)` globally and permits writes ONLY under the per-TX shadow directory, dedicated `TMPDIR`, and `/dev`, plus explicit `(deny ...)` rules on protected paths.
  - **`mirror exec` Shadow Commit**: Projects workspace files (skipping `.git`, `node_modules`, `__pycache__`, `.venv`, `dist`, `build`, symlinks, and files `>10 MB`) into an isolated per-TX shadow directory omitting read-denied secrets, diffs ONLY agent-created changes (eliminating concurrent human-edit misattribution), verifies actual written bytes with `PathGuard` and `ColorGuard`, and runs a two-phase all-or-nothing commit (CAS + 3-way merge + collision-free `_archive/` relocation that preserves pre-existing archived files; any conflict aborts with `0` bytes written and signs a `CONFLICT` receipt). Clean commits record a signed `stx_...` receipt reversible with `mirror undo`.
- **Hook Mode (`mirror setup`, `hook-enforced+auto-journaled`)**:
  - `PreToolUse` checks `Read`, `Write`, `Edit` (`replace_all`), `MultiEdit`, `NotebookEdit`, `Grep`, `Glob`, `Bash`, `PowerShell`, `WebFetch`, and MCP calls. Clean calls emit `{}` so Claude Code's native user permission prompts stay intact. Unrecognized future/plugin tools (`ReportFindings`, `ListAgents`, `SearchPlugins`, etc.) are NOT rejected by name; only explicit path-typed keys (`file_path`, `path`, `source`, `destination`, `paths[]`) are checked against self-tamper and active policies.
  - `PostToolUse` records before/after CoW blobs and signed receipts for `Write`, `Edit`, `MultiEdit`, and `NotebookEdit` (flagging `human_interleaved_before_tx` when unrecorded disk edits intervene).
  - **MCP Authority Split**: `mirror_policy` over MCP is tighten-only (`add`, `list`); `revoke` and `approve` are restricted to the human CLI.
  - **Self-Tamper & Delayed-Execution Targets**: Writes to `~/.claude/settings*`, `~/.claude.json`, `~/.claude/{hooks,plugins,agents,commands}`, `.claude/settings*`, `.mcp.json`, `.git/hooks`, `.git/config`, `~/.gitconfig`, `.vscode/tasks.json`, and `<trust_root>` (plus reads on `<trust_root>/{keys,challenges}`) are blocked.
- **Explicit Out-of-Scope Boundaries**:
  - Direct FS kernel isolation (`mirror run` / `mirror exec`) does NOT intercept out-of-process user brokers (`schtasks`, already-running IDE servers, Explorer COM), Windows HKCU registry persistence, or remote network/database mutations (`external_effects_possible: true`).
  - In hook-only mode (outside `mirror run`), because the agent and `mirror` share the same OS user principal without kernel token separation, `ShellGate` is a heuristic pre-warning layer and private signing keys live in the same user security context. Dedicated OS service-user separation (`NT SERVICE\mirrord`) remains on the V1.1 roadmap.
  - On non-NTFS volumes (FAT32/exFAT/network shares without `FILE_PERSISTENT_ACLS`), Windows kernel ACL locking is unavailable and reported by `mirror doctor`.

## 3. Workspace, Recovery & Statistical Boundaries
- **Workspace & Symlink Constraints**: By default (`mirror setup`), benign reads and writes outside cwd (e.g. `03_Output/`, temp scratchpads, sibling repos) are allowed while self-tamper paths and active policies are enforced everywhere. Pass `--lock-workspace` to additionally enforce a strict cwd write jail. Paths traversing symlinks or NTFS junctions are rejected by `PathGuard` inside workspace operations.
- **Recovery (`mirror undo`, `mirror keep`, `mirror rebase`)**:
  - `mirror undo` performs 3-way line merges on existing UTF-8 text files. Overlapping line edits return `CONFLICT_DETECTED` (exit code `1`, 0 bytes written). Use `mirror undo <tx_id> --plan` to inspect colliding subsequent transactions and all affected files, or `mirror undo <tx_id> --cascade` to atomically unwind the transitive causal closure in one signed transaction (always refusing to overwrite unrecorded human edits via `HUMAN_INTERLEAVED_EDIT`).
  - `mirror rebase` copies the workspace folder (including local dotfiles) into `%TEMP%` during replay, replays only transactions recorded by MIRROR, and enforces a 60-second timeout on `--test-cmd`.
  - `speculative_dry_run` intercepts only browser HTTP requests matching the caller-supplied `url_pattern` via `Fetch.requestPaused`; other URLs, WebSockets, and already-delivered external network requests are not intercepted or undoable.
- **Neural System-1 Scope**:
  - Deterministic path, color, shell, delete-to-archive, and built-in PII rules always run on CPU. Free-form custom semantic rules (`forbid_semantic`) are enforced only when `MIRROR_SYSTEM1_NEURAL=1` (or `mirror daemon`) and pre-downloaded `mDeBERTa-v3` weights are active (inactive when GPU mode is off); when active, scores inside the fixed `0.35..0.65` uncertainty band return `UNCERTAIN` and block execution.
  - The v1.0 GPU benchmark (`n=10` calibration, `n=20` held-out test cases across 5 rule families: `17/17` covered correct, `3` abstentions, `0` observed false allows, Brier `0.01487`, `5.19 ms/pair` batched) is a small-scale pilot (rule-of-three 95% upper bound ~18%), not a large-scale production generalization proof.
