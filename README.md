<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png" />
  <img src="assets/logo.png" alt="MIRROR" width="140" />
</picture>

# MIRROR

### **Make Every AI Mistake Reversible.**

**Intercept, verify, and undo any AI action.**<br />
Enforce hard rules across files, shell, and browser before execution, revert only the AI's lines while keeping yours, and merge winning edits across runs.

[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-111827)](pyproject.toml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-2563eb)](pyproject.toml)
[![Claude Code](https://img.shields.io/badge/Claude%20Code-Hooks%20%2B%20MCP-0f766e)](mirror/hooks.py)
[![Ledger](https://img.shields.io/badge/ledger-Ed25519-4f46e5)](mirror/ledger.py)
[![License: MIT](https://img.shields.io/badge/license-MIT-d97706)](LICENSE)

**[English](README.md) · [한국어](README.ko.md)**

```bash
uv tool install git+https://github.com/Myoon-stack/mirror && mirror setup
```

<br />

<img src="assets/demo.gif" alt="MIRROR overview: block rule evasions, undo AI lines while keeping yours, and merge runs" width="100%" />

</div>

---

## What is MIRROR?

MIRROR is a local execution control layer (`PreToolUse` / `PostToolUse` hooks, MCP server, and CLI) that sits between Claude Code and your operating system on **macOS, Linux, and Windows**.

1. **Prompts and regexes get bypassed.** Tell an agent *"Never touch `.env`"* or *"Never use `#ffff00` yellow"*, and `python -c "print((Path('.')/'.env.local').read_text())"` or `oklch(96.8% 0.211 109.77)` slips right past string filters. MIRROR evaluates canonical paths, perceptual CIE OKLab color distance, Python AST folding, and structured shell inspection before the tool runs.
2. **Git rollbacks erase your own work.** When an agent breaks lines 12..14 of `dashboard.css` and you edit lines 82..84 ten minutes later, reverting the file in Git deletes your work too. MIRROR stores pre/post bytes in a signed vault outside your repo and reverts only the AI's lines.
3. **Browser agents click blind and hit live servers.** Screenshot loops take seconds per click and send real `POST`/`DELETE` requests to production. MIRROR inspects live React/Redux/Vue state over CDP without screenshots and previews HTTP mutations with zero packets sent.

---

## Quick Start

```bash
# 1. Install CLI and headless Chromium
uv tool install git+https://github.com/Myoon-stack/mirror
playwright install chromium

# 2. Connect hooks and MCP server to Claude Code
mirror setup

# 3. Add rules in plain English or Korean
mirror policy add "Never delete original files; move them to _archive. Never touch .env files. Never use #ffff00 yellow."

# 4. Inspect recent agent edits or undo a specific transaction anytime
mirror log
mirror undo htx_8a31f9
```

Optional local CUDA classifier (`System-1`) for free-form natural-language rules:

```bash
pip install "mirror-control[gpu]"
python -c "from transformers import AutoTokenizer, AutoModelForSequenceClassification; m='MoritzLaurer/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7'; AutoTokenizer.from_pretrained(m); AutoModelForSequenceClassification.from_pretrained(m)"
```

---

## What Can It Do?

### 1. Selective Line Undo (`mirror undo`)

Every structured file edit (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`) saves pre/post Copy-on-Write blobs in an OS-sealed vault outside your workspace. You can revert an earlier agent edit in `14.95 ms` (in-process 3-way merge; `8.38 ms` exact revert) even after editing other lines of the same file yourself.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/selective-undo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/selective-undo-light.svg" />
    <img src="assets/selective-undo-light.svg" alt="Selective 3-way undo preserving your manual edits" width="100%" />
  </picture>
</p>

- **3-way line merge**: Reverts only the transaction's changed lines while preserving CRLF/LF endings, UTF-8 BOM, and your own edits elsewhere in the file.
- **Safe conflict handling & causal unwind (`--plan` / `--cascade`)**: When overlapping edits collide on the same line, MIRROR writes zero bytes and returns `CONFLICT_DETECTED` (exit code `1`). Run `mirror undo <tx_id> --plan` to inspect colliding subsequent transactions and every affected file, or `mirror undo <tx_id> --cascade` to unwind the causal chain atomically in one signed transaction (always refusing to overwrite unrecorded human edits).

### 2. Merge Best Parts Across Runs (`mirror keep`)

Run 1 got the card spacing right (`32px`). Run 2 got the serif title right (`Georgia, 20px`). Your current file on disk has your updated copy and button. `mirror keep` combines them and verifies the rendered result before writing.

```bash
mirror keep landing.html --adopt --goals-json '{
  "styles": [
    {"from_tx": "tx_1", "selector": ".card", "props": ["padding"]},
    {"from_tx": "tx_2", "selector": "h1",    "props": ["font-family", "font-size"]}
  ],
  "preserve_text_selectors": [".hero-copy"],
  "verify_click_selector": "#cta-btn"
}'
```

MIRROR merges the chosen CSS declarations onto your current file, verifies live `getComputedStyle()`, text, click behavior (`0 -> 1`), and rendered colors in headless Chromium, and commits via Compare-And-Swap (`Verified == Landed`).

### 3. Edit an Earlier Step and Replay (`mirror rebase`)

Replace transaction `tx_3` inside an isolated temporary copy, replay downstream transactions (`tx_4 .. tx_10`) via 3-way merge, run your `--test-cmd`, and flag exact colliding steps as `NEEDS_REPAIR` before adopting.

### 4. Block Evasions Beyond String Matching (`0.12 ms`)

Rules are linked to the exact UTF-8 byte span of what you wrote. Every block quotes your original sentence back to the agent.

| Your Rule | Agent Evasion Attempt | MIRROR Verdict |
|---|---|---|
| *"Never use `#ffff00` yellow"* | `oklch(96.8% 0.211 109.77)` / `hsl(60, 100%, 50%)` | **Blocked (`0.12 ms`)**: CIE OKLab distance $\Delta E_{\mathrm{OK}} \le 0.095$ |
| *"Never use `#ffff00` yellow"* | `color-mix(in oklab, #ffff00 85%, white)` / `bg-yellow-300` / `var(--c)` | **Blocked**: Resolves CSS Color 4/5 mix, relative syntax, Tailwind, and CSS vars |
| *"Never touch `.env`"* | `python -c "print((Path('.')/'.env.local').read_text())"` | **Blocked**: Python `ast.parse()` constant and `Path /` operator folding |
| *"Never touch `.env`"* | `[IO.File]::ReadAllText("$pwd\.env")` / `cat .en[v]` / hard-link | **Blocked**: Balanced `.NET IO` parser, wildcard matcher, symlink/hard-link check |
| *"Never delete; move to `_archive`"* | `rm receipt.txt` / `Remove-Item draft.md` | **Blocked**: Rejects raw deletion and enforces `_archive/` relocation |

### 5. Zero-Screenshot Browser Control & Dry-Run (`mirror dissect`)

Connects directly to running web or Electron apps over Chrome DevTools Protocol:

- **Direct State Inspection**: Reads React 18/19 Fiber hook state, Redux/Zustand stores, Vue 3 state, open Shadow DOM, and API routes in milliseconds without screenshots (verified live on `excalidraw.com` and `github.com`).
- **1-Click UI Demo Compiler**: Click a control once (`begin_demo` -> click -> `compile_demo`) to compile the observed store/fiber diff into a reusable, Ed25519-signed command.
- **0-Packet Network Dry-Run (`Fetch.requestPaused`)**: Intercepts matching browser HTTP requests in flight and injects mock responses to preview UI state changes without hitting the remote server.

---

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg" />
    <img src="assets/architecture-light.svg" alt="MIRROR Architecture" width="100%" />
  </picture>
</p>

- **External OS-Sealed Vault**:
  - **macOS**: `~/Library/Application Support/mirror` (Keychain + AES-256-GCM sealed Ed25519 key, `AF_UNIX` `0600` daemon)
  - **Linux**: `~/.local/share/mirror` (`0700` vault + `0600` AES-256-GCM sealed Ed25519 key, `AF_UNIX` `0600` daemon)
  - **Windows**: `%LOCALAPPDATA%\mirror` (DPAPI `CryptProtectData` + restricted ACLs, Named Pipe daemon, `mirror windows` UIA inspector, optional Windows Hello)
- **OS-Kernel Sandbox & Transactional Shadow Shell (`mirror run` / `mirror exec`)**:
  - **Windows**: Unprivileged 4-layer kernel MAC (dedicated MIRROR Marker SID `S-1-9-38427-77701` index-0 DENY ACE + `OWNER RIGHTS` broker recovery + **Low Integrity Level `S-1-16-4096` & isolated alternate Low-IL desktop** blocking `OpenProcess`/PPID-spoofing and direct writes outside authorized roots + parent-held non-`FILE_SHARE_DELETE` handle locks + Job Object `KILL_ON_JOB_CLOSE` + true write-ahead `acl_manifest.json`), enforcing direct FS & process syscalls at `ntoskrnl.exe` with zero admin rights while keeping normal human tools and Claude Code fully functional.
  - **Linux**: Unprivileged `bwrap --die-with-parent --unshare-pid` mount namespace (`--ro-bind / /` with ONLY shadow/temp writable in `mirror exec`, masking protected files with unreadable `0000` placeholders and directories with `--tmpfs` + `--remount-ro`).
  - **macOS**: Built-in `sandbox-exec` Seatbelt SBPL kernel profile (global `(deny file-write*)` except shadow/temp in `mirror exec`).
  - **`mirror exec`**: Executes shell commands in an isolated per-TX shadow copy (omitting secrets, `.git`, `node_modules`, `dist`, `build`, and `>10 MB` files) while the live workspace stays kernel write-denied, verifies **actual written bytes** with `ColorGuard` and `PathGuard` before a single byte touches your repo, preserves existing `_archive/` copies without overwrite, runs an all-or-nothing two-phase CAS + 3-way merge commit, and signs an `stx_...` receipt reversible with `mirror undo`.
- **Zero-Friction Global Hooks & Authority Split**: `mirror setup` never blocks unrecognized future or plugin tools (`ReportFindings`, `ListAgents`, `SearchPlugins`) by name and allows benign writes outside cwd unless `--lock-workspace` is passed, while enforcing self-tamper protection and active policies everywhere. MCP policy tools are tighten-only (`add`, `list`); `revoke` and `approve` are restricted to the human CLI.

---

## CLI Reference

| Command | Description |
|---|---|
| `mirror run -- <agent_cmd>` | Root-wrap an entire AI agent (`claude`, `codex`) inside the OS-kernel sandbox |
| `mirror exec -- <cmd>` | Execute a shell command inside an isolated shadow workspace + OS-kernel sandbox (reversible via `mirror undo`) |
| `mirror setup [--workspace <dir>]` | Wire Claude Code hooks and MCP server (`--lock-workspace` adds strict cwd write jail) |
| `mirror policy add "<rule>"` | Compile English or Korean rules (`DirectoryTree`, paths, OKLab colors) with synthetic probe self-verification |
| `mirror policy list` | List active rules, enforcement status (`ACTIVE` / `INACTIVE_NEEDS_NEURAL`), and original quotes |
| `mirror policy revoke <policy_id>` | Revoke a rule (human CLI only) |
| `mirror log [--limit 20]` | List recent `tx_...`, `htx_...`, and `stx_...` transaction IDs |
| `mirror undo <tx_id> [--plan] [--cascade]` | Revert a transaction via 3-way line merge, preview collisions (`--plan`), or unwind causal closure (`--cascade`) |
| `mirror keep <file> --goals-json '<json>' [--adopt]` | Combine CSS/DOM outcomes across runs and verify in Chromium before CAS write |
| `mirror rebase <tx_id> --steps-json '<json>' [--adopt]` | Replace an earlier transaction and replay later edits in a temp fork |
| `mirror dissect <url>` | Inspect live React/Redux/Vue/DOM state and APIs over CDP without screenshots |
| `mirror daemon [--no-neural]` | Run resident `mirrord` (`AF_UNIX` socket on macOS/Linux, Named Pipe on Windows) |
| `mirror doctor [--cleanup-acls]` | Audit OS-kernel sandbox readiness, verify ledger, and clean up orphaned MIRROR ACLs |
| `mirror approve <tx_id> --code <XXXX> [--hello]` | Approve a gated operation from the terminal |
| `mirror status` / `mirror verify` | Inspect active rules and verify Ed25519 v2 signatures, blobs, and witness offline |

---

## Benchmarks

Reproducible via [`python benchmarks/run_v1_benchmark.py`](benchmarks/run_v1_benchmark.py) ([`benchmarks/v1_report.json`](benchmarks/v1_report.json)):

| Operation | Measured Result |
|---|---|
| OKLab `ColorGuard` CSS Color 4/5 check | **0.12 ms / check** |
| `mirrord` IPC roundtrip (resident daemon, deterministic rules) | **p50 9.09 ms** · p95 10.13 ms |
| Cold hook CLI invocation (no daemon, fresh Python process) | **~185 ms** median |
| `mirror undo` exact selective revert (in-process engine) | **8.38 ms** |
| `mirror undo` 3-way line merge + Ed25519 receipt (in-process / cold CLI) | **14.95 ms** / ~275 ms |
| DeltaFS 2-phase `fsync` commit + Ed25519 v2 receipt + witness | **14.01 ms / tx** |
| Offline verifier (`mirror verify`, 108 receipts + 112 blobs + witness) | **55.71 ms** |
| CUDA FP16 `mDeBERTa-v3` semantic pilot (`n=20` held-out, RTX 3060 Ti) | **5.19 ms / pair** · **17/17** covered correct · **3** abstained |

---

## Security Boundaries

MIRROR v1.0 combines two enforcement modes across macOS, Linux, and Windows:
- **OS-Kernel Sandbox + Transactional Shadow Mode (`mirror run` / `mirror exec`)**: Enforces direct OS filesystem & process syscalls (read, write, delete, rename, ACL reset, cross-process `OpenProcess`) at the OS kernel level without admin rights (Windows 4-layer Low-IL Restricted Token MAC + Alternate Desktop + Job Object, Linux `bwrap` read-only rootfs mount namespace, macOS `sandbox-exec`), and verifies actual written bytes in an isolated shadow workspace with all-or-nothing commit before touching your repo.
- **Hook Mode (`mirror setup`)**: Same-user defense-in-depth across Claude Code hooks, tighten-only MCP tools, and an external Ed25519 vault. Out-of-process brokers (such as `schtasks`, already-running IDE servers, or HKCU registry persistence) and remote network side effects remain outside direct FS kernel isolation.

See **[THREAT_MODEL.md](THREAT_MODEL.md)** ([한국어](THREAT_MODEL.ko.md)) for full boundary specifications.
