# MIRROR v1.0 위협 모델, 서명 키 보관 구조 및 검증 경계

**[English](THREAT_MODEL.md) · [한국어](THREAT_MODEL.ko.md)**

이 문서는 MIRROR v1.0이 실제로 강제·검증하는 범위와 아직 보장하지 않는 한계를 코드 기준으로 명시합니다.

## 1. 서명 키 보관 및 외부 신뢰 루트
- **운영체제별 보관 위치 (작업 폴더 외부, 작업 폴더 경로 해시별로 분리)**:
  - **Windows**: `%LOCALAPPDATA%\mirror\` (Windows DPAPI `CryptProtectData` 봉인 및 `icacls /inheritance:r` 권한 격리)
  - **macOS**: `~/Library/Application Support/mirror/` (`0700` 디렉터리 격리, macOS Keychain `security -i` 기반 `MIR1` AES-256-GCM 봉인, 헤드리스 SSH/CI 환경은 `0600` `.master.key` 폴백)
  - **Linux / POSIX**: `$XDG_DATA_HOME/mirror/` 또는 `~/.local/share/mirror/` (`0700` 디렉터리 및 `0600` `.master.key` 기반 `MIR1` AES-256-GCM 봉인)
  - 모든 OS에서 `MIRROR_TRUST_ROOT` 환경변수로 경로를 지정할 수 있습니다.
- **내부 구성**:
  - `keys/root.ed25519.key` & `keys/root.ed25519.pub`: 봉인된 Ed25519 개인 서명 키 및 오프라인 검증용 고정 공개키
  - `ledgers/<ws_hash>.sqlite3`: 교차 프로세스 파일 잠금(Windows `msvcrt.locking`, POSIX `fcntl.flock`)과 `BEGIN IMMEDIATE`로 직렬화되는 SQLite WAL(`synchronous=FULL`) 원장
  - `blobs/<prefix>/<sha256>`: 서명된 영수증에 SHA-256 해시로 연결되는 수정 전후 Copy-on-Write 바이트 블롭
  - `witness/<ws_hash>.heads.jsonl`: DB 롤백·절단 탐지용 추가 전용 헤드 해시 로그
  - `challenges/<tx_id>.challenge`: 봉인된 1회용 인간 승인 난스(MCP로 반환되지 않음)
- **서명 봉투 (v2)**: 모든 영수증은 `(seq, tx_id, phase, intent, surface, reversibility, enforcement_mode, prev_sig_sha256, policy_digest, write_set_digest, outcome_digest, verdicts_digest, total_ms, inverse_of_tx_id, ts_ns, key_fingerprint)` 전체를 Ed25519로 서명합니다.
- **오프라인 검증기 (`mirror verify`)**: `chain_valid`(단일 종료 상태머신 불변식 포함), `evidence_complete`, `blobs_valid`, `witness_current` 네 항목을 각각 분리해 보고합니다.

## 2. 차단 경계
- **OS 커널 샌드박스 & 트랜잭션 섀도 모드 (`mirror run` / `mirror exec`, `kernel-sandbox-enforced`)**:
  - **Windows**: 관리자 권한 없는 4중 커널 MAC: (1) 전용 마커 SID `S-1-9-38427-77701` 0번 인덱스 DENY ACE(정확 비트마스크) + 브로커 복구용 `OWNER RIGHTS (S-1-3-4)` `READ_CONTROL | WRITE_DAC`; (2) **낮은 무결성 수준(`Low Integrity Level S-1-16-4096`) + 격리 대체 데스크톱(`CreateDesktopW`)**으로 `NO_WRITE_UP`을 커널 강제해 Medium-IL 프로세스(`explorer.exe`, 브로커, IDE) 대상 `OpenProcess`/PPID 스푸핑과 인가된 Low-IL 루트 밖 직접 쓰기(`mirror exec` 중 라이브 폴더 포함)를 모두 차단; (3) 부모 보유 비공유 삭제 잠금 `FILE_READ_DATA` 핸들; (4) Windows Job Object `KILL_ON_JOB_CLOSE`. 모든 영구 DACL·SACL 변경은 `SetNamedSecurityInfoW` 호출 **이전**에 `acl_manifest.json`에 `fsync` + 원자적 교체로 선기록(진정한 WAL, `mirror doctor --cleanup-acls`로 복구)되며, NTFS 볼륨(`FILE_PERSISTENT_ACLS`)에서 **직접 파일시스템·프로세스 시스템 콜**을 강제합니다.
  - **Linux**: 비권한 `bwrap --die-with-parent --unshare-pid` 마운트 네임스페이스를 사용합니다. `mirror exec`에서는 `--ro-bind / /`로 호스트 전체와 라이브 폴더를 커널 `EROFS`로 잠그고 트랜잭션별 섀도 폴더와 전용 `TMPDIR`만 쓰기 허용하며, 보호 파일(`--ro-bind` `0000` 파일)과 디렉터리(`--tmpfs` + `--remount-ro`)를 격리합니다. AppArmor 등으로 비권한 userns가 막힌 환경에서 `--require-kernel` 지정 시 `UNSUPPORTED_KERNEL_SANDBOX`로 즉시 거부합니다.
  - **macOS**: 내장 `sandbox-exec` Seatbelt SBPL 커널 프로필을 적용합니다. `mirror exec`에서는 전역 `(deny file-write*)` 후 섀도 폴더·전용 `TMPDIR`·`/dev`만 쓰기를 허용하고 보호 경로에 명시적 `(deny ...)` 규칙을 추가합니다.
  - **`mirror exec` 섀도 커밋**: 보호 비밀 파일과 대용량·생성물(`.git`, `node_modules`, `__pycache__`, `.venv`, `dist`, `build`, 심볼릭 링크, `10 MB` 초과 파일)을 제외한 격리 섀도 복사본에서 명령을 실행해 에이전트가 직접 쓴 변경만 분리하고(동시 사람 편집 오귀속 방지), 실제 출력 바이트에 `PathGuard`·`ColorGuard`를 적용한 뒤 2단계 전부 반영 또는 전부 중단(CAS + 3-way 병합 + 기존 보관본을 덮어쓰지 않는 충돌 회피 `_archive/` 이동, 하나라도 충돌 시 `0 바이트` 쓰기 후 `CONFLICT` 서명 영수증 기록)으로 커밋해 `mirror undo`로 되돌릴 수 있는 `stx_...` 영수증을 남깁니다.
- **훅 모드 (`mirror setup`, `hook-enforced+auto-journaled`)**:
  - `PreToolUse`는 `Read`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Grep`, `Glob`, `Bash`, `PowerShell`, `WebFetch` 및 MCP 호출을 검사합니다. 통과 시 `{}`를 반환해 Claude Code 고유의 사용자 확인 창을 유지합니다. `ReportFindings`, `ListAgents`, `SearchPlugins` 같은 미등록·신규 도구는 이름만으로 차단하지 않으며, 명시적 경로 키(`file_path`, `path`, `source`, `destination`, `paths[]`)만 자기변조 및 활성 정책과 대조합니다.
  - `PostToolUse`는 `Write`, `Edit`, `MultiEdit`, `NotebookEdit`의 변경 전후 블롭과 서명 영수증을 기록하며, 중간에 기록되지 않은 사람 편집이 끼어들면 `human_interleaved_before_tx`를 표기합니다.
  - **MCP 권한 구분**: MCP `mirror_policy`는 추가·조회 전용이며 `revoke`와 `approve`는 인간 CLI 전용입니다.
  - **자기변조 및 지연 실행 차단 목록**: `~/.claude/settings*`, `~/.claude.json`, `~/.claude/{hooks,plugins,agents,commands}`, `.claude/settings*`, `.mcp.json`, `.git/hooks`, `.git/config`, `~/.gitconfig`, `.vscode/tasks.json`, `<trust_root>` 쓰기 및 `<trust_root>/{keys,challenges}` 읽기를 차단합니다.
- **명시적 경계 밖 범위**:
  - 직접 파일시스템 커널 격리(`mirror run` / `mirror exec`)는 프로세스 외부 브로커(`schtasks`, 이미 실행 중인 IDE 서버, Explorer COM), Windows HKCU 레지스트리 영속화, 외부 네트워크·DB 부작용(`external_effects_possible: true`)까지 차단하지는 않습니다.
  - `mirror run` 밖의 훅 단독 모드에서는 에이전트와 `mirror`가 동일 사용자 권한을 공유하므로 `ShellGate`는 휴리스틱 사전 경고 계층이며 서명 키도 동일 사용자 컨텍스트에 놓입니다. 전용 서비스 계정(`NT SERVICE\mirrord`) 분리는 V1.1 과제입니다.
  - `FILE_PERSISTENT_ACLS`가 없는 볼륨(FAT32/exFAT/일부 네트워크 공유)에서는 Windows 커널 ACL 잠금이 지원되지 않으며 `mirror doctor`가 이를 명시 보고합니다.

## 3. 작업 폴더, 복구 및 통계 경계
- **작업 폴더 및 심볼릭 링크 제약**: 기본 전역 설치(`mirror setup`)에서는 작업 폴더 밖 정상 읽기·쓰기(`03_Output/`, 임시 스크래치패드, 형제 프로젝트 등)를 허용하되, 자기변조 경로와 활성 보호 정책은 어디서나 강제합니다. 작업 폴더 밖 쓰기까지 엄격히 금지하려면 `--lock-workspace`를 지정합니다. 작업 폴더 내부 연산에서 심볼릭 링크나 NTFS 정션 경유 접근은 `PathGuard`가 차단합니다.
- **복구 범위 (`mirror undo`, `mirror keep`, `mirror rebase`)**:
  - `mirror undo`는 기존 UTF-8 텍스트 파일에 3-way 줄 병합을 수행합니다. 같은 줄 충돌 시 `CONFLICT_DETECTED`(종료 코드 `1`, `0 바이트` 쓰기)로 멈추며, `mirror undo <트랜잭션_ID> --plan`으로 충돌 후속 트랜잭션과 영향 파일 전체를 미리 보고 `mirror undo <트랜잭션_ID> --cascade`로 연관 트랜잭션 전체를 하나의 서명 트랜잭션으로 안전하게 되감을 수 있습니다(기록되지 않은 사람 수정이 있으면 `HUMAN_INTERLEAVED_EDIT`로 덮어쓰기를 거부합니다).
  - `mirror rebase`는 재적용 중 작업 폴더(숨김 파일 포함)를 `%TEMP%` 하위 임시 폴더로 복사해 실행하며, MIRROR에 기록된 트랜잭션만 재실행하고 `--test-cmd`에는 60초 타임아웃을 적용합니다.
  - `speculative_dry_run`은 지정한 `url_pattern`에 일치하는 브라우저 HTTP 요청만 `Fetch.requestPaused`로 가로채며, 패턴 밖의 URL·WebSocket 및 이미 외부 서버로 전송된 요청은 가로채거나 되돌릴 수 없습니다.
- **로컬 신경망 System-1 범위**:
  - 경로·색상·셸·삭제 보관·내장 개인정보(PII) 규칙은 GPU 없이 항상 동작합니다. 자유 문장 금지 규칙(`forbid_semantic`)은 `MIRROR_SYSTEM1_NEURAL=1` 환경변수(또는 `mirror daemon`)와 사전 다운로드된 `mDeBERTa-v3` 가중치가 있을 때만 강제되며(GPU 비활성 시 미적용), GPU 활성 시에는 `0.35..0.65` 고정 불확실 구간에서 `UNCERTAIN`을 반환해 실행을 차단합니다.
  - v1.0 GPU 벤치마크(보정 10건 · 분리 검증 20건, 5개 규칙군: 커버된 17건 정확, 보류 3건, 관측 오허용 0건, Brier `0.01487`, 배치 `5.19 ms/pair`)는 소규모 파일럿 시험(rule-of-three 95% 상한 약 18%)이며 대규모 일반화 증명은 V1.1에서 확장합니다.
