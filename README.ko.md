<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png" />
  <img src="assets/logo.png" alt="MIRROR" width="140" />
</picture>

# MIRROR

### **AI의 모든 실수를 되돌릴 수 있게 만듭니다.**

**모든 AI 작업을 실행 전에 검증하고, 언제든 되돌립니다.**<br />
파일·터미널·브라우저 조작 전 규칙 강제, 내 코드는 남기는 줄 단위 되돌리기, 여러 시도의 결과만 골라 합치는 실행 제어 도구.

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

<img src="assets/demo.gif" alt="MIRROR: 규칙 우회 차단, 내 코드를 보존하는 부분 되돌리기, 여러 시도 결과 병합" width="100%" />

</div>

---

## MIRROR란 무엇인가요?

MIRROR는 **macOS, Linux, Windows**에서 클로드 코드(Claude Code)와 운영체제 사이에 위치하는 로컬 실행 제어 계층(`PreToolUse` / `PostToolUse` 훅, MCP 서버, CLI)입니다.

1. **프롬프트와 문자열 정규식은 쉽게 우회됩니다.** *"`.env` 건드리지 마"*, *"`#ffff00` 노란색 쓰지 마"*라고 지시해도 `python -c "print((Path('.')/'.env.local').read_text())"`나 `oklch(96.8% 0.211 109.77)` 표기 앞에서는 문자열 필터가 무력해집니다. MIRROR는 정준 경로, CIE OKLab 색 거리, 파이썬 AST 폴딩, 구조화 셸 검사를 실행 전에 직접 수행해 차단합니다.
2. **Git 롤백은 내가 짠 코드까지 함께 지웁니다.** AI가 `dashboard.css`의 12..14줄을 망친 뒤 내가 같은 파일의 82..84줄을 직접 고쳤을 때, 파일을 통째로 되돌리면 내 코드까지 사라집니다. MIRROR는 수정 전후 바이트를 프로젝트 바깥의 서명 원장에 보관해 AI가 고친 줄만 되돌립니다.
3. **스크린샷 브라우저는 느리고 실서버를 건드립니다.** 화면을 캡처해 좌표를 찍는 방식은 한 클릭에 수 초씩 걸리고 운영 서버에 실제 변경 요청을 날립니다. MIRROR는 스크린샷 없이 CDP로 React/Redux/Vue 내부 상태를 읽고 실제 패킷 전송 없이 HTTP 응답을 모의 실행합니다.

---

## 빠른 시작

```bash
# 1. CLI 및 검증용 Chromium 설치
uv tool install git+https://github.com/Myoon-stack/mirror
playwright install chromium

# 2. 클로드 코드에 자동 훅 + MCP 서버 연결
mirror setup

# 3. 한국어·영어 자연어로 규칙 등록
mirror policy add "원본 파일은 절대 삭제하지 말고 _archive 폴더로 옮겨. .env 파일은 절대 건드리지 마. #ffff00 색은 디자인에 절대 쓰지 마."

# 4. 작업 내역 확인 및 원하는 트랜잭션만 부분 되돌리기
mirror log
mirror undo htx_8a31f9
```

자유 문장 규칙을 로컬 CUDA GPU로 판정하는 `System-1` 분류기는 필요할 때만 추가합니다.

```bash
pip install "mirror-control[gpu]"
python -c "from transformers import AutoTokenizer, AutoModelForSequenceClassification; m='MoritzLaurer/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7'; AutoTokenizer.from_pretrained(m); AutoModelForSequenceClassification.from_pretrained(m)"
```

---

## 무엇을 할 수 있나요?

### 1. 내 코드는 남기는 줄 단위 되돌리기 (`mirror undo`)

클로드 코드의 파일 편집(`Write`, `Edit`, `MultiEdit`, `NotebookEdit`) 전후 바이트는 프로젝트 바깥 서명 원장에 자동 기록됩니다. 나중에 내가 같은 파일의 다른 줄을 수정했더라도 특정 AI 작업만 `14.95 ms`(프로세스 내부 3-way 병합, 단독 파일 복구 `8.38 ms`) 만에 되돌릴 수 있습니다.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/selective-undo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/selective-undo-light.svg" />
    <img src="assets/selective-undo-light.svg" alt="내 수정은 그대로 남기고 AI가 바꾼 줄만 되돌리는 3-way 병합" width="100%" />
  </picture>
</p>

- **3-way 줄 병합**: CRLF/LF 줄바꿈과 UTF-8 BOM을 보존하며 해당 트랜잭션이 바꾼 줄만 되돌리고, 다른 줄에 한 내 수정은 그대로 유지합니다.
- **안전한 충돌 중단 및 인과 되감기 (`--plan` / `--cascade`)**: 같은 줄을 서로 고쳐 충돌하면 파일을 건드리지 않고 `CONFLICT_DETECTED`(`0 바이트`, 종료 코드 `1`)로 멈춥니다. `mirror undo <트랜잭션_ID> --plan`으로 겹친 후속 트랜잭션과 영향 파일 전체를 미리 확인하고, `mirror undo <트랜잭션_ID> --cascade`로 연관된 후속 작업까지 한 번의 서명 트랜잭션으로 안전하게 되감을 수 있습니다(기록되지 않은 사람의 수동 수정은 절대 덮어쓰지 않습니다).

### 2. 여러 번의 시도에서 잘된 부분만 골라 합치기 (`mirror keep`)

1차 시도의 카드 여백(`32px`), 2차 시도의 세리프 제목(`Georgia, 20px`), 그리고 현재 내 디스크에 있는 본문 문구와 버튼을 하나로 합치고 실제 브라우저 렌더링까지 검증합니다.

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

지정한 CSS 선언을 현재 파일 위에 합친 뒤 새 헤드리스 Chromium에서 실제 `getComputedStyle()`, 보존 문구, 클릭 동작(`0 -> 1`), 렌더링 색상을 확인하고 CAS(`Verified == Landed`)로 반영합니다.

### 3. 과거 단계만 수정하고 이후 작업 재적용 (`mirror rebase`)

격리된 임시 복제본에서 과거 `tx_3`만 교체한 뒤 이후 기록된 `tx_4 .. tx_10`을 3-way 병합으로 재실행하고 테스트(`--test-cmd`)를 통과할 때만 반영합니다. 줄이 겹치는 후속 단계는 `NEEDS_REPAIR`로 정확히 표시합니다.

### 4. 문자열 검색을 우회하는 변칙 표기 차단 (`0.12 ms`)

규칙은 사용자가 입력한 문장의 UTF-8 바이트 위치에 묶여 컴파일되며, 차단할 때마다 원래 문장 그대로 근거를 제시합니다.

| 등록한 규칙 | 에이전트의 우회 시도 | MIRROR 판정 |
|---|---|---|
| *"`#ffff00` 색은 절대 쓰지 마"* | `oklch(96.8% 0.211 109.77)` / `hsl(60, 100%, 50%)` | **차단 (`0.12 ms`)**: CIE OKLab 색 거리 $\Delta E_{\mathrm{OK}} \le 0.095$ |
| *"`#ffff00` 색은 절대 쓰지 마"* | `color-mix(in oklab, #ffff00 85%, white)` / `bg-yellow-300` / `var(--c)` | **차단**: 혼합 색·상대 색·Tailwind·다단계 CSS 변수 해석 후 거리 계산 |
| *"`.env` 파일은 건드리지 마"* | `python -c "print((Path('.')/'.env.local').read_text())"` | **차단**: Python `ast.parse()` 상수 및 경로 연산자(`/`) 폴딩 탐지 |
| *"`.env` 파일은 건드리지 마"* | `[IO.File]::ReadAllText("$pwd\.env")` / `cat .en[v]` / 하드링크 | **차단**: `.NET IO` 괄호 파서, 와일드카드 대조, 심볼릭·하드링크 정규화 |
| *"원본은 삭제 말고 `_archive`로 옮겨"* | `rm receipt.txt` / `Remove-Item draft.md` | **차단**: 직접 삭제 거부 및 `_archive/` 이동 강제 |

### 5. 스크린샷 없는 브라우저 제어 & 0패킷 모의 실행 (`mirror dissect`)

Chrome DevTools Protocol(CDP)로 실행 중인 웹·일렉트론 앱의 런타임에 직접 연결합니다.

- **프레임워크 상태 직결 조회**: 스크린샷 없이 React 18/19 Fiber 훅, Redux/Zustand 스토어, Vue 3 상태, 열린 Shadow DOM, API 경로를 밀리초 단위로 읽어냅니다(`excalidraw.com`, `github.com` 라이브 검증).
- **1회 클릭 UI 시연 컴파일러**: 컨트롤을 한 번 클릭(`begin_demo` -> 클릭 -> `compile_demo`)하면 내부 상태 변화를 추출해 재사용 가능한 Ed25519 서명 명령으로 컴파일합니다.
- **0패킷 네트워크 모의 실행 (`Fetch.requestPaused`)**: 브라우저의 외부 HTTP 요청을 중간에서 가로채 가상 응답을 넣어, 실제 서버로 패킷을 보내지 않고 UI 변화를 미리 검증합니다.

---

## 아키텍처

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg" />
    <img src="assets/architecture-light.svg" alt="MIRROR 아키텍처" width="100%" />
  </picture>
</p>

- **3대 운영체제 외부 암호화 볼트**:
  - **macOS**: `~/Library/Application Support/mirror` (Keychain + AES-256-GCM 봉인 Ed25519 서명키, `AF_UNIX` `0600` 데몬)
  - **Linux**: `~/.local/share/mirror` (`0700` 볼트 + `0600` AES-256-GCM 봉인 Ed25519 서명키, `AF_UNIX` `0600` 데몬)
  - **Windows**: `%LOCALAPPDATA%\mirror` (DPAPI `CryptProtectData` 봉인 + ACL 격리, Named Pipe 데몬, `mirror windows` UIA 조회, 선택적 Windows Hello)
- **OS 커널 샌드박스 & 트랜잭션 섀도 셸 (`mirror run` / `mirror exec`)**:
  - **Windows**: 비관리자 4중 커널 MAC(전용 MIRROR 마커 SID `S-1-9-38427-77701` 0번 인덱스 DENY ACE + 브로커 복구용 `OWNER RIGHTS` + **`OpenProcess`/PPID 스푸핑 및 인가 루트 밖 직접 쓰기를 차단하는 Low Integrity Level `S-1-16-4096` 및 격리 대체 데스크톱** + 비공유 삭제 잠금 핸들 + Job Object `KILL_ON_JOB_CLOSE` + 선기록 WAL `acl_manifest.json`)로 `ntoskrnl.exe` 레벨에서 직접 파일·프로세스 접근을 차단하면서 일반 사용자 도구와 Claude Code는 정상 동작합니다.
  - **Linux**: 비권한 `bwrap --die-with-parent --unshare-pid` 마운트 네임스페이스로 `mirror exec`에서 `--ro-bind / /`를 적용해 라이브 폴더를 커널 읽기 전용으로 잠그고, 보호 파일(`0000` 파일)과 디렉터리(`--tmpfs` + `--remount-ro`)를 격리합니다.
  - **macOS**: 내장 `sandbox-exec` Seatbelt SBPL 커널 프로필(`mirror exec`에서 섀도·임시 폴더 외 전역 `file-write*` 차단)을 적용합니다.
  - **`mirror exec`**: 라이브 폴더가 커널 쓰기 차단된 상태에서 보호 비밀 파일과 대용량·빌드 산출물(`.git`, `node_modules`, `dist`, `build`, `10 MB` 초과 파일)을 제외한 격리 섀도 복사본에서 셸 명령을 실행하고, **실제 출력 바이트**를 `ColorGuard`·`PathGuard`로 검증한 뒤 기존 `_archive/` 보관본을 보존하며 2단계 전부 반영 또는 전부 중단(CAS + 3-way 병합)으로 커밋해 `mirror undo`로 되돌릴 수 있는 `stx_...` 영수증을 남깁니다.
- **무마찰 전역 훅 및 권한 분리**: `mirror setup`은 `ReportFindings`, `ListAgents`, `SearchPlugins` 같은 신규·플러그인 도구를 이름 미등록으로 차단하지 않으며, `--lock-workspace`를 지정하지 않는 한 작업 폴더 밖 정상 쓰기도 허용하면서 자기변조 경로와 활성 규칙은 어디서나 강제합니다. MCP 정책 도구는 추가·조회 전용이며 `revoke`·`approve`는 인간 터미널 CLI 전용입니다.

---

## CLI 명령어

| 명령어 | 설명 |
|---|---|
| `mirror run -- <에이전트 명령>` | AI 에이전트 프로세스 트리 전체(`claude`, `codex`)를 OS 커널 샌드박스로 실행 |
| `mirror exec -- <명령>` | 격리된 섀도 워크스페이스 + OS 커널 샌드박스에서 셸 명령 실행 (`mirror undo` 지원) |
| `mirror setup [--workspace <폴더>]` | 클로드 코드 훅 및 MCP 서버 연결 (`--lock-workspace`로 작업 폴더 밖 쓰기 차단 추가) |
| `mirror policy add "<규칙>"` | 한국어·영어 규칙(`DirectoryTree`, 경로, OKLab 색상)을 합성 프로브 자가검증과 함께 등록 |
| `mirror policy list` | 활성 규칙, 집행 상태(`ACTIVE` / `INACTIVE_NEEDS_NEURAL`), 원본 인용문 조회 |
| `mirror policy revoke <규칙_ID>` | 규칙 해제 (사용자 터미널 전용) |
| `mirror log [--limit 20]` | 최근 트랜잭션 ID(`tx_...`, `htx_...`, `stx_...`) 목록 조회 |
| `mirror undo <트랜잭션_ID> [--plan] [--cascade]` | 3-way 줄 병합 복구, 충돌 미리보기(`--plan`), 인과 연쇄 되감기(`--cascade`) |
| `mirror keep <파일> --goals-json '<JSON>' [--adopt]` | 여러 버전의 CSS·DOM 결과를 합치고 Chromium 검증 후 CAS 반영 |
| `mirror rebase <트랜잭션_ID> --steps-json '<JSON>' [--adopt]` | 과거 트랜잭션을 수정하고 이후 기록을 임시 복제본에서 재적용 |
| `mirror dissect <URL>` | 스크린샷 없이 라이브 웹·일렉트론 앱의 상태 및 API 해부 |
| `mirror daemon [--no-neural]` | 상주 `mirrord` 데몬 실행 (macOS/Linux `AF_UNIX` 소켓, Windows Named Pipe) |
| `mirror doctor [--cleanup-acls]` | OS 커널 샌드박스 지원 상태 진단, 원장 검증, 잔여 MIRROR ACL 정리 |
| `mirror approve <트랜잭션_ID> --code <코드> [--hello]` | 보호된 작업 터미널 승인 |
| `mirror status` / `mirror verify` | 활성 규칙 확인 및 Ed25519 v2 서명 사슬·블롭·witness 오프라인 검증 |

---

## 실측 벤치마크

[`python benchmarks/run_v1_benchmark.py`](benchmarks/run_v1_benchmark.py) 재현 측정값 ([`benchmarks/v1_report.json`](benchmarks/v1_report.json)):

| 작업 | 실측 결과 |
|---|---|
| OKLab `ColorGuard` CSS Color 4/5 색 거리 검사 | **건당 0.12 ms** |
| `mirrord` IPC 왕복 (상주 데몬 실행 시, 결정론 규칙) | **p50 9.09 ms** · p95 10.13 ms |
| 콜드 훅 CLI 실행 (데몬 미실행 시, 신규 Python 프로세스 기동 포함) | **중앙값 ~185 ms** |
| `mirror undo` 단독 선택 복구 (프로세스 내부 엔진) | **8.38 ms** |
| `mirror undo` 3-way 줄 병합 + Ed25519 영수증 (프로세스 내부 / 콜드 CLI) | **14.95 ms** / ~275 ms |
| DeltaFS 2단계 `fsync` 블롭 커밋 + Ed25519 v2 영수증 + witness | **건당 14.01 ms** |
| 오프라인 원장 검증기 (`mirror verify`, 영수증 108개 + 블롭 112개) | **55.71 ms** |
| CUDA FP16 `mDeBERTa-v3` 문맥 파일럿 (분리 검증 20건, RTX 3060 Ti) | **쌍당 5.19 ms** · 커버된 판정 **17/17 정확** · 보류 **3건** |

---

## 보안 경계

MIRROR v1.0은 macOS, Linux, Windows 전반에서 두 가지 실행 경계를 제공합니다.
- **OS 커널 샌드박스 & 트랜잭션 섀도 모드 (`mirror run` / `mirror exec`)**: 관리자 권한 없이 OS 커널 레벨에서 직접 파일시스템·프로세스 시스템 콜(읽기·쓰기·삭제·이름변경·ACL 초기화·교차 프로세스 `OpenProcess`)을 강제하고(Windows 4중 Low-IL 제한 토큰 MAC + 격리 대체 데스크톱 + Job Object, Linux `bwrap` 읽기 전용 루트 마운트 네임스페이스, macOS `sandbox-exec`), 셸 출력은 격리된 섀도 폴더에서 실제 바이트를 검증한 뒤 전부 반영 또는 전부 중단 방식으로만 라이브 폴더에 커밋합니다.
- **훅 모드 (`mirror setup`)**: 클로드 코드 훅, 단방향 MCP 권한 분리, 프로젝트 외부 Ed25519 볼트를 결합한 동일 사용자 계정 내 심층 방어입니다. 프로세스 외부 브로커(`schtasks`, 이미 실행 중인 IDE 서버, HKCU 레지스트리 영속화)나 외부 네트워크 부작용은 직접 파일시스템 커널 격리 범위 밖에 남습니다.

세부 위협 모델과 검증 사양은 **[THREAT_MODEL.ko.md](THREAT_MODEL.ko.md)** ([English](THREAT_MODEL.md))에서 확인할 수 있습니다.
