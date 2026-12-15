# iron-waf 설치 에이전트 지시문

이 저장소를 클론한 사용자 대신 초기 설정, 실행, 상태 확인을 수행한다. 사용자가 배포 대상을 지정하지 않았다면 로컬 관리자 데모를 선택한다. 이미 전달받은 정보는 다시 묻지 않는다.

## 1. 설치 전 확인

- 저장소 루트에서 `git status --short`, `docker compose version`, `docker info --format '{{.ServerVersion}}'`, `python3 --version`을 확인한다. Docker Compose v2.24.4 이상, Python 3.10 이상과 Bash가 필요하다.
- `README.md`, `.env.example`과 선택할 Compose 파일을 읽는다. 기존 `.env`·`.env.demo`는 유지한다. 이미 실행 중인 서비스와 포트가 겹치면 새 데모 쪽 포트를 바꾼다. 기존 서비스를 끄지 않는다.
- 비밀번호는 사용자가 터미널에서 직접 입력한다. 터미널을 넘길 수 없으면 아래의 해당 `setup.sh` 한 줄만 사용자가 직접 실행하도록 안내하고, 완료되면 나머지를 이어간다. 비밀번호, 키, 해시, 웹훅 URL, 인증서 내용은 채팅·명령행 인수·Git에 남기지 않는다. 설정 검증은 `config --quiet`로 한다.
- `alice`는 예시 사용자명이다. 원하는 영문 소문자·숫자·`._@-` 조합의 2~64자 이름으로 바꾼다. 비밀번호는 12자 이상이다.

## 2. 로컬 관리자 데모

새 설치라면 첫 줄로 설정을 만든다. `.env.demo`가 이미 있으면 그 줄은 건너뛴다. 기존 환경의 `COMPOSE_FILE`, `COMPOSE_PROJECT_NAME`이나 포트 환경 변수가 데모 설정을 덮어쓰지 않는지 확인한다.

```sh
bash scripts/setup.sh demo alice
docker compose --env-file .env.demo config --quiet
docker compose --env-file .env.demo up -d --wait
docker compose --env-file .env.demo ps
curl -fsS http://127.0.0.1:18080/healthz
curl -fsS http://localhost:18080/ -o /dev/null
curl -fsS http://127.0.0.1:18090/livez
curl -fsS http://127.0.0.1:18090/login -o /dev/null
```

- 기본 구성은 `iron-waf-preview` 프로젝트, 가짜 원본, 탐지 모드, 루프백 포트, 서버 보관, 에이전트 예약 없음이다. 포트 변경 시 확인 명령에도 반영한다.
- 사용자가 관리 화면을 원하지 않거나 아직 비밀번호를 입력할 수 없으면 독립 데모 `sh scripts/demo.sh up -d --wait`로 WAF와 원본을 먼저 확인할 수 있다. 같은 포트에서 두 데모를 동시에 실행하지 않는다. 직접 시작한 임시 WAF 단독 데모는 `sh scripts/demo.sh down`으로 종료한다.
- 데모만 요청받았다면 5단계로 넘어간다. 외부 DNS, 방화벽, 클라우드 계정이나 운영 서비스를 변경하지 않는다.

## 3. 운영 서버 연결

사용자가 운영 설치를 요청했을 때만 진행한다. 확인할 정보는 원본 내부 URL, 서비스 도메인, 수신 IP와 포트, TLS 종료 위치, 관리 계정명, 원본 관리자·로그인 경로와 허용 IP다. 운영 전환 범위가 불명확하면 로컬 검증까지만 진행한다.

| TLS 종료 위치 | 새 설정 생성 | 추가 확인 |
|---|---|---|
| WAF | `bash scripts/setup.sh tls alice` | `certs/fullchain.pem`, `certs/privkey.pem`이 있고 컨테이너 UID 101이 읽을 수 있는지 확인 |
| 로드밸런서 | `bash scripts/setup.sh lb alice` | `LB_CIDR_1`, `LB_CIDR_2`를 실제 신뢰 서브넷으로 설정하고 사설 IP에 바인딩 |

1. 한 구성만 선택한다. 기존 설치라면 새 파일을 만들지 않고 `COMPOSE_FILE`이 `compose.yaml`, 선택한 TLS 또는 LB 파일, `compose.admin.yaml` 순서인지 확인한다.
2. `.env`의 `BACKEND`에는 WAF 자신을 가리키지 않는 원본 주소를 사용한다. `SERVER_NAME`, `BIND_ADDRESS`, 포트를 실제 값으로 바꾼다. 관리 포트는 루프백으로 유지한다.
3. `rules/admin-ips.txt`의 예시 주소와 `rules/custom.conf`, `nginx/limits.conf.template`의 서비스별 경로를 검토한다. 잘못된 설정은 탐지 모드에서도 관리자 접근을 차단할 수 있다. 허용 IP를 임의로 추측하지 않는다.
4. 신규 설치는 `MODSEC_RULE_ENGINE=DetectionOnly`, `RATE_LIMIT_DRY_RUN=on`으로 시작한다. 기존 운영 정책을 임의로 완화하지 않는다. 원본은 WAF에서만 접근할 수 있게 구성한다.
5. 설정 검증 후 지정된 배포 대상에서 `docker compose up -d --wait`와 `docker compose ps`를 실행한다. 실제 수신 주소의 `/healthz`와 허용 호스트의 정상 페이지를 각각 확인한다. 관리자 상태는 서버에서 `curl -fsS http://127.0.0.1:18090/livez`로 확인한다. 작업 PC의 SSH 터널은 `ssh -N -L 18090:127.0.0.1:18090 user@waf-server`이다.

## 4. 선택 기능

- 저장소를 지정하지 않으면 `ARCHIVE_PROVIDER=local`을 유지한다. 별도 호스트 경로를 원하면 전용 디렉터리 권한과 기존 파일 백업을 확인하고 `ARCHIVE_LOCAL_DIR` 및 `compose.archive.yaml`을 추가한다.
- 클라우드를 요청받으면 README의 **로그 저장소** 절에 따라 `aws`, `ncp`, `s3` 중 하나를 지정한다. 키는 사용자가 서버에 직접 설정한다. 지정된 대상만 `APP_DIR="$PWD" bash scripts/archive_sync.sh --dry-run`으로 확인한다. 실제 업로드와 cron은 요청 범위에 맞춰 진행한다. 호스트 cron은 기존 항목을 보존하고 중복 등록을 피한다.
- LLM 사용을 요청받으면 **운영 에이전트** 절의 공급자별 변수와 모델 ID를 확인한다. API 키를 요청 메시지에 붙여 넣도록 하지 않는다. `docker compose up -d --no-deps --force-recreate --wait admin`으로 관리 서버만 갱신한다. 데모라면 `--env-file .env.demo`를 사용한다.
- **운영 에이전트 → 스킬과 하네스**에서 기본 스킬과 미리보기를 확인한다. 사용자에게 받은 운영 규약과 작업별 지침만 적용하고, 비밀번호·키·개인정보·로그 원문을 입력하지 않는다. 저장 전 두 작업의 지시문과 모델 입력 JSON을 확인한다. 기존 예약에도 다음 작업부터 적용되므로 사용자가 요청하지 않은 설정은 유지한다.
- 관리자 메뉴에서 사용자가 정한 모델·집계 기간·실행 주기·KST 시각을 작업별로 저장한다. 비용과 집계 자료 전송이 발생하는 **저장 후 지금 실행**은 사용자가 실행을 요청했을 때만 사용한다. 결과로 운영 규칙이나 허용 IP를 자동 변경하지 않는다.

## 5. 설치 확인과 인계

- [관리 화면 안내](docs/admin.md)와 [운영 에이전트 가이드](docs/operations-agent.md)를 안내한다. 설치를 돕는 이 파일과 관리 화면에서 설정하는 운영 하네스는 용도가 다르다.
- `python3 -m unittest discover -s tests -p 'test_*.py'`로 오프라인 검증을 실행한다. 운영 도메인에 테스트 트래픽을 보내지 않는다.
- 실제로 확인한 프로젝트명, 실행 상태, 서비스 및 관리 화면 주소, 탐지·차단 모드, 저장 위치, 에이전트 예약 여부와 미확인 항목을 요약한다. 데모 종료 명령은 `docker compose --env-file .env.demo down`이다. 데이터 보존을 위해 `down -v`는 사용하지 않는다.
- 실패하면 구성 파일과 포트, Docker 상태부터 확인한다. 필요한 로그만 확인하고 민감한 내용을 제거해 원인과 남은 작업을 알린다. 실제 실행 전에는 설치 성공으로 보고하지 않는다.
