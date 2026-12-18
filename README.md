# iron-waf

웹 서비스 앞단에서 HTTP/HTTPS 요청을 검사하는 셀프 호스팅 WAF입니다.
공식 OWASP 컨테이너의 **Nginx + ModSecurity + OWASP Core Rule Set(CRS)** 위에 커스텀 규칙, 속도 제한,
관리 화면을 더했습니다. 엔진·규칙 소스는 복제하지 않고 공식 이미지를 digest로 고정해 사용합니다.

[관리자 데모](#관리자-데모) · [운영 연결](#실제-연결) · [관리 화면](#관리-화면) · [로그 저장소](#로그-저장소) · [운영 에이전트](#운영-에이전트) · [설치 에이전트 지시문](agent.md)

## 관리자 화면 둘러보기

**대시보드에서 탐지 추이를 확인하고, 지도에서 국가를 선택해 해당 요청의 경로와 적중 규칙까지 확인하세요.** 왼쪽 메뉴에서 알림 발생·복구 이력, 정책과 허용 IP, 운영 보고서로 이동할 수 있습니다. 별도 모델 없이도 관리 화면과 CSV 보고서를 사용할 수 있습니다.

![대시보드와 출발 국가 지도 · 합성 데이터 예시](docs/images/dashboard.png)

[관리 화면 사용 가이드](docs/admin.md) · [모바일 화면](docs/images/mobile.png) · [규칙 점검과 보고서 작성](docs/operations-agent.md) · [분석 스킬과 하네스 설정](docs/operations-agent.md#스킬과-하네스)

## 시스템 구조

![웹 요청과 관리자, 로컬 로그, 클라우드 보관 및 에이전트의 데이터 흐름](docs/architecture.svg)

1. **요청 처리** — 클라이언트가 WAF에 직접 연결하거나 TLS 종료 로드밸런서(LB)를 거칩니다. 원본 서버의 수신 경로는 WAF로 제한합니다. WAF와 별도로 애플리케이션의 인증·인가와 보안 패치가 필요합니다.
2. **관리 및 분석** — `compose.admin.yaml`을 추가하면 감사·속도 제한 로그가 64 MiB 공유 메모리로 들어갑니다. 관리 서버가 약 2초마다 읽어 마스킹합니다. 기본 운영 구성에서는 요청 처리가 관리자와 독립적입니다. **사용자 정책**을 켜면 매 요청마다 관리 컨테이너의 정책 판정을 기다립니다. 수집이 오래 중단돼 임시 공간이 차면 새 로그가 누락될 수 있습니다.
3. **로그 보관** — 화면 조회에는 SQLite, 장기 보관에는 날짜별 압축 파일을 사용합니다. 서버에만 저장하는 것이 기본입니다. 클라우드 업로드와 LLM 사용은 각각 독립적으로 선택합니다.

## 사용자 정책

**관리 → 정책 → [정책 목록](http://127.0.0.1:18090/policies)**에서 IP·CIDR, 국가, ASN, User-Agent, 요청 횟수, 반복 탐지, 쿼리와 본문 조건을 편집합니다. 대시보드 이벤트의 **IP 정책**을 누르면 주소가 자동 입력됩니다.

새 관리자 데모는 정책 처리를 포함합니다. 기존 설치와 운영 환경에서는 `COMPOSE_FILE`의 `compose.admin.yaml` 뒤에 `:compose.policy.yaml`을 추가한 뒤 Compose로 다시 실행하세요. **이 옵션을 켜면 관리 서버가 중단되는 동안 일반 요청도 실패합니다.** 저장한 차단 정책은 CRS의 탐지 모드에서도 동작합니다. [설정 순서와 동작 범위](docs/admin.md#사용자-정책)를 먼저 확인하세요.

## 관리자 데모

Docker, Docker Compose v2.24.4 이상과 Python 3.10 이상이 필요합니다. 터미널에서 관리자 비밀번호를 두 번 입력합니다. 설치 도구가 기존 설정을 덮어쓰지 않으며 데모용 `.env.demo`에 비밀번호 해시를 저장합니다.

```sh
git clone https://github.com/ironfactory8684/iron-waf.git
cd iron-waf
bash scripts/setup.sh demo alice
docker compose --env-file .env.demo config --quiet
docker compose --env-file .env.demo up -d --wait
curl -fsS http://127.0.0.1:18080/healthz
curl -fsS http://127.0.0.1:18090/livez
```

[관리 화면](http://127.0.0.1:18090)에 `alice`로 로그인하세요. [가짜 원본 서버를 거치는 페이지](http://localhost:18080/)에 접속한 뒤 **대시보드**에서 수집 상태를 확인합니다. 정상 요청은 탐지 목록에 나타나지 않을 수 있습니다. 종료할 때는 `docker compose --env-file .env.demo down`을 사용합니다. 데모와 운영은 별도 Compose 프로젝트입니다.

코딩 에이전트로 설치하려면 클론한 폴더에서 다음과 같이 요청하세요. 설치를 안내하는 [agent.md](agent.md)와 관리 화면의 **운영 에이전트**는 별개입니다.

> agent.md를 읽고 로컬 관리자 데모를 설치해 줘. 비밀번호는 내가 터미널에 입력할게. 두 서비스의 상태와 접속 주소를 확인해 줘.

## 기능

- 공식 이미지 digest 고정: Nginx 1.30.6, ModSecurity 3.0.17, CRS 4.30.0
- 기본 `DetectionOnly` 탐지 모드, `On` 차단 모드 전환
- JSON·폼·멀티파트 요청 검사, 파일 업로드 전체 50 MiB·파일 외 본문 1 MiB 제한
- SSE 응답 무버퍼링 프록시, 인증 헤더·쿠키 전달, WebSocket 업그레이드 헤더와 라우팅 우회 헤더(`X-Middleware-Subrequest`, `X-Original-URL`) 제거
- 설정한 호스트명만 허용, 외부에서 위조한 전달 헤더 교체, LB 서브넷만 신뢰
- HTTPS 인증서 마운트, HTTP → HTTPS 308 전환
- IP별 속도 제한(전체·로그인 경로), 기록만 하는 시험 모드
- 커스텀 규칙(`rules/custom.conf`)
  - 10100 스캐너 탐색 차단(`.env`, `.git`, `wp-login.php` 등)
  - 10110 관리자 경로(`/admin`, `/api/<service>/v1/admin`)를 허용 IP에서만 접근. 탐지 모드에서도 차단
  - 10120–10122 위험 업로드 차단(RFC 2231 `filename*`, HTML·SVG·스크립트·실행 파일)
  - 10130–10132 허니토큰(가짜 회원 정보)이 JSON 응답에 나오면 기록(차단하지 않음)
  - 10190 로그 파이프라인 카나리
- 오탐 예외(`rules/before-crs.conf`): 리치 텍스트 에디터 필드, AI 채팅 메시지, Next.js 동적 라우트 청크
- 관리 화면: 탐지·차단 대시보드, 출발 국가 지도, 보고서(일별 추이·공격 유형·국가·CSV), 웹훅 알림, 상시·기한부 허용 IP, 접속 기록
- 서버 파일 보관과 AWS S3·네이버 클라우드·S3 호환 버킷으로의 선택적 동기화
- 운영 에이전트로 규칙 점검과 보고서 작성, 작업별 스킬과 모델, 공통 규약, 일간·주간 일정 설정
- 업데이트·보안 공지 확인(`scripts/check_updates.py`), 지연 집계(`scripts/latency_report.py`)
- 가짜 원본 서버와 실제 WAF로 도는 통합 테스트

## WAF 단독 데모

관리 화면 없이 빠르게 실행할 때 사용합니다. 관리자 데모와 포트가 겹치므로 하나만 실행하세요. 테스트에는 Python 3.10 이상과 OpenSSL이 필요합니다.

```sh
sh scripts/demo.sh up -d --wait
curl http://localhost:18080/
sh scripts/demo.sh logs -f waf

# 차단 모드: 아래 요청은 403
DEMO_MODE=On sh scripts/demo.sh up -d --wait
curl -i -G --data-urlencode 'q=<script>alert(1)</script>' http://localhost:18080/search

sh scripts/demo.sh down
```

데모는 `.env`를 읽지 않고 공개 포트가 없는 가짜 원본 서버를 씁니다. HTTP `127.0.0.1:18080`, HTTPS `127.0.0.1:18443`
(자체 서명). 포트 충돌 시 `DEMO_HTTP_PORT`, `DEMO_HTTPS_PORT`를 지정합니다.

## 테스트

```sh
python3 -m unittest discover -s tests -p 'test_*.py'             # 외부 통신 없이 에이전트·저장소 검증
python3 tests/integration.py                                       # 매번 별도 Compose 프로젝트와 임시 포트 사용
python3 tests/benign_requests.py http://127.0.0.1:18080 localhost  # 정상 요청 오탐 확인, 차단 있으면 종료 코드 1
python3 tests/bypass_probes.py 18080                               # 차단 모드 WAF에 알려진 우회 기법 시도
```

통합 테스트 결과는 `.test-output/`(Git 제외)에 남습니다. 테스트는 합성 데이터만 사용합니다.

## 실제 연결

```sh
# 신규 설치 시 아래 둘 중 하나만 실행한 뒤 .env를 편집하세요.
bash scripts/setup.sh tls alice    # WAF에서 TLS 종료
bash scripts/setup.sh lb alice     # TLS 종료 LB 뒤에 배치
```

스크립트는 권한 600의 `.env`에 선택한 Compose 파일 목록과 관리자 해시를 넣습니다. 관리 화면을 사용하지 않는 경우에는 `(umask 077 && cp -n .env.example .env)`로 시작하고 `COMPOSE_FILE`에 `compose.yaml:compose.tls.yaml` 또는 `compose.yaml:compose.lb.yaml`을 지정합니다. 기존 설치에서는 현재 파일을 유지하고 필요한 항목만 추가하세요. 아래 실행 명령은 `.env`의 `COMPOSE_FILE`을 사용합니다.

관리자·로그인 경로는 서비스마다 다릅니다. `rules/custom.conf`의 10110·10131·10132와 `nginx/limits.conf.template`의 경로를
실제 경로에 맞게 고치세요. 맞지 않으면 관리자 IP 제한과 로그인 속도 제한이 **적용되지 않습니다**.

### WAF에서 TLS 종료(직접 진입)

```dotenv
BACKEND=http://10.0.1.10:3000      # WAF를 다시 가리키지 않는 원본 내부 주소
SERVER_NAME=www.example.com
BIND_ADDRESS=0.0.0.0
HTTP_PORT=80
HTTPS_PORT=443
MODSEC_RULE_ENGINE=DetectionOnly
```

`certs/fullchain.pem`, `certs/privkey.pem`을 준비합니다. 컨테이너는 UID/GID 101로 실행하므로 키는 `root:101`, `640` 등으로
제한합니다. 공개 DNS를 WAF로 바꾼 뒤 같은 DNS를 `BACKEND`에 쓰면 요청이 순환합니다.

```sh
docker compose config --quiet
docker compose up -d --wait
```

### TLS 종료 LB 뒤

```dotenv
BACKEND=http://host.docker.internal:3000
SERVER_NAME="example.com www.example.com"
BIND_ADDRESS=10.0.1.6
HTTP_PORT=8080
LB_CIDR_1=10.0.2.0/24
LB_CIDR_2=10.0.3.0/24
```

```sh
docker compose config --quiet
docker compose up -d --wait
```

`compose.tls.yaml`과 함께 쓰지 않습니다. 전달 헤더는 `LB_CIDR_*`에서 온 것만 신뢰합니다.

### 운영 전환

1. `DetectionOnly`로 배치하고 관리 화면·감사 로그로 오탐을 확인합니다.
2. 오탐은 `rules/before-crs.conf`에 **해당 경로·필드·규칙 ID만** 좁게 예외 처리하고, `tests/benign_requests.py`로 재현합니다.
3. 오탐이 정리되면 `MODSEC_RULE_ENGINE=On`으로 전환합니다. 설정은 바인드 마운트라 `up -d --force-recreate`가 필요합니다.
4. 속도 제한은 `RATE_LIMIT_DRY_RUN=on`으로 기록만 보고 켭니다.

## 관리 화면

`compose.admin.yaml`을 포함해야 합니다. 위 설치 도구를 사용했다면 `.env`의 `COMPOSE_FILE`에 이미 포함됩니다. 기존 설치에서는 `python3 admin/app.py hash alice`로 사용자마다 해시를 만들고 `ADMIN_USERS`에 쉼표로 연결하세요. 직접 TLS 구성에서는 `COMPOSE_FILE=compose.yaml:compose.tls.yaml:compose.admin.yaml`, LB 구성에서는 `COMPOSE_FILE=compose.yaml:compose.lb.yaml:compose.admin.yaml`을 사용합니다.

```sh
# 서버에서 설정 검증 및 실행
docker compose config --quiet
docker compose up -d --wait
docker compose ps
curl -fsS http://127.0.0.1:18090/livez

# 작업 PC에서 원격 서버에 연결
ssh -N -L 18090:127.0.0.1:18090 user@waf-server
```

브라우저에서 [http://127.0.0.1:18090](http://127.0.0.1:18090)을 엽니다. 기본 포트는 `ADMIN_PORT`로 조정합니다. 관리자 페이지는 서버 루프백에만 게시되며 원본 서비스의 `/admin`과 분리됩니다. 세션은 최대 8시간 동안 유지되고 관리 서버 재시작 시 종료됩니다.

| 메뉴 | 주소 | 운영자가 할 수 있는 일 |
|---|---|---|
| 대시보드 | `/` | WAF·원본 응답과 수집 상태, 탐지·차단 추이와 상위 규칙을 확인합니다. |
| 이벤트 기록 | `/events` | 기간·규칙·국가·IP·경로 등으로 필터링하고 요청별 적중 규칙과 마스킹된 내용을 확인합니다. |
| 출발 국가 지도 | `/map` | 국가별 분포와 차단 비율을 보고, 국가를 선택해 개별 이벤트로 이동합니다. |
| 보고서 | `/reports` | 최근 1·7·30일의 일별 추이, 공격 유형, 출발 국가, 속도 제한을 비교하고 탐지·속도 제한 CSV를 각각 받습니다. 모델 없이도 동작합니다. |
| 운영 에이전트 | `/agent`, `/agent/report`, `/agent/harness`, `/agent/history` | 규칙 점검과 운영 보고서에서 기간별 통계와 최근 AI 결과를 확인하고 팝업에서 입력 자료 조회와 실행 설정을 합니다. 실행 기록에서 당시 설정과 결과를 확인합니다. |
| 알림 | `/alerts` | 서비스 중단, 로그 수집 이상, 급증, 허니토큰, 임시 공간 부족과 복구·웹훅 전송 이력을 봅니다. |
| IP Reputation | `/reputation` | Spamhaus DROP 관찰·차단, 대역 검색, 예외와 이전 목록 복구를 관리합니다. |
| 사용자 정책 | `/policies` | 접근 제어, 자동 차단, 내용 검사, 수동 해제, 이벤트와 변경 이력을 관리합니다. |
| 정책 | `/rules` | 동작 모드, 룰셋, 요청 크기, 로그 보존과 저장 대상 설정, 예외 규칙 및 적중 횟수를 확인합니다. 저장 대상 표시는 업로드 성공을 보장하지 않습니다. |
| 허용 IP | `/admin-ips` | 원본 관리자 경로의 상시·기한부 허용 IP를 등록하거나 회수합니다. **＋ 허용 추가**로 입력창을 엽니다. 최근 거부 기록, 실제 반영 상태와 변경 이력을 확인합니다. |
| 접속 기록 | `/access` | 로그인·실패·잠금, 내보내기, IP 변경, 에이전트 설정 저장과 수동 실행 요청자를 확인합니다. 알림 및 접속 기록은 730일 보관합니다. |

관리 화면은 Docker 소켓 없이 동작합니다. 허용 IP는 호스트의 `scripts/admin_ip.py`가 동기화해야 WAF에 반영됩니다. 기본적으로 `rules/admin-ips.txt`의 상시 목록과 관리 화면 항목을 합칩니다. 모드·규칙 파일은 서버에서 검토하고 재배포합니다.

[관리 화면 사용 가이드](docs/admin.md)에서 대시보드의 숫자와 [국가별 지도](docs/images/map.png)를 읽는 방법, 이벤트 확인 순서를 살펴보세요. 국가 정보는 CSV를 로드한 뒤 수집하는 이벤트부터 기록합니다. 기존 설치에 지도와 스킬을 추가할 때는 최신 `compose.admin.yaml`과 함께 `docker compose up -d --no-deps --force-recreate --wait admin`으로 관리 서버를 재생성합니다. 기존 `admin-data` 볼륨을 유지하세요.

### IP Reputation

기본값은 **사용 안 함**입니다. 제공처는 [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) IPv4·IPv6 한 곳입니다. 활성화 전에 [이용 조건](https://www.spamhaus.org/drop/terms/)을 확인하세요. 관리 화면에 원본 날짜와 저작권을 표시하고 SQLite에 원본 메타데이터를 보관합니다. 외부 URL을 직접 등록하거나 ASN을 내려받는 기능은 없습니다.

1. 설치에 사용한 Compose 설정에 `compose.admin.yaml`을 포함합니다. 기존 설치는 `admin-data`를 유지하고 `docker compose up -d --wait waf admin`으로 두 서비스의 새 마운트를 적용하세요.
2. Docker를 사용할 수 있고 `rules/reputation/`에 쓰기 가능한 호스트 계정으로 `python3 scripts/reputation.py`를 실행해 연결을 확인합니다. 아래 예약 작업을 등록하세요. 예시는 설치 경로가 `/opt/waf`이고 그 안의 `.env`에 운영용 `COMPOSE_FILE`이 있는 경우입니다. 별도 환경 파일을 쓰면 같은 프로젝트와 파일 구성을 cron에도 지정하세요.

   ```cron
   * * * * * cd /opt/waf && python3 scripts/reputation.py >> reputation.log 2>&1
   ```

3. **IP Reputation → 관찰**을 선택하세요. 관리자 프로세스는 1분 이내에 첫 수집을 시도하고 시도 시점부터 24시간마다 다시 받습니다. 비활성화 후 재활성화해도 예정 시각을 유지합니다. 수집 시각, 대역 수와 적용 완료를 확인하세요. 5분 넘게 대기하면 예약 작업과 로그를 확인하세요.
4. 이벤트에서 규칙 10141을 검토하고 필요한 IP 또는 CIDR을 예외로 추가하세요. 예외는 평판 규칙에만 적용합니다. 관찰 목록이 적용되면 **차단**을 선택할 수 있습니다. 규칙 10142는 `MODSEC_RULE_ENGINE=On`에서 403을 반환합니다. DetectionOnly에서는 기록합니다. 로드 밸런서 환경에서는 먼저 실제 클라이언트 주소 복원을 확인하세요.
5. 오차단 시 관찰로 전환하거나 이전 목록을 복구하세요. 복구하면 최신본을 버리고 직전 한 버전으로 돌아갑니다. 예외, 모드와 다음 수집 일정은 유지합니다. 사용 안 함도 호스트 적용 후 효력이 생깁니다.

`admin/threat_intel.py`는 WAF 의존성이 없는 공통 수집·조회 모듈입니다. SQLite 행을 이름으로 읽는 연결을 사용합니다. `ti_source`에 일정과 상태, `ti_versions`에 두 버전의 CIDR과 메타데이터, `ti_exceptions`에 예외를 저장합니다. `snapshot`과 `lookup`으로 저장된 목록과 겹치는 대역을 조회합니다. IPv4와 IPv6 중 하나라도 실패하거나 레코드 수가 맞지 않거나, 각 주소군에서 추가·삭제 합계가 기존 대역 수의 50%를 초과하면 교체하지 않습니다.

호스트가 새 파일 묶음을 만들고 `current` 심볼릭 링크를 원자적으로 전환한 뒤 `nginx -t`와 reload 명령을 실행합니다. 명령 실패 시 이전 링크로 복구합니다. 적용 완료는 명령 성공을 뜻합니다. 실제 요청은 ModSecurity가 메모리에 로드한 목록으로 검사하므로 관리자나 제공처가 중단돼도 마지막 목록을 사용합니다. 별도 사용자 정책의 관리자 의존성은 유지됩니다. **배포 시 변경된 `rules/reputation/current`와 그 대상인 `set-*` 디렉터리를 함께 보존하세요.** 초기화한 경우 호스트 스크립트를 다시 실행하세요.

평판 화면의 24시간 통계는 감사 로그 기준입니다. 차단 수에는 10142와 일치하고 요청이 차단된 경우를 집계합니다. 다른 규칙도 함께 일치할 수 있습니다. 최근 5분간 일치, 수집 실패, 적용 지연은 기존 알림 채널에서 확인합니다. 테스트는 `python3 -m unittest discover -s tests`로 실행합니다.

### 호스트 예약 작업

필요한 작업만 호스트의 crontab에 등록하세요. 예시는 설치 위치가 `/opt/waf`인 경우입니다. 호스트 시간대를 확인하고 cron에서도 Docker CLI가 실행되도록 설정합니다.

```cron
* * * * * python3 /opt/waf/scripts/admin_ip.py >> /opt/waf/admin-ips.log 2>&1
10 4 3 * * APP_DIR=/opt/waf bash /opt/waf/scripts/update_geoip.sh --restart >> /opt/waf/geoip/update.log 2>&1
30 4 * * * APP_DIR=/opt/waf bash /opt/waf/scripts/archive_sync.sh >> /opt/waf/archive-sync.log 2>&1
```

- 국가 표시에는 `scripts/update_geoip.sh`가 내려받는 DB-IP Lite 국가 CSV(CC BY 4.0)를 사용합니다.
- 기본은 화면 기록입니다. **알림 → [알림 채널](docs/admin.md#알림-채널)**에서 Slack, Discord, Teams Workflows, Google Chat을 함께 연결할 수 있습니다. 기존 `ALERT_WEBHOOK_URL`은 독립적으로 유지하며 카카오워크 등 텍스트 웹훅도 지원합니다.
- 세 번째 줄은 클라우드 보관에만 필요합니다. 에이전트 일정은 관리 서버가 실행합니다.

## 로그 저장소

`.env`의 `ARCHIVE_PROVIDER`로 **감사·속도 제한 이벤트의 장기 보관 위치**를 정합니다. 일반 Nginx 접근·오류 로그는 기존 Docker 로그 설정을 따릅니다. 마스킹 후에도 출발 IP, 경로 등 민감한 정보가 남을 수 있으므로 디렉터리와 버킷 접근을 제한하세요.

| 값 | 서버 외 추가 보관 위치 | 필요한 설정 |
|---|---|---|
| `local` (기본) | 없음 | 버킷 값이 남아 있어도 업로드하지 않습니다. |
| `aws` | AWS S3 | `ARCHIVE_S3_BUCKET`, 버킷 리전(서울은 `ap-northeast-2`). 엔드포인트는 비웁니다. |
| `ncp` | 네이버 클라우드 Object Storage | 버킷과 키. 한국 기본값은 `kr-standard`, `https://kr.object.ncloudstorage.com`입니다. 다른 리전은 [NCP 표](https://api.ncloud-docs.com/docs/storage-objectstorage)에 따라 두 값을 함께 지정합니다. |
| `s3` | 다른 S3 호환 저장소 | 버킷, 키, 리전, `ARCHIVE_S3_ENDPOINT`를 지정합니다. HTTPS를 권장합니다. |

기존 `.env`에 `ARCHIVE_PROVIDER`가 없으면 이전과 같이 버킷이 비어 있을 때 서버에만 저장합니다. 버킷이 있으면 기존 엔드포인트를 사용하고, 엔드포인트가 비어 있으면 AWS를 사용합니다.

### 서버 보관 및 용량

- 조회용 SQLite는 `admin-data` 볼륨의 `/data/admin.db`에 있습니다. 기본 조회 범위는 최근 30일, 각 이벤트 테이블 최대 10만 건입니다(`ADMIN_RETENTION_DAYS`, `ADMIN_MAX_EVENTS`). 오래된 파일을 자동으로 다시 읽지는 않습니다.
- 장기 보관은 같은 볼륨의 `/data/archive/events-YYYY-MM-DD.ndjson`에 기록합니다. 날짜는 KST 기준이며 지난 날짜는 매시간 정리 시 `.gz`로 압축합니다. 기본 365일, 하루 200 MiB 상한입니다. 상한 초과로 빠진 건수는 **정책**에서 확인합니다. `ADMIN_ARCHIVE_DAYS=0`이면 새 파일 생성과 압축·정리가 중지됩니다.
- 호스트 디렉터리에 직접 기록하려면 Linux에서 `sudo install -d -m 0750 -o 101 -g 101 /srv/iron-waf/archive`로 전용 폴더를 준비합니다. `.env`에 `ARCHIVE_LOCAL_DIR=/srv/iron-waf/archive`를 넣고 기존 `COMPOSE_FILE` 끝에 `:compose.archive.yaml`을 추가합니다. 아래 재생성 명령을 사용하세요. 마운트 전 볼륨에 있던 파일은 자동 이관되지 않습니다. 전환 전에 별도로 백업하세요.

```sh
docker compose config --quiet
docker compose up -d --no-deps --force-recreate --wait admin
docker compose exec -T admin python -c 'import os; print(os.listdir("/data/archive")[-5:])'
```

### 클라우드 동기화

AWS 서울 리전 예시입니다. `.env`에서 같은 이름의 기존 값을 수정합니다. 저장소 설정은 한 줄에 하나씩, 줄 끝 주석 없이 작성합니다.

```dotenv
ARCHIVE_PROVIDER=aws
ARCHIVE_S3_BUCKET=your-private-bucket
ARCHIVE_S3_REGION=ap-northeast-2
ARCHIVE_S3_PREFIX=waf/
ADMIN_ARCHIVE_DAYS=30
```

`S3_ACCESS_KEY`와 `S3_SECRET_KEY`는 호스트의 `.env`에만 지정합니다. 임시 키라면 `S3_SESSION_TOKEN`도 넣습니다. AWS CLI 컨테이너에서 EC2 역할을 사용할 수 있는 경우 키를 모두 비울 수 있습니다. 동기화하려면 버킷 목록 조회와 해당 접두사의 객체 쓰기 권한이 필요합니다. 키는 관리 화면에 전달되지 않습니다.

```sh
APP_DIR="$PWD" bash scripts/archive_sync.sh --dry-run
APP_DIR="$PWD" bash scripts/archive_sync.sh
```

[aws s3 sync](https://docs.aws.amazon.com/cli/latest/reference/s3/sync.html)가 지난 날짜의 `events-*.ndjson.gz`만 복사합니다. 첫날에는 전송할 파일이 없을 수 있습니다. `--dry-run`은 전송 대상만 확인하므로 실제 쓰기 권한은 첫 업로드와 버킷에서 확인하세요. 원격 삭제는 수행하지 않습니다. 버킷 보존 기간은 수명 주기로 관리하고, 서버 보존 기간 내에 동기화 오류를 해결하세요.

## 운영 에이전트

**규칙 점검**은 검토할 규칙과 근거를 정리하고 **운영 보고서**는 주요 수치와 다음 확인 사항을 요약합니다. [운영 에이전트 사용 가이드](docs/operations-agent.md)에 작업별 결과 예시, 예약 방법과 실패 시 확인 사항을 정리했습니다.

### 스킬과 하네스

**운영 에이전트 → 스킬과 하네스**에서 두 작업에 적용할 공통 운영 규약과 작업별 지침을 작성합니다. 기본 스킬을 그대로 쓰거나 [여섯 가지 분석 스킬](docs/operations-agent.md#스킬과-하네스) 중 작업에 필요한 항목을 선택하세요.

![공통 규약, 작업별 분석 스킬과 지침 설정 예시](docs/images/harness.png)

- **규칙 점검**은 규칙 구조, 예외 범위, 주요 규칙, 속도 제한 분석을 기본으로 사용합니다.
- **운영 보고서**는 탐지 추이, 주요 규칙, 속도 제한 분석을 기본으로 사용합니다. 알림 이력 분석은 두 작업에서 각각 추가할 수 있습니다.
- **미리보기**에서 모델에 보낼 지시문과 집계 JSON을 확인합니다. 이때 모델을 호출하거나 설정을 저장하지 않습니다.
- **스킬과 하네스 저장**을 누르면 다음에 등록되는 수동·예약 작업부터 적용됩니다. 실행 기록에 당시 버전, 스킬, 지시문과 입력 자료가 남습니다.

### 공급자와 모델 연결

기본값은 **모델 미연결·예약 없음**입니다. 사용할 공급자에 한해 `.env`에 아래 설정을 추가하세요. 데모에서는 `.env.demo`를 사용합니다. 허용 모델은 계정에서 사용할 수 있거나 로컬에 설치된 정확한 모델 ID를 쉼표로 구분합니다.

| 공급자 | 인증 또는 주소 | 허용 모델 목록 |
|---|---|---|
| [OpenAI Responses](https://developers.openai.com/api/reference/resources/responses/methods/create) | `AGENT_OPENAI_API_KEY` | `AGENT_OPENAI_MODELS` |
| [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create) | `AGENT_ANTHROPIC_API_KEY` | `AGENT_ANTHROPIC_MODELS` |
| [Google Gemini](https://ai.google.dev/api/generate-content) | `AGENT_GEMINI_API_KEY` | `AGENT_GEMINI_MODELS` |
| [Ollama](https://docs.ollama.com/api/chat) | `AGENT_OLLAMA_URL` | `AGENT_OLLAMA_MODELS` |

예를 들어 호스트의 Ollama에 `qwen3:8b`가 설치되어 있고 관리 컨테이너에서 접근할 수 있다면 다음과 같이 지정합니다. 주소에 `/api/chat`을 붙이지 않습니다. 호스트 루프백에만 바인딩된 서비스는 Docker 네트워크에서 닿지 않을 수 있습니다. 모델 서버는 신뢰하는 내부망에 두세요.

```dotenv
AGENT_OLLAMA_URL=http://host.docker.internal:11434
AGENT_OLLAMA_MODELS=qwen3:8b
```

1. 운영 환경에서는 `docker compose up -d --no-deps --force-recreate --wait admin`으로 관리 서버만 재생성합니다. 데모에서는 `docker compose` 뒤에 `--env-file .env.demo`를 붙입니다. 다시 로그인해 **운영 에이전트**를 엽니다.
2. **규칙 점검**에 최근 7일, 매주 월요일 08시를 지정하고 **설정 저장**을 누릅니다. **운영 보고서**는 별도 모델과 최근 1일, 매일 09시 등으로 설정할 수 있습니다. 시간은 KST입니다. 1·7·30일은 실행 시점부터 거슬러 집계하며 실제 범위는 SQLite 보존 한도에 따릅니다.
3. **저장 후 지금 실행**은 선택한 설정을 저장하고 한 번 실행합니다. 외부 모델 사용료가 발생할 수 있습니다. 실행 기록을 새로고침한 뒤 작업명을 눌러 결과와 **모델 입력 자료 보기**를 확인하세요. 완료된 결과는 텍스트 파일로 내려받을 수 있습니다. 예약을 중지하려면 **수동 실행만**으로 바꾸고 저장합니다.
4. 일정과 최근 100건의 실행 결과는 SQLite에 남습니다. 관리 서버 한 인스턴스에서 순차 실행합니다. 중단 중 놓친 일정은 재시작 후 작업별로 한 번만 처리합니다. 실행 도중 중단된 호출은 실패로 표시하고 중복 비용을 막기 위해 자동 재호출하지 않습니다.

**모델에 전달되는 범위**는 기간과 동작 모드, 탐지·차단 수, 고유 IP 개수, 선택한 스킬이 준비한 집계·규칙 요약, 그리고 입력한 하네스 문구입니다. 서버 집계에서 로그·규칙 원문, IP 주소, 요청 경로와 허용 목록은 제외합니다. **규약과 지침은 모델에 전달되므로 민감한 정보나 키를 넣지 마세요.** 스킬을 해제하면 해당 자료 수집과 지시문이 함께 빠집니다. 모델은 규칙이나 허용 IP를 변경할 수 없습니다.

## 허니토큰

DB에 가짜 회원을 심고 그 이메일·전화번호를 한 줄에 하나씩 **저장소 밖** 파일에 적은 뒤 `.env`의 `HONEYTOKENS_FILE`로
지정합니다. 관리자 경로 밖 JSON 응답에 나오면 10131(알림), 관리자 경로에서는 10132(보고서 집계)로 기록합니다.
응답 일부는 로그에 남기지 않습니다. 압축된 본문은 검사할 수 없어 `/api/` 요청은 원본에 비압축 응답을 요청합니다. `rules/honeytokens.txt`는 절대 일치하지 않는 자리표시자입니다.

## 주요 파일

| 파일 | 역할 |
|---|---|
| `compose.yaml` | WAF 실행, 이미지 고정, 자원·로그 제한 |
| `compose.demo.yaml` | 공개 포트 없는 가짜 원본 서버 |
| `compose.tls.yaml` | 인증서 연결, HTTPS 전환 |
| `compose.lb.yaml` | TLS 종료 LB 뒤 구성, 사설 HTTP 포트만 공개 |
| `compose.admin.yaml` | 관리 화면, 감사 로그 공유 |
| `compose.archive.yaml` | 선택한 호스트 폴더를 장기 보관 경로로 연결 |
| `scripts/archive_sync.sh` | 지난 날짜 압축 파일을 지정된 버킷으로 동기화 |
| `scripts/setup.sh`, `agent.md` | 초기 설정 생성 도구와 설치 지시문 |
| `admin/agent.py` | 하네스와 작업 지시문, 공급자 연동, 예약 실행과 이력 |
| `admin/skills.py` | 작업별 분석 스킬과 선택한 자료의 읽기 전용 집계 |
| `admin/app.py` | 관리 화면 서버(로그 수집, 마스킹, 로그인, 기한부 허용 IP, 알림) |
| `nginx/` | 호스트 제한, 요청 전달, TLS·스트리밍·로그·속도 제한 |
| `rules/before-crs.conf` | 재현·검토한 오탐에만 적용하는 좁은 예외 |
| `rules/custom.conf` | 커스텀 규칙 |
| `rules/admin-ips.txt` | 관리자 경로 상시 허용 IP(예시 주소, 실제 값으로 교체) |
| `scripts/admin_ip.py` | 기한부 허용 IP를 WAF(와 선택적으로 호스트 Nginx)에 반영 |
| `scripts/check_updates.py` | 이미지·CRS 업데이트와 미해결 보안 공지 확인 |
| `tests/integration.py` | 실제 WAF를 이용한 자동 검증 |

## 오픈소스 출처

- [OWASP ModSecurity](https://github.com/owasp-modsecurity/ModSecurity)
- [OWASP CRS](https://github.com/coreruleset/coreruleset)
- [공식 CRS 컨테이너](https://github.com/coreruleset/modsecurity-crs-docker)
- [CRS 오탐 조정 문서](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/)

제3자 구성요소의 라이선스와 고지는 해당 프로젝트 및 이미지에 포함된 원문을 따릅니다.
