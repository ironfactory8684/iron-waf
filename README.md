# iron-waf

웹 서비스 앞단에서 HTTP/HTTPS 요청을 검사하는 셀프 호스팅 WAF입니다.
공식 OWASP 컨테이너의 **Nginx + ModSecurity + OWASP Core Rule Set(CRS)** 위에 커스텀 규칙, 속도 제한,
관리 화면을 더했습니다. 엔진·규칙 소스는 복제하지 않고 공식 이미지를 digest로 고정해 사용합니다.

```text
사용자 → (LB) → WAF → 원본 웹 서버(Next.js 등) → API → DB
```

모든 외부 요청을 WAF로 모으고, 원본 서버는 WAF에서만 접근하도록 네트워크를 제한하는 구성을 전제로 합니다.
WAF는 인증/인가 검사나 애플리케이션 패치를 대신하지 않습니다.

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
- 관리 화면: 탐지·차단 현황, 보고서(일별 추이·공격 유형·국가·CSV), 웹훅 알림, 기한부 허용 IP, 접속 기록
- 업데이트·보안 공지 확인(`scripts/check_updates.py`), 지연 집계(`scripts/latency_report.py`)
- 가짜 원본 서버와 실제 WAF로 도는 통합 테스트

## 로컬 데모

Docker와 Docker Compose v2.24 이상이 필요합니다. 테스트에는 Python 3.10 이상과 OpenSSL이 필요합니다.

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
python3 tests/integration.py                                       # 매번 별도 Compose 프로젝트와 임시 포트 사용
python3 tests/benign_requests.py http://127.0.0.1:18080 localhost  # 정상 요청 오탐 확인, 차단 있으면 종료 코드 1
python3 tests/bypass_probes.py 18080                               # 차단 모드 WAF에 알려진 우회 기법 시도
```

결과는 `.test-output/`(Git 제외)에 남습니다. 테스트는 합성 데이터만 사용합니다.

## 실제 연결

```sh
cp .env.example .env && chmod 600 .env   # 관리자 해시·웹훅 주소·저장소 키가 들어갑니다
```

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
docker compose -f compose.yaml -f compose.tls.yaml up -d --wait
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
docker compose -f compose.yaml -f compose.lb.yaml up -d --wait
```

`compose.tls.yaml`과 함께 쓰지 않습니다. 전달 헤더는 `LB_CIDR_*`에서 온 것만 신뢰합니다.

### 운영 전환

1. `DetectionOnly`로 배치하고 관리 화면·감사 로그로 오탐을 확인합니다.
2. 오탐은 `rules/before-crs.conf`에 **해당 경로·필드·규칙 ID만** 좁게 예외 처리하고, `tests/benign_requests.py`로 재현합니다.
3. 오탐이 정리되면 `MODSEC_RULE_ENGINE=On`으로 전환합니다. 설정은 바인드 마운트라 `up -d --force-recreate`가 필요합니다.
4. 속도 제한은 `RATE_LIMIT_DRY_RUN=on`으로 기록만 보고 켭니다.

## 관리 화면

서버 루프백에만 열리므로 SSH 터널로 접속합니다. 표준 라이브러리만 사용합니다.

```sh
python3 admin/app.py hash alice   # 사람마다 실행해 출력값을 .env의 ADMIN_USERS에 쉼표로 연결
docker compose -f compose.yaml -f compose.lb.yaml -f compose.admin.yaml up -d --wait
ssh -L 18090:127.0.0.1:18090 <서버>   # 이후 http://localhost:18090
```

화면에서 바꿀 수 있는 것은 관리자 경로의 **기한부 허용 IP**뿐입니다. 화면은 목록만 저장하고, 호스트 cron이 WAF에 반영합니다
(Docker 소켓 권한 불필요).

```cron
* * * * * python3 /opt/waf/scripts/admin_ip.py >> /opt/waf/admin-ips.log 2>&1
10 4 3 * * APP_DIR=/opt/waf bash /opt/waf/scripts/update_geoip.sh --restart >> /opt/waf/geoip/update.log 2>&1
30 4 * * * APP_DIR=/opt/waf bash /opt/waf/scripts/archive_sync.sh >> /opt/waf/archive-sync.log 2>&1
```

- 국가 표시: `scripts/update_geoip.sh`가 DB-IP Lite 국가 CSV(CC BY 4.0)를 `geoip/`에 받습니다.
- 알림: `ALERT_WEBHOOK_URL`(Slack·Discord·카카오워크 `{"text"}`, Teams Workflows는 Adaptive Card)로 WAF 중단·로그 수집 중단·공격 급증·허니토큰 유출을 보냅니다.
- 장기 보관: 마스킹된 NDJSON을 날짜별로 보관하고, `ARCHIVE_S3_*`를 설정하면 S3 호환 저장소로 매일 올립니다.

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
