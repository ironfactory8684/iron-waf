#!/usr/bin/env python3
"""WAF admin UI, reports and alerts. Read-only except the time-limited admin IP list. Standard library only.

Audit values are attacker-controlled: mask them before storing, escape them before rendering.
"""
import bisect
import csv
import getpass
import gzip
import hashlib
import hmac
import html
import http.client
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import urllib.request
from array import array
from datetime import date, datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

env = os.environ.get
AUDIT_LOG = env("AUDIT_LOG", "/audit/audit.log")
LIMIT_LOG = env("LIMIT_LOG", "/audit/limited.log")
DB_PATH = env("DB_PATH", "/data/admin.db")
RULES_FILE = env("RULES_FILE", "/app/before-crs.conf")
ADMIN_IPS_FILE = env("ADMIN_IPS_FILE", "/app/admin-ips.txt")  # The list the WAF has loaded, read-only here.
ADMIN_IP_MAX_DAYS = 90  # Longest dated entry; anything longer is added as 상시 (no end date).
ADMIN_IP_PERIODS = {"permanent": "상시", "7": "7일", "30": "30일", "90": "90일", "date": "날짜 지정"}
WAF_HOST = env("WAF_HOST", "waf")
ROTATE_BYTES = int(env("ADMIN_ROTATE_BYTES", str(8 * 1024 * 1024)))
RETENTION_DAYS = int(env("ADMIN_RETENTION_DAYS", "30"))
MAX_EVENTS = int(env("ADMIN_MAX_EVENTS", "100000"))
# Masked NDJSON per KST day: the long-term copy for audits and for shipping to an external log system.
ARCHIVE_DIR = env("ADMIN_ARCHIVE_DIR", "/data/archive")
ARCHIVE_DAYS = max(0, int(env("ADMIN_ARCHIVE_DAYS", "365")))
ARCHIVE_DAY_BYTES = int(env("ADMIN_ARCHIVE_DAY_MB", "200")) * 1024 * 1024
ACCESS_LOG_DAYS = 730  # Admin sign-ins, exports and alert history; tiny, kept for two years.
GEOIP_DIR = env("GEOIP_DIR", "/geo")
GEOIP_ATTRIBUTION = env("GEOIP_ATTRIBUTION", "IP Geolocation by DB-IP (CC BY 4.0)")
ALERT_WEBHOOK = env("ALERT_WEBHOOK_URL", "")
ALERT_INTERVAL = max(int(env("ALERT_INTERVAL", "60")), 1)
ALERT_SPIKE = int(env("ALERT_SPIKE_EVENTS", "200"))
ALERT_DISK_PERCENT = 80
SPIKE_WINDOW = 300
SERVER = env("SERVER_NAME", "localhost").split()[0]
CANARY_RULE = "10190"
LEAK_RULE = "10131"  # Honeytoken outside the admin screens; 10132 (admin paths) shows in reports only, no alert.
SESSION_SECONDS = 8 * 3600
LOCK_AFTER, LOCK_SECONDS = 5, 60
PAGE_SIZE = 50
PREVIEW_ROWS = 10  # Rows an overview card shows before its "전체 보기" list page
READ_BYTES = 4 * 1024 * 1024  # Audit log bytes ingested per pass.
KST = timezone(timedelta(hours=9))
SEVERITY = {"0": "긴급", "1": "경보", "2": "심각", "3": "오류", "4": "경고", "5": "주의"}
ALLOWED_HOSTS = {"localhost", "127.0.0.1"}  # Tunnel-only access also blocks DNS rebinding.
# Anomaly-score bookkeeping rules say nothing about what was attacked.
SUMMARY_RULE = re.compile(r"^(949|959|980)")
USER_NAME = re.compile(r"[a-z0-9._@-]{2,64}")  # 이메일 형식 허용

SENSITIVE_NAME = re.compile(
    r"pass|pwd|token|secret|authorization|cookie|session|api[-_]?key|otp|rrn|ssn|card|account|phone|mobile|email|주민|비밀",
    re.I)
# The lookbehinds start each match only at the head of a run: without them a 16 KB path costs quadratic time.
PII = [
    (re.compile(r"\b\d{6}-?[1-4]\d{6}\b"), "[주민번호]"),
    (re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.-]+"), "[이메일]"),
    (re.compile(r"\b01\d[-. ]?\d{3,4}[-. ]?\d{4}\b"), "[전화번호]"),
    (re.compile(r"(?<![\w-])eyJ[\w-]+\.[\w-]+\.[\w-]+"), "[토큰]"),
    (re.compile(r"\b(?:bearer|basic)\s+[\w.~+/=-]+", re.I), "[토큰]"),
]
WITHIN = re.compile(r"found within ([A-Z_]+(?::[^\s:]+)?):")

# First matching prefix wins; local rules before the CRS families.
FAMILIES = [("10110", "관리자 경로 접근"), ("10100", "스캐너 탐색"), ("1012", "위험 파일 업로드"), ("1013", "개인정보 유출 의심"), ("10", "커스텀 규칙"), ("911", "허용되지 않은 메서드"),
            ("913", "스캐너·봇"), ("920", "프로토콜 위반"), ("921", "프로토콜 공격"), ("922", "멀티파트 공격"),
            ("930", "경로 탐색(LFI)"), ("931", "원격 파일 포함(RFI)"), ("932", "원격 명령 실행"), ("933", "PHP 주입"),
            ("934", "일반 공격(SSRF 등)"), ("941", "XSS"), ("942", "SQL 주입"), ("943", "세션 고정"), ("944", "Java 공격"),
            ("949", "이상 점수 초과")]
COUNTRY_NAMES = {"KR": "대한민국", "US": "미국", "CN": "중국", "JP": "일본", "RU": "러시아", "DE": "독일", "NL": "네덜란드",
                 "SG": "싱가포르", "HK": "홍콩", "VN": "베트남", "IN": "인도", "GB": "영국", "FR": "프랑스", "BR": "브라질",
                 "TW": "대만", "-": "사설·내부망", "": "알 수 없음"}
ALERT_TITLES = {"waf_down": "WAF 중단", "service_down": "서비스 응답 이상", "pipeline": "로그 수집 중단",
                "spike": "공격 급증", "leak": "개인정보 유출 의심", "limit_spike": "속도 제한 급증", "audit_full": "로그 공간 부족"}
ACTIONS = {"login": "로그인", "login_failed": "로그인 실패", "locked": "로그인 잠금", "logout": "로그아웃", "export": "내보내기",
           "ip_add": "허용 IP 추가", "ip_remove": "허용 IP 회수", "ip_import": "허용 IP 가져오기"}
IP_ACTIONS = ("ip_add", "ip_remove", "ip_import")


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return f"scrypt:{salt.hex()}:{digest.hex()}"


def verify_password(password, stored):
    try:
        _, salt, _ = stored.split(":")
        return hmac.compare_digest(hash_password(password, bytes.fromhex(salt)), stored)
    except ValueError:
        return False


def parse_users(raw):
    """ADMIN_USERS is 'name=scrypt:...' entries separated by commas, one per person."""
    users = {}
    for item in filter(None, (part.strip() for part in raw.split(","))):
        name, _, stored = item.partition("=")
        if not USER_NAME.fullmatch(name) or not stored.startswith("scrypt:") or name in users:
            raise ValueError(f"invalid or duplicate ADMIN_USERS entry for {name[:32]!r}")
        users[name] = stored
    return users


def mask(text):
    for pattern, label in PII:
        text = pattern.sub(label, text)
    return text


def mask_data(data):
    """Keep what is needed to judge a false positive, never a credential value."""
    found = WITHIN.search(data)
    if found and SENSITIVE_NAME.search(found.group(1)):
        return f"[masked] {found.group(1)}"
    return mask(data)[:300]


def family(rule):
    return next((name for prefix, name in FAMILIES if rule.startswith(prefix)), "기타")


GEO = {}


def load_geo(path):
    """Load a sorted 'start_ip,end_ip,country' range CSV (DB-IP lite country format), plain or .gz."""
    tables = {4: (array("I"), array("I"), []), 6: ([], [], [])}
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", newline="") as handle:
        for row in csv.reader(handle):
            try:
                start, end = ipaddress.ip_address(row[0].strip()), ipaddress.ip_address(row[1].strip())
                code = row[2].strip().upper()[:2]
            except (ValueError, IndexError):
                continue  # Header or malformed line.
            starts, ends, codes = tables[start.version]
            if start.version != end.version or int(end) < int(start) or (starts and int(start) <= ends[-1]):
                raise ValueError(f"ranges must be sorted and non-overlapping: {row[0]}")
            starts.append(int(start))
            ends.append(int(end))
            codes.append(sys.intern(code))
    return tables


def country(ip):
    """ISO code, '-' for private or reserved addresses, '' when unknown."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    table = GEO.get(addr.version)
    if table:
        value = int(addr)
        index = bisect.bisect_right(table[0], value) - 1
        if index >= 0 and value <= table[1][index]:
            return table[2][index]
    return "" if addr.is_global else "-"


def country_label(code):
    name = COUNTRY_NAMES.get(code)
    return f"{name} ({code})" if name and code not in ("", "-") else (name or code)


def parse_event(line):
    """Return (event or None, hits to index, canary seen) for one JSON audit line."""
    tx = json.loads(line)["transaction"]
    request, response = tx["request"], tx["response"]
    # Not urlsplit: it reads "//x/healthz" as host + "/healthz" and raises on "//[", so either would hide the event.
    path = re.split(r"[?#]", request["uri"], maxsplit=1)[0]
    when = datetime.strptime(" ".join(tx["time_stamp"].split()), "%a %b %d %H:%M:%S %Y")
    hits = []
    for item in tx.get("messages", []):
        details = item.get("details", {})
        hits.append({"rule": str(details.get("ruleId", "")), "message": mask(item.get("message", ""))[:200],
                     "severity": str(details.get("severity", "")),
                     "file": os.path.basename(details.get("file", "")),
                     "data": mask_data(details.get("data", ""))})
    canary = any(h["rule"] == CANARY_RULE for h in hits)
    hits = [h for h in hits if h["rule"] != CANARY_RULE]
    if path == "/healthz" or not hits:
        return None, [], canary
    main = next((h for h in hits if not SUMMARY_RULE.match(h["rule"])), hits[0])
    ip = tx["client_ip"]
    event = {"uid": tx["unique_id"], "ts": int(when.replace(tzinfo=timezone.utc).timestamp()),
             "ip": ip, "country": country(ip), "method": request["method"][:16], "host": mask(request.get("hostname", ""))[:255],
             "path": mask(path)[:500], "status": int(response.get("http_code", 0)),
             "blocked": int(bool(tx.get("is_interrupted"))), "rule": main["rule"], "message": main["message"],
             "hits": json.dumps(hits, ensure_ascii=False), "crs": ",".join(tx.get("producer", {}).get("components", [])).replace('"', "")[:64]}
    return event, [h for h in hits if not SUMMARY_RULE.match(h["rule"])], canary


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    with connect() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, uid TEXT UNIQUE, ts INTEGER, ip TEXT, country TEXT,
                method TEXT, host TEXT, path TEXT, status INTEGER, blocked INTEGER, rule TEXT, message TEXT, hits TEXT, crs TEXT);
            CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
            CREATE TABLE IF NOT EXISTS hits (event_id INTEGER REFERENCES events(id) ON DELETE CASCADE, rule TEXT, message TEXT);
            CREATE INDEX IF NOT EXISTS hits_rule ON hits (rule);
            CREATE INDEX IF NOT EXISTS hits_event ON hits (event_id);
            CREATE TABLE IF NOT EXISTS limited (id INTEGER PRIMARY KEY, ts INTEGER, ip TEXT, country TEXT, method TEXT,
                path TEXT, auth INTEGER, result TEXT);
            CREATE INDEX IF NOT EXISTS limited_ts ON limited (ts);
            CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, ts INTEGER, kind TEXT, state TEXT, message TEXT, sent INTEGER);
            CREATE TABLE IF NOT EXISTS access_log (id INTEGER PRIMARY KEY, ts INTEGER, user TEXT, action TEXT, detail TEXT);
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER);
            CREATE TABLE IF NOT EXISTS admin_ips (ip TEXT PRIMARY KEY, until TEXT, note TEXT, user TEXT, ts INTEGER);
        """)


def meta(db, key, default=0):
    row = db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_meta(db, key, value):
    db.execute("INSERT INTO meta VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def record_access(user, action, detail=""):
    with connect() as db:
        db.execute("INSERT INTO access_log (ts, user, action, detail) VALUES (?, ?, ?, ?)",
                   (int(time.time()), user[:64], action, detail[:200]))


def archive(db, record):
    """Append one masked record to its KST day's NDJSON. Capped per day so a flood cannot fill the disk."""
    if not ARCHIVE_DAYS:
        return
    day = datetime.fromtimestamp(record["ts"], KST).strftime("%Y-%m-%d")
    path = os.path.join(ARCHIVE_DIR, f"events-{day}.ndjson")
    try:
        if os.path.exists(path) and os.path.getsize(path) >= ARCHIVE_DAY_BYTES:
            set_meta(db, "archive_dropped", meta(db, "archive_dropped") + 1)
            return
        # ponytail: written before the DB commit; a failed commit can duplicate a line on retry.
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError as error:
        print(f"archive failed: {error}", file=sys.stderr, flush=True)


def maintain_archive():
    """Compress closed days and delete days older than ARCHIVE_DAYS."""
    if not ARCHIVE_DAYS:
        return
    today = datetime.now(KST).strftime("%Y-%m-%d")
    cutoff = (datetime.now(KST) - timedelta(days=ARCHIVE_DAYS)).strftime("%Y-%m-%d")
    for name in os.listdir(ARCHIVE_DIR):
        found = re.fullmatch(r"events-(\d{4}-\d{2}-\d{2})\.ndjson(\.gz)?", name)
        if not found:
            continue
        path = os.path.join(ARCHIVE_DIR, name)
        if found.group(1) < cutoff:
            os.remove(path)
        elif not found.group(2) and found.group(1) < today:
            # Appending a gzip member keeps late lines for an already compressed day.
            with open(path, "rb") as source, gzip.open(path + ".gz", "ab") as target:
                shutil.copyfileobj(source, target)
            os.remove(path)


def store_audit(db, line):
    event, hits, canary = parse_event(line)
    if canary:
        set_meta(db, "canary_seen", int(time.time()))
    if not event:
        return
    cursor = db.execute(
        "INSERT OR IGNORE INTO events (uid, ts, ip, country, method, host, path, status, blocked, rule, message, hits, crs)"
        " VALUES (:uid, :ts, :ip, :country, :method, :host, :path, :status, :blocked, :rule, :message, :hits, :crs)", event)
    if cursor.rowcount:
        db.executemany("INSERT INTO hits VALUES (?, ?, ?)", [(cursor.lastrowid, h["rule"], h["message"]) for h in hits])
        archive(db, dict(event, type="waf", hits=json.loads(event["hits"])))


def store_limited(db, line):
    record = json.loads(line)
    ip = str(record["ip"])[:64]
    row = {"ts": int(float(record["time"])), "ip": ip, "country": country(ip), "method": str(record["method"])[:16],
           "path": mask(str(record["path"]))[:500], "auth": int(record["auth"] == 1), "result": str(record["result"])[:64]}
    db.execute("INSERT INTO limited (ts, ip, country, method, path, auth, result)"
               " VALUES (:ts, :ip, :country, :method, :path, :auth, :result)", row)
    archive(db, dict(row, type="rate_limit"))


def ingest_file(db, key, path, store):
    """Copy complete lines into SQLite, then trim the bounded tmpfs log. Returns the parse error count."""
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    offset = meta(db, key)
    if size < offset:
        offset = 0
    errors = 0
    if size > offset:
        with open(path, "rb") as log:
            log.seek(offset)
            chunk = log.read(READ_BYTES)
        complete = chunk[:chunk.rfind(b"\n") + 1]
        if not complete and len(chunk) == READ_BYTES:
            # A line longer than one read never completes and would stall ingestion forever: skip it.
            offset += len(chunk)
            errors += 1
        for raw in complete.splitlines():
            try:
                store(db, raw.decode("utf-8", "replace"))
            except (ValueError, KeyError, TypeError, AttributeError):
                errors += 1
        offset += len(complete)
    # ponytail: a line written between read and truncate is lost; acceptable for a bounded view log.
    if offset >= size and size >= ROTATE_BYTES:
        os.truncate(path, 0)
        offset = 0
    set_meta(db, key, offset)
    return errors


def ingest_once():
    now = int(time.time())
    with connect() as db:
        db.execute("PRAGMA foreign_keys=ON")
        errors = ingest_file(db, "audit_offset", AUDIT_LOG, store_audit) + ingest_file(db, "limit_offset", LIMIT_LOG, store_limited)
        set_meta(db, "parse_errors", meta(db, "parse_errors") + errors)
        set_meta(db, "last_ingest", now)
        for table in ("events", "limited"):
            db.execute(f"DELETE FROM {table} WHERE ts < ?", (now - RETENTION_DAYS * 86400,))
            db.execute(f"DELETE FROM {table} WHERE id <= (SELECT id FROM {table} ORDER BY id DESC LIMIT 1 OFFSET ?)", (MAX_EVENTS,))
        for table in ("access_log", "alerts"):
            db.execute(f"DELETE FROM {table} WHERE ts < ?", (now - ACCESS_LOG_DAYS * 86400,))
        db.execute("DELETE FROM admin_ips WHERE until < ?", (kst_today().isoformat(),))


def ingest_forever():
    maintained = 0.0
    while True:
        try:
            ingest_once()
            if time.time() - maintained > 3600:
                maintain_archive()
                maintained = time.time()
        except (OSError, sqlite3.Error) as error:
            print(f"ingest failed: {error}", file=sys.stderr, flush=True)
        time.sleep(2)


def probe(path, host, headers=None):
    """Return an HTTP status through the WAF, or None when it cannot be reached."""
    try:
        conn = http.client.HTTPConnection(WAF_HOST, 8080, timeout=3)
        conn.request("GET", path, headers={"Host": host, "User-Agent": "WAF-Admin/1.0", "Accept": "*/*", **(headers or {})})
        status = conn.getresponse().status
        conn.close()
        return status
    except OSError:
        return None


ALERTS = {}  # kind -> message while active; replaced whole by the alert thread.
UNSENT = []  # (alerts row id, text) whose webhook post failed. ponytail: in memory, newest 20; a restart drops them.
STARTED = time.time()


# Teams retired its {"text"} connector webhooks in 2025; a Power Automate "Workflows" webhook wants an Adaptive Card.
# ponytail: detect Teams by the webhook host instead of adding a format setting. Add one when a third format shows up.
TEAMS_HOSTS = ("logic.azure.com", "webhook.office.com", "powerplatform.com", "powerautomate.com")


def alert_payload(webhook, text):
    """Slack-compatible {"text"} for Slack, Discord (/slack), KakaoWork and friends; Adaptive Card for Teams."""
    host = urlsplit(webhook).hostname or ""
    if not any(host == h or host.endswith("." + h) for h in TEAMS_HOSTS):
        return {"text": text}
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "body": [{"type": "TextBlock", "text": text, "wrap": True}]}}]}


def notify(text):
    """Post the alert to the webhook. None when no webhook is configured."""
    if not ALERT_WEBHOOK:
        return None
    request = urllib.request.Request(ALERT_WEBHOOK, data=json.dumps(alert_payload(ALERT_WEBHOOK, text)).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return int(200 <= response.status < 300)
    except (OSError, ValueError):
        return 0


def alert_conditions():
    now = int(time.time())
    found = {}
    waf = probe("/healthz", SERVER)
    if waf != 200:
        found["waf_down"] = "WAF가 응답하지 않습니다. 컨테이너 상태와 Nginx 오류 로그를 확인하세요."
    else:
        # The canary header makes rule 10190 log this request; its absence raises "pipeline" below.
        service = probe("/", SERVER, {"X-WAF-Canary": "1"})
        if service is None or service >= 500:
            found["service_down"] = f"WAF를 거친 서비스 응답이 {service or '없음'}입니다. 프런트 서버를 확인하세요."
    window = now - SPIKE_WINDOW
    with connect() as db:
        canary, last_ingest = meta(db, "canary_seen"), meta(db, "last_ingest")
        total, blocked = db.execute("SELECT COUNT(*), COALESCE(SUM(blocked), 0) FROM events WHERE ts >= ?", (window,)).fetchone()
        top = db.execute("SELECT rule, COUNT(*) c FROM events WHERE ts >= ? GROUP BY rule ORDER BY c DESC LIMIT 1", (window,)).fetchone()
        limited, auth = db.execute("SELECT COUNT(*), COALESCE(SUM(auth), 0) FROM limited WHERE ts >= ?", (window,)).fetchone()
        leaks, leak_path = db.execute("SELECT COUNT(*), MAX(e.path) FROM hits h JOIN events e ON e.id = h.event_id"
                                      " WHERE e.ts >= ? AND h.rule = ?", (window, LEAK_RULE)).fetchone()
    stale = 3 * ALERT_INTERVAL + 10
    if waf == 200 and now - STARTED > stale and (now - canary > stale or now - last_ingest > 60):
        found["pipeline"] = ("점검 요청의 탐지 기록이 관리 화면에 도착하지 않습니다. ModSecurity 동작 모드, 감사 로그 볼륨, "
                             "관리 화면 수집 오류를 확인하세요.")
    # Hysteresis: an active spike clears only below half the threshold.
    for kind, count in (("spike", total), ("limit_spike", limited)):
        threshold = ALERT_SPIKE // 2 if kind in ALERTS else ALERT_SPIKE
        if ALERT_SPIKE and count >= max(threshold, 1):
            found[kind] = (f"최근 5분 탐지 {total:,}건(차단 {blocked:,}건), 가장 많은 규칙 {top['rule']}({family(top['rule'])})."
                           if kind == "spike" else f"최근 5분 속도 제한 {limited:,}건(로그인 경로 {auth:,}건).")
    if leaks:
        # Attacker-chosen text: no mentions or links may reach a chat channel through the alert.
        leak_path = re.sub(r"[^\w./%-]", "_", leak_path)[:200]
        found["leak"] = (f"최근 5분 관리자 화면 밖 응답 {leaks:,}건에 허니토큰(가짜 회원 정보)이 포함되었습니다. 예: {leak_path}. "
                         "탐지 목록에서 경로·IP를 확인하고 해당 API의 권한 검사를 점검하세요.")
    try:
        stat = os.statvfs(os.path.dirname(AUDIT_LOG))
        used = 100 - stat.f_bavail * 100 / max(stat.f_blocks, 1)
        if used >= ALERT_DISK_PERCENT:
            found["audit_full"] = f"감사 로그 임시 공간 사용률 {used:.0f}%. 가득 차면 탐지 기록이 버려집니다."
    except OSError:
        pass
    return found


def check_alerts():
    global ALERTS
    while UNSENT and notify(UNSENT[0][1]):
        with connect() as db:
            db.execute("UPDATE alerts SET sent = 1 WHERE id = ?", (UNSENT.pop(0)[0],))
    found = alert_conditions()
    changes = [(kind, "발생", message) for kind, message in found.items() if kind not in ALERTS]
    changes += [(kind, "복구", ALERTS[kind]) for kind in ALERTS if kind not in found]
    ALERTS = found
    for kind, state, message in changes:
        text = f"[WAF {SERVER}] {ALERT_TITLES[kind]} {state}" + (f": {message}" if state == "발생" else "")
        sent = notify(text)
        with connect() as db:
            row = db.execute("INSERT INTO alerts (ts, kind, state, message, sent) VALUES (?, ?, ?, ?, ?)",
                             (int(time.time()), kind, state, message, sent)).lastrowid
        if sent == 0:  # Retried at the start of every later check until it goes through.
            UNSENT.append((row, text))
            del UNSENT[:-20]


def alert_forever():
    while True:
        try:
            check_alerts()
        except (OSError, sqlite3.Error) as error:
            print(f"alert check failed: {error}", file=sys.stderr, flush=True)
        time.sleep(ALERT_INTERVAL)


def kst_today():
    return datetime.now(KST).date()


def parse_admin_ip(text):
    """One address or a small range. scripts/admin_ip.py applies the same limit again on the host."""
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise ValueError("IP 형식이 아닙니다.") from None
    if net.prefixlen < (24 if net.version == 4 else 64):
        raise ValueError("/24(IPv6 /64)보다 넓은 대역은 허용할 수 없습니다.")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def clean_note(text):
    return " ".join((text or "").split())[:80]


def parse_import(text):
    """Lines as a plain list or the host Nginx file has them: 'IP # memo' or 'allow IP; # memo'.
    All or nothing: one bad line refuses the whole paste so nobody is half-imported."""
    entries, bad = {}, []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or re.fullmatch(r"deny\s+all\s*;", line):
            continue
        address, _, memo = line.partition("#")
        address = re.sub(r"^allow\s+", "", address.strip()).rstrip(";").strip()
        try:
            entries.setdefault(parse_admin_ip(address), clean_note(memo))
        except ValueError:
            bad.append(f"{number}행 {raw.strip()[:40]}")
    if bad:
        raise ValueError("가져오지 않았습니다. 형식을 확인하세요: " + ", ".join(bad[:5]) + (" 외" if len(bad) > 5 else ""))
    if not entries:
        raise ValueError("가져올 IP가 없습니다.")
    return entries


def active_admin_ips(notes=False):
    """Permanent addresses and dated ones still within their period, for scripts/admin_ip.py on the host."""
    with connect() as db:
        rows = db.execute("SELECT ip, note FROM admin_ips WHERE until IS NULL OR until >= ? ORDER BY ip", (kst_today().isoformat(),))
        return [f"{r['ip']}\t{r['note'] or ''}" if notes else r["ip"] for r in rows]


def csrf_token(session):
    # SameSite does not separate ports: another app on localhost could post here with the cookie.
    return hmac.new((session or "").encode(), b"waf-admin-csrf", "sha256").hexdigest()


def e(value):
    return html.escape(str(value), quote=True)


def fmt_time(ts, full=False):
    return datetime.fromtimestamp(ts, KST).strftime("%Y-%m-%d %H:%M:%S" if full else "%m-%d %H:%M:%S")


def link(base="/", **params):
    clean = {k: v for k, v in params.items() if v not in ("", None)}
    return base + "?" + urlencode(clean) if clean else base


def choice(query, key, allowed, default):
    value = query.get(key, default)
    return value if value in allowed else default


STYLE = """
:root{color-scheme:light dark;--on-accent:#fff;--bg:#f6f7f8;--panel:#fff;--text:#1b1f24;--muted:#616b76;--line:#e1e4e8;--accent:#0b63ce;--accent-bg:#e8f0fc;
--danger:#b42318;--danger-bg:#fdeceb;--warn:#8a5a00;--warn-bg:#fdf3dc;--ok:#18794e;--ok-bg:#e6f4ec}
@media (prefers-color-scheme:dark){:root{--on-accent:#0f1720;--bg:#121417;--panel:#1b1e23;--text:#e7e9ec;--muted:#9aa3ad;--line:#2d3238;--accent:#6aa9f4;--accent-bg:#17263b;
--danger:#ff8f85;--danger-bg:#3a1d1a;--warn:#f0c264;--warn-bg:#352a12;--ok:#66d19e;--ok-bg:#15301f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo","Noto Sans KR","Malgun Gothic",sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.shell{display:grid;grid-template-columns:216px minmax(0,1fr);min-height:100vh}
aside{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:18px;padding:20px 12px;background:var(--panel);border-right:1px solid var(--line)}
aside .brand{font-size:15px;padding:0 10px}aside nav{display:grid;gap:2px}aside form{margin:0}
aside nav a{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;border-radius:6px;color:var(--text)}
aside nav a:hover{background:var(--bg);text-decoration:none}aside nav a[aria-current]{background:var(--accent-bg);color:var(--accent);font-weight:600}
aside .me{margin-top:auto;display:grid;gap:8px;padding:0 10px;overflow-wrap:anywhere}
main{width:100%;max-width:1240px;margin:0 auto;padding:20px 24px 48px}
h1{font-size:20px;margin:0 0 14px}h2{font-size:14px;margin:0 0 10px}
.banner{padding:10px 14px;border-radius:6px;margin-bottom:16px;background:var(--warn-bg);color:var(--warn)}
.banner.danger{background:var(--danger-bg);color:var(--danger)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px 16px;min-width:0}
.stat b{display:block;font-size:24px;font-weight:650;font-variant-numeric:tabular-nums}.stat span,.muted{color:var(--muted)}.stat span{font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-bottom:16px}
table{width:100%;border-collapse:collapse}th{font-size:12px;font-weight:500;color:var(--muted);text-align:left}
th,td{padding:7px 10px 7px 0;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}tr:last-child td{border-bottom:0}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;padding-right:0}.nowrap{white-space:nowrap;font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto}.scroll table{min-width:760px}
.tag{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;white-space:nowrap}
.blocked{background:var(--danger-bg);color:var(--danger)}.detected{background:var(--warn-bg);color:var(--warn)}.ok{background:var(--ok-bg);color:var(--ok)}
.bar{min-width:80px;height:8px;margin-top:6px;border-radius:4px;background:var(--line);overflow:hidden}.bar i{display:block;height:100%;background:var(--accent)}
.rank td{border-bottom:0;padding-bottom:2px}.rank tr.rb td{padding:0 0 8px;border-bottom:1px solid var(--line)}.rank tr.rb:last-child td{border-bottom:0}
.rank .rb i{display:block;height:3px;border-radius:2px;background:var(--accent)}
.chart svg{display:block;width:100%;height:auto}.chart text{fill:var(--muted);font-size:11px}.chart .g{stroke:var(--line)}
.chart .s1{stroke:var(--accent)}.chart .s2{stroke:var(--danger)}.chart .s3{stroke:var(--warn)}.chart .a1{fill:var(--accent);opacity:.12}
.chart polyline{fill:none;stroke-width:2;stroke-linejoin:round}.chart rect.h{fill:transparent}.chart rect.h:hover{fill:var(--line);opacity:.5}
.legend{display:flex;flex-wrap:wrap;gap:14px;margin-top:8px;font-size:12px;color:var(--muted)}
.legend i{display:inline-block;width:14px;height:3px;border-radius:2px;margin-right:6px;vertical-align:middle}
.legend .s1{background:var(--accent)}.legend .s2{background:var(--danger)}.legend .s3{background:var(--warn)}
form.filter{display:flex;flex-wrap:wrap;gap:8px;align-items:end;margin-bottom:12px}label{display:grid;gap:3px;font-size:12px;color:var(--muted)}
input,select,button,textarea,a.button{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:6px 10px;min-height:34px}
a.button{display:inline-block;text-decoration:none;white-space:nowrap}textarea{box-sizing:border-box}
input:focus-visible,select:focus-visible,button:focus-visible,textarea:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
button{cursor:pointer}button.primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
pre,code{font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}pre{margin:0;padding:12px;background:var(--bg);border-radius:6px;overflow-x:auto;white-space:pre-wrap;overflow-wrap:anywhere}
dl{display:grid;grid-template-columns:140px 1fr;gap:6px 12px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.login{max-width:340px;margin:12vh auto;padding:0 16px}.login form{display:grid;gap:12px}.error{color:var(--danger)}
.more{display:flex;justify-content:flex-end;margin-top:10px;font-size:13px}
.pager{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-top:12px}
@media (max-width:800px){.shell{grid-template-columns:minmax(0,1fr)}aside{min-width:0;position:static;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:10px 16px;border-right:0;border-bottom:1px solid var(--line)}
aside nav{display:flex;flex-wrap:wrap}aside .me{margin:0 0 0 auto;display:flex;align-items:center}main{padding-left:16px;padding-right:16px}}
"""


NAV = (("/", "현황"), ("/reports", "보고서"), ("/alerts", "알림"), ("/rules", "정책"), ("/admin-ips", "허용 IP"), ("/access", "접속 기록"))


def page(title, body, user=""):
    if user:
        current = {"이벤트 상세": "현황", "이벤트 기록": "현황", "알림 기록": "알림", "허용 IP 변경 이력": "허용 IP",
                   "관리자 경로 차단 기록": "허용 IP"}.get(title, title)
        badge = f'<span class="tag blocked">{len(ALERTS)}</span>' if ALERTS else ""
        items = "".join(f'<a href="{href}"{" aria-current=page" if label == current else ""}>{label}{badge if href == "/alerts" else ""}</a>'
                        for href, label in NAV)
        body = (f'<div class="shell"><aside><strong class="brand">WAF 관리</strong><nav>{items}</nav>'
                f'<div class="me"><span class="muted">{e(user)}</span><form method="post" action="/logout"><button>로그아웃</button></form></div>'
                f'</aside>{body}</div>')
    return (f'<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{e(title)} · WAF</title><style>{STYLE}</style></head><body>{body}</body></html>')


def banners():
    out = ""
    if ALERTS:
        out += ('<div class="banner danger" role="alert"><b>알림 발생 중:</b> '
                + ", ".join(e(ALERT_TITLES[k]) for k in ALERTS) + ' <a href="/alerts">자세히</a></div>')
    if env("MODSEC_RULE_ENGINE", "DetectionOnly") != "On":
        out += '<div class="banner"><b>탐지 모드입니다.</b> 공격을 기록만 하고 통과시킵니다. 관리자 경로 IP 제한(규칙 10110)만 차단합니다.</div>'
    return out


def card(value, label):
    return f'<div class="card stat"><b>{value}</b><span>{label}</span></div>'


def rank_table(title, label, rows, key, query, name=None):
    """Firebase-style ranking: each row carries a thin bar sized against the largest count."""
    peak = max([r[1] for r in rows] + [1])
    body = ""
    for r in rows:
        shown = e(name(r[0]) if name else r[0])
        cell = f'<a href="{e(link(**dict(query, **{key: r[0] or "?"})))}">{shown}</a>' if key else shown
        sub = f'<div class="muted">{e(r[2])}</div>' if len(r.keys()) > 2 and r[2] else ""
        body += (f'<tr><td>{cell}{sub}</td><td class="num">{r[1]:,}</td></tr>'
                 f'<tr class="rb"><td colspan="2"><i style="width:{max(r[1] * 100 // peak, 1)}%"></i></td></tr>')
    empty = '<tr><td colspan="2" class="muted">기록 없음</td></tr>'
    return (f'<section class="card"><h2>{e(title)}</h2><table class="rank"><thead><tr><th>{e(label)}</th><th class="num">건수</th></tr></thead>'
            f'<tbody>{body or empty}</tbody></table></section>')


def nice_ceiling(value):
    """1, 2, 5 x 10^n at or above value, so the chart's top gridline is a round number."""
    step = 10 ** max(len(str(int(value))) - 1, 0)
    return next(m * step for m in (1, 2, 5, 10) if m * step >= value)


def trend_chart(title, labels, series, note=""):
    """Inline SVG line chart (the CSP allows no scripts). series: [(name, "s1"|"s2"|"s3", values)].
    Hovering a column shows its numbers through the SVG <title>; the first series is shaded."""
    count = len(labels)
    width, height, left, right, top, bottom = 720, 220, 6, 48, 10, 24
    peak = nice_ceiling(max([max(values) for _, _, values in series] + [1]))
    span_x, span_y = width - left - right, height - top - bottom

    def x(i):
        return left + span_x * (i / (count - 1) if count > 1 else 0.5)

    def y(v):
        return top + span_y * (1 - v / peak)

    out = []
    for step in range(5):
        value = peak * step // 4
        out.append(f'<line class="g" x1="{left}" x2="{width - right}" y1="{y(value):.1f}" y2="{y(value):.1f}"/>'
                   f'<text x="{width - right + 6}" y="{y(value) + 4:.1f}">{value:,}</text>')
    every = max(-(-count // 6), 1)
    for i in range(0, count, every):
        anchor = "start" if i == 0 else "middle"
        out.append(f'<text x="{x(i):.1f}" y="{height - 6}" text-anchor="{anchor}">{e(labels[i])}</text>')
    first = series[0][2]
    area = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(first))
    out.append(f'<polygon class="a1" points="{x(0):.1f},{y(0):.1f} {area} {x(count - 1):.1f},{y(0):.1f}"/>')
    for _, css, values in series:
        out.append(f'<polyline class="{css}" points="' + " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(values)) + '"/>')
    column = span_x / max(count - 1, 1)
    for i in range(count):
        tip = e(labels[i] + " · " + " · ".join(f"{name} {values[i]:,}" for name, _, values in series))
        out.append(f'<rect class="h" x="{x(i) - column / 2:.1f}" y="{top}" width="{column:.1f}" height="{span_y}"><title>{tip}</title></rect>')
    legend = "".join(f'<span><i class="{css}"></i>{e(name)} {sum(values):,}</span>' for name, css, values in series)
    return (f'<section class="card chart" style="margin-bottom:16px"><h2>{e(title)}</h2>'
            f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{e(title)}">{"".join(out)}</svg>'
            f'<div class="legend">{legend}{f"<span>{e(note)}</span>" if note else ""}</div></section>')


def page_number(query, key="page"):
    try:
        return max(int(query.get(key, "1")), 1)
    except ValueError:
        return 1


def pager(base, params, key, number, total, size=PAGE_SIZE):
    pages = max(-(-total // size), 1)
    if pages <= 1:
        return ""
    def go(n):
        return e(link(base, **dict(params, **{key: n if n > 1 else ""})))
    prev = f'<a href="{go(number - 1)}">← 이전</a>' if number > 1 else "<span></span>"
    next_ = f'<a href="{go(number + 1)}">다음 →</a>' if number < pages else "<span></span>"
    first = (number - 1) * size + 1
    return (f'<div class="pager">{prev}<span class="muted">{first:,}–{min(number * size, total):,} / 총 {total:,}건 · '
            f'{number}/{pages}쪽</span>{next_}</div>')


def event_filter(query):
    """The filters the dashboard and the event list share, as an SQL clause over events e."""
    hours = choice(query, "hours", ("1", "24", "168", "720"), "24")
    ip, rule, path, place = (query.get(k, "")[:200] for k in ("ip", "rule", "path", "country"))
    state = choice(query, "state", ("blocked", "detected"), "")
    start = int(time.time()) - int(hours) * 3600
    where, args = ["e.ts >= ?"], [start]
    for column, value in (("ip", ip), ("country", place)):
        if value:
            where.append(f"e.{column} = ?")
            args.append("" if value == "?" else value)  # "?" selects addresses with no country.
    if path:
        where.append("e.path LIKE ? ESCAPE '\\'")
        args.append(path.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if rule:
        where.append("EXISTS (SELECT 1 FROM hits h WHERE h.event_id = e.id AND h.rule = ?)")
        args.append(rule)
    if state:
        where.append("e.blocked = ?")
        args.append(int(state == "blocked"))
    params = {"hours": hours, "ip": ip, "rule": rule, "path": path, "state": state, "country": place}
    return " AND ".join(where), args, params, start


def filter_form(action, params):
    options = "".join(f'<option value="{v}"{" selected" if v == params["hours"] else ""}>{t}</option>'
                      for v, t in (("1", "1시간"), ("24", "24시간"), ("168", "7일"), ("720", "30일")))
    states = "".join(f'<option value="{v}"{" selected" if v == params["state"] else ""}>{t}</option>'
                     for v, t in (("", "전체"), ("blocked", "차단"), ("detected", "탐지")))
    return (f'<form class="filter" method="get" action="{action}"><label>기간<select name="hours">{options}</select></label>'
            f'<label>결과<select name="state">{states}</select></label>'
            f'<label>출발 IP<input name="ip" value="{e(params["ip"])}"></label><label>규칙 ID<input name="rule" value="{e(params["rule"])}"></label>'
            f'<label>경로(앞부분)<input name="path" value="{e(params["path"])}"></label>'
            f'<label>국가 코드<input name="country" value="{e(params["country"])}" size="4"></label><button class="primary">적용</button>'
            f'<a href="{action}">초기화</a></form>')


def event_table(events, params):
    rows = "".join(
        f'<tr><td class="nowrap"><a href="/events/{r["id"]}">{fmt_time(r["ts"])}</a></td>'
        f'<td><span class="tag {"blocked" if r["blocked"] else "detected"}">{"차단" if r["blocked"] else "탐지"}</span></td>'
        f'<td class="nowrap"><a href="{e(link(**dict(params, ip=r["ip"])))}">{e(r["ip"])}</a>'
        f'<div class="muted">{e(country_label(r["country"]))}</div></td>'
        f'<td>{e(r["method"])} {e(r["path"])}</td><td class="nowrap">{e(r["status"])}</td>'
        f'<td><a href="{e(link(**dict(params, rule=r["rule"])))}">{e(r["rule"])}</a> <span class="muted">{e(r["message"])}</span></td></tr>'
        for r in events)
    return ('<div class="scroll"><table><thead><tr><th>시각(KST)</th><th>결과</th><th>출발 IP</th>'
            '<th>요청</th><th>응답</th><th>주요 규칙</th></tr></thead>'
            f'<tbody>{rows or "<tr><td colspan=6 class=muted>조건에 맞는 이벤트가 없습니다.</td></tr>"}</tbody></table></div>')


def more(href, label, total, shown=PREVIEW_ROWS):
    """Overview cards show the newest few rows; the rest lives on a paged list page."""
    return f'<div class="more"><a href="{e(href)}">{e(label)} ({total:,}건) →</a></div>' if total > shown else ""


def dashboard(query):
    clause, args, params, start = event_filter(query)
    hours = params["hours"]
    now = int(time.time())
    with connect() as db:
        total, blocked, ips = db.execute(
            f"SELECT COUNT(*), COALESCE(SUM(e.blocked), 0), COUNT(DISTINCT e.ip) FROM events e WHERE {clause}", args).fetchone()
        rules = db.execute(f"SELECT h.rule, COUNT(*) c, MAX(h.message) FROM hits h JOIN events e ON e.id = h.event_id WHERE {clause} "
                           "GROUP BY h.rule ORDER BY c DESC LIMIT 8", args).fetchall()
        top_ips = db.execute(f"SELECT e.ip, COUNT(*) c FROM events e WHERE {clause} GROUP BY e.ip ORDER BY c DESC LIMIT 8", args).fetchall()
        paths = db.execute(f"SELECT e.path, COUNT(*) c FROM events e WHERE {clause} GROUP BY e.path ORDER BY c DESC LIMIT 8", args).fetchall()
        places = db.execute(f"SELECT e.country, COUNT(*) c FROM events e WHERE {clause} GROUP BY e.country ORDER BY c DESC LIMIT 8", args).fetchall()
        size = {"1": 300, "24": 3600, "168": 6 * 3600, "720": 86400}[hours]
        buckets = {r[0]: (r[1], r[2] or 0) for r in db.execute(
            f"SELECT (e.ts - ?) / ? b, COUNT(*), SUM(e.blocked) FROM events e WHERE {clause} GROUP BY b", [start, size] + args)}
        events = db.execute(f"SELECT e.* FROM events e WHERE {clause} ORDER BY e.ts DESC, e.id DESC LIMIT ?",
                            args + [PREVIEW_ROWS]).fetchall()
        last, errors, canary = meta(db, "last_ingest"), meta(db, "parse_errors"), meta(db, "canary_seen")
    waf, service = probe("/healthz", SERVER), probe("/", SERVER)
    collect = "수집 중단" if now - last > 30 else "정상"
    checked = "정상" if now - canary <= 3 * ALERT_INTERVAL + 10 else "확인 안 됨"
    steps = int(hours) * 3600 // size
    stamp = "%H:%M" if size < 86400 and hours != "168" else ("%m-%d %H시" if hours == "168" else "%m-%d")
    labels = [datetime.fromtimestamp(start + i * size, KST).strftime(stamp) for i in range(steps)]
    trend = trend_chart(f"탐지 추이 ({dict(zip(('1', '24', '168', '720'), ('5분', '1시간', '6시간', '1일')))[hours]} 단위, KST)", labels,
                        [("탐지", "s1", [buckets.get(i, (0, 0))[0] for i in range(steps)]),
                         ("차단", "s2", [buckets.get(i, (0, 0))[1] for i in range(steps)])])
    body = (
        f'<main><h1>현황</h1>{banners()}<div class="stats">'
        + card(f"{total:,}", "탐지 요청") + card(f"{blocked:,}", "차단 요청") + card(f"{ips:,}", "출발 IP")
        + card("정상" if waf == 200 else "응답 없음", "WAF 프로세스")
        + card(e(service) if service else "응답 없음", "WAF 경유 서비스 응답(/)")
        + card(collect, f"로그 수집 · 파싱 오류 {errors:,}건") + card(checked, "검사·기록 경로") + '</div>'
        + filter_form("/", params) + f'{trend}<div class="grid">'
        + rank_table("많이 걸린 규칙", "규칙", rules, "rule", params)
        + rank_table("많이 요청한 IP", "IP", top_ips, "ip", params)
        + rank_table("출발 국가", "국가", places, "country", params, country_label)
        + rank_table("많이 걸린 경로", "경로", paths, "path", params)
        + '</div><section class="card"><h2>최근 이벤트</h2>' + event_table(events, params)
        + more(link("/events", **params), "이벤트 전체 보기", total) + '</section></main>')
    return "현황", body


def events_page(query):
    clause, args, params, _ = event_filter(query)
    number = page_number(query)
    with connect() as db:
        total = db.execute(f"SELECT COUNT(*) FROM events e WHERE {clause}", args).fetchone()[0]
        events = db.execute(f"SELECT e.* FROM events e WHERE {clause} ORDER BY e.ts DESC, e.id DESC LIMIT ? OFFSET ?",
                            args + [PAGE_SIZE, (number - 1) * PAGE_SIZE]).fetchall()
    body = (f'<main><p><a href="{e(link(**params))}">← 현황</a></p><h1>이벤트 기록</h1>' + filter_form("/events", params)
            + '<section class="card">' + event_table(events, params) + pager("/events", params, "page", number, total) + '</section></main>')
    return "이벤트 기록", body


def reports(query):
    days = int(choice(query, "days", ("1", "7", "30"), "7"))
    now = int(time.time())
    since = now - days * 86400
    with connect() as db:
        total, blocked, ips = db.execute("SELECT COUNT(*), COALESCE(SUM(blocked), 0), COUNT(DISTINCT ip) FROM events WHERE ts >= ?",
                                         (since,)).fetchone()
        limited, auth = db.execute("SELECT COUNT(*), COALESCE(SUM(auth), 0) FROM limited WHERE ts >= ?", (since,)).fetchone()
        day_events = {r[0]: (r[1], r[2]) for r in db.execute(
            "SELECT (ts + 32400) / 86400 d, COUNT(*), SUM(blocked) FROM events WHERE ts >= ? GROUP BY d", (since,))}
        day_limited = {r[0]: r[1] for r in db.execute(
            "SELECT (ts + 32400) / 86400 d, COUNT(*) FROM limited WHERE ts >= ? GROUP BY d", (since,))}
        places = {}
        for code, count, hit in db.execute("SELECT country, COUNT(*), SUM(blocked) FROM events WHERE ts >= ? GROUP BY country", (since,)):
            places[code] = [count, hit or 0, 0]
        for code, count in db.execute("SELECT country, COUNT(*) FROM limited WHERE ts >= ? GROUP BY country", (since,)):
            places.setdefault(code, [0, 0, 0])[2] = count
        by_rule = db.execute("SELECT rule, COUNT(*) c, MAX(message) FROM events WHERE ts >= ? GROUP BY rule ORDER BY c DESC",
                             (since,)).fetchall()
        limited_paths = db.execute("SELECT path, COUNT(*) c FROM limited WHERE ts >= ? GROUP BY path ORDER BY c DESC LIMIT 8",
                                   (since,)).fetchall()
    first, last = (since + 32400) // 86400, (now + 32400) // 86400
    days_shown = range(first, last + 1)
    daily = trend_chart("일별 추이 (KST)", [datetime.fromtimestamp(d * 86400, timezone.utc).strftime("%m-%d") for d in days_shown],
                        [("탐지", "s1", [day_events.get(d, (0, 0))[0] for d in days_shown]),
                         ("차단", "s2", [day_events.get(d, (0, 0))[1] or 0 for d in days_shown]),
                         ("속도 제한", "s3", [day_limited.get(d, 0) for d in days_shown])])
    families = {}
    for row in by_rule:
        families[family(row["rule"])] = families.get(family(row["rule"]), 0) + row["c"]
    top_family = max(list(families.values()) + [1])
    family_rows = "".join(f'<tr><td>{e(name)}</td><td class="num">{count:,}</td><td class="num">{count * 100 / max(total, 1):.1f}%</td></tr>'
                          f'<tr class="rb"><td colspan="3"><i style="width:{max(count * 100 // top_family, 1)}%"></i></td></tr>'
                          for name, count in sorted(families.items(), key=lambda item: -item[1]))
    ranked = sorted(places.items(), key=lambda item: -(item[1][0] + item[1][2]))[:20]
    top_place = max([v[0] + v[2] for _, v in ranked] + [1])
    place_rows = "".join(
        f'<tr><td><a href="{e(link(hours=str(days * 24), country=code or "?"))}">{e(country_label(code))}</a></td>'
        f'<td class="num">{v[0]:,}</td><td class="num">{v[1]:,}</td><td class="num">{v[2]:,}</td></tr>'
        f'<tr class="rb"><td colspan="4"><i style="width:{max((v[0] + v[2]) * 100 // top_place, 1)}%"></i></td></tr>'
        for code, v in ranked)
    geo_note = (f'<p class="muted">국가 정보: {e(GEOIP_ATTRIBUTION)}</p>' if GEO else
                '<p class="muted">국가 정보 파일이 없어 사설망 여부만 표시합니다. <code>geoip/</code> 폴더에 국가 CSV를 넣으면 표시됩니다.</p>')
    options = "".join(f'<option value="{v}"{" selected" if int(v) == days else ""}>{t}</option>'
                      for v, t in (("1", "1일"), ("7", "7일"), ("30", "30일")))
    none = '<tr><td colspan="4" class="muted">기록 없음</td></tr>'
    body = (
        f'<main><h1>보고서</h1>{banners()}<form class="filter" method="get" action="/reports"><label>기간<select name="days">{options}</select></label>'
        f'<button class="primary">적용</button><a href="{e(link("/export.csv", days=days))}">탐지 기록 CSV</a>'
        f'<a href="{e(link("/export.csv", days=days, type="limited"))}">속도 제한 CSV</a></form><div class="stats">'
        + card(f"{total:,}", "탐지 요청") + card(f"{blocked:,}", "차단 요청") + card(f"{ips:,}", "출발 IP")
        + card(f"{len([c for c in places if c not in ('', '-')]):,}", "출발 국가")
        + card(f"{limited:,}", f"속도 제한 · 로그인 경로 {auth:,}건") + f'</div>{daily}<div class="grid">'
        f'<section class="card"><h2>공격 유형</h2><table class="rank"><thead><tr><th>유형</th><th class="num">건수</th><th class="num">비율</th></tr></thead>'
        f'<tbody>{family_rows or none}</tbody></table></section>'
        f'<section class="card"><h2>출발 국가</h2><table class="rank"><thead><tr><th>국가</th><th class="num">탐지</th><th class="num">차단</th>'
        f'<th class="num">속도 제한</th></tr></thead><tbody>{place_rows or none}</tbody></table>{geo_note}</section></div><div class="grid">'
        + rank_table("많이 걸린 규칙", "규칙", by_rule[:10], "rule", {"hours": str(days * 24)})
        + rank_table("속도 제한된 경로", "경로", limited_paths, None, {})
        + '</div></main>')
    return "보고서", body


def safe_cell(value):
    """Spreadsheet apps execute cells starting with these characters; attacker text must stay text."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export_csv(query):
    days = int(choice(query, "days", ("1", "7", "30"), "7"))
    since = int(time.time()) - days * 86400
    out = io.StringIO()
    writer = csv.writer(out)
    kind = "limited" if query.get("type") == "limited" else "events"
    with connect() as db:
        if kind == "limited":
            writer.writerow(["시각(KST)", "판정", "출발 IP", "국가", "메서드", "경로", "로그인 경로"])
            for r in db.execute("SELECT * FROM limited WHERE ts >= ? ORDER BY ts", (since,)):
                writer.writerow([safe_cell(v) for v in (fmt_time(r["ts"], True), "기록만(dry run)" if "DRY_RUN" in r["result"] else "차단",
                                                         r["ip"], r["country"], r["method"], r["path"], "예" if r["auth"] else "")])
        else:
            writer.writerow(["시각(KST)", "결과", "출발 IP", "국가", "메서드", "Host", "경로", "응답", "주요 규칙", "공격 유형", "설명"])
            for r in db.execute("SELECT * FROM events WHERE ts >= ? ORDER BY ts", (since,)):
                writer.writerow([safe_cell(v) for v in (fmt_time(r["ts"], True), "차단" if r["blocked"] else "탐지", r["ip"], r["country"],
                                                         r["method"], r["host"], r["path"], r["status"], r["rule"], family(r["rule"]), r["message"])])
    name = f"waf-{kind}-{days}d-{datetime.now(KST).strftime('%Y%m%d')}.csv"
    return kind, days, name, "﻿" + out.getvalue()  # BOM so Excel reads UTF-8 Korean.


def alert_table(rows):
    sent = {None: "웹훅 없음", 1: "전송", 0: "전송 실패"}
    history = "".join(
        f'<tr><td class="nowrap">{fmt_time(r["ts"])}</td><td>{e(ALERT_TITLES.get(r["kind"], r["kind"]))}</td>'
        f'<td><span class="tag {"blocked" if r["state"] == "발생" else "ok"}">{e(r["state"])}</span></td>'
        f'<td>{e(r["message"])}</td><td class="nowrap">{sent.get(r["sent"], "")}</td></tr>' for r in rows)
    return ('<div class="scroll"><table><thead><tr><th>시각(KST)</th><th>종류</th><th>상태</th><th>내용</th><th>전송</th></tr></thead>'
            f'<tbody>{history or "<tr><td colspan=5 class=muted>기록 없음</td></tr>"}</tbody></table></div>')


def alerts_history_page(query):
    number = page_number(query)
    with connect() as db:
        total = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        rows = db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ? OFFSET ?", (PAGE_SIZE, (number - 1) * PAGE_SIZE)).fetchall()
    return "알림 기록", ('<main><p><a href="/alerts">← 알림</a></p><h1>알림 기록</h1><section class="card">'
                       + alert_table(rows) + pager("/alerts/history", {}, "page", number, total) + '</section></main>')


def alerts_page():
    with connect() as db:
        total = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        rows = db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (PREVIEW_ROWS,)).fetchall()
    active = "".join(f'<tr><td><span class="tag blocked">{e(ALERT_TITLES[k])}</span></td><td>{e(m)}</td></tr>' for k, m in ALERTS.items())
    body = (
        f'<main><h1>알림</h1><div class="grid"><section class="card"><h2>현재 상태</h2><table><tbody>'
        f'{active or "<tr><td class=muted>발생 중인 알림이 없습니다.</td></tr>"}</tbody></table></section>'
        '<section class="card"><h2>설정</h2><dl>'
        f'<dt>웹훅</dt><dd>{"설정됨" if ALERT_WEBHOOK else "없음 (화면에만 기록)"}</dd><dt>점검 주기</dt><dd>{ALERT_INTERVAL}초</dd>'
        f'<dt>급증 기준</dt><dd>5분간 {ALERT_SPIKE:,}건 이상 (0이면 끔)</dd><dt>로그 공간 기준</dt><dd>{ALERT_DISK_PERCENT}% 이상</dd>'
        '</dl><p class="muted">WAF 중단, 서비스 응답 이상, 로그 수집 중단, 공격·속도 제한 급증, 개인정보 유출 의심(허니토큰 1건부터), 로그 공간 부족을 알립니다. '
        '값은 <code>.env</code>의 <code>ALERT_*</code>로 바꿉니다.</p></section></div>'
        '<section class="card"><h2>최근 알림 기록</h2>' + alert_table(rows) + more("/alerts/history", "알림 기록 전체 보기", total) + '</section></main>')
    return "알림", body


def access_page(query):
    number = page_number(query)
    with connect() as db:
        total = db.execute("SELECT COUNT(*) FROM access_log").fetchone()[0]
        rows = db.execute("SELECT * FROM access_log ORDER BY id DESC LIMIT ? OFFSET ?", (PAGE_SIZE, (number - 1) * PAGE_SIZE)).fetchall()
    body = "".join(f'<tr><td class="nowrap">{fmt_time(r["ts"])}</td><td>{e(r["user"])}</td>'
                   f'<td>{e(ACTIONS.get(r["action"], r["action"]))}</td><td>{e(r["detail"])}</td></tr>' for r in rows)
    return "접속 기록", (
        f'<main><h1>접속 기록</h1><p class="muted">관리 화면 로그인, 실패, 내보내기 기록입니다. {ACCESS_LOG_DAYS // 365}년 보관합니다.</p>'
        '<section class="card"><div class="scroll"><table><thead><tr><th>시각(KST)</th><th>사용자</th><th>동작</th><th>내용</th></tr></thead>'
        f'<tbody>{body or "<tr><td colspan=4 class=muted>기록 없음</td></tr>"}</tbody></table></div>'
        f'{pager("/access", {}, "page", number, total)}</section></main>')


def event_page(event_id):
    with connect() as db:
        row = db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    if not row:
        return None
    hits = "".join(f'<tr><td class="nowrap">{e(h["rule"])}</td><td class="nowrap">{e(SEVERITY.get(h["severity"], h["severity"]))}</td><td>{e(h["message"])}'
                   f'<div class="muted">{e(h["file"])}</div></td><td><code>{e(h["data"])}</code></td></tr>'
                   for h in json.loads(row["hits"]))
    state = f'<span class="tag {"blocked" if row["blocked"] else "detected"}">{"차단" if row["blocked"] else "탐지(통과)"}</span>'
    body = (f'<main><p><a href="/">← 현황</a></p><h1>이벤트 상세</h1><section class="card" style="margin-bottom:12px"><dl>'
            f'<dt>시각(KST)</dt><dd>{fmt_time(row["ts"], True)}</dd><dt>결과</dt><dd>{state} 응답 {e(row["status"])}</dd>'
            f'<dt>출발 IP</dt><dd>{e(row["ip"])} <span class="muted">{e(country_label(row["country"]))}</span></dd><dt>Host</dt><dd>{e(row["host"])}</dd>'
            f'<dt>요청</dt><dd>{e(row["method"])} {e(row["path"])}</dd><dt>공격 유형</dt><dd>{e(family(row["rule"]))}</dd>'
            f'<dt>이벤트 ID</dt><dd>{e(row["uid"])}</dd><dt>룰셋</dt><dd>{e(row["crs"])}</dd></dl></section>'
            '<section class="card"><h2>걸린 규칙</h2><div class="scroll"><table><thead><tr><th>규칙</th><th>심각도</th><th>설명</th><th>일치 내용(민감정보 마스킹)</th></tr></thead>'
            f'<tbody>{hits}</tbody></table></div></section></main>')
    return "이벤트 상세", body


def rules_page():
    try:
        with open(RULES_FILE, encoding="utf-8") as handle:
            rules = handle.read()
    except OSError:
        rules = "(예외 규칙 파일을 읽을 수 없습니다)"
    mode = env("MODSEC_RULE_ENGINE", "DetectionOnly")
    with connect() as db:
        row = db.execute("SELECT crs FROM events ORDER BY id DESC LIMIT 1").fetchone()
        triggered = db.execute("SELECT h.rule, COUNT(*) c, MAX(h.message) FROM hits h GROUP BY h.rule ORDER BY c DESC LIMIT 100").fetchall()
        dropped = meta(db, "archive_dropped")
    crs = row["crs"] if row else "이벤트 수집 후 표시"
    rows = "".join(f'<tr><td class="nowrap"><a href="{e(link(hours="720", rule=r[0]))}">{e(r[0])}</a></td><td>{e(r[2])}</td><td class="num">{r[1]:,}</td></tr>'
                   for r in triggered)
    provider = env("ARCHIVE_PROVIDER") or "local"
    destination = {"local": "서버만", "ncp": "서버 + 네이버 클라우드", "aws": "서버 + AWS S3",
                   "s3": "서버 + S3 호환", "legacy": "서버 + S3 (기존 설정)"}.get(provider, "설정 오류")
    archive_text = f"{ARCHIVE_DAYS}일, 하루 최대 {ARCHIVE_DAY_BYTES // 1048576} MB" if ARCHIVE_DAYS else "끔"
    body = (f'<main><h1>정책</h1>{banners()}<div class="grid"><section class="card"><h2>적용 상태</h2><dl>'
            f'<dt>동작 모드</dt><dd><span class="tag {"ok" if mode == "On" else "detected"}">{"차단" if mode == "On" else "탐지"}</span> <code>{e(mode)}</code></dd>'
            f'<dt>룰셋</dt><dd>{e(crs)}</dd><dt>요청 전체 상한</dt><dd>{e(env("REQUEST_BODY_LIMIT", "-"))} bytes</dd>'
            f'<dt>파일 외 본문 상한</dt><dd>{e(env("REQUEST_BODY_NOFILES_LIMIT", "-"))} bytes</dd>'
            f'<dt>화면 보관</dt><dd>{RETENTION_DAYS}일, 최대 {MAX_EVENTS:,}건</dd>'
            f'<dt>저장 대상 설정</dt><dd>{destination if ARCHIVE_DAYS else "장기 보관 꺼짐"}</dd>'
            f'<dt>장기 보관(파일)</dt><dd>{archive_text}' + (f' · 상한 초과로 버린 기록 {dropped:,}건' if dropped else "") + '</dd>'
            '<dt>속도 제한</dt><dd><code>.env</code>의 <code>RATE_LIMIT_*</code>, <code>CONN_LIMIT_PER_IP</code></dd></dl></section>'
            '<section class="card"><h2>변경 방법</h2><p class="muted" style="margin-top:0">모드와 규칙은 화면에서 바꿀 수 없고 서버에서 변경합니다. 화면에서 바꾸는 것은 <a href="/admin-ips">기한부 허용 IP</a>뿐입니다.</p>'
            '<p>모드는 <code>.env</code>의 <code>MODSEC_RULE_ENGINE</code>, 예외 규칙은 <code>rules/before-crs.conf</code>를 수정한 뒤 컨테이너를 재생성합니다. '
            '규칙 변경 이력은 Git 기록으로 관리하고, 정상 요청과 공격 요청을 모두 다시 검증합니다.</p></section></div>'
            f'<section class="card" style="margin-bottom:12px"><h2>예외 규칙 (rules/before-crs.conf)</h2><pre>{e(rules)}</pre></section>'
            '<section class="card"><h2>지금까지 걸린 규칙</h2><div class="scroll"><table><thead><tr><th>규칙</th><th>설명</th><th class="num">건수</th></tr></thead>'
            f'<tbody>{rows or "<tr><td colspan=3 class=muted>기록 없음</td></tr>"}</tbody></table></div></section></main>')
    return "정책", body


# Who was turned away from the admin paths in the last 24 hours and is not on the list now: the person asking for
# access is usually one of these rows, so nobody has to look up their own address.
TURNED_AWAY = ("FROM events e JOIN hits h ON h.event_id = e.id WHERE h.rule = '10110' AND e.ts >= ? "
               "AND e.ip NOT IN (SELECT ip FROM admin_ips WHERE until IS NULL OR until >= ?)")
IP_HISTORY = f"FROM access_log WHERE action IN ({','.join('?' * len(IP_ACTIONS))})"


def turned_away(db, limit, offset=0):
    args = (int(time.time()) - 86400, kst_today().isoformat())
    total = db.execute(f"SELECT COUNT(DISTINCT e.ip) {TURNED_AWAY}", args).fetchone()[0]
    rows = db.execute("SELECT e.ip, e.country, COUNT(*) AS n, MAX(e.ts) AS last, "
                      f"(SELECT path FROM events WHERE ip = e.ip ORDER BY ts DESC LIMIT 1) AS path {TURNED_AWAY} "
                      "GROUP BY e.ip ORDER BY last DESC LIMIT ? OFFSET ?", args + (limit, offset)).fetchall()
    return total, rows


def turned_table(rows):
    body = "".join(
        f'<tr><td class="nowrap"><a class="button" href="/admin-ips?{urlencode({"ip": r["ip"]})}#add">허용</a> {e(r["ip"])} '
        f'<span class="muted">{e(country_label(r["country"]))}</span></td><td class="nowrap">{fmt_time(r["last"])}</td>'
        f'<td>{e(r["path"])}</td><td class="num">{r["n"]:,}</td></tr>' for r in rows)
    return ('<div class="scroll"><table><thead><tr><th>IP</th><th>마지막 시각</th><th>경로</th><th class="num">횟수</th></tr></thead>'
            f'<tbody>{body or "<tr><td colspan=4 class=muted>차단된 접속이 없습니다.</td></tr>"}</tbody></table></div>')


def ip_history_table(rows):
    body = "".join(f'<tr><td class="nowrap">{fmt_time(r["ts"])}</td><td>{e(r["user"])}</td><td>{e(ACTIONS.get(r["action"], r["action"]))}</td>'
                   f'<td>{e(r["detail"])}</td></tr>' for r in rows)
    return ('<div class="scroll"><table><thead><tr><th>시각(KST)</th><th>사용자</th><th>동작</th><th>내용</th></tr></thead>'
            f'<tbody>{body or "<tr><td colspan=4 class=muted>기록 없음</td></tr>"}</tbody></table></div>')


def admin_ip_blocked_page(query):
    number = page_number(query)
    with connect() as db:
        total, rows = turned_away(db, PAGE_SIZE, (number - 1) * PAGE_SIZE)
    return "관리자 경로 차단 기록", ('<main><p><a href="/admin-ips">← 허용 IP</a></p><h1>최근 24시간 관리자 경로 차단</h1><section class="card">'
                               + turned_table(rows) + pager("/admin-ips/blocked", {}, "page", number, total) + '</section></main>')


def admin_ip_history_page(query):
    number = page_number(query)
    with connect() as db:
        total = db.execute(f"SELECT COUNT(*) {IP_HISTORY}", IP_ACTIONS).fetchone()[0]
        rows = db.execute(f"SELECT * {IP_HISTORY} ORDER BY id DESC LIMIT ? OFFSET ?", IP_ACTIONS + (PAGE_SIZE, (number - 1) * PAGE_SIZE)).fetchall()
    return "허용 IP 변경 이력", ('<main><p><a href="/admin-ips">← 허용 IP</a></p><h1>허용 IP 변경 이력</h1><section class="card">'
                            + ip_history_table(rows) + pager("/admin-ips/history", {}, "page", number, total) + '</section></main>')


def admin_ips_page(session, error="", prefill=""):
    today = kst_today()
    with connect() as db:
        rows = db.execute("SELECT * FROM admin_ips WHERE until IS NULL OR until >= ? ORDER BY until IS NOT NULL, until, ip",
                          (today.isoformat(),)).fetchall()
        allowed = {r["ip"] for r in rows}
        blocked_total, blocked = turned_away(db, PREVIEW_ROWS)
        history_total = db.execute(f"SELECT COUNT(*) {IP_HISTORY}", IP_ACTIONS).fetchone()[0]
        history = db.execute(f"SELECT * {IP_HISTORY} ORDER BY id DESC LIMIT ?", IP_ACTIONS + (PREVIEW_ROWS,)).fetchall()
    fixed, applied, below = [], set(), False
    try:
        with open(ADMIN_IPS_FILE, encoding="utf-8") as handle:
            for line in (raw.strip() for raw in handle):
                if line.startswith("# --- temporary"):
                    below = True
                elif line and not line.startswith("#"):
                    (applied.add if below else fixed.append)(line)
        readable = True
    except OSError:
        readable = False
    csrf = f'<input type="hidden" name="csrf" value="{csrf_token(session)}">'
    body = ""
    for r in rows:
        if r["until"]:
            left = (date.fromisoformat(r["until"]) - today).days
            period = f'{e(r["until"])}까지 <span class="muted">({"오늘까지" if not left else f"{left}일 남음"})</span>'
        else:
            period = '<span class="tag ok">상시</span>'
        state = ('<span class="tag ok">적용됨</span>' if r["ip"] in applied or r["ip"] in fixed else '<span class="tag detected">적용 대기</span>') if readable else "확인 불가"
        body += (f'<tr><td class="nowrap">{e(r["ip"])}</td><td>{e(r["note"])}</td><td class="nowrap">{period}</td>'
                 f'<td class="nowrap">{e(r["user"])} <span class="muted">{fmt_time(r["ts"]) if r["ts"] else ""}</span></td><td class="nowrap">{state}</td>'
                 f'<td><form method="post" action="/admin-ips">{csrf}<input type="hidden" name="action" value="remove">'
                 f'<input type="hidden" name="ip" value="{e(r["ip"])}"><button>회수</button></form></td></tr>')
    leaving = sorted(applied - allowed)
    notes = f'<p class="muted">회수·만료 반영 대기: {e(", ".join(leaving))}</p>' if leaving else ""
    alert = f'<div class="banner danger" role="alert">{e(error)}</div>' if error else ""
    options = "".join(f'<option value="{k}"{" selected" if k == "permanent" else ""}>{v}</option>' for k, v in ADMIN_IP_PERIODS.items())
    git_list = (f'<section class="card" style="margin-top:12px"><h2>배포 목록 (rules/admin-ips.txt 등)</h2><p class="muted" style="margin-top:0">'
                '서버 설정에 따라 함께 허용되는 주소입니다. 여기서는 바꿀 수 없습니다.</p><table><tbody>'
                + "".join(f"<tr><td>{e(ip)}</td></tr>" for ip in fixed) + '</tbody></table></section>') if fixed else ""
    return "허용 IP", (
        f'<main><h1>관리자 경로 허용 IP</h1>{alert}<p class="muted">여기 없는 주소는 <code>/admin</code>와 관리자 API가 403입니다(규칙 10110). '
        '추가·회수는 서버가 1분 안에 WAF와 서버 Nginx에 함께 반영하고, 기한이 지난 항목은 자동으로 빠집니다.</p>'
        '<section class="card" style="margin-bottom:12px"><h2>최근 24시간 관리자 경로 차단</h2>'
        '<p class="muted" style="margin-top:0">목록 밖 주소가 관리자 화면에 접속한 기록입니다. 요청한 사람의 주소를 찾아 <b>허용</b>을 누르세요. 해외·낯선 주소는 허용하지 마세요.</p>'
        + turned_table(blocked) + more("/admin-ips/blocked", "차단 기록 전체 보기", blocked_total) + '</section>'
        f'<section class="card" id="add" style="margin-bottom:12px"><h2>허용 추가</h2><form class="filter" method="post" action="/admin-ips">{csrf}'
        f'<label>IP 또는 대역(/24까지)<input name="ip" required value="{e(prefill)}" placeholder="203.0.113.5" autocomplete="off"></label>'
        '<label>누구·어디<input name="note" required maxlength="80" placeholder="홍길동 재택" size="24"></label>'
        f'<label>기간<select name="period">{options}</select></label>'
        f'<label>날짜 지정 시(그날 자정까지)<input type="date" name="until" min="{today}" max="{today + timedelta(days=ADMIN_IP_MAX_DAYS)}"></label>'
        '<button class="primary">허용</button></form></section>'
        f'<section class="card" style="margin-bottom:12px"><h2>허용 목록 {len(rows)}곳</h2><div class="scroll"><table><thead><tr><th>IP</th><th>누구·어디</th>'
        '<th>기간</th><th>추가</th><th>상태</th><th></th></tr></thead>'
        f'<tbody>{body or "<tr><td colspan=6 class=muted>허용된 주소가 없습니다.</td></tr>"}</tbody></table></div>{notes}</section>'
        '<section class="card" style="margin-bottom:12px"><h2>최근 변경 이력</h2>'
        + ip_history_table(history) + more("/admin-ips/history", "변경 이력 전체 보기", history_total) + '</section>'
        f'<section class="card"><h2>한 번에 가져오기</h2><form method="post" action="/admin-ips">{csrf}<input type="hidden" name="action" value="import">'
        '<p class="muted" style="margin-top:0">기존 목록을 옮길 때 씁니다. 한 줄에 <code>IP # 메모</code> 또는 <code>allow IP; # 메모</code>. '
        '모두 상시로 들어가고, 이미 있는 주소는 건너뜁니다. 한 줄이라도 틀리면 아무것도 넣지 않습니다.</p>'
        '<textarea name="lines" rows="6" style="width:100%" placeholder="203.0.113.5 # 홍길동 사무실"></textarea>'
        f'<p><button>가져오기</button></p></form></section>{git_list}</main>')


def login_page(message=""):
    error = f'<p class="error" role="alert">{e(message)}</p>' if message else ""
    return page("로그인", '<main class="login"><h1>WAF 관리</h1>' + error +
                '<form method="post" action="/login"><label>사용자<input name="user" required autofocus autocomplete="username" '
                'autocapitalize="none"></label><label>비밀번호<input type="password" name="password" required '
                'autocomplete="current-password"></label><button class="primary">로그인</button></form></main>')


USERS = {}
DUMMY_HASH = ""
SESSIONS = {}  # token -> (expires, user)
FAILURES = {"count": 0, "until": 0.0}
LOCK = threading.Lock()
LOGIN = threading.Lock()  # One sign-in at a time: parallel guesses cannot outrun the lockout or exhaust memory with scrypt.


class Handler(BaseHTTPRequestHandler):
    server_version = "WAF-Admin"
    sys_version = ""
    timeout = 30

    def log_message(self, *_args):
        pass  # Never log filter values or session paths.

    def send_body(self, status, text, content_type="text/html; charset=utf-8", cookie=None, filename=None):
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.security_headers(cookie)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_html(self, status, body, cookie=None):
        self.send_body(status, body, cookie=cookie)

    def redirect(self, location, cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.security_headers(cookie)
        self.end_headers()

    def security_headers(self, cookie):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        if cookie is not None:
            self.send_header("Set-Cookie", f"waf_admin={cookie}; Path=/; HttpOnly; SameSite=Strict"
                             + ("" if cookie else "; Max-Age=0"))

    def host_allowed(self):
        host = self.headers.get("Host", "").rsplit(":", 1)[0]
        if host in ALLOWED_HOSTS:
            return True
        self.send_html(421, page("오류", "<main><h1>허용되지 않은 주소입니다.</h1></main>"))
        return False

    def token(self):
        try:
            morsel = SimpleCookie(self.headers.get("Cookie", "")).get("waf_admin")
        except Exception:
            return None
        return morsel.value if morsel else None

    def current_user(self):
        token = self.token()
        with LOCK:
            session = SESSIONS.get(token)
            if session and session[0] > time.time():
                return session[1]
            SESSIONS.pop(token, None)
        return None

    def do_GET(self):
        if not self.host_allowed():
            return
        url = urlsplit(self.path)
        if url.path == "/livez":
            return self.send_html(200, "ok")
        if url.path == "/login":
            return self.send_html(200, login_page())
        user = self.current_user()
        if not user:
            return self.redirect("/login")
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/export.csv":
            kind, days, name, data = export_csv(query)
            record_access(user, "export", f"{'속도 제한' if kind == 'limited' else '탐지 기록'} {days}일")
            return self.send_body(200, data, "text/csv; charset=utf-8", filename=name)
        pages = {"/": lambda: dashboard(query), "/reports": lambda: reports(query), "/alerts": alerts_page,
                 "/access": lambda: access_page(query), "/rules": rules_page,
                 "/admin-ips": lambda: admin_ips_page(self.token(), prefill=query.get("ip", "")[:64]),
                 "/events": lambda: events_page(query), "/alerts/history": lambda: alerts_history_page(query),
                 "/admin-ips/history": lambda: admin_ip_history_page(query), "/admin-ips/blocked": lambda: admin_ip_blocked_page(query)}
        match = re.fullmatch(r"/events/(\d{1,18})", url.path)
        result = pages[url.path]() if url.path in pages else event_page(int(match.group(1))) if match else None
        if result:
            return self.send_html(200, page(*result, user=user))
        self.send_html(404, page("없음", '<main><h1>찾을 수 없습니다.</h1><p><a href="/">현황으로</a></p></main>', user))

    do_HEAD = do_GET

    def do_POST(self):
        if not self.host_allowed():
            return
        path = urlsplit(self.path).path
        if path == "/logout":
            with LOCK:
                session = SESSIONS.pop(self.token(), None)
            if session:
                record_access(session[1], "logout")
            return self.redirect("/login", cookie="")
        if path == "/admin-ips":
            return self.post_admin_ips()
        if path != "/login":
            return self.send_html(404, page("없음", "<main><h1>찾을 수 없습니다.</h1></main>"))
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= 4096:
            return self.send_html(413, login_page("요청이 너무 큽니다."))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        with LOGIN:
            self.sign_in(form)

    def sign_in(self, form):
        with LOCK:
            locked = FAILURES["until"] > time.time()
        if locked:
            return self.send_html(429, login_page("시도가 너무 많습니다. 잠시 후 다시 시도하세요."))
        name = form.get("user", [""])[0].strip().lower()[:64]
        stored = USERS.get(name)
        # Hash even for unknown names so timing does not reveal which accounts exist.
        valid = verify_password(form.get("password", [""])[0], stored or DUMMY_HASH) and stored is not None
        if valid:
            token = secrets.token_urlsafe(32)
            with LOCK:
                FAILURES["count"] = 0
                SESSIONS[token] = (time.time() + SESSION_SECONDS, name)
            record_access(name, "login")
            return self.redirect("/", cookie=token)
        with LOCK:
            FAILURES["count"] += 1
            lock_now = FAILURES["count"] >= LOCK_AFTER
            if lock_now:
                FAILURES.update(count=0, until=time.time() + LOCK_SECONDS)
        shown = name if USER_NAME.fullmatch(name) else "(형식 오류)"
        record_access(shown, "login_failed")
        if lock_now:
            record_access(shown, "locked", f"{LOCK_SECONDS}초")
        self.send_html(401, login_page("사용자 또는 비밀번호가 올바르지 않습니다."))


    def post_admin_ips(self):
        user = self.current_user()
        if not user:
            return self.redirect("/login")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        # 32 KiB: a pasted list with Korean memos is percent-encoded to roughly three times its length.
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()} if 0 <= length <= 32768 else {}
        if not hmac.compare_digest(form.get("csrf", "").encode(), csrf_token(self.token()).encode()):
            return self.send_html(403, page("오류", '<main><h1>요청을 확인할 수 없습니다.</h1><p><a href="/admin-ips">돌아가기</a></p></main>', user))
        action = form.get("action", "add")
        try:
            if action == "import":
                entries = parse_import(form.get("lines", ""))
                with connect() as db:
                    added = [ip for ip, note in entries.items() if db.execute(
                        "INSERT OR IGNORE INTO admin_ips VALUES (?, NULL, ?, ?, ?)", (ip, note, user, int(time.time()))).rowcount]
                record_access(user, "ip_import", f"{len(added)}곳 상시 추가 (중복 {len(entries) - len(added)}곳 건너뜀)")
                return self.redirect("/admin-ips")
            ip = parse_admin_ip(form.get("ip", ""))
            if action == "remove":
                with connect() as db:
                    db.execute("DELETE FROM admin_ips WHERE ip = ?", (ip,))
                record_access(user, "ip_remove", ip)
                return self.redirect("/admin-ips")
            note = clean_note(form.get("note"))
            if not note:
                raise ValueError("누구·어디를 적어 주세요. 나중에 회수할 때 필요합니다.")
            period = form.get("period", "date")  # Forms without a period are dated entries, as before.
            if period == "permanent":
                until = None
            elif period in ADMIN_IP_PERIODS and period != "date":
                until = kst_today() + timedelta(days=int(period))
            else:
                try:
                    until = date.fromisoformat(form.get("until", ""))
                except ValueError:
                    raise ValueError("기한 날짜를 확인하세요.") from None
            if until and not kst_today() <= until <= kst_today() + timedelta(days=ADMIN_IP_MAX_DAYS):
                raise ValueError(f"기한은 오늘부터 {ADMIN_IP_MAX_DAYS}일 이내여야 합니다. 더 길면 상시로 추가하세요.")
            with connect() as db:
                db.execute("INSERT INTO admin_ips VALUES (?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET until = excluded.until, "
                           "note = excluded.note, user = excluded.user, ts = excluded.ts",
                           (ip, until.isoformat() if until else None, note, user, int(time.time())))
            record_access(user, "ip_add", f"{ip} {f'{until}까지' if until else '상시'} {note}")
        except ValueError as error:
            return self.send_html(400, page(*admin_ips_page(self.token(), str(error), form.get("ip", "")), user=user))
        self.redirect("/admin-ips")


def newest_geo_file():
    try:
        names = [n for n in os.listdir(GEOIP_DIR) if n.endswith((".csv", ".csv.gz"))]
    except OSError:
        return None
    paths = [os.path.join(GEOIP_DIR, n) for n in names]
    return max(paths, key=os.path.getmtime) if paths else None


def main():
    global USERS, DUMMY_HASH, GEO
    if sys.argv[1:2] == ["hash"]:
        name = (sys.argv[2:3] or [""])[0]
        if not USER_NAME.fullmatch(name):
            sys.exit("사용법: python3 admin/app.py hash <사용자>  (영문 소문자·숫자·._@- 2~64자)")
        first = getpass.getpass("새 비밀번호: ")
        if len(first) < 12 or first != getpass.getpass("다시 입력: "):
            sys.exit("12자 이상이어야 하고 두 입력이 같아야 합니다.")
        print(f"{name}={hash_password(first)}")
        return
    if sys.argv[1:2] == ["active-ips"]:
        print("\n".join(active_admin_ips(notes="--notes" in sys.argv[2:])))
        return
    try:
        USERS = parse_users(env("ADMIN_USERS", ""))
    except ValueError as error:
        sys.exit(str(error))
    if not USERS:
        sys.exit("ADMIN_USERS is required; create entries with: python3 admin/app.py hash <user>")
    DUMMY_HASH = hash_password(secrets.token_hex(16))
    geo_file = newest_geo_file()
    if geo_file:
        try:
            GEO = load_geo(geo_file)
            print(f"country ranges loaded from {os.path.basename(geo_file)}: "
                  f"{len(GEO[4][0]):,} IPv4, {len(GEO[6][0]):,} IPv6", flush=True)
        except (OSError, ValueError, EOFError) as error:
            print(f"country data ignored: {error}", file=sys.stderr, flush=True)
    if ARCHIVE_DAYS:
        os.makedirs(ARCHIVE_DIR, exist_ok=True)
    init_db()
    threading.Thread(target=ingest_forever, daemon=True).start()
    threading.Thread(target=alert_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()


if __name__ == "__main__":
    main()
