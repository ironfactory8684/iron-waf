#!/usr/bin/env python3
"""WAF admin UI, reports and alerts. Standard library only.

Audit values are attacker-controlled: mask them before storing, escape them before rendering.
"""
import base64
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
from array import array
from contextlib import closing, contextmanager
from datetime import date, datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

if __package__:
    from . import agent, policy, webhooks, reputation
else:
    import agent, policy, webhooks, reputation

env = os.environ.get
AUDIT_LOG = env("AUDIT_LOG", "/audit/audit.log")
LIMIT_LOG = env("LIMIT_LOG", "/audit/limited.log")
DB_PATH = env("DB_PATH", "/data/admin.db")
RULES_FILE = env("RULES_FILE", "/app/before-crs.conf")
CUSTOM_FILE = env("CUSTOM_FILE", "/app/custom.conf")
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
KST = agent.KST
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
    (policy.RRN, "[주민번호]"),
    (re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.-]+"), "[이메일]"),
    (re.compile(r"\b01\d[-. ]?\d{3,4}[-. ]?\d{4}\b"), "[전화번호]"),
    (re.compile(r"(?<![\w-])eyJ[\w-]+\.[\w-]+\.[\w-]+"), "[토큰]"),
    (re.compile(r"\b(?:bearer|basic)\s+[\w.~+/=-]+", re.I), "[토큰]"),
]
WITHIN = re.compile(r"found within ([A-Z_]+(?::[^\s:]+)?):")
HARNESS_SENSITIVE = re.compile(
    r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)|(?:sk-[\w-]{16,}|AIza[\w-]{30,}|AKIA[A-Z0-9]{16})"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:(?:api[_-]?key|password|secret[_-]?key)\s*[:=]\s*\S+)")

# First matching prefix wins; local rules before the CRS families.
FAMILIES = [("1014", "IP Reputation"), ("10110", "관리자 경로 접근"), ("10100", "스캐너 탐색"), ("1012", "위험 파일 업로드"), ("1013", "개인정보 유출 의심"), ("10", "커스텀 규칙"), ("911", "허용되지 않은 메서드"),
            ("913", "스캐너·봇"), ("920", "프로토콜 위반"), ("921", "프로토콜 공격"), ("922", "멀티파트 공격"),
            ("930", "경로 탐색(LFI)"), ("931", "원격 파일 포함(RFI)"), ("932", "원격 명령 실행"), ("933", "PHP 주입"),
            ("934", "일반 공격(SSRF 등)"), ("941", "XSS"), ("942", "SQL 주입"), ("943", "세션 고정"), ("944", "Java 공격"),
            ("949", "이상 점수 초과")]
COUNTRY_NAMES = {"KR": "대한민국", "US": "미국", "CN": "중국", "JP": "일본", "RU": "러시아", "DE": "독일", "NL": "네덜란드",
                 "SG": "싱가포르", "HK": "홍콩", "VN": "베트남", "IN": "인도", "GB": "영국", "FR": "프랑스", "BR": "브라질",
                 "TW": "대만", "-": "사설·내부망", "": "알 수 없음"}
ALERT_TITLES = {"reputation": "IP 평판 갱신 오류", "reputation_hit": "IP 평판 일치", "policy": "사용자 정책", "waf_down": "WAF 중단", "service_down": "서비스 응답 이상", "pipeline": "로그 수집 중단",
                "spike": "공격 급증", "leak": "개인정보 유출 의심", "limit_spike": "속도 제한 급증", "audit_full": "로그 공간 부족"}
ACTIONS = {"webhook": "알림 채널 설정", "login": "로그인", "login_failed": "로그인 실패", "locked": "로그인 잠금", "logout": "로그아웃", "export": "내보내기",
           "agent_save": "에이전트 설정", "agent_run": "에이전트 수동 실행",
           "agent_harness": "스킬과 하네스 변경",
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
# Generated once from public domain geometry. No map requests leave the admin page.
with open(os.path.join(os.path.dirname(__file__), "world.json"), encoding="utf-8") as world_file:
    WORLD = json.load(world_file)


def load_geo(path, asn=False):
    """Load a sorted 'start_ip,end_ip,country' range CSV (DB-IP lite country format), plain or .gz."""
    tables = {4: (array("I"), array("I"), []), 6: ([], [], [])}
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", newline="") as handle:
        for row in csv.reader(handle):
            try:
                start, end = ipaddress.ip_address(row[0].strip()), ipaddress.ip_address(row[1].strip())
                code = str(int(row[2].strip().upper().removeprefix("AS"))) if asn else row[2].strip().upper()[:2]
            except (ValueError, IndexError):
                continue  # Header or malformed line.
            starts, ends, codes = tables[start.version]
            if start.version != end.version or int(end) < int(start) or (starts and int(start) <= ends[-1]):
                raise ValueError(f"ranges must be sorted and non-overlapping: {row[0]}")
            starts.append(int(start))
            ends.append(int(end))
            codes.append(sys.intern(code))
            if asn:
                name = row[3].strip()[:150] if len(row) > 3 else ""
                policy.PROVIDERS.setdefault(codes[-1], name or "사업자 미상")
    return tables if any(t[0] for t in tables.values()) else {}


def country(ip, tables=None):
    """ISO code, '-' for private or reserved addresses, '' when unknown."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    table = (GEO if tables is None else tables).get(addr.version)
    if table:
        value = int(addr)
        index = bisect.bisect_right(table[0], value) - 1
        if index >= 0 and value <= table[1][index]:
            return table[2][index]
    return "" if addr.is_global else "-"


def country_label(code):
    name = COUNTRY_NAMES.get(code) or (WORLD[code][0] if code in WORLD else "")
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


@contextmanager
def connect():
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn, conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        yield conn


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
        agent.init_db(db)
        policy.init(db)
        reputation.ti.init(db)
        webhooks.init(db)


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
        if policy.SOCKET and any(h["rule"].startswith(("91","92","93","94","10100","1012")) for h in hits):
            policy.evaluate(sys.modules[__name__], db, event["ip"], policy.request_path(event["path"]), attack=True)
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
STARTED = time.time()
alert_payload = webhooks.payload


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
        feed = db.execute("SELECT * FROM ti_source WHERE name='spamhaus'").fetchone()
        if feed["revision"] != feed["applied"] and now - feed["changed"] > 300:
            found["reputation"] = "평판 목록 적용이 지연됩니다. 호스트의 scripts/reputation.py 실행 기록을 확인하세요."
        elif feed["mode"] != "off" and feed["error"]:
            found["reputation"] = "Spamhaus DROP 수집 실패. IP Reputation 화면에서 오류를 확인하세요."
        matches = db.execute("""SELECT count(*) FROM hits h JOIN events e ON e.id=h.event_id
                                WHERE h.rule IN ('10141','10142') AND e.ts>=?""", (window,)).fetchone()[0]
        if matches:
            found["reputation_hit"] = f"최근 5분 Spamhaus DROP 일치 {matches}건"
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
    if policy.SOCKET:
        policy.cleanup(sys.modules[__name__])
    found = alert_conditions()
    changes = [(kind, "발생", message) for kind, message in found.items() if kind not in ALERTS]
    changes += [(kind, "복구", ALERTS[kind]) for kind in ALERTS if kind not in found]
    ALERTS = found
    for kind, state, message in changes:
        text = f"[WAF {SERVER}] {ALERT_TITLES[kind]} {state}" + (f": {message}" if state == "발생" else "")
        with connect() as db:
            webhooks.enqueue(db, ALERT_WEBHOOK, int(time.time()), kind, state, text)
    webhooks.deliver(connect, ALERT_WEBHOOK, SERVER)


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
:root{color-scheme:light dark;--on-accent:#fff;--bg:#f3f6fa;--panel:#fff;--text:#15253d;--muted:#50627a;--line:#dfe6ef;--accent:#1d5ec9;--accent-bg:#e8f0fc;
--danger:#b42318;--danger-bg:#fdeceb;--warn:#8a5a00;--warn-bg:#fdf3dc;--ok:#18794e;--ok-bg:#e6f4ec}
@media (prefers-color-scheme:dark){:root{--on-accent:#0f1720;--bg:#121417;--panel:#1b1e23;--text:#e7e9ec;--muted:#9aa3ad;--line:#2d3238;--accent:#6aa9f4;--accent-bg:#17263b;
--danger:#ff8f85;--danger-bg:#3a1d1a;--warn:#f0c264;--warn-bg:#352a12;--ok:#66d19e;--ok-bg:#15301f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo","Noto Sans KR","Malgun Gothic",sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.shell{display:grid;grid-template-columns:222px minmax(0,1fr);min-height:100vh}
.sidebar{position:sticky;top:0;height:100vh;height:100dvh;overflow-y:auto;overscroll-behavior:contain;scrollbar-width:thin;
  display:flex;flex-direction:column;background:#121f35;color:#eaf2ff;padding:22px 14px 14px}
.sidebar .brand,.sidebar nav a,.sidebar .me button{display:flex;align-items:center;gap:12px;color:inherit;text-decoration:none}
.sidebar .brand{padding:0 12px;font-size:20px;letter-spacing:-.6px;gap:10px}
.brand svg{width:32px;height:32px;color:#76baff;stroke-width:2}
.nav-group{margin:25px 14px 7px;color:#91a6c5;font-size:11px;font-weight:600;letter-spacing:.08em}
.sidebar nav a,.sidebar .me button{padding:11px 14px;border-radius:8px;font-size:14px;font-weight:500;color:#cedbf0;position:relative}
.sidebar nav a+a{margin-top:3px}
.sidebar a:hover,.sidebar .me button:hover{background:#223652;color:white}
.sidebar nav a[aria-current]{background:#2464d6;color:white;font-weight:650}
.sidebar :focus-visible{outline:2px solid #9fcfff;outline-offset:-2px}
.sidebar .alert-count{margin-left:auto;padding:1px 7px;border-radius:1em;font-size:11px;background:#bc3e4b;color:white}
.sidebar .me{margin-top:auto;padding-top:24px;overflow-wrap:anywhere}
.sidebar .me .wide{display:block;border-top:1px solid #32425b;padding:14px 14px 4px;color:#a9bcd5;font-size:13px}
.sidebar .me button{background:transparent;width:100%;border:0}
.compact{display:none}
main{min-width:0;width:100%;max-width:1480px;margin:0 auto;padding:20px 24px 48px}
h1{font-size:23px;letter-spacing:-.6px;margin:0 0 16px}h2{font-size:14px;margin:0 0 10px}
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
.jobs{grid-template-columns:repeat(auto-fit,minmax(min(345px,100%),1fr))}.job form,.fields{display:grid;gap:12px}
.job label,.job input,.job select{min-width:0;width:100%}.job input,.job select{font-size:14px}
.fields{grid-template-columns:repeat(2,minmax(0,1fr))}.job-actions{display:flex;gap:8px;flex-wrap:wrap}
.job-status{margin-top:14px;font-size:13px}.job-status .tag:not(.ok,.blocked){background:var(--bg)}
button:disabled{opacity:.55;cursor:not-allowed}.result{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.8;margin-bottom:14px}
summary{cursor:pointer}details pre{margin-top:12px}
.section-heading,.checks,.scale{display:flex;align-items:center;flex-wrap:wrap;gap:6px 14px}
.section-heading{justify-content:space-between;margin-bottom:10px;font-size:12px}
.section-heading h2,.geo p{margin:0}
.overview{display:grid;grid-template-columns:minmax(0,1.18fr) minmax(0,1fr);gap:12px}
.overview>.chart,.geo{display:flex;flex-direction:column;margin-bottom:16px}
.overview .chart svg{margin:auto 0}
.checks{font-size:12px;color:var(--muted);gap:6px 18px;margin:0 0 15px}
.checks span{display:flex;align-items:center;gap:6px}
.checks span:before,.scale i{display:inline-block;content:"";width:8px;height:8px;border-radius:100%;background:#1eac80}
.checks .warn:before{background:#e08d25}
.world{display:block;width:100%;max-height:480px;fill:#d8e2ed;stroke:var(--panel);stroke-width:1.2}
.world a{cursor:pointer;fill:currentColor}
.world a:hover,.world a:focus{color:#ef8623;outline:none;stroke:#562c09;stroke-width:2}
.world circle{stroke-width:2.5}
.tone1{color:#8dc4fa}.tone2{color:#438eeb}.tone3{color:#225dd4}.tone4{color:#4425a8}
.map-wrap{position:relative;margin:auto 0;background:var(--bg);border-radius:6px}
.geo-note{position:absolute;inset:0;display:grid;place-items:center;padding:8px 12px;text-align:center;
  background:color-mix(in srgb,var(--panel) 64%,transparent);font-size:12px;pointer-events:none}
.scale{margin:10px 0 6px;font-size:11px;gap:4px 12px;color:var(--muted)}
.scale i{border-radius:2px;background:currentColor;margin-right:5px}
.geo small.muted{font-size:10px;margin-top:3px}
@media (prefers-color-scheme:dark){.world{fill:#354358}.tone1{color:#497aa6}.tone2{color:#56a7fb}.tone3{color:#87cfff}.tone4{color:#c5abff}}
@media (max-width:1150px){.overview{grid-template-columns:minmax(0,1fr)}}
@media (max-width:600px){.overview{gap:0}
  .stats.dash{grid-template-columns:repeat(3,minmax(0,1fr))}.stats.dash .card{padding:8px}.stats.dash .stat b{font-size:17px}
  .stats.dash .stat span{font-size:11px}.section-heading{gap:6px}}
@media (max-width:960px){
.shell{grid-template-columns:72px minmax(0,1fr)}
.sidebar{padding:14px 6px 8px}
.sidebar .wide,.sidebar .me .wide{display:none}
.sidebar .compact{display:block}
.sidebar .brand{justify-content:center;padding:0 0 8px}
.sidebar nav a,.sidebar .me button{flex-direction:column;gap:3px;padding:8px 0;font-size:11px;letter-spacing:-.4px}
.sidebar .alert-count{position:absolute;right:2px;top:0;line-height:1.3;padding:2px 5px}
.sidebar .nav-group{border-top:1px solid #34445e;font-size:0;margin:9px 6px}
.sidebar .me{padding-top:10px}
main{padding:18px 16px 36px}}
@media (max-width:600px){
.shell{grid-template-columns:58px minmax(0,1fr)}
.sidebar{padding:10px 4px}
.sidebar .brand svg{width:26px;height:26px}
.sidebar nav a,.sidebar .me button{font-size:10px;gap:2px;padding:7px 0}
.sidebar nav a+a{margin-top:1px}
main{padding:14px 10px 36px;overflow-wrap:anywhere}
h1{font-size:19px}
.card{padding:12px}
.grid{grid-template-columns:minmax(0,1fr)}
.stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}
.stat b{font-size:19px}
form.filter>label{min-width:0;max-width:100%;flex:1 1 110px}
form.filter input,form.filter select,textarea,.job-actions button{min-width:0;max-width:100%}
form.filter input,form.filter select{width:100%}
dl{grid-template-columns:92px minmax(0,1fr)}
.pager{font-size:12px;flex-wrap:wrap}
.job-actions button{font-size:12px}}
.period{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:16px}
.period [aria-current]{background:var(--accent-bg);border-color:var(--accent);color:var(--accent)}
.evidence{margin-bottom:12px}
.evidence p{margin:12px 0 0}
.agent-tabs{display:flex;gap:20px;margin:0 0 16px;border-bottom:1px solid var(--line)}
.agent-tabs a{padding:0 2px 10px;color:var(--muted);font-weight:550}
.agent-tabs [aria-current]{border-bottom:2px solid var(--accent);color:var(--accent)}
.skill-badges{display:flex;flex-wrap:wrap;gap:5px;margin:8px 0 12px}
.skill-badges span{background:var(--accent-bg);color:var(--accent);padding:3px 8px;border-radius:5px;font-size:12px}
.harness h2,.harness legend{font-size:16px;font-weight:650}
.harness p{margin:6px 0 10px}
.harness .privacy{font-size:13px;color:var(--warn);margin:9px 0 5px}
.harness .targets{font-size:12px;overflow-wrap:anywhere}
.harness textarea{width:100%;min-width:0;resize:vertical;font-size:14px;line-height:1.55}
.harness textarea::placeholder{color:var(--muted)}
.harness .jobs{margin:14px 0}
.skill-task{display:flex;flex-direction:column;gap:12px}
.skill-task fieldset{padding:0;border:0;margin:0;min-width:0;flex:1}
.skill-task legend{padding:0;margin-bottom:8px}
.skill-task .skill{display:flex;align-items:center;gap:10px;cursor:pointer;padding:7px 8px;border-radius:6px;border:1px solid var(--line)}
.skill+.skill{margin-top:5px}
.skill:has(:checked){background:var(--accent-bg);border-color:transparent}
.skill input{accent-color:var(--accent);height:17px;width:17px;min-height:0;flex-shrink:0;margin:0 2px;padding:0}
.skill strong{display:block;color:var(--text);font-size:14px}
.harness #preview{margin-top:20px;scroll-margin-top:12px}
@media(max-width:600px){.agent-tabs,.harness a.button{font-size:12px}.harness .job-actions{width:100%}}
.job h2{font-size:17px}
.job .summary{font-size:14px;line-height:1.65;margin:0 0 12px}
.job .goal{background:var(--bg);padding:12px;border-radius:6px;font-size:13px;line-height:1.7;margin-bottom:16px}
.job .goal b{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
.job .job-status{display:flex;align-items:center;gap:6px;flex-wrap:wrap;border-top:1px solid var(--line);padding-top:12px}
@media (max-width:600px){
form.event-filters{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
.event-filters>a{text-align:center;padding:7px}
.chart text{font-size:18px}.chart text.secondary{display:none}
.chart .legend{gap:8px}
.job .fields{grid-template-columns:minmax(0,1fr)}
.job-actions button{flex:1 0 auto}
}
"""


# href, accessible name, compact rail label, icon in a 24 x 24 view box
NAV = (
    ("모니터링", (
        ("/", "대시보드", "현황", "M3 3H10V12H3Z M14 3H21V8H14Z M3 16H10V21H3Z M14 12H21V21H14Z"),
        ("/events", "이벤트 기록", "이벤트", "M3 5H5M9 5H21M3 12H5M9 12H21M3 19H5M9 19H21"),
        ("/map", "출발 국가 지도", "지도", "M21.5 12A9.5 9.5 0 1 1 2.5 12A9.5 9.5 0 1 1 21.5 12M2.5 12H21.5M12 2.5Q4 12 12 21.5Q20 12 12 2.5Z"),
        ("/alerts", "알림", "알림", "M5 10a7 7 0 0 1 14 0v4l2 3H3l2-3Z M10 20q2 3 4 0"),
    )),
    ("분석", (
        ("/reports", "보고서", "보고서", "M4 3V21H21M9 16V11M14 16V5M19 16V8"),
        ("/agent", "운영 에이전트", "에이전트", "M12 3V7M9 3H15M5 7H19Q21 7 21 9V18Q21 20 19 20H5Q3 20 3 18V9Q3 7 5 7ZM8 12V15M16 12V15"),
    )),
    ("관리", (
        ("/reputation", "IP Reputation", "평판", "M12 2L21 6V11Q21 18 12 22Q3 18 3 11V6Z M12 7V13 M12 15V17"),
        ("/rules", "정책", "정책", "M12 2L21 6V11Q21 18 12 22Q3 18 3 11V6ZM8 12L11 15L16 9"),
        ("/admin-ips", "허용 IP", "허용 IP", "M13 8A4 4 0 1 1 5 8A4 4 0 1 1 13 8M2 21V19Q2 15 9 15Q13 15 14 17M15 11L18 14L22 9"),
        ("/access", "접속 기록", "접속", "M3 5V10H8M3 10A9 9 0 1 1 4 17M12 7V12L16 14"),
    )),
)


STYLE += """
.policy-tabs{gap:clamp(10px,3vw,24px);flex-wrap:wrap;white-space:nowrap}
.policy-editor .filter{display:flex;flex-wrap:wrap;align-items:end;gap:14px;margin:16px 0}
.policy-editor .frequency{display:flex;gap:12px;flex-wrap:wrap}
.policy-editor input[type=checkbox]{width:auto}
.ip-size,.ip-size label{display:flex;gap:6px;align-items:center}.section-heading:has(.ip-size){flex-wrap:wrap}
.analysis-tools .period{margin:0}.analysis-tools .job-actions{font-size:14px}
.analysis-status{display:flex;align-items:center;flex-wrap:wrap;gap:8px 18px;color:var(--muted);font-size:13px;margin:14px 0 18px}
.analysis-status>a{margin-left:auto}.analysis-status .tag{white-space:normal;overflow-wrap:anywhere}
.agent-dialog{width:min(510px,94vw);max-height:90dvh;padding:0 20px 20px;overflow:auto;border:1px solid var(--line);border-radius:14px;color:var(--text);background:var(--panel)}
.agent-dialog::backdrop{background:#0f1b3280;backdrop-filter:blur(3px)}
.agent-dialog .dialog-head{position:sticky;top:0;z-index:2;background:var(--panel);padding:16px 0;border-bottom:1px solid var(--line)}
.agent-dialog [hidden]{display:none!important}.wide-editor{width:min(940px,95vw)}
#harness-edit,#preview{scroll-margin-top:84px}.job dl{grid-template-columns:90px 1fr}
#add{width:min(420px,92vw);border:1px solid var(--line);border-radius:14px;padding:22px;background:var(--panel);color:var(--text)}
#add::backdrop{background:#0f1b3280;backdrop-filter:blur(3px)}
#add h2{font-size:19px;margin-bottom:18px}
#add form{display:grid;gap:16px}#add [hidden]{display:none}
#add input,#add select{min-width:0;width:100%;font-size:14px}
#add form>div{text-align:right}#open-add{white-space:nowrap}
#edit{width:min(780px,95vw);max-height:90dvh;overflow:auto;border:1px solid var(--line);border-radius:16px;background:var(--panel);color:var(--text);padding:0 22px 12px}
#edit::backdrop{background:#0f1b3280;backdrop-filter:blur(3px)}
#edit .section-heading{position:sticky;top:0;background:var(--panel);padding:16px 0;z-index:2;border-bottom:1px solid var(--line)}
#edit h2{font-size:19px}#edit [hidden]{display:none!important}#edit [role=alert]{color:var(--danger)}
#edit .inputs,#edit .picked,#edit .choices{display:flex;flex-wrap:wrap;align-items:end;gap:8px}
#edit .choices{max-height:144px;overflow:auto;margin:8px 0}
#edit .picked button{color:var(--accent);border-color:var(--accent)}
#edit fieldset{margin:10px 0;border:1px solid var(--line);border-radius:10px;padding:12px;background:var(--bg);min-width:0}
#edit legend{font-weight:600}#edit label{flex:1;min-width:120px}
#edit input,#edit select,#edit .literal,#edit .comparison{min-width:0;width:100%;max-width:100%;font-size:14px}
#edit .literal,#edit .comparison{flex:2 1 180px}
#edit .picker{margin-top:10px}#edit .picker button{font-size:13px;text-align:left;overflow-wrap:anywhere}
#edit .filter:last-child{position:sticky;bottom:0;background:var(--panel);padding:14px 0;border-top:1px solid var(--line);margin-bottom:0;align-items:center}
#edit label:has([type=checkbox]){display:flex;align-items:center;gap:6px;flex:0 0 auto;min-width:0}
#edit input[type=checkbox]{width:16px;height:16px;min-height:0}
#edit .remove{color:var(--danger)}
@media(max-width:560px){#edit{padding:0 12px 8px}#edit .filter:last-child{position:static}}
"""


def icon(path):
    return (f'<svg aria-hidden="true" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" '
            f'stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="{path}"/></svg>')


def sidebar(title, user):
    current = {"사용자 정책": "정책", "이벤트 상세": "이벤트 기록", "알림 기록": "알림",
               "실행 결과": "운영 에이전트", "작업 미리보기": "운영 에이전트", "스킬과 하네스": "운영 에이전트",
               "관리자 경로 차단 기록": "허용 IP", "허용 IP 변경 이력": "허용 IP"}.get(title, title)
    items = []
    for group, pages in NAV:
        items.append(f'<div class="nav-group">{group}</div>')
        for href, label, short, path in pages:
            active = ' aria-current="page"' if label == current else ""
            badge = f'<b class="alert-count">{len(ALERTS)}</b>' if ALERTS and href == "/alerts" else ""
            items.append(f'<a href="{href}"{active} title="{label}" aria-label="{label}">{icon(path)}'
                         f'<span class="wide">{label}</span><span class="compact">{short}</span>{badge}</a>')
    logo = icon("M12 2L21 6V11Q21 18 12 22Q3 18 3 11V6Z M8 9V13M12 7V17M16 9V13")
    logout = icon("M10 4H4V20H10M9 12H21M17 8L21 12L17 16")
    return (f'<aside class="sidebar"><a class="brand" href="/" aria-label="iron-waf 대시보드">{logo}<strong class="wide">iron-waf</strong></a>'
            f'<nav aria-label="관리 메뉴">{"".join(items)}</nav>'
            f'<div class="me"><span class="wide">{e(user)}</span><form method="post" action="/logout">'
            f'<button title="{e(user)} 로그아웃">{logout}로그아웃</button></form></div></aside>')


def page(title, body, user=""):
    if user:
        body = f'<div class="shell">{sidebar(title, user)}{body}</div>'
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
        sub = f'<div class="muted">{e(r[2])}</div>' if len(r) > 2 and r[2] else ""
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
    width, height, left, right, top, bottom = 720, 220, 6, 72, 10, 26
    peak = nice_ceiling(max([max(values) for _, _, values in series] + [1]))
    span_x, span_y = width - left - right, height - top - bottom

    def x(i):
        return left + span_x * (i / (count - 1) if count > 1 else 0.5)

    def y(v):
        return top + span_y * (1 - v / peak)

    out = []
    for step in range(min(peak, 4) + 1):
        value = peak * step // min(peak, 4)
        out.append(f'<line class="g" x1="{left}" x2="{width - right}" y1="{y(value):.1f}" y2="{y(value):.1f}"/>'
                   f'<text x="{width - right + 6}" y="{y(value) + 4:.1f}">{value:,}</text>')
    every = max(-(-count // 6), 1)
    for i in range(0, count, every):
        anchor = "start" if i == 0 else "middle"
        css = ' class="secondary"' if (i // every) % 2 else ""
        out.append(f'<text{css} x="{x(i):.1f}" y="{height - 6}" text-anchor="{anchor}">{e(labels[i])}</text>')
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
    return (f'<form class="filter event-filters" method="get" action="{action}"><label>기간<select name="hours">{options}</select></label>'
            f'<label>결과<select name="state">{states}</select></label>'
            f'<label>출발 IP<input name="ip" value="{e(params["ip"])}"></label><label>규칙 ID<input name="rule" value="{e(params["rule"])}"></label>'
            f'<label>경로(앞부분)<input name="path" value="{e(params["path"])}"></label>'
            f'<label>국가 코드<input name="country" value="{e(params["country"])}" size="4"></label><button class="primary">적용</button>'
            f'<a href="{action}">초기화</a></form>')


def asn_link(ip):
    code = country(ip,policy.ASN)
    if not code.isdecimal():
        return "ASN 미확인"
    return f'<a href="/policies?asn={code}" title="ASN 정책 추가">{e(policy.provider(code))} ＋</a>'


def country_policy(code):
    if not code or not re.fullmatch("[A-Z]{2}",code) or code=="ZZ":
        return ""
    return f'<a class="button" href="/policies?country={code}">국가 정책 ＋</a>'


def asn_ranking(db, clause, args):
    totals={}
    if policy.ASN:
        for ip,count,blocked in db.execute(f"SELECT e.ip,COUNT(*),SUM(e.blocked) FROM events e WHERE {clause} GROUP BY e.ip",args):
            code=country(ip,policy.ASN)
            if code.isdecimal():
                hits,denied=totals.get(code,(0,0))
                totals[code]=(hits+count,denied+blocked)
    rows="".join(f'<tr><td>{e(policy.provider(code))}</td><td>{hits:,}</td><td>{denied:,}</td>'
                 f'<td>{denied/hits:.1%}</td><td><a href="/policies?asn={code}">정책 추가</a></td></tr>'
                 for code,(hits,denied) in sorted(totals.items(),key=lambda item:-item[1][0])[:20])
    note="현재 ASN 데이터로 분류할 수 있는 탐지 기록이 없습니다." if policy.ASN else "ASN 데이터베이스를 연결하세요."
    return ('<section class="card"><h2>네트워크별 탐지 순위 · 상위 20개 ASN</h2><div class="scroll"><table>'
            '<thead><tr><th>ASN · 사업자</th><th>탐지</th><th>차단</th><th>차단률</th><th>관리</th></tr></thead>'
            f'<tbody>{rows or f"<tr><td colspan=5>{note}</td></tr>"}</tbody></table></div>'
            '<small class="muted">현재 ASN DB 기준 · IP Geolocation by DB-IP (CC BY 4.0)</small></section>')


def event_table(events, params):
    rows = "".join(
        f'<tr><td class="nowrap"><a href="/events/{r["id"]}">{fmt_time(r["ts"])}</a></td>'
        f'<td><span class="tag {"blocked" if r["blocked"] else "detected"}">{"차단" if r["blocked"] else "탐지"}</span></td>'
        f'<td class="nowrap"><a href="{e(link(**dict(params, ip=r["ip"])))}">{e(r["ip"])}</a>'
        f'<div class="muted">{e(country_label(r["country"]))} · <a href="{e(link("/policies",ip=r["ip"]))}#edit">IP 정책</a></div><div>{asn_link(r["ip"])}</div></td>'
        f'<td>{e(r["method"])} {e(r["path"])}</td><td class="nowrap">{e(r["status"])}</td>'
        f'<td><a href="{e(link(**dict(params, rule=r["rule"])))}">{e(r["rule"])}</a> <span class="muted">{e(r["message"])}</span></td></tr>'
        for r in events)
    return ('<div class="scroll"><table><thead><tr><th>시각(KST)</th><th>결과</th><th>출발 IP</th>'
            '<th>요청</th><th>응답</th><th>주요 규칙</th></tr></thead>'
            f'<tbody>{rows or "<tr><td colspan=6 class=muted>조건에 맞는 이벤트가 없습니다.</td></tr>"}</tbody></table></div>')


def more(href, label, total, shown=PREVIEW_ROWS):
    """Overview cards show the newest few rows; the rest lives on a paged list page."""
    return f'<div class="more"><a href="{e(href)}">{e(label)} ({total:,}건) →</a></div>' if total > shown else ""


def country_counts(db, clause, args):
    return db.execute(f"SELECT e.country, COUNT(*) c, SUM(e.blocked) FROM events e WHERE {clause} "
                      "GROUP BY e.country ORDER BY c DESC, e.country", args).fetchall()


def country_map(rows, params, compact=False, editing=False):
    """Country-level aggregates only. Every link uses the same filters as its count."""
    located = {r[0]: (r[1], r[2]) for r in rows if r[0] in WORLD and len(r[0]) == 2}
    mapped = sum(count for count, _ in located.values())
    unmapped = sum(r[1] for r in rows) - mapped
    shapes, points = [], []
    for code, (_, x, y, path) in WORLD.items():
        if editing and re.fullmatch("[A-Z]{2}", code) and code != "ZZ":
            title = e(country_label(code) + " 정책 추가")
            anchor = f'<a href="/policies?country={code}" aria-label="{title}"><title>{title}</title>'
            if path:
                shapes.append(f'{anchor}<path d="{path}"/></a>')
            elif x and y:
                points.append((0, f'{anchor}<circle cx="{x}" cy="{y}" r="2"/></a>'))
            continue
        if code not in located:
            if path:
                shapes.append(f'<path d="{path}"/>')
            continue
        count, blocked = located[code]
        tone = min(len(str(count)), 4)
        label = e(f"{country_label(code)} · 탐지 {count:,}건 · 차단 {blocked:,}건")
        href = e(link("/events", **dict(params, country=code)))
        anchor = f'<a href="{href}" class="tone{tone}" aria-label="{label}"><title>{label}</title>'
        if path:
            shapes.append(f'{anchor}<path d="{path}"/></a>')
        # Small territories and countries remain clickable at dashboard scale.
        points.append((count, f'{anchor}<circle cx="{x}" cy="{y}" r="{5 + tone * 1.6}"/></a>'))
    dots = "".join(point for _, point in sorted(points, reverse=True))
    legend = "".join(f'<span><i class="tone{idx}"></i>{label}</span>'
                     for idx, label in enumerate(("1–9", "10–99", "100–999", "1,000건 이상"), 1))
    action = f'<a href="{e(link("/map", **params))}">지도 크게 보기 →</a>' if compact else ""
    if not compact:
        action = (f'<a class="button" href="{e(link("/map",**params))}">탐지 지도 보기</a>' if editing else
                  f'<a class="button" href="{e(link("/map",mode="policy",**params))}">지도에서 국가 정책 추가</a>')
    hint = ""
    if not GEO and not mapped:
        hint = "국가 CSV가 없습니다. 설치 후 새로 수집한 요청부터 국가를 판별합니다."
    elif not rows:
        hint = "선택한 조건에 해당하는 탐지 기록이 없습니다."
    elif not mapped:
        hint = "선택한 기록에 지도에 표시할 수 있는 국가가 없습니다."
    if editing:
        hint = ""
        legend = "국가를 클릭하면 정책 편집기가 열립니다."
    message = f'<p class="geo-note">{hint}</p>' if hint else ""
    credit = f' · {e(GEOIP_ATTRIBUTION)}' if GEO else ""
    return (f'<section class="card geo"><div class="section-heading"><h2>출발 국가 지도</h2>{action}</div>'
            f'<div class="map-wrap"><svg class="world" viewBox="0 0 1000 405" role="group" aria-label="국가별 탐지 요청">'
            f'<g fill-rule="evenodd">{"".join(shapes)}</g><g>{dots}</g></svg>{message}</div>'
            f'<div class="scale">{legend}</div>'
            f'<p class="muted">{len(located)}개 국가·지역 · 지도 표시 {mapped:,}건 · 미표시 {unmapped:,}건</p>'
            f'<small class="muted">Natural Earth{credit}</small></section>')


def map_page(query):
    clause, args, params, _ = event_filter(query)
    with connect() as db:
        rows = country_counts(db, clause, args)
        networks = asn_ranking(db,clause,args)
    ranked = ""
    for code, count, blocked in rows:
        href = e(link("/events", **dict(params, country=code or "?")))
        ranked += (f'<tr><td><a href="{href}">{e(country_label(code))}</a></td><td class="num">{count:,}</td>'
                   f'<td class="num">{blocked:,}</td><td class="num">{blocked / count:.1%}</td><td>{country_policy(code)}</td></tr>')
    description = ("국가를 선택해 정책 편집기를 엽니다. 저장 전까지는 적용되지 않습니다." if query.get("mode") == "policy"
                   else "국가나 표의 이름을 선택하면 같은 조건의 이벤트가 열립니다. 출발 IP 기준이며 실제 사용자의 위치와 다를 수 있습니다.")
    return "출발 국가 지도", (
        '<main><h1>출발 국가 지도</h1>'
        f'<p class="muted">{description}</p>'
        + filter_form("/map", params) + country_map(rows, params, editing=query.get("mode")=="policy") + networks
        + '<section class="card"><h2>국가별 탐지와 차단</h2><table><thead><tr><th>국가·지역</th>'
        '<th class="num">탐지</th><th class="num">차단</th><th class="num">차단률</th><th>관리</th></tr></thead>'
        f'<tbody>{ranked or "<tr><td colspan=5 class=muted>기록 없음</td></tr>"}</tbody></table>'
        '<p class="muted">사설·내부망, 국가 미확인, 지도에 없는 지역은 표에만 집계합니다. 차단은 탐지 건수에 포함됩니다.</p></section></main>')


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
        places = country_counts(db, clause, args)
        size = {"1": 300, "24": 3600, "168": 6 * 3600, "720": 86400}[hours]
        steps = int(hours) * 3600 // size
        buckets = {r[0]: (r[1], r[2] or 0) for r in db.execute(
            f"SELECT MIN((e.ts - ?) / ?, ?) b, COUNT(*), SUM(e.blocked) FROM events e WHERE {clause} GROUP BY b",
            [start, size, steps - 1] + args)}
        events = db.execute(f"SELECT e.* FROM events e WHERE {clause} ORDER BY e.ts DESC, e.id DESC LIMIT ?",
                            args + [PREVIEW_ROWS]).fetchall()
        last, errors, canary = meta(db, "last_ingest"), meta(db, "parse_errors"), meta(db, "canary_seen")
    waf, service = probe("/healthz", SERVER), probe("/", SERVER)
    collect = "수집 중단" if now - last > 30 else "정상"
    checked = "정상" if now - canary <= 3 * ALERT_INTERVAL + 10 else "확인 안 됨"
    stamp = "%H:%M" if size < 86400 and hours != "168" else ("%m-%d %H시" if hours == "168" else "%m-%d")
    labels = [datetime.fromtimestamp(start + i * size, KST).strftime(stamp) for i in range(steps)]
    trend = trend_chart(f"탐지 추이 ({dict(zip(('1', '24', '168', '720'), ('5분', '1시간', '6시간', '1일')))[hours]} 단위, KST)", labels,
                        [("탐지", "s1", [buckets.get(i, (0, 0))[0] for i in range(steps)]),
                         ("차단", "s2", [buckets.get(i, (0, 0))[1] for i in range(steps)])])
    checks = ((waf == 200, "WAF " + ("정상" if waf == 200 else "응답 없음")),
              (service and service < 500, f"원본 응답 {service or '없음'}"),
              (collect == "정상", "로그 수집 " + collect), (checked == "정상", "검사 경로 " + checked),
              (not errors, f"파싱 오류 {errors:,}건"))
    status = "".join(f'<span class="{"" if ok else "warn"}">{label}</span>' for ok, label in checks)
    body = (
        f'<main><h1>대시보드</h1>{banners()}<div class="checks">{status}</div><div class="stats dash">'
        + card(f"{total:,}", "탐지 요청") + card(f"{blocked:,}", "차단 요청") + card(f"{ips:,}", "출발 IP")
        + '</div>' + filter_form("/", params)
        + f'<div class="overview">{trend}{country_map(places, params, compact=True)}</div><div class="grid">'
        + rank_table("많이 걸린 규칙", "규칙", rules, "rule", params)
        + rank_table("많이 요청한 IP", "IP", top_ips, "ip", params)
        + rank_table("출발 국가", "국가", [r[:2] for r in places[:8]], "country", params, country_label)
        + rank_table("많이 걸린 경로", "경로", paths, "path", params)
        + '</div><section class="card"><h2>최근 이벤트</h2>' + event_table(events, params)
        + more(link("/events", **params), "이벤트 전체 보기", total) + '</section></main>')
    return "대시보드", body


def events_page(query):
    clause, args, params, _ = event_filter(query)
    number = page_number(query)
    with connect() as db:
        total = db.execute(f"SELECT COUNT(*) FROM events e WHERE {clause}", args).fetchone()[0]
        events = db.execute(f"SELECT e.* FROM events e WHERE {clause} ORDER BY e.ts DESC, e.id DESC LIMIT ? OFFSET ?",
                            args + [PAGE_SIZE, (number - 1) * PAGE_SIZE]).fetchall()
    body = (f'<main><p><a href="{e(link(**params))}">← 대시보드</a></p><h1>이벤트 기록</h1>' + filter_form("/events", params)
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
        f'<a href="{e(link("/export.csv", days=days, type="limited"))}">속도 제한 CSV</a><a href="/agent/report">에이전트 보고서</a></form><div class="stats">'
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


def alert_header(path):
    tabs = (("/alerts", "알림 현황"), ("/alerts/channels", "알림 채널"), ("/alerts/history", "알림 기록"))
    links = "".join(f'<a href="{url}"{" aria-current=page" if url == path else ""}>{title}</a>' for url,title in tabs)
    return f'<main><h1>알림</h1><nav class="agent-tabs policy-tabs" aria-label="알림 메뉴">{links}</nav>'


def channel_page(session, query, error=""):
    with connect() as db:
        saved = dict(db.execute("SELECT provider,enabled FROM webhook_channels"))
    csrf = f'<input type="hidden" name="csrf" value="{csrf_token(session)}">'
    body = alert_header("/alerts/channels")
    if error:
        body += f'<div role="alert" class="banner danger">{e(error)}</div>'
    elif query.get("saved") in ("changed","tested"):
        notice = "테스트 전송 요청을 서비스가 수락했습니다." if query["saved"]=="tested" else "채널 설정을 반영했습니다."
        body += f'<div role="status" class="banner ok">{notice}</div>'
    if ALERT_WEBHOOK:
        legacy = webhooks.LABELS.get(webhooks.detect(ALERT_WEBHOOK), "기타 웹훅")
        body += f'<div class="banner">서버 설정 · {legacy} 사용 중 · ALERT_WEBHOOK_URL은 서버에서 관리합니다.</div>'
    hints = {"slack":"Slack 앱에서 채널별 Incoming Webhook URL을 복사하세요.",
             "teams":"Teams 워크플로에서 웹후크 요청을 받을 때 사용하는 HTTP POST URL을 복사하세요.",
             "discord":"채널 설정 → 연동 → 웹후크에서 URL을 복사하세요. 기본 주소와 /slack 주소를 지원합니다.",
             "google":"Google Chat 스페이스의 앱 및 통합에서 수신 웹훅 URL을 복사하세요."}
    body += ('<p class="muted">활성 채널 모두에 발생·복구 및 정책 알림을 보냅니다. 서비스별로 한 곳씩 연결할 수 있습니다. '
             '주소는 관리자 DB에 저장하며 화면에 다시 표시하지 않습니다.</p><div class="grid jobs">')
    for key,label in webhooks.LABELS.items():
        exists = key in saved
        enabled = saved.get(key)
        status = "사용 중" if enabled else "중지됨" if exists else "미설정"
        hidden = csrf + f'<input type="hidden" name="provider" value="{key}">'
        body += (f'<section class="card"><div class="section-heading"><h2>{label}</h2>'
                 f'<span class="tag {"ok" if enabled else "detected"}">{status}</span></div><p class="muted">{hints[key]}</p>'
                 f'<div class="job-actions"><button type="button" class="primary" data-editor="hook-{key}">{"주소 변경" if exists else "연결하기"}</button>')
        if exists:
            body += (f'<form method="post" action="/alerts/channels" class="job-actions">{hidden}'
                     '<button name="action" value="test">테스트 전송</button>'
                     f'<button name="action" value="{"disable" if enabled else "enable"}">{"중지" if enabled else "다시 사용"}</button></form>'
                     f'<details><summary>연결 삭제</summary><form method="post" action="/alerts/channels">{hidden}'
                     '<button name="action" value="delete">주소 삭제 확인</button></form></details>')
        body += (f'</div><dialog class="agent-dialog job" id="hook-{key}" aria-labelledby="title-{key}">'
                 f'<div class="section-heading dialog-head"><h2 id="title-{key}">{label} 연결</h2><button type="button" data-close>닫기 ×</button></div>'
                 f'<p>{hints[key]}</p><form method="post" action="/alerts/channels" autocomplete="off">{hidden}'
                 '<label>웹훅 URL<input name="url" type="password" required maxlength="4096" placeholder="https://…" autocomplete="new-password"></label>'
                 '<p class="muted">저장하면 다음 알림부터 전송됩니다. 테스트 전송은 별도 버튼으로 실행하세요.</p>'
                 '<button class="primary" name="action" value="save">저장 및 사용</button></form></dialog></section>')
    return "알림", body + f'</div>{AGENT_SCRIPT}</main>'


def alert_table(rows):
    deliveries = {}
    if rows:
        with connect() as db:
            for ident,channel,status,attempts in db.execute(
                    "SELECT alert_id,channel,status,attempts FROM webhook_delivery WHERE alert_id BETWEEN ? AND ? ORDER BY channel",
                    (rows[-1]["id"],rows[0]["id"])):
                result = {-2:"연결 변경", -1:"대기", 0:"재시도 예정" if attempts<3 else "실패", 1:"전송"}[status]
                deliveries.setdefault(ident,[]).append(f'{webhooks.LABELS.get(channel,"서버 설정")} · {result}')
    sent = {2: "일부 전송", -1: "대기", None: "웹훅 없음", 1: "전송", 0: "전송 실패"}
    history = "".join(
        f'<tr><td class="nowrap">{fmt_time(r["ts"])}</td><td>{e(ALERT_TITLES.get(r["kind"], r["kind"]))}</td>'
        f'<td><span class="tag {"blocked" if r["state"] == "발생" else "ok"}">{e(r["state"])}</span></td>'
        f'<td>{e(r["message"])}</td><td class="nowrap">{"<br>".join(deliveries.get(r["id"], [])) or sent.get(r["sent"], "")}</td></tr>' for r in rows)
    return ('<div class="scroll"><table><thead><tr><th>시각(KST)</th><th>종류</th><th>상태</th><th>내용</th><th>전송</th></tr></thead>'
            f'<tbody>{history or "<tr><td colspan=5 class=muted>기록 없음</td></tr>"}</tbody></table></div>')


def alerts_history_page(query):
    number = page_number(query)
    with connect() as db:
        total = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        rows = db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ? OFFSET ?", (PAGE_SIZE, (number - 1) * PAGE_SIZE)).fetchall()
    return "알림 기록", (alert_header("/alerts/history") + '<section class="card">'
                       + alert_table(rows) + pager("/alerts/history", {}, "page", number, total) + '</section></main>')


def alerts_page():
    with connect() as db:
        count = len(webhooks.channels(db, ALERT_WEBHOOK))
        total = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        rows = db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (PREVIEW_ROWS,)).fetchall()
    active = "".join(f'<tr><td><span class="tag blocked">{e(ALERT_TITLES[k])}</span></td><td>{e(m)}</td></tr>' for k, m in ALERTS.items())
    body = (
        f'{alert_header("/alerts")}<div class="grid"><section class="card"><h2>현재 상태</h2><table><tbody>'
        f'{active or "<tr><td class=muted>발생 중인 알림이 없습니다.</td></tr>"}</tbody></table></section>'
        '<section class="card"><h2>설정</h2><dl>'
        f'<dt>웹훅</dt><dd><a href="/alerts/channels">{str(count)+"개 사용 중" if count else "채널 연결하기"}</a></dd><dt>점검 주기</dt><dd>{ALERT_INTERVAL}초</dd>'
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
        f'<main><h1>접속 기록</h1><p class="muted">로그인, 내보내기, 허용 IP 변경과 에이전트 설정·수동 실행 기록입니다. {ACCESS_LOG_DAYS // 365}년 보관합니다.</p>'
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
    body = (f'<main><p><a href="/">← 대시보드</a></p><h1>이벤트 상세</h1><section class="card" style="margin-bottom:12px"><dl>'
            f'<dt>시각(KST)</dt><dd>{fmt_time(row["ts"], True)}</dd><dt>결과</dt><dd>{state} 응답 {e(row["status"])}</dd>'
            f'<dt>출발 IP</dt><dd>{e(row["ip"])} <span class="muted">{e(country_label(row["country"]))}</span> {country_policy(row["country"])}</dd><dt>ASN · 사업자</dt><dd>{asn_link(row["ip"])}</dd><dt>Host</dt><dd>{e(row["host"])}</dd>'
            f'<dt>요청</dt><dd>{e(row["method"])} {e(row["path"])}</dd><dt>공격 유형</dt><dd>{e(family(row["rule"]))}</dd>'
            f'<dt>이벤트 ID</dt><dd>{e(row["uid"])}</dd><dt>룰셋</dt><dd>{e(row["crs"])}</dd></dl></section>'
            '<section class="card"><h2>걸린 규칙</h2><div class="scroll"><table><thead><tr><th>규칙</th><th>심각도</th><th>설명</th><th>일치 내용(민감정보 마스킹)</th></tr></thead>'
            f'<tbody>{hits}</tbody></table></div></section></main>')
    return "이벤트 상세", body


LIST_SIZES = ("20", "30", "40", "50")
AGENT_DIALOG = """
for (const opener of document.querySelectorAll('[data-editor]')) {
    const dialog = document.getElementById(opener.dataset.editor);
    const form = dialog.querySelector('form');
    const frequency = form?.elements.frequency;
    function update() {
        if (!frequency) return;
        form.elements.weekday.parentElement.hidden = frequency.value !== 'weekly';
        form.elements.clock.parentElement.hidden = frequency.value === 'manual';
    }
    if (frequency) frequency.onchange = update;
    update();
    opener.onclick = () => dialog.showModal();
    dialog.querySelector('[data-close]').onclick = () => dialog.close();
    dialog.onclose = () => {
        if (dialog.dataset.open === '1') location.replace(dialog.dataset.back || location.pathname);
        else { form?.reset(); update(); }
    };
    if (dialog.dataset.open === '1') {
        dialog.showModal();
        const preview = dialog.querySelector('#preview');
        if (preview) dialog.scrollTop = preview.offsetTop - 80;
    }
}
"""
AGENT_HASH = base64.b64encode(hashlib.sha256(AGENT_DIALOG.encode()).digest()).decode()
AGENT_SCRIPT = f'<script type="text/javascript">{AGENT_DIALOG}</script>'


def agent_tabs(active):
    links = "".join(
        f'<a href="{url}"{" aria-current=page" if url == active else ""}>{label}</a>'
        for url, label in (("/agent", "규칙 점검"), ("/agent/report", "운영 보고서"), ("/agent/harness", "스킬과 하네스"), ("/agent/history", "실행 기록")))
    return f'<nav class="agent-tabs policy-tabs" aria-label="운영 에이전트">{links}</nav>'


def skill_badges(selected):
    return '<div class="skill-badges">' + "".join(
        f'<span>{e(agent.skills.CATALOG[key].name if key in agent.skills.CATALOG else key)}</span>'
        for key in selected) + '</div>'


def instruction_details(plan, evidence, *, draft=False):
    return (f'<details class="card evidence"{" open" if draft else ""}><summary>모델에 전달할 작업 지시문</summary>'
            f'<pre>{e(plan["instructions"])}</pre></details>'
            f'<details class="card evidence"><summary>모델 입력 자료 전체 보기 (JSON)</summary><pre>{e(evidence)}</pre></details>')


def harness_task(task, current):
    items = ""
    for key in agent.skills.AVAILABLE[task]:
        skill = agent.skills.CATALOG[key]
        checked = " checked" if key in current["skills"] else ""
        items += (f'<label class="skill"><input type="checkbox" name="skill_{task}_{key}" value="1"{checked}>'
                  f'<span><strong>{skill.name}</strong><span>{skill.description}</span></span></label>')
    example = ("예시) 중복 ID와 전역 예외를 먼저 제시하고, 항목마다 확인할 화면을 적어 주세요." if task == "review"
               else "예시) 운영팀이 바로 읽을 수 있도록 세 줄로 요약한 뒤 확인 순서를 알려 주세요.")
    return (f'<section class="card skill-task"><fieldset><legend>{agent.TASKS[task]} 스킬</legend>{items}</fieldset>'
            f'<label>작업 지침 · 선택, 최대 {agent.NOTE_LIMIT}자<textarea name="{task}_note" rows="2" '
            f'maxlength="{agent.NOTE_LIMIT}" placeholder="{example}">{e(current["note"])}</textarea></label></section>')


def harness_page(session, query, *, draft=None, preview=None, error=""):
    with connect() as db:
        db.execute("BEGIN")
        saved = agent.harness(db)
        jobs = db.execute("SELECT task,days,target,frequency FROM agent_jobs ORDER BY task DESC").fetchall()
        if preview:
            days = next(job["days"] for job in jobs if job["task"] == preview)
            plan = agent.build_plan(draft, preview)
            evidence = agent.snapshot(db, preview, days, int(time.time()), RULES_FILE, CUSTOM_FILE, plan["skills"])
    config = draft or saved
    note = ""
    if error:
        note = f'<div class="banner danger" role="alert">{e(error)} <a href="/agent/harness">최신 설정 불러오기</a></div>'
    elif preview:
        note = '<div class="banner" role="status">저장 전 미리보기입니다. 모델 호출과 설정 변경은 없습니다.</div>'
    elif query.get("defaults") == "1":
        config = agent.default_harness(saved["revision"])
        note = '<div class="banner">기본 스킬을 선택하고 입력란을 비웠습니다. 저장해야 적용됩니다.</div>'
    elif query.get("saved") == "1":
        note = '<div class="banner ok" role="status">스킬과 하네스를 저장했습니다. 다음에 대기열에 등록되는 작업부터 적용됩니다.</div>'
    cards = "".join(harness_task(t, config[t]) for t in agent.TASKS)
    targets = " · ".join(f'{agent.TASKS[j["task"]]} / {e(j["target"] or "모델 미선택")} ({agent.FREQUENCIES[j["frequency"]]})'
                         for j in jobs)
    buttons = "".join(f'<button name="action" value="preview_{task}" formaction="/agent/harness#preview">{title} 미리보기</button>'
                      for task, title in agent.TASKS.items())
    output = ""
    if preview:
        output = (f'<section id="preview"><h2>{agent.TASKS[preview]} · 최근 {days}일 · 저장 전 미리보기</h2>'
                  '<p>아래는 미리보기 버튼을 누른 시점의 내용입니다. 수정 후에는 미리보기를 다시 눌러 주세요.</p>'
                  f'{skill_badges(plan["skills"])}{instruction_details(plan, evidence, draft=True)}'
                  '<a href="#harness-edit">입력란으로 돌아가기</a></section>')
    displayed = config if query.get("defaults") == "1" else saved
    summary = "".join(
        f'<section class="card"><h2>{title}</h2>{skill_badges(displayed[task]["skills"])}'
        f'<p class="muted">작업 지침</p><pre>{e(displayed[task]["note"] or "지정하지 않음")}</pre></section>'
        for task,title in agent.TASKS.items())
    opened = bool(error or preview or query.get("defaults") == "1")
    return "스킬과 하네스", (
        f'<main class="harness"><h1>운영 에이전트</h1>{agent_tabs("/agent/harness")}{"" if opened else note}'
        f'<section class="card"><div class="section-heading"><h2>공통 운영 규약 · v{saved["revision"]}</h2>'
        '<button type="button" class="primary" data-editor="skills-editor">스킬과 규약 편집</button></div>'
        f'<pre>{e(displayed["common"] or "지정하지 않음")}</pre><p class="muted">{targets}</p></section>'
        f'<div class="grid jobs">{summary}</div>'
        f'<dialog class="agent-dialog wide-editor" id="skills-editor" data-open="{int(opened)}" aria-labelledby="skills-heading">'
        '<div class="section-heading dialog-head"><h2 id="skills-heading">스킬과 규약 편집</h2><button type="button" data-close>닫기 ×</button></div>'
        f'{note if opened else ""}<form id="harness-edit" method="post" action="/agent/harness"><input type="hidden" name="csrf" value="{csrf_token(session)}">'
        f'<input type="hidden" name="revision" value="{config["revision"]}">'
        '<section class="card"><div class="section-heading"><h2>하네스 · 공통 운영 규약</h2>'
        f'<span class="muted">{"기본 설정" if not config["revision"] else "설정 v" + str(config["revision"])}</span></div>'
        '<p>두 작업에 공통으로 적용할 판단 기준과 보고 방식을 정합니다. 스킬은 작업마다 하나 이상 선택하세요.</p>'
        f'<label>공통 규약 · 선택, 최대 {agent.COMMON_LIMIT:,}자<textarea name="common" rows="3" maxlength="{agent.COMMON_LIMIT}" '
        'placeholder="예시) 서비스 장애와 정상 요청 차단 가능성을 우선 검토하세요. 관측한 사실과 추가 확인이 필요한 사항을 구분하세요.">'
        f'{e(config["common"])}</textarea></label>'
        '<p class="privacy">입력한 내용은 실행 시 선택한 모델에 그대로 전달되고 실행 기록에 남습니다. 키, IP 주소, 개인정보, 원문 로그를 넣지 마세요.</p>'
        f'<div class="muted targets">{targets}</div></section>'
        f'<div class="grid jobs">{cards}</div>'
        '<div class="section-heading"><div class="job-actions">' + buttons + '</div>'
        '<div class="job-actions"><a class="button" href="/agent/harness?defaults=1">기본값 불러오기</a>'
        '<button class="primary" name="action" value="save">스킬과 하네스 저장</button></div></div>'
        '<p class="muted">미리보기는 저장된 집계 기간을 사용하며 모델을 호출하지 않습니다. 저장하면 기존 예약에도 적용됩니다. '
        '대기·실행 중인 작업은 기존 설정을 유지합니다. 에이전트는 규칙이나 허용 IP를 수정할 수 없습니다.</p></form>'
        f'{output}</dialog>{AGENT_SCRIPT}</main>')


AGENT_PATHS = {"review": "/agent", "report": "/agent/report"}


def agent_preview(query):
    return agent_page("", query, show_input=True)


def report_panels(db, data, days, now):
    # These local breakdowns are not appended to the model input.
    period = (now - days * 86400, now)
    totals = {}
    for rule, n in db.execute("SELECT rule,COUNT(*) FROM events WHERE ts BETWEEN ? AND ? GROUP BY rule", period):
        key = family(rule or "")
        totals[key] = totals.get(key, 0) + n
    ranked = rank_table("공격 유형별 탐지", "대표 규칙 기준", sorted(totals.items(), key=lambda r: -r[1])[:8], None, {})
    daily = data.get("daily")
    if daily is None:
        daily = db.execute("SELECT date(ts,'unixepoch','+9 hours') day, COUNT(*) detections, SUM(blocked) blocked "
                           "FROM events WHERE ts BETWEEN ? AND ? GROUP BY day", period)
    points = {row["day"]: row for row in daily}
    start = datetime.fromtimestamp(period[0], KST).date()
    labels = [(start + timedelta(days=i)).isoformat() for i in range(days + 1)]
    chart = trend_chart("일별 탐지 및 차단 추이 (KST)", [d[5:] for d in labels], [
        (label, style, [points[d][key] if d in points else 0 for d in labels])
        for label,style,key in (("탐지","s1","detections"),("차단","s2","blocked"))])
    return f'<div class="grid jobs">{chart}{ranked}</div>'


def agent_result(task, last, done):
    title = "최근 AI 점검 결과" if task == "review" else "최근 AI 보고서"
    if done:
        when = fmt_time(done["created"], True)
        excerpt = done["result"][:650] + ("…" if len(done["result"]) > 650 else "")
        result = (f'<a href="/agent/{done["id"]}">전체 보기 →</a></div>'
                  f'<p class="muted">{when} 요청 · {done["days"]}일 집계 · {e(done["target"])} · 조회 기간과 별도</p>'
                  f'<pre>{e(excerpt)}</pre>')
    else:
        result = '</div><p class="muted">아직 완료된 분석이 없습니다. 설정 및 실행에서 모델을 선택해 실행하세요.</p>'
    status = ""
    if last:
        state = last["state"]
        style = {"done":"ok","failed":"blocked"}.get(state,"detected")
        status = (f'<a href="/agent/{last["id"]}">최근 실행 {fmt_time(last["created"], True)}</a> '
                  f'<span class="tag {style}">{agent.STATES[state]}</span>')
    return status, f'<section class="card evidence"><div class="section-heading"><h2>{title}</h2>{result}</section>'


def agent_page(session, query, error="", draft=None, show_input=False):
    if "page" in query and not error and not show_input and "task" not in query:
        return agent_history(query)
    task = choice(query, "task", agent.TASKS, "review")
    base = AGENT_PATHS[task]
    now = int(time.time())
    choices = agent.models()
    with connect() as db:
        db.execute("BEGIN")
        config = agent.harness(db)
        plan = agent.build_plan(config, task)
        job = db.execute("SELECT * FROM agent_jobs WHERE task=?", (task,)).fetchone()
        days = int(choice(query, "days", ("1", "7", "30"), str(job["days"])))
        evidence = agent.snapshot(db, task, days, now, RULES_FILE, CUSTOM_FILE, plan["skills"])
        data = json.loads(evidence)
        last = db.execute("SELECT id,state,created FROM agent_runs WHERE task=? ORDER BY id DESC LIMIT 1", (task,)).fetchone()
        done = db.execute("SELECT id,created,days,target,result FROM agent_runs WHERE task=? AND state='done' ORDER BY id DESC LIMIT 1",
                          (task,)).fetchone()
        panels = report_panels(db, data, days, now) if task == "report" else ""
    controls = "".join(f'<a class="button" href="{base}?days={n}"'
                       f'{" aria-current=true" if n == days else ""}>최근 {n}일</a>' for n in (1, 7, 30))
    ratio = f'{data["blocked"]/data["detections"]:.1%}' if data["detections"] else "—"
    stats = (card(f'{data["detections"]:,}', "탐지 요청") + card(f'{data["blocked"]:,}', "차단 요청")
             + card(ratio, "탐지 대비 차단율") + card(f'{data["unique_clients"]:,}', "출발 IP 수"))
    if task == "review" and "integrity" in plan["skills"]:
        def rule_count(key, label):
            source = data[key]
            if source.get("unreadable"):
                return card("—", label)
            return card(f'{len(source["rules"]):,}' + ("+" if source["truncated"] else ""), label)
        stats = (rule_count("local_custom", "커스텀 규칙") + rule_count("local_exclusions", "예외 파일 규칙")
                 + card(f'{data["detections"]:,}', "탐지 요청") + card(f'{data["blocked"]:,}', "차단 요청"))
    checks = []
    notes = []
    if "rate_limit_events" in data:
        notes.append(f'<p>속도 제한 {data["rate_limit_events"]:,}건 중 로그인 경로 {data["login_rate_limit_events"]:,}건 · 시험 모드 {data["dry_run_events"]:,}건 '
                     f'· 둘 다 해당 {data["login_dry_run_events"]:,}건</p>')
    if "first_half" in data:
        first, second = data["first_half"], data["second_half"]
        notes.append(f'<p>기간 전반 → 후반 · 탐지 {first["detections"]:,} → {second["detections"]:,}건 '
                     f'· 차단 {first["blocked"]:,} → {second["blocked"]:,}건</p>')
    if "alerts" in data:
        summary = " · ".join(f'{e(ALERT_TITLES[kind])} 발생 {r["opened"]}회 / 복구 {r["recovered"]}회'
                             for kind, r in data["alerts"].items())
        notes.append(f'<p><a href="/alerts">알림 이력</a> · {summary or "기간 내 발생·복구 기록 없음"}</p>')
    sections = ""
    if data["blocked"]:
        checks.append(f'<a href="/events?hours={days*24}&amp;state=blocked">차단된 요청 {data["blocked"]:,}건</a>에서 정상 요청이 포함됐는지 확인하세요.')
    if data.get("alerts"):
        for kind, alert in data["alerts"].items():
            if alert["last_state"] == "발생":
                checks.append(f'{e(ALERT_TITLES.get(kind,kind))} 알림의 복구 여부를 <a href="/alerts">알림 화면</a>에서 확인하세요.')
    if "local_custom" in data:
        scope = []
        for key, name in (("local_custom", "커스텀 규칙"), ("local_exclusions", "예외 규칙")):
            source = data[key]
            if source.get("unreadable"):
                checks.append(f"{name} 파일의 경로와 읽기 권한을 확인하세요.")
                scope.append(f'<dt>{name}</dt><dd class="error">파일을 읽을 수 없습니다.</dd>')
                continue
            label = "규칙" if "integrity" in plan["skills"] else "예외를 가진 규칙"
            counts = f'{label} {len(source["rules"])}개'
            if "global_exclusion_count" in source:
                counts += f' · 전역 제외·중지 지시문 {source["global_exclusion_count"]}개'
            if source.get("global_exclusion_count"):
                checks.append(f'{name}의 전역 제외·중지 지시문 {source["global_exclusion_count"]}개가 필요한 범위인지 검토하세요.')
            limit = " · 파일 일부만 집계" if source["truncated"] else ""
            scope.append(f'<dt>{name}</dt><dd>{counts}{limit}</dd>')
        if "duplicate_local_ids" in data:
            if data["duplicate_local_ids"]:
                checks.insert(0, "중복된 로컬 규칙 ID를 정책 화면에서 확인하세요.")
            duplicates = e(", ".join(data["duplicate_local_ids"]) or "없음")
            scope.append(f'<dt>중복 ID</dt><dd>{duplicates}</dd>')
        sections += (f'<section class="card evidence"><h2>로컬 규칙 점검 범위</h2><dl>{"".join(scope)}</dl>'
                     '<p class="muted">정규식과 필드 값은 제외합니다. <a href="/rules">정책 화면에서 원본 예외 확인</a></p></section>')
    if "top_rules" in data:
        rows = "".join(
            f'<tr><td><a href="{e(link("/events", hours=days * 24, rule=r["rule_id"]))}">{e(r["rule_id"])}</a></td>'
            f'<td>{e(family(r["rule_id"]))}</td><td class="num">{r["requests"]:,}</td><td class="num">{r["blocked"]:,}</td></tr>'
            for r in data["top_rules"])
        sections += ('<section class="card evidence"><h2>적중 요청 상위 규칙 · 최대 20개</h2>'
                     '<table><thead><tr><th>규칙 ID</th><th>분류</th><th class="num">탐지</th><th class="num">차단</th></tr></thead>'
                     f'<tbody>{rows or "<tr><td colspan=4 class=muted>이 기간에 적중한 규칙이 없습니다.</td></tr>"}</tbody></table>'
                     '<p class="muted">한 요청에 여러 규칙이 적중할 수 있습니다. 규칙 ID를 누르면 해당 이벤트를 볼 수 있습니다.</p></section>')
    status, result = agent_result(task, last, done)
    if not status:
        status = "실행 기록 없음"
    target = job["target"]
    model = (f'<span class="tag ok">{e(target)}</span>' if target in choices else
             '<span class="tag detected">모델 미선택</span>' if choices and not target else
             '<span class="tag detected">모델 설정 필요</span>')
    due = f'다음 예약 {fmt_time(job["next_run"], True)} KST' if job["next_run"] else "예약 없음"
    note = ""
    if error and not (draft and draft.get("task") == task):
        note = f'<div class="banner danger" role="alert">{e(error)}</div>'
    elif query.get("saved") in ("save","run"):
        message = "설정을 저장하고 실행 대기열에 추가했습니다." if query["saved"] == "run" else "설정을 저장했습니다."
        note = f'<div class="banner ok" role="status">{message}</div>'
    items = "".join(f"<li>{text}</li>" for text in checks)
    heading = "검토가 필요한 항목" if task=="review" else "운영 권고 사항"
    advice = f'<section class="card evidence"><h2>{heading}</h2>'
    advice += f'<ul>{items}</ul>' if items else '<p class="muted">현재 집계에서 추가로 확인할 항목이 없습니다.</p>'
    advice += '<p class="muted">선택한 기간의 집계에 따른 자동 안내입니다.</p></section>'
    insights = f'<section class="card evidence"><h2>주요 보안 이벤트</h2>{"".join(notes)}</section>' if notes else ""
    summary = f'<div class="grid jobs">{advice}{result}</div>'
    return "운영 에이전트", (
        f'<main><h1>운영 에이전트</h1>{agent_tabs(base)}{note}'
        f'<div class="section-heading analysis-tools"><div class="period">{controls}</div>'
        '<div class="job-actions"><button type="button" data-editor="agent-input">입력 자료</button>'
        f'<button type="button" class="primary" data-editor="job-{task}">설정 및 실행</button></div></div>'
        f'<div class="analysis-status">{model}<span>{agent.FREQUENCIES[job["frequency"]]} · {due}</span><span>{status}</span>'
        f'<a href="{base}?days={days}">새로고침</a></div>'
        f'<div class="stats">{stats}</div>{panels}{summary}{sections}{insights}'
        f'<dialog class="agent-dialog wide-editor" id="agent-input" data-open="{int(show_input)}" data-back="{base}?days={days}" aria-labelledby="input-title">'
        f'<div class="section-heading dialog-head"><h2 id="input-title">{agent.TASKS[task]} · 입력 미리보기</h2><button type="button" data-close>닫기 ×</button></div>'
        f'<p>최근 {days}일 · 현재 자료를 서버에서만 집계합니다. 모델을 호출하거나 예약 설정을 변경하지 않습니다. 실제 실행 시 다시 집계합니다.</p>'
        f'<section class="card evidence"><div class="section-heading"><h2>적용 스킬 · 하네스 v{plan["revision"]}</h2>'
        f'<a href="/agent/harness">설정 변경 →</a></div>{skill_badges(plan["skills"])}</section>'
        f'{instruction_details(plan, evidence)}</dialog>'
        f'{agent_form(job, choices, csrf_token(session), config, days, draft, error)}{AGENT_SCRIPT}</main>')


def agent_form(job, choices, csrf, config, days, draft=None, error=""):
    task = job["task"]
    editing = bool(draft and draft.get("task") == task)
    values = dict(job)
    if editing:
        values.update({key:draft[key] for key in ("target","days","frequency","weekday","clock") if key in draft})
    else:
        values["days"] = days

    def select(key, title, options):
        items = "".join(f'<option value="{e(v)}"{" selected" if str(v) == str(values[key]) else ""}>{e(label)}</option>'
                        for v, label in options.items())
        return f'<label>{title}<select name="{key}">{items}</select></label>'

    options = {"": "공급자와 모델 선택", **choices}
    disabled = "" if choices else " disabled"
    notice = ""
    if not choices:
        notice = ('<div class="banner">연결된 모델이 없습니다. 서버의 <code>.env</code>에 공급자 키 또는 Ollama 주소와 '
                  '<code>AGENT_*_MODELS</code>를 설정하세요. 입력 자료는 모델 없이 확인할 수 있습니다.</div>')
    elif job["target"] not in options:
        notice = '<div class="banner">기존 모델을 사용할 수 없습니다. 새 모델을 선택하세요.</div>'
    if days != job["days"] and not editing:
        notice += f'<p class="muted">저장하면 기존 집계 기간 {job["days"]}일을 현재 선택한 기간으로 변경합니다.</p>'
    return (
        f'<dialog class="agent-dialog job" id="job-{task}" data-open="{int(editing)}" data-back="{AGENT_PATHS[task]}" aria-labelledby="title-{task}">'
        f'<div class="section-heading dialog-head"><h2 id="title-{task}">{agent.TASKS[task]} 설정</h2>'
        '<button type="button" data-close>닫기 ×</button></div>'
        + notice + (f'<div class="banner danger" role="alert">{e(error)}</div>' if editing else "")
        + f'<form method="post" action="/agent"><input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="task" value="{task}">'
        f'<input type="hidden" name="revision" value="{config["revision"]}">'
        + select("target", "공급자 · 모델", options)
        + '<div class="fields">' + select("days", "집계 기간", {d: f"최근 {d}일" for d in (1, 7, 30)})
        + select("frequency", "실행 주기", agent.FREQUENCIES)
        + select("weekday", "요일 (매주만 적용)", dict(enumerate("월화수목금토일")))
        + f'<label>예약 시각 (KST)<input name="clock" required type="time" value="{e(values["clock"])}"></label></div>'
        '<p class="muted">실행 시 선택한 모델에 집계 자료와 규약을 전송하며 비용이 발생할 수 있습니다.</p>'
        f'<div class="job-actions"><button name="action" value="save">설정 저장</button>'
        f'<button class="primary" name="action" value="run"{disabled}>저장 후 지금 실행</button></div></form>'
        '</dialog>')


def agent_history(query):
    size = int(choice(query, "size", LIST_SIZES, "20"))
    with connect() as db:
        db.execute("BEGIN")
        total = db.execute("SELECT COUNT(*) FROM agent_runs").fetchone()[0]
        number = min(page_number(query), max(1, (total + size - 1) // size))
        rows = db.execute("SELECT id,created,task,target,requested_by,days,state FROM agent_runs "
                          "ORDER BY id DESC LIMIT ? OFFSET ?", (size, (number - 1) * size)).fetchall()
    history = ""
    for row in rows:
        style = {"done": "ok", "failed": "blocked"}.get(row["state"], "detected")
        issuer = "예약" if row["requested_by"] == "@schedule" else row["requested_by"]
        history += (f'<tr><td class="nowrap">{fmt_time(row["created"], True)}</td>'
                    f'<td><a href="/agent/{row["id"]}?size={size}&amp;page={number}">{agent.TASKS[row["task"]]} · {row["days"]}일</a></td>'
                    f'<td>{e(row["target"])}</td><td>{e(issuer)}</td>'
                    f'<td><span class="tag {style}">{agent.STATES[row["state"]]}</span></td></tr>')
    note = '<div class="banner ok" role="status">설정을 저장하고 실행 대기열에 추가했습니다.</div>' if query.get("saved") == "run" else ""
    sizes = "".join(f'<option value="{n}"{" selected" if int(n) == size else ""}>{n}개</option>' for n in LIST_SIZES)
    return "운영 에이전트", (
        f'<main><h1>운영 에이전트</h1>{agent_tabs("/agent/history")}{note}'
        f'<section class="card"><div class="section-heading"><h2>실행 기록 · {total}건</h2>'
        f'<form method="get" action="/agent/history" class="ip-size"><label>페이지당 <select name="size">{sizes}</select></label>'
        f'<button>적용</button><a class="button" href="/agent/history?size={size}&amp;page={number}">새로고침</a></form></div>'
        f'<p class="muted">최근 {agent.HISTORY}건을 보관합니다. 작업명을 누르면 결과와 입력 자료가 열립니다.</p>'
        '<div class="scroll"><table><thead><tr><th>요청 시각 (KST)</th><th>작업 · 결과 보기</th><th>모델</th><th>요청자</th><th>상태</th></tr></thead>'
        f'<tbody>{history or "<tr><td colspan=5 class=muted>실행한 작업이 없습니다.</td></tr>"}</tbody></table></div>'
        f'{pager("/agent/history", {"size":size}, "page", number, total, size)}</section></main>')


def agent_run_page(run_id, query=None):
    query = query or {}
    back = e(link("/agent/history", size=choice(query, "size", LIST_SIZES, "20"), page=page_number(query)))
    with connect() as db:
        row = db.execute("SELECT * FROM agent_runs WHERE id=?", (run_id,)).fetchone()
    if not row:
        return None
    task = agent.TASKS[row["task"]]
    content = e(row["result"]) or f'처리 중입니다. <a href="/agent/{run_id}">새로고침</a>'
    download = (f'<p><a class="button" href="/agent/{run_id}.txt">결과 다운로드 (.txt)</a></p>'
                if row["state"] == "done" else "")
    if row["plan"]:
        plan = json.loads(row["plan"])
        data = (f'<h2>실행 당시 설정 · 하네스 v{plan["revision"]}</h2>{skill_badges(plan["skills"])}'
                f'<details class="card evidence"><summary>실행 지시문 보기</summary><pre>{e(plan["instructions"])}</pre></details>')
    else:
        data = '<p class="muted">이전 버전의 기록에는 실행 지시문이 없습니다.</p>'
    if row["evidence"]:
        data += f'<details class="card"><summary>모델 입력 자료 보기</summary><pre>{e(row["evidence"])}</pre></details>'
    return "실행 결과", (
        f'<main><p><a href="{back}">← 실행 기록</a></p><h1>{task} · {agent.STATES[row["state"]]}</h1>'
        f'<p class="muted">{fmt_time(row["created"], True)} KST · 최근 {row["days"]}일 · {e(row["target"])}</p>'
        f'<section class="card result">{content}</section>{download}{data}</main>')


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
    body = (f'{policy.page_header("summary")}{banners()}<div class="grid"><section class="card"><h2>적용 상태</h2><dl>'
            f'<dt>동작 모드</dt><dd><span class="tag {"ok" if mode == "On" else "detected"}">{"차단" if mode == "On" else "탐지"}</span> <code>{e(mode)}</code></dd>'
            f'<dt>룰셋</dt><dd>{e(crs)}</dd><dt>요청 전체 상한</dt><dd>{e(env("REQUEST_BODY_LIMIT", "-"))} bytes</dd>'
            f'<dt>파일 외 본문 상한</dt><dd>{e(env("REQUEST_BODY_NOFILES_LIMIT", "-"))} bytes</dd>'
            f'<dt>화면 보관</dt><dd>{RETENTION_DAYS}일, 최대 {MAX_EVENTS:,}건</dd>'
            f'<dt>저장 대상 설정</dt><dd>{destination if ARCHIVE_DAYS else "장기 보관 꺼짐"}</dd>'
            f'<dt>장기 보관(파일)</dt><dd>{archive_text}' + (f' · 상한 초과로 버린 기록 {dropped:,}건' if dropped else "") + '</dd>'
            '<dt>속도 제한</dt><dd><code>.env</code>의 <code>RATE_LIMIT_*</code>, <code>CONN_LIMIT_PER_IP</code></dd></dl></section>'
            '<section class="card"><h2>변경 방법</h2><p class="muted" style="margin-top:0">사용자 정책은 <a href="/policies">정책 목록</a>에서 추가하고 수정합니다. 기본 동작 모드와 CRS 예외는 서버에서 변경합니다. 화면에서는 <a href="/admin-ips">허용 IP</a>와 <a href="/agent">운영 에이전트</a>를 설정합니다. 클라우드 동기화 결과는 서버의 archive-sync.log에서 확인하세요.</p>'
            '<p>모드는 <code>.env</code>의 <code>MODSEC_RULE_ENGINE</code>, 예외 규칙은 <code>rules/before-crs.conf</code>를 수정한 뒤 컨테이너를 재생성합니다. '
            'CRS 예외 변경 이력은 Git 기록으로 관리하고, 정상 요청과 공격 요청을 모두 다시 검증합니다.</p></section></div>'
            f'<section class="card" style="margin-bottom:12px"><h2>예외 규칙 (rules/before-crs.conf)</h2><pre>{e(rules)}</pre></section>'
            '<section class="card"><h2>지금까지 걸린 규칙</h2><div class="scroll"><table><thead><tr><th>규칙</th><th>설명</th><th class="num">건수</th></tr></thead>'
            f'<tbody>{rows or "<tr><td colspan=3 class=muted>기록 없음</td></tr>"}</tbody></table></div></section></main>')
    return "정책", body


# Who was turned away from the admin paths in the last 24 hours and is not on the list now: the person asking for
# access is usually one of these rows, so nobody has to look up their own address.
TURNED_AWAY = ("FROM events e JOIN hits h ON h.event_id = e.id WHERE h.rule = '10110' AND e.ts >= ? "
               "AND e.ip NOT IN (SELECT ip FROM admin_ips WHERE until IS NULL OR until >= ?)")
IP_HISTORY = f"FROM access_log WHERE action IN ({','.join('?' * len(IP_ACTIONS))})"


IP_TABS = {"blocked": "24시간 경로 차단", "allowed": "허용 목록", "history": "최근 변경 이력", "deployed": "배포 목록"}


def ip_view(query):
    return (choice(query, "tab", IP_TABS, "allowed"), int(choice(query, "size", LIST_SIZES, "20")))


def turned_table(rows, size, number):
    body = "".join(
        f'<tr><td class="nowrap"><a class="button" href="{e(link("/admin-ips", ip=r["ip"], tab="blocked", size=size, page=number))}#add">허용</a> {e(r["ip"])} '
        f'<span class="muted">{e(country_label(r["country"]))}</span></td><td class="nowrap">{fmt_time(r["last"])}</td>'
        f'<td>{e(r["path"])}</td><td class="num">{r["n"]:,}</td></tr>' for r in rows)
    return ('<div class="scroll"><table><thead><tr><th>IP</th><th>마지막 시각</th><th>경로</th><th class="num">횟수</th></tr></thead>'
            f'<tbody>{body or "<tr><td colspan=4 class=muted>차단된 접속이 없습니다.</td></tr>"}</tbody></table></div>')


def ip_history_table(rows):
    body = "".join(f'<tr><td class="nowrap">{fmt_time(r["ts"])}</td><td>{e(r["user"])}</td><td>{e(ACTIONS.get(r["action"], r["action"]))}</td>'
                   f'<td>{e(r["detail"])}</td></tr>' for r in rows)
    return ('<div class="scroll"><table><thead><tr><th>시각(KST)</th><th>사용자</th><th>동작</th><th>내용</th></tr></thead>'
            f'<tbody>{body or "<tr><td colspan=4 class=muted>기록 없음</td></tr>"}</tbody></table></div>')


IP_DIALOG = """
const dialog = document.querySelector('#add');
const form = dialog.querySelector('form');
const period = form.elements.period;
const until = form.elements.until;
function showDate() {
    until.disabled = period.value !== 'date';
    until.required = !until.disabled;
    until.parentElement.hidden = until.disabled;
}
period.onchange = showDate;
showDate();
document.querySelector('#open-add').onclick = () => dialog.showModal();
document.querySelector('#close-add').onclick = () => dialog.close();
dialog.onclose = () => {
    if (dialog.dataset.open === '1') location.replace(dialog.dataset.back);
    else { form.reset(); showDate(); }
};
if (dialog.dataset.open === '1') dialog.showModal();
"""
IP_DIALOG_HASH = base64.b64encode(hashlib.sha256(IP_DIALOG.encode()).digest()).decode()


def admin_ips_page(session, error="", prefill="", draft=None, query=None):
    draft = draft or {}
    period_choice = draft.get("period", "permanent")
    today = kst_today()
    query = query or {}
    tab, size = ip_view(query)
    requested = page_number(query)

    def window(total):
        number = min(requested, max(1, (total + size - 1) // size))
        return number, (number - 1) * size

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
    if tab == "deployed":
        total = len(fixed)
        number, offset = window(total)
        cells = "".join(f"<tr><td>{e(ip)}</td></tr>" for ip in fixed[offset:offset + size])
        empty = "배포된 주소가 없습니다." if readable else "배포 목록 파일을 읽을 수 없습니다."
        content = ('<p class="muted">서버 설정으로 허용된 읽기 전용 주소입니다.</p>'
                   '<table><thead><tr><th>IP 또는 대역</th></tr></thead>'
                   f'<tbody>{cells or f"<tr><td>{empty}</td></tr>"}</tbody></table>')
    else:
        with connect() as db:
            db.execute("BEGIN")
            if tab == "blocked":
                args = (int(time.time()) - 86400, today.isoformat())
                total = db.execute(f"SELECT COUNT(DISTINCT e.ip) {TURNED_AWAY}", args).fetchone()[0]
                number, offset = window(total)
                rows = db.execute(f"SELECT e.ip, e.country, COUNT(*) AS n, MAX(e.ts) AS last, e.path {TURNED_AWAY} "
                                  "GROUP BY e.ip ORDER BY last DESC, e.ip LIMIT ? OFFSET ?", args + (size, offset)).fetchall()
                content = ('<p class="muted">최근 24시간 동안 관리자 경로에서 차단된 주소입니다. 요청자를 확인한 뒤 허용하세요.</p>'
                           + turned_table(rows, size, number))
            elif tab == "history":
                total = db.execute(f"SELECT COUNT(*) {IP_HISTORY}", IP_ACTIONS).fetchone()[0]
                number, offset = window(total)
                rows = db.execute(f"SELECT * {IP_HISTORY} ORDER BY id DESC LIMIT ? OFFSET ?", IP_ACTIONS + (size, offset)).fetchall()
                content = ip_history_table(rows)
            else:
                active = "FROM admin_ips WHERE until IS NULL OR until >= ?"
                args = (today.isoformat(),)
                total = db.execute(f"SELECT COUNT(*) {active}", args).fetchone()[0]
                number, offset = window(total)
                rows = db.execute(f"SELECT * {active} ORDER BY until IS NOT NULL, until, ip LIMIT ? OFFSET ?",
                                  args + (size, offset)).fetchall()
                allowed = {r[0] for r in db.execute(f"SELECT ip {active}", args)} if applied else set()
    params = {"tab": tab, "size": size}
    back = e(link("/admin-ips", **params, page=number))
    csrf = (f'<input type="hidden" name="csrf" value="{csrf_token(session)}">'
            f'<input type="hidden" name="tab" value="{tab}"><input type="hidden" name="size" value="{size}">'
            f'<input type="hidden" name="page" value="{number}">')
    if tab == "allowed":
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
        content = ('<p class="muted">관리자 경로와 관리자 API에 접근할 수 있는 주소입니다. 추가·회수는 서버 동기화 후 적용되며 기한이 지난 항목은 자동으로 빠집니다.</p>'
                   '<div class="scroll"><table><thead><tr><th>IP</th><th>누구·어디</th>'
                   '<th>기간</th><th>추가</th><th>상태</th><th></th></tr></thead>'
                   f'<tbody>{body or "<tr><td colspan=6 class=muted>허용된 주소가 없습니다.</td></tr>"}</tbody></table></div>{notes}')
    tabs = "".join(f'<a href="{e(link("/admin-ips", tab=key, size=size))}"'
                   + (' aria-current="page"' if key == tab else "") + f'>{label}</a>' for key, label in IP_TABS.items())
    sizes = "".join(f'<option value="{n}"{" selected" if int(n) == size else ""}>{n}개</option>' for n in LIST_SIZES)
    navigation = pager("/admin-ips", params, "page", number, total, size)
    alert = f'<div class="banner danger" role="alert">{e(error)}</div>' if error else ""
    options = "".join(f'<option value="{k}"{" selected" if k == period_choice else ""}>{v}</option>' for k, v in ADMIN_IP_PERIODS.items())
    return "허용 IP", (
        '<main><div class="section-heading"><h1>관리자 경로 허용 IP</h1><button id="open-add" class="primary" type="button">＋ 허용 추가</button></div>'
        f'<nav class="agent-tabs policy-tabs" aria-label="허용 IP 메뉴">{tabs}</nav>'
        f'<section class="card"><div class="section-heading"><h2>{IP_TABS[tab]} · {total:,}건</h2>'
        f'<form method="get" action="/admin-ips" class="ip-size"><input type="hidden" name="tab" value="{tab}">'
        f'<label>페이지당 <select name="size">{sizes}</select></label><button>적용</button></form></div>'
        f'{content}{navigation}</section>'
        f'<dialog id="add" data-back="{back}" aria-labelledby="add-title" data-open="{int(bool(error or prefill))}">'
        f'<h2 id="add-title">허용 추가</h2>{alert}<form method="post" action="/admin-ips">{csrf}'
        f'<label>IP 또는 대역(/24까지)<input name="ip" required autofocus value="{e(prefill)}" placeholder="203.0.113.5" autocomplete="off"></label>'
        f'<label>누구·어디<input name="note" required maxlength="80" value="{e(draft.get("note",""))}" placeholder="홍길동 재택"></label>'
        f'<label>기간<select name="period">{options}</select></label>'
        f'<label>만료일 (해당 날짜까지 허용)<input type="date" name="until" value="{e(draft.get("until",""))}" min="{today}" max="{today + timedelta(days=ADMIN_IP_MAX_DAYS)}"></label>'
        '<div><button id="close-add" type="button">취소</button> <button class="primary" type="submit">허용 추가</button></div></form></dialog>'
        f'</main><script>{IP_DIALOG}</script>')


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
        script = f"; script-src 'sha256-{policy.SCRIPT_HASH}'; connect-src 'self'" if urlsplit(self.path).path == "/policies" else ""
        if urlsplit(self.path).path in ("/admin-ips", "/admin-ips/history", "/admin-ips/blocked"):
            script = f"; script-src 'sha256-{IP_DIALOG_HASH}'"
        if urlsplit(self.path).path in ("/agent", "/agent/report", "/agent/preview", "/agent/harness", "/alerts/channels"):
            script = f"; script-src 'sha256-{AGENT_HASH}'"
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" + script)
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
        if url.path == "/policies/asn":
            return self.send_body(200, json.dumps(policy.lookup(query.get("q",""))), "application/json")
        download = re.fullmatch(r"/agent/([0-9]{1,18})\.txt", url.path)
        if download:
            with connect() as db:
                row = db.execute("SELECT * FROM agent_runs WHERE id=? AND state='done'", (int(download[1]),)).fetchone()
            if row:
                title = agent.TASKS[row["task"]]
                text = (f'iron-waf · {title}\n{fmt_time(row["created"], True)} KST · 최근 {row["days"]}일 · '
                        f'{row["target"]}\n\n{row["result"]}\n')
                record_access(user, "export", f'{title} #{row["id"]}')
                return self.send_body(200, text, "text/plain; charset=utf-8", filename=f'waf-{row["task"]}-{row["id"]}.txt')
        if url.path == "/export.csv":
            kind, days, name, data = export_csv(query)
            record_access(user, "export", f"{'속도 제한' if kind == 'limited' else '탐지 기록'} {days}일")
            return self.send_body(200, data, "text/csv; charset=utf-8", filename=name)
        pages = {"/": lambda: dashboard(query), "/reports": lambda: reports(query), "/alerts": alerts_page,
                 "/alerts/channels": lambda: channel_page(self.token(), query),
                 "/map": lambda: map_page(query), "/agent/preview": lambda: agent_page(self.token(), query, show_input=True),
                 "/agent/report": lambda: agent_page(self.token(), dict(query, task="report")),
                 "/agent": lambda: agent_page(self.token(), query), "/agent/history": lambda: agent_history(query),
                 "/agent/harness": lambda: harness_page(self.token(), query),
                 "/access": lambda: access_page(query), "/rules": rules_page,
                 "/reputation": lambda: reputation.page(sys.modules[__name__], self.token(), query),
                 "/policies": lambda: policy.page(sys.modules[__name__],self.token(),query),
                 "/admin-ips": lambda: admin_ips_page(self.token(), prefill=query.get("ip", "")[:64], query=query),
                 "/events": lambda: events_page(query), "/alerts/history": lambda: alerts_history_page(query),
                 "/admin-ips/history": lambda: admin_ips_page(self.token(), query=dict(query, tab="history")), "/admin-ips/blocked": lambda: admin_ips_page(self.token(), query=dict(query, tab="blocked"))}
        match = re.fullmatch(r"/(events|agent)/([0-9]{1,18})", url.path)
        result = pages[url.path]() if url.path in pages else None
        if match:
            result = event_page(int(match[2])) if match[1] == "events" else agent_run_page(int(match[2]), query)
        if result:
            return self.send_html(200, page(*result, user=user))
        self.send_html(404, page("없음", '<main><h1>찾을 수 없습니다.</h1><p><a href="/">대시보드로</a></p></main>', user))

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
        if path in ("/reputation", "/alerts/channels", "/policies", "/admin-ips", "/agent", "/agent/harness"):
            return self.post_settings(path)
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


    def post_settings(self, path):
        user = self.current_user()
        if not user:
            return self.redirect("/login")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= 32768:
            return self.send_html(413, page("오류", "<main>요청이 너무 큽니다.</main>", user))
        values = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=path == "/agent/harness")
        form = {k: v[0] for k, v in values.items()}
        if not hmac.compare_digest(form.get("csrf", "").encode(), csrf_token(self.token()).encode()):
            return self.send_html(403, page("오류", f'<main><h1>요청을 확인할 수 없습니다.</h1><p><a href="{path}">돌아가기</a></p></main>', user))
        if path == "/alerts/channels":
            try:
                result = webhooks.change(sys.modules[__name__], form, user)
            except ValueError as error:
                return self.send_html(400, page(*channel_page(self.token(), {}, str(error)), user=user))
            return self.redirect(link(path, saved=result))
        if path == "/reputation":
            try:
                reputation.change(sys.modules[__name__], form, user)
            except ValueError as error:
                result = reputation.page(sys.modules[__name__], self.token(), {}, str(error))
                return self.send_html(400, page(*result, user=user))
            return self.redirect(path)
        if path == "/policies":
            release = form.get("cmd") == "release"
            try:
                policy.change(sys.modules[__name__], form, user)
            except ValueError as error:
                result = policy.page(sys.modules[__name__], self.token(), {"tab":"bans"} if release else {}, form, str(error))
                return self.send_html(400, page(*result, user=user))
            return self.redirect("/policies?tab=bans" if release else "/policies")
        if path == "/agent/harness":
            draft = None
            try:
                action = form.get("action")
                if any(len(v) != 1 for v in values.values()) or action not in ("save", "preview_review", "preview_report"):
                    raise ValueError("잘못된 설정 요청입니다.")
                draft = agent.parse_harness(form)
                for text in (draft["common"], draft["review"]["note"], draft["report"]["note"]):
                    if mask(text) != text or HARNESS_SENSITIVE.search(text):
                        raise ValueError("규약과 지침에 개인정보, IP 주소 또는 인증 정보로 보이는 값이 있습니다. 제거한 뒤 다시 시도하세요.")
                if action != "save":
                    agent.validate_harness(draft)
                    result = harness_page(self.token(), {}, draft=draft, preview=action.removeprefix("preview_"))
                    return self.send_html(200, page(*result, user=user))
                with connect() as db:
                    agent.save_harness(db, draft, user, int(time.time()))
            except ValueError as error:
                result = harness_page(self.token(), {}, draft=draft, error=str(error))
                return self.send_html(400, page(*result, user=user))
            return self.redirect("/agent/harness?saved=1")
        if path == "/agent":
            try:
                with connect() as db:
                    agent.configure(db, form, user, int(time.time()))
            except ValueError as error:
                return self.send_html(400, page(*agent_page(self.token(), {"task": form.get("task","review")}, str(error), form), user=user))
            agent.WAKE.set()
            return self.redirect(link(AGENT_PATHS[form["task"]], saved=form["action"]))
        tab, size = ip_view(form)
        action = form.get("action", "add")
        try:
            if action not in ("add", "remove"):
                raise ValueError("지원하지 않는 허용 IP 작업입니다.")
            ip = parse_admin_ip(form.get("ip", ""))
            if action == "remove":
                with connect() as db:
                    db.execute("DELETE FROM admin_ips WHERE ip = ?", (ip,))
                record_access(user, "ip_remove", ip)
                return self.redirect(link("/admin-ips", tab=tab, size=size, page=page_number(form)))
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
            return self.send_html(400, page(*admin_ips_page(self.token(), str(error), form.get("ip", ""), form, query=form), user=user))
        self.redirect(link("/admin-ips", tab="allowed", size=size))


def newest_geo_file():
    try:
        names = [n for n in os.listdir(GEOIP_DIR) if not n.startswith("asn.") and n.endswith((".csv", ".csv.gz"))]
    except OSError:
        return None
    paths = [os.path.join(GEOIP_DIR, n) for n in names]
    return max(paths, key=os.path.getmtime) if paths else None


def main():
    if sys.argv[1:2] == ["reputation-sync"]:
        return reputation.sync(connect, sys.argv[2:])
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
            if not GEO:
                raise ValueError("no country ranges")
            print(f"country ranges loaded from {os.path.basename(geo_file)}: "
                  f"{len(GEO[4][0]):,} IPv4, {len(GEO[6][0]):,} IPv6", flush=True)
        except (OSError, ValueError, EOFError) as error:
            print(f"country data ignored: {error}", file=sys.stderr, flush=True)
    if ARCHIVE_DAYS:
        os.makedirs(ARCHIVE_DIR, exist_ok=True)
    init_db()
    for path in ("/asn/asn.csv.gz", "/asn/asn.csv"):
        if policy.SOCKET and os.path.isfile(path):
            policy.ASN = load_geo(path, asn=True)
            break
    threading.Thread(target=reputation.scheduler, args=(connect,), daemon=True).start()
    policy.start(sys.modules[__name__])
    threading.Thread(target=ingest_forever, daemon=True).start()
    threading.Thread(target=alert_forever, daemon=True).start()
    threading.Thread(target=agent.run_forever, args=(connect, RULES_FILE, CUSTOM_FILE), daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()


if __name__ == "__main__":
    main()
