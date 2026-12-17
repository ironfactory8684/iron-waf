"""Runtime policies. No generated nginx directives or administrator-supplied code."""

import base64
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import socketserver
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import unquote, unquote_plus

SOCKET = os.getenv("POLICY_SOCKET")
SCRIPT = Path(__file__).with_suffix(".js").read_text(encoding="utf8")
SCRIPT_HASH = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
ASN = {}
PROVIDERS = {}


def provider(code):
    return (
        f"AS{code} · {PROVIDERS.get(code, '사업자 미상')}"
        if code.isdecimal()
        else "ASN 미확인"
    )


def lookup(term):
    needle = term.casefold().strip()[:80]
    code = needle.removeprefix("as")
    results = []
    if code.isdecimal() and code in PROVIDERS:
        results.append([code, provider(code)])
    if needle:
        for key, name in PROVIDERS.items():
            if key != code and (
                needle in name.casefold() or (code.isdecimal() and key.startswith(code))
            ):
                results.append([key, provider(key)])
                if len(results) >= 30:
                    break
    return results


KINDS = {
    "network": "IP / CIDR",
    "country": "국가",
    "asn": "ASN",
    "agent": "User-Agent",
    "rate": "IP별 요청 수",
    "attack": "IP별 공격 탐지 수",
    "query": "쿼리",
    "body": "본문",
}
ACTIONS = {
    "log": "기록",
    "alert": "기록 + 알림",
    "block": "요청 차단",
    "allow": "허용 예외",
    "ban": "IP 임시 차단 + 알림",
}
OPS = {
    "contains": "포함",
    "exact": "일치",
    "rrn": "주민등록번호 형식",
    "url": "HTTP(S) URL",
    "ip": "IP 주소",
}
RRN = re.compile(r"(?<!\d)\d{6}-?[1-8]\d{6}(?!\d)")
IP = re.compile(r"[0-9a-fA-F:.]{2,45}")
URL = re.compile(r"https?://[^\s\"<>]+", re.IGNORECASE)


def init(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS policies(id INTEGER PRIMARY KEY AUTOINCREMENT, config TEXT, revision INTEGER);
    CREATE TABLE IF NOT EXISTS policy_counts(id INTEGER, ip TEXT, start INTEGER, n INTEGER, PRIMARY KEY(id,ip));
    CREATE INDEX IF NOT EXISTS counts_start ON policy_counts(start);
    CREATE TABLE IF NOT EXISTS bans(id INTEGER, ip TEXT, until INTEGER, PRIMARY KEY(id,ip));
    CREATE INDEX IF NOT EXISTS bans_ip ON bans(ip);
    CREATE INDEX IF NOT EXISTS bans_until ON bans(until);
    CREATE TABLE IF NOT EXISTS policy_history(seq INTEGER PRIMARY KEY, ts INTEGER, actor TEXT, action TEXT, detail TEXT);
    CREATE TABLE IF NOT EXISTS policy_events(seq INTEGER PRIMARY KEY, ts INTEGER, id INTEGER, ip TEXT, action TEXT);
    CREATE TRIGGER IF NOT EXISTS trim_policy_events AFTER INSERT ON policy_events BEGIN
        DELETE FROM policy_events WHERE seq <= NEW.seq - 50000;
    END;
    """)


def history(db, actor, action, detail):
    db.execute(
        "INSERT INTO policy_history VALUES(NULL,?,?,?,?)",
        (int(time.time()), actor, action, detail),
    )
    db.execute(
        "DELETE FROM policy_history WHERE seq <= (SELECT max(seq)-10000 FROM policy_history)"
    )


def number(form, key, low, high):
    raw = form.get(key, "")
    if not re.fullmatch("[0-9]{1,12}", raw) or not low <= int(raw) <= high:
        raise ValueError(f"{key} 범위는 {low}~{high}입니다.")
    return int(raw)


def parse(form, app):
    p = parse_rule(form, app)
    p["logic"] = form.get("logic", "AND")
    p["extra"] = []
    if p["logic"] not in ("AND", "OR"):
        raise ValueError("AND 또는 OR을 선택하세요.")
    for n in range(1, 8):
        if not form.get(f"kind{n}"):
            continue
        sub = {key: form.get(f"{key}{n}", "") for key in ("kind", "op", "value")}
        if sub["kind"] in ("attack", "rate"):
            raise ValueError("횟수 조건은 첫 번째에만 지정하세요.")
        if p["kind"] in ("attack", "rate") and p["logic"] != "AND":
            raise ValueError("횟수 집계에 적용할 조건은 AND로 지정하세요.")
        if p["kind"] == "attack" and sub["kind"] not in ("network", "country", "asn"):
            raise ValueError("감사 로그 집계에는 IP, 국가, ASN만 추가할 수 있습니다.")
        rule = parse_rule(
            dict(form, **sub, action="allow" if p["action"] == "allow" else "log"), app
        )
        p["extra"].append({key: rule[key] for key in sub})
    return p


def parse_rule(form, app):
    p = {
        k: form.get(k, "").strip()
        for k in ("name", "kind", "path", "value", "action", "op", "exception")
    }
    k, v, action = p["kind"], p["value"], p["action"]
    if k not in KINDS or action not in ACTIONS or p["op"] not in OPS:
        raise ValueError("조건과 동작을 확인하세요.")
    if (
        not 1 <= len(p["name"]) <= 64
        or not p["path"].startswith("/")
        or len(p["path"]) > 256
    ):
        raise ValueError("이름과 /로 시작하는 경로를 확인하세요.")
    if (
        len(v) > (1200 if k in ("country", "asn") else 256)
        or len(p["exception"]) > 512
        or any(not s.isprintable() for s in p.values())
    ):
        raise ValueError("길이 또는 문자를 확인하세요.")
    p["enabled"] = form.get("enabled") == "1"
    p["priority"] = number(form, "priority", 0, 9999)
    try:
        expiry = (
            datetime.strptime(form["expiry"], "%Y-%m-%dT%H:%M").replace(tzinfo=app.KST)
            if form.get("expiry")
            else None
        )
        p["expires"] = int(expiry.timestamp()) if expiry else 0
        if expiry and not 0 < p["expires"] <= 4102444800:
            raise ValueError
    except (ValueError, OverflowError):
        raise ValueError("만료 시각을 확인하세요.") from None
    if k in ("rate", "attack"):
        if action not in ("ban", "log", "alert"):
            raise ValueError("횟수 조건은 기록, 알림, 임시 차단만 지원합니다.")
        p["limit"] = number(form, "limit", 1, 10000000)
        p["window"] = number(form, "window", 1, 86400)
    elif action == "ban" or (action == "allow" and k in ("query", "body")):
        raise ValueError("임시 차단은 횟수 조건, 허용은 접근 조건에만 사용하세요.")
    if action == "ban":
        p["duration"] = number(form, "duration", 1, 2592000)
    try:
        for net in p["exception"].split():
            ipaddress.ip_network(net)
        if k == "network":
            p["value"] = str(ipaddress.ip_network(v))
    except ValueError:
        raise ValueError("IP 또는 네트워크 시작 주소/CIDR을 확인하세요.") from None
    if k in ("asn", "country"):
        codes = list(dict.fromkeys(v.replace(",", " ").upper().split()))
        if not 1 <= len(codes) <= 100:
            raise ValueError("국가 또는 ASN을 1~100개 선택하세요.")
        if k == "asn":
            codes = [
                str(number({"asn": c.removeprefix("AS")}, "asn", 1, 4294967295))
                for c in codes
            ]
        elif any(not re.fullmatch("[A-Z]{2}", c) for c in codes):
            raise ValueError("국가 코드를 확인하세요.")
        p["value"] = " ".join(codes)
    if p["enabled"] and ((k == "country" and not app.GEO) or (k == "asn" and not ASN)):
        raise ValueError("먼저 해당 IP 범위 DB를 설치하고 admin을 재시작하세요.")
    if k in ("agent", "query", "body") and p["op"] in ("contains", "exact") and not v:
        raise ValueError("비교할 값을 입력하세요.")
    if k in ("rate", "attack") or (
        k in ("agent", "query", "body") and p["op"] not in ("contains", "exact")
    ):
        p["value"] = ""
    if RRN.search(p["value"]) or RRN.search(p["name"]) or RRN.search(p["path"]):
        raise ValueError("실제 주민등록번호 대신 형식 조건을 사용하세요.")
    return p


def change(app, form, user):
    cmd = form.get("cmd")
    ident = number(form, "id", 0, 2**40)
    with app.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if cmd == "release":
            ip = form.get("ip", "")
            if not db.execute(
                "DELETE FROM bans WHERE id=? AND ip=? AND until=?",
                (ident, ip, number(form, "until", 1, 4102444800)),
            ).rowcount:
                raise ValueError("차단 상태가 변경됐습니다.")
            db.execute("DELETE FROM policy_counts WHERE id=? AND ip=?", (ident, ip))
            history(db, user, "수동 해제", f"#{ident} {ip}")
            return
        old = db.execute(
            "SELECT config,revision FROM policies WHERE id=?", (ident,)
        ).fetchone()
        if ident and (not old or old[1] != number(form, "revision", 1, 2**40)):
            raise ValueError("변경된 정책입니다. 새로고침하세요.")
        if cmd == "delete" and old and form.get("confirm") == "1":
            db.execute("DELETE FROM policies WHERE id=?", (ident,))
            history(db, user, "삭제", f"#{ident} {old[0]}")
        elif cmd == "save":
            data = json.dumps(parse(form, app), ensure_ascii=False)
            if old:
                db.execute(
                    "UPDATE policies SET config=?, revision=revision+1 WHERE id=?",
                    (data, ident),
                )
            else:
                if db.execute("SELECT count(*) FROM policies").fetchone()[0] >= 200:
                    raise ValueError("최대 200개까지 등록할 수 있습니다.")
                ident = db.execute(
                    "INSERT INTO policies VALUES(NULL,?,1)", (data,)
                ).lastrowid
            history(db, user, "수정" if old else "등록", f"#{ident} {data}")
        else:
            raise ValueError("삭제 확인을 선택하세요.")
        db.execute("DELETE FROM policy_counts WHERE id=?", (ident,))
        db.execute("DELETE FROM bans WHERE id=?", (ident,))


def matches(p, text):
    op = p["op"]
    if op == "rrn":
        return RRN.search(text)
    if op == "url":
        return URL.search(text)
    if op == "ip":
        for token in IP.finditer(text):
            if "." in token[0] or ":" in token[0]:
                try:
                    return ipaddress.ip_address(token[0])
                except ValueError:
                    pass
        return False
    v = p["value"].casefold()
    return v == text.casefold() if op == "exact" else v in text.casefold()


def rules(db):
    return sorted(
        (
            dict(json.loads(row[1]), id=row[0], revision=row[2])
            for row in db.execute("SELECT * FROM policies")
        ),
        key=lambda p: (p["priority"], p["id"]),
    )


def count(db, p, ip, now):
    n = db.execute(
        """INSERT INTO policy_counts VALUES(?,?,?,1) ON CONFLICT(id,ip) DO UPDATE SET
        n=CASE WHEN start<=? THEN 1 ELSE n+1 END, start=CASE WHEN start<=? THEN ? ELSE start END RETURNING n""",
        (p["id"], ip, now, now - p["window"], now - p["window"], now),
    ).fetchone()[0]
    return n == p["limit"]


def condition(app, rule, addr, ip, fields):
    k = rule["kind"]
    if k == "network":
        return addr in ipaddress.ip_network(rule["value"])
    if k in ("country", "asn"):
        return app.country(ip, ASN if k == "asn" else app.GEO) in rule["value"].split()
    return None if fields[k] is None else bool(matches(rule, fields[k]))


def evaluate(app, db, ip, path, agent="", query="", body="", attack=False, now=None):
    now = int(time.time()) if now is None else now
    addr = ipaddress.ip_address(ip)
    banned = dict(
        db.execute("SELECT id,until FROM bans WHERE ip=? AND until>?", (ip, now))
    )
    for p in rules(db):
        i, k, a = p["id"], p["kind"], p["action"]
        if not p["enabled"] or (p["expires"] and now >= p["expires"]):
            continue
        if i in banned:
            return True
        if not path.startswith(p["path"]) or any(
            addr in ipaddress.ip_network(n) for n in p["exception"].split()
        ):
            continue
        if attack and k != "attack" and a != "allow":
            continue
        counting = k in ("rate", "attack")
        if counting and attack != (k == "attack"):
            continue
        checks = ([] if counting else [p]) + p.get("extra", [])
        fields = {"agent": agent, "query": query, "body": body}
        # Stop as soon as AND is false or OR is true. An unreadable body is
        # indeterminate only when no other condition settles the decision.
        decisive = p.get("logic") == "OR"
        matched = not decisive
        for rule in checks:
            result = condition(app, rule, addr, ip, fields)
            if result is decisive:
                matched = decisive
                break
            if result is None:
                matched = None
        if matched is False:
            continue
        if matched is None:
            if a == "block":
                db.execute(
                    "INSERT INTO policy_events VALUES(NULL,?,?,?,?)",
                    (now, i, ip, "unreadable"),
                )
                return True
            continue
        if counting and not count(db, p, ip, now):
            continue
        if a == "allow":
            return False
        db.execute("INSERT INTO policy_events VALUES(NULL,?,?,?,?)", (now, i, ip, a))
        if a == "ban":
            db.execute("DELETE FROM policy_counts WHERE id=? AND ip=?", (i, ip))
            until = min(now + p["duration"], p["expires"] or 4102444800)
            db.execute("INSERT OR REPLACE INTO bans VALUES(?,?,?)", (i, ip, until))
            history(
                db, "WAF", "자동 차단", f"#{i} {ip} · {app.fmt_time(until, True)}까지"
            )
        if a in ("alert", "ban"):
            message = f"정책 #{i} · {ACTIONS[a]}"
            if not db.execute(
                "SELECT 1 FROM alerts WHERE kind='policy' AND message=? AND ts>?",
                (message, now - 60),
            ).fetchone():
                app.webhooks.enqueue(db, app.ALERT_WEBHOOK, now, "policy", "발생", message)
        if a in ("block", "ban"):
            return True
    return False


def request_path(path):
    decoded = unquote(path)
    normalized = posixpath.normpath("/" + decoded.lstrip("/"))
    return (
        normalized + "/" if normalized != "/" and decoded.endswith("/") else normalized
    )


class Gate(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def do_POST(self):
        app = self.server.app
        length = int(self.headers.get("Content-Length", "0"))
        limit = int(os.getenv("REQUEST_BODY_NOFILES_LIMIT", "1048576"))
        raw = self.rfile.read(min(length, limit))
        if len(raw) != min(length, limit):
            self.send_error(400)
            return
        remaining = length - len(raw)
        while remaining:
            part = self.rfile.read(min(remaining, 65536))
            if not part:
                self.send_error(400)
                return
            remaining -= len(part)
        body = raw.decode("utf8", "replace")
        if (
            length > limit
            or self.headers.get("Content-Encoding", "identity") != "identity"
        ):
            body = None
        elif self.headers.get_content_type() == "application/x-www-form-urlencoded":
            body = unquote_plus(body)
        path, _, query = self.path.partition("?")
        with app.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            block = evaluate(
                app,
                db,
                self.headers["X-Client"],
                request_path(path),
                self.headers.get("X-Agent", ""),
                unquote_plus(query),
                body,
            )
        self.send_response(403 if block else 418)
        self.send_header("Content-Length", "0")
        self.end_headers()


class PolicyServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 128
    slots = threading.BoundedSemaphore(8)

    def process_request(self, request, client_address):
        self.slots.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def start(app):
    if not SOCKET:
        return
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    server = PolicyServer(SOCKET, Gate)
    server.app = app
    threading.Thread(target=server.serve_forever, daemon=True).start()


def cleanup(app):
    now = int(time.time())
    with app.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        for i, ip in db.execute("SELECT id,ip FROM bans WHERE until<=?", (now,)):
            history(db, "WAF", "만료", f"#{i} {ip}")
        db.execute("DELETE FROM bans WHERE until<=?", (now,))
        db.execute("DELETE FROM policy_counts WHERE start<=?", (now - 86400,))


TABS = {
    "summary": ("/rules", "정책 요약"),
    "rules": ("/policies", "정책 목록"),
    "bans": ("/policies?tab=bans", "차단 중인 IP"),
    "events": ("/policies?tab=events", "정책 이벤트 이력"),
    "history": ("/policies?tab=history", "변경 이력"),
}


def page_header(active):
    links = "".join(
        f'<a href="{url}"'
        + (' aria-current="page"' if active == key else "")
        + f">{label}</a>"
        for key, (url, label) in TABS.items()
    )
    return (
        '<main><h1>정책</h1>'
        f'<nav class="agent-tabs policy-tabs" aria-label="정책 메뉴">{links}</nav>'
    )


def page(app, session, query, draft=None, error=""):
    e = app.e
    now = int(time.time())
    csrf = f'<input type="hidden" name="csrf" value="{e(app.csrf_token(session))}">'
    active = query.get("tab", "rules")
    if active not in TABS or active == "summary":
        active = "rules"
    header = page_header(active)
    if error and active != "rules":
        header += f'<p role="alert" class="error">{e(error)}</p>'

    def table(title, headers, rows):
        th = "".join(f"<th>{h}</th>" for h in headers)
        tr = "".join(
            "<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in rows
        )
        if not tr:
            tr = f'<tr><td colspan="{len(headers)}" class="muted">기록 없음</td></tr>'
        return f'<section class="card"><h2>{title}</h2><div class="scroll"><table><thead><tr>{th}</tr></thead><tbody>{tr}</tbody></table></div></section>'

    with app.connect() as db:

        def records(key, columns, source, order, args=()):
            total = db.execute(f"SELECT count(*) FROM {source}", args).fetchone()[0]
            page_no = min(app.page_number(query, key), max(1, (total + 99) // 100))
            data = db.execute(
                f"SELECT {columns} FROM {source} ORDER BY {order} LIMIT 100 OFFSET ?",
                (*args, (page_no - 1) * 100),
            ).fetchall()
            return data, app.pager(
                "/policies", {"tab": active}, key, page_no, total, 100
            )

        if active == "bans":
            bans, ban_nav = records(
                "bans", "id,ip,until", "bans WHERE until>?", "until,id,ip", (now,)
            )
            content = table(
                TABS[active][1],
                ["정책", "IP", "해제 예정(KST)", "관리"],
                (
                    (
                        i,
                        e(addr),
                        app.fmt_time(until, True),
                        f'<form method="post" action="/policies">{csrf}<input type="hidden" name="id" value="{i}"><input type="hidden" name="ip" value="{e(addr)}"><input type="hidden" name="until" value="{until}"><button name="cmd" value="release">해제</button></form>',
                    )
                    for i, addr, until in bans
                ),
            )
            return "사용자 정책", header + content + ban_nav + "</main>"
        if active == "events":
            events, event_nav = records(
                "events", "ts,id,ip,action", "policy_events", "seq DESC"
            )
            content = table(
                TABS[active][1],
                ["시각(KST)", "정책", "IP", "처리"],
                (
                    (
                        app.fmt_time(ts),
                        i,
                        e(addr),
                        ACTIONS.get(action, "검사 불가 · 차단"),
                    )
                    for ts, i, addr, action in events
                ),
            )
            return "사용자 정책", header + content + event_nav + "</main>"
        if active == "history":
            changes, history_nav = records(
                "history", "ts,actor,action,detail", "policy_history", "seq DESC"
            )
            content = table(
                TABS[active][1],
                ["시각(KST)", "담당", "작업", "상세"],
                (
                    (app.fmt_time(ts), e(user), e(action), e(detail))
                    for ts, user, action, detail in changes
                ),
            )
            return "사용자 정책", header + content + history_nav + "</main>"
        items = rules(db)
    current = next((p for p in items if str(p["id"]) == query.get("edit")), {})
    form = dict(draft if draft is not None else current)
    if not form:
        for key, kind in (("country", "country"), ("asn", "asn"), ("ip", "network")):
            if query.get(key):
                form.update(
                    kind=kind,
                    value=query[key][:64],
                    action="block",
                    name=KINDS[kind] + " 차단",
                )
                break
    for n, rule in enumerate(form.get("extra", []), 1):
        form.update({f"{key}{n}": value for key, value in rule.items()})
    auto_open = bool(form or error or query.get("new"))

    def editor(n):
        suffix = str(n) if n else ""
        kinds = (
            KINDS
            if not n
            else {k: v for k, v in KINDS.items() if k not in ("rate", "attack")}
        )
        hidden = "hidden" if n and not form.get("kind" + suffix) else ""
        remove = '<button type="button" class="remove">삭제</button>' if n else ""
        return f"""<fieldset class="criterion" {hidden}><legend>조건 {n + 1}</legend>
        <div class="inputs">{select("kind" + suffix, "검사 대상", kinds)}
        <div class="comparison">{select("op" + suffix, "비교 방식", OPS)}</div>
        <div class="literal">{field("value" + suffix, "비교값", extra="maxlength=1200")}</div>
        {remove}</div><div class="picker" hidden><label>검색<input type="search" autocomplete="off"></label>
        <div class="choices"></div><div class="picked"></div></div></fieldset>"""

    def field(key, label, default="", kind="text", extra=""):
        return f'<label>{label}<input type="{kind}" name="{key}" value="{e(form.get(key, default))}" {extra}></label>'

    def select(key, label, choices, default=""):
        options = "".join(
            f'<option value="{k}" {"selected" if form.get(key, default) == k else ""}>{v}</option>'
            for k, v in choices.items()
        )
        return f'<label>{label}<select name="{key}">{options}</select></label>'

    def row(p):
        state = (
            "꺼짐"
            if not p["enabled"]
            else "만료"
            if 0 < p["expires"] <= now
            else "켜짐"
        )

        def describe(r):
            k = r["kind"]
            if k == "country":
                value = ", ".join(app.country_label(c) for c in r["value"].split())
            elif k == "asn":
                value = ", ".join(provider(c) for c in r["value"].split())
            elif "limit" in r:
                value = f"{r['limit']}회 / {r['window']}초"
            else:
                value = (
                    r["value"] if k == "network" else OPS[r["op"]] + " " + r["value"]
                )
            return e(KINDS[k] + " · " + value)

        condition = (" <b>" + p.get("logic", "AND") + "</b> ").join(
            describe(r) for r in [p] + p.get("extra", [])
        )
        return (
            p["priority"],
            f'<a href="/policies?edit={p["id"]}#edit">#{p["id"]} {e(p["name"])}</a>',
            e(p["path"]),
            condition,
            ACTIONS[p["action"]],
            state,
            app.fmt_time(p["expires"], True) if p["expires"] else "상시",
        )

    status = (
        "실시간 적용 중 · 관리자 중단 시 요청도 중단됩니다."
        if SOCKET
        else "설정만 저장됩니다. 적용하려면 compose.policy.yaml을 추가하세요."
    )
    enabled = "checked" if form.get("enabled") in (True, "1") else ""
    expires = (
        form.get("expiry", "")
        if draft
        else (
            app.fmt_time(form["expires"], True).replace(" ", "T")[:16]
            if form.get("expires")
            else ""
        )
    )
    delete = (
        '<label><input type="checkbox" name="confirm" value="1">삭제 확인</label><button name="cmd" value="delete">삭제</button>'
        if form.get("id") and form.get("id") != "0"
        else ""
    )
    countries = {c: r[0] for c, r in app.WORLD.items() if re.fullmatch("[A-Z]{2}", c)}
    countries.update(
        {k: v for k, v in app.COUNTRY_NAMES.items() if re.fullmatch("[A-Z]{2}", k)}
    )
    selected = {
        c: provider(c)
        for key, kind in form.items()
        if key.startswith("kind") and kind == "asn"
        for c in form.get("value" + key[4:], "").split()
        if c.isdecimal()
    }
    body = (
        header
        + f"""<p><button type="button" class="primary" id="new-policy">＋ 새 정책</button></p>
    <section class="card"><strong>{status}</strong>
    <p>GeoIP {"연결" if app.GEO else "없음"} · ASN {"연결" if ASN else "없음"} · 차단은 CRS 탐지 모드에서도 적용됩니다.</p>
    <p>우선순위 숫자가 작을수록 먼저 실행합니다. 동순위는 등록순입니다. 허용과 차단은 이후 사용자 정책 평가를 종료합니다. 기존 WAF 규칙은 유지됩니다.</p></section>
    {table("정책 목록 · 이름을 눌러 수정", ["순위", "정책", "경로 시작", "조건", "처리", "상태", "만료(KST)"], map(row, items))}
    <dialog id="edit" data-countries="{e(json.dumps(countries))}" data-providers="{e(json.dumps(selected))}" aria-labelledby="editor-title" data-open="{int(auto_open)}">
    <div class="section-heading"><h2 id="editor-title">{"정책 수정" if form.get("id") and form.get("id") != "0" else "새 정책"}</h2><button type="button" id="close-editor">닫기 ×</button></div>
    <strong role="alert">{e(error)}</strong>
    <form class="policy-editor" method="post" action="/policies#edit">{csrf}
    <input type="hidden" name="id" value="{e(form.get("id", 0))}"><input type="hidden" name="revision" value="{e(form.get("revision", 0))}">
    <div class="filter">{field("name", "정책 이름", "", extra="required maxlength=64")}
    {field("priority", "우선순위", 100, "number", "min=0 max=9999 required")}
    {field("path", "경로 시작", "/", extra="required")}
    {field("expiry", "만료(KST) · 비우면 상시", expires, "datetime-local")}</div>
    <div class="filter">{select("logic", "조건 결합", {"AND": "AND · 모두 일치", "OR": "OR · 하나 이상 일치"})}
    <button type="button" id="add-condition">＋ 조건 추가</button></div>
    {"".join(editor(n) for n in range(8))}
    <div class="filter">
    <div class="frequency">{field("limit", "도달 횟수", 1000, "number")}{field("window", "집계 초", 60, "number")}</div>
    {select("action", "처리", ACTIONS, "log")}
    <div class="duration">{field("duration", "차단 초", 600, "number")}</div></div>
    <p class="muted">횟수 조건은 기록·알림·IP 임시 차단을 지원합니다. 임시 차단은 모든 경로에 적용됩니다. 정책을 수정하면 해당 집계와 임시 차단이 초기화됩니다.</p>
    <p class="muted">쿼리와 본문은 전체 문자열을 비교합니다. 본문 차단 규칙이 적용되는 경로에서는 검사 한도 초과 또는 압축 본문을 거부합니다. 비교값에 실제 개인정보를 입력하지 마세요.</p>
    <div class="filter">{field("exception", "제외 IP·CIDR (공백 구분)")}
    <label><input type="checkbox" name="enabled" value="1" {enabled}>활성화</label>
    <button class="primary" name="cmd" value="save">저장</button>{delete}</div></form></dialog>
    """
    )
    return "사용자 정책", body + f"</main><script>{SCRIPT}</script>"
