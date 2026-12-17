#!/usr/bin/env python3
"""Exercise the real WAF with a disposable origin; never targets production."""
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
RESULTS = []


def check(condition, label):
    if not condition:
        raise RuntimeError(label)
    RESULTS.append(label)
    print(f"PASS {label}", flush=True)


def load_tests_module(name):
    return load_tests_module_path(ROOT / "tests" / f"{name}.py")


def load_tests_module_path(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def login_burst(send, count=14):
    """Fire login attempts faster than the 10r/m + burst 10 bucket allows; return the status codes."""
    body = json.dumps({"email": "member@example.test", "password": "wrong-password"})
    return [send("/api/auth/v1/client/sign-in", "POST", body, {"Content-Type": "application/json"})[0] for _ in range(count)]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def lb_checks(base_env, output):
    """Run the LB overlay in its own project and network, in blocking mode."""
    project = "waf-lb-test-" + uuid.uuid4().hex[:8]
    env = dict(base_env, SERVER_NAME="app.test www.app.test", MODSEC_RULE_ENGINE="On",
               NGINX_ALWAYS_TLS_REDIRECT="off", LB_CIDR_1="172.30.99.8/29", LB_CIDR_2="172.30.98.0/24",
               HTTP_PORT=str(free_port()))
    env.pop("TLS_CERT_FILE", None)
    env.pop("TLS_KEY_FILE", None)
    compose = ["docker", "compose", "--env-file", "/dev/null", "-p", project, "-f", "compose.yaml",
               "-f", "compose.demo.yaml", "-f", "compose.lb.yaml", "-f", "tests/compose.lb-test.yaml"]

    def dc(*args):
        result = subprocess.run(compose + list(args), cwd=ROOT, env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode:
            raise RuntimeError(f"{' '.join(compose + list(args))}\n{result.stdout}")
        return result.stdout

    def probe(client, path, headers=None, host="app.test", body=None):
        extra = ["POST", json.dumps(body, ensure_ascii=False)] if body is not None else []
        out = dc("exec", "-T", client, "python", "-B", "/app/lb_probe.py", host, path, json.dumps(headers or {}), *extra)
        return json.loads(out)

    def forwarded(client, headers):
        return {k.lower(): v for k, v in json.loads(probe(client, "/headers", headers)["body"])["headers"].items()}

    browser = {"User-Agent": "WAF-Test/1.0", "Accept": "application/json"}
    try:
        dc("up", "-d", "--wait", "--wait-timeout", "120")
        check("successful" in dc("exec", "-T", "waf", "nginx", "-t"), "LB: Nginx configuration valid")
        check("proxy_read_timeout 3600s" in dc("exec", "-T", "waf", "nginx", "-T"), "LB: streaming read timeout applied")
        waf_id = dc("ps", "-q", "waf").strip()
        bindings = json.loads(subprocess.check_output(["docker", "inspect", waf_id], env=env, text=True))[0]["HostConfig"]["PortBindings"]
        check(list(bindings) == ["8080/tcp"], "LB: only the private HTTP port is published")

        seen = forwarded("fake-lb", dict(browser, **{"X-Forwarded-For": "203.0.113.99, 198.51.100.7", "X-Forwarded-Proto": "https"}))
        check(seen["x-forwarded-for"] == "198.51.100.7" and seen["x-real-ip"] == "198.51.100.7",
              "LB: client IP is the last address appended by the LB, earlier values discarded")
        check(seen["x-forwarded-proto"] == "https" and seen["x-forwarded-port"] == "443", "LB: HTTPS and port preserved")
        seen = forwarded("fake-lb", dict(browser, **{"X-Forwarded-For": "198.51.100.7, 172.30.99.11"}))
        check(seen["x-forwarded-for"] == "198.51.100.7", "LB: trusted range addresses skipped")
        seen = forwarded("outsider", dict(browser, **{"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"}))
        check(seen["x-forwarded-for"] == "172.30.99.40" and seen["x-forwarded-proto"] == "http",
              "LB: forwarding headers from an untrusted peer are ignored")

        listed = dict(browser, **{"X-Forwarded-For": "198.51.100.7"})
        check(probe("fake-lb", "/admin/program", listed)["status"] == 200
              and probe("fake-lb", "/api/staff/v1/admin/sign-in", listed)["status"] == 200,
              "LB: admin paths allowed for a listed client IP")
        check(probe("fake-lb", "/admin", dict(browser, **{"X-Forwarded-For": "198.51.100.8"}))["status"] == 403,
              "LB: admin paths blocked for an unlisted client IP")
        check(probe("fake-lb", "/admin", dict(browser, **{"X-Forwarded-For": "198.51.100.7, 203.0.113.5"}))["status"] == 403,
              "LB: a listed IP placed before the real client does not unlock admin paths")
        check(probe("outsider", "/admin", listed)["status"] == 403,
              "LB: a listed IP sent by an untrusted peer does not unlock admin paths")

        corpus = load_tests_module("editor_corpus")
        post = dict(browser, **{"Content-Type": "application/json"})
        admin, member = dict(post, **{"X-Forwarded-For": "198.51.100.7"}), dict(post, **{"X-Forwarded-For": "198.51.100.8"})
        notice, project = "/api/notice/v1/admin/notice", "/api/program/v1/client/project"
        check(probe("fake-lb", notice, admin, body={"title": "공지", "content": corpus.EDITOR_HTML})["status"] == 200
              and probe("fake-lb", "/api/newsletter/v1/admin/newsletter", admin,
                        body={"title": "뉴스레터", "content": corpus.NEWSLETTER_HTML})["status"] == 200,
              "Exception: admin editor HTML allowed")
        check(probe("fake-lb", project, member, body={"programName": "협업", "markupContent": corpus.EDITOR_HTML})["status"] == 200,
              "Exception: member program editor HTML allowed")
        check(all(probe("fake-lb", path, who, body={"title": "x", field: xss})["status"] == 403
                  for path, who, field in ((notice, admin, "content"), (project, member, "markupContent")) for xss in corpus.XSS),
              f"Exception: {len(corpus.XSS)} XSS variants still blocked in editor fields")
        check(probe("fake-lb", notice, admin, body={"title": corpus.EDITOR_HTML, "content": "x"})["status"] == 403,
              "Exception: other fields keep full XSS inspection")
        check(probe("fake-lb", "/api/member/v1/client/company", member, body={"content": corpus.EDITOR_HTML})["status"] == 403,
              "Exception: other endpoints keep full XSS inspection")
        check(probe("fake-lb", notice, admin, body={"content": corpus.DATA_URI_FIGURE})["status"] == 403,
              "Exception: base64 image fallback still blocked (known limitation)")
        chat = "/api/assistant/v1/client/chatbot/messages"
        check(probe("fake-lb", chat, member, body={"chatSessionId": "s1", "message": corpus.AI_SECURITY_QUESTION})["status"] == 200,
              "Exception: AI security question allowed")
        check(probe("fake-lb", chat, member, body={"chatSessionId": "s1", "message": "1' UNION SELECT password FROM members--"})["status"] == 403
              and probe("fake-lb", chat, member, body={"chatSessionId": "s1", "message": "<script>alert(1)</script>"})["status"] == 403,
              "Exception: SQLi and XSS in AI messages still blocked")
        check(probe("fake-lb", "/api/inquiry/v1/client/inquiry", member, body={"message": corpus.AI_SECURITY_QUESTION})["status"] == 403,
              "Exception: AI exception limited to chat endpoints")

        for host in ("172.30.99.2", "app.test"):
            result = probe("fake-lb", "/healthz", host=host)
            check(result["status"] == 200, f"LB: bare health check passes in blocking mode (Host {host})")
        check(probe("fake-lb", "/", browser, host="evil.invalid")["status"] == 421, "LB: unknown host still rejected")
        check(probe("fake-lb", "/", browser, host="www.app.test")["status"] == 200, "LB: second server name accepted")

        attack = "/search?" + urlencode({"q": "' OR 1=1 UNION SELECT password FROM users--"})
        headers = dict(browser, **{"X-Forwarded-For": "198.51.100.7", "X-Test-ID": "lb-block"})
        check(probe("fake-lb", attack, headers)["status"] == 403, "LB: attack blocked")
        check(not json.loads(probe("fake-lb", "/seen/lb-block", browser)["body"])["seen"], "LB: blocked attack never reaches origin")
        check("198.51.100.7" in dc("logs", "--no-color", "waf"), "LB: audit log records the real client IP")

        result = probe("fake-lb", "/api/member/v1/admin/account/honey", listed)
        logs = dc("logs", "--no-color", "waf")
        check(result["status"] == 200 and 'id "10132"' in logs and 'id "10131"' not in logs and "WAF-Honey-7c2e9a" not in logs,
              "Admin-path honeytoken counted for bulk-access watch (10132), delivered, no excerpt")

        env["NGINX_ALWAYS_TLS_REDIRECT"] = "on"
        dc("up", "-d", "--wait", "--wait-timeout", "120")
        result = probe("fake-lb", "/r?x=1", dict(browser, **{"X-Forwarded-Proto": "http"}))
        check(result["status"] == 308 and result["location"] == "https://app.test/r?x=1", "LB: HTTP request redirected to HTTPS")
        check(probe("fake-lb", "/r", dict(browser, **{"X-Forwarded-Proto": "https"}))["status"] == 200, "LB: HTTPS request has no redirect loop")
    finally:
        try:
            (output / "containers-lb.log").write_text(dc("logs", "--no-color"))
        finally:
            dc("down", "--remove-orphans")


def unit_checks(admin, output):
    """In-process checks of admin helpers that the containers cannot exercise with real addresses."""
    ranges = output / "geo-unit.csv"
    ranges.write_text("ip_start,ip_end,country\n1.0.0.0,1.0.0.255,AU\n175.192.0.0,175.223.255.255,KR\n"
                      "2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n")
    admin.GEO = admin.load_geo(str(ranges))
    check(admin.country("175.200.1.2") == "KR" and admin.country("1.0.0.255") == "AU" and admin.country("2001:200::1") == "JP"
          and admin.country("::ffff:175.200.1.2") == "KR", "Geo: IPv4, IPv6 and mapped addresses resolved")
    check(admin.country("8.8.8.8") == "" and admin.country("10.1.2.3") == "-" and admin.country("not-an-ip") == "",
          "Geo: unknown, private and invalid addresses labelled")
    ranges.write_text("1.0.1.0,1.0.1.255,AU\n1.0.0.0,1.0.0.255,AU\n")
    try:
        admin.load_geo(str(ranges))
        unsorted = False
    except ValueError:
        unsorted = True
    check(unsorted, "Geo: unsorted range file refused")
    ranges.unlink()
    admin.GEO = {}
    check(admin.safe_cell("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")" and admin.safe_cell("@SUM(1)").startswith("'")
          and admin.safe_cell("/path") == "/path", "Export: spreadsheet formulas neutralized")
    check(admin.parse_users("a1=scrypt:aa:bb, b.2=scrypt:cc:dd") == {"a1": "scrypt:aa:bb", "b.2": "scrypt:cc:dd"},
          "Admin: per-user accounts parsed")
    for bad in ("Alice=scrypt:a:b", "x=plain", "a1=scrypt:a:b,a1=scrypt:c:d"):
        try:
            admin.parse_users(bad)
            refused = False
        except ValueError:
            refused = True
        check(refused, f"Admin: invalid account entry refused ({bad.split('=')[0]})")
    check(admin.family("942100") == "SQL 주입" and admin.family("10120") == "위험 파일 업로드" and admin.family("10122") == "위험 파일 업로드" and admin.family("10131") == "개인정보 유출 의심" and admin.family("999") == "기타",
          "Report: rule IDs mapped to attack types")
    teams = admin.alert_payload("https://prod-07.koreacentral.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke", "t")
    check(admin.alert_payload("https://hooks.slack.com/services/x", "t") == {"text": "t"}
          and teams["attachments"][0]["content"]["body"][0]["text"] == "t"
          and admin.alert_payload("https://evil.example/logic.azure.com", "t") == {"text": "t"},
          "Alert: Slack text payload by default, Adaptive Card for Teams workflow hosts")

    def stored_path(uri):
        event = admin.parse_event(json.dumps({"transaction": {
            "client_ip": "198.51.100.9", "time_stamp": "Tue Dec 15 10:00:00 2026", "unique_id": "u",
            "request": {"method": "GET", "uri": uri}, "response": {"http_code": 403},
            "messages": [{"message": "XSS", "details": {"ruleId": "941100"}}]}}))[0]
        return event and event["path"]
    check([stored_path(u) for u in ("//x/healthz?q=1", "//[/search?q=1", "//admin/users", "/healthz?q=1")]
          == ["//x/healthz", "//[/search", "//admin/users", None], "Ingest: odd request URIs cannot hide an attack from the records")
    started = time.perf_counter()
    for unit in ("a", "-eyJ", "a.", "1"):
        admin.mask(unit * (64000 // len(unit)))
    check(time.perf_counter() - started < 1, "Ingest: masking stays linear on long attacker input")
    check(admin.mask("x hong@example.com eyJhbGci.eyJzdWIi.c2ln 010-1234-5678") == "x [이메일] [토큰] [전화번호]",
          "Ingest: emails, tokens and phone numbers masked")

    # Temporary admin IPs: the host script only rewrites the lines below its marker in the mounted list.
    app = output / "admin-ip-unit"
    (app / "rules").mkdir(parents=True, exist_ok=True)
    listed = app / "rules" / "admin-ips.txt"
    listed.write_text("198.51.100.7\n")
    os.environ["APP_DIR"] = str(app)
    tool = load_tests_module_path(ROOT / "scripts" / "admin_ip.py")
    del os.environ["APP_DIR"]
    tool.active_ips = lambda: ["203.0.113.5", "0.0.0.0/0", "203.0.0.0/16", "not-an-ip", "203.0.113.9/32"]
    inode = listed.stat().st_ino
    check(tool.sync(reload=False) and listed.read_text() == f"198.51.100.7\n{tool.MARK}\n203.0.113.5\n203.0.113.9\n"
          and listed.stat().st_ino == inode and not tool.sync(reload=False),
          "Admin IPs: UI entries written in place below the marker, wide and malformed ones dropped")
    listed.write_text("198.51.100.7\n198.51.100.8\n")  # A deploy copies the Git list over the active file.
    tool.active_ips = lambda: ["203.0.113.5"]
    check(tool.sync(reload=False) and listed.read_text().splitlines() == ["198.51.100.7", "198.51.100.8", tool.MARK, "203.0.113.5"],
          "Admin IPs: temporary entries re-applied after a deploy replaces the list")
    tool.active_ips = lambda: []
    check(tool.sync(reload=False) and listed.read_text() == "198.51.100.7\n198.51.100.8\n", "Admin IPs: expired or removed entries leave the list")
    nginx_list = app / "admin-allowlist.conf"  # As an external job might write it
    nginx_list.write_text("# Managed elsewhere.\nallow 198.51.100.20; # office\nallow 198.51.100.21;\nallow 198.51.100.20;\n"
                          "allow 203.0.113.0/24; # team\nallow 0.0.0.0/0;\nallow all;\ndeny all;\n")
    (app / ".env").write_text(f"SERVER_NAME=x\nADMIN_IPS_NGINX_FILE='{nginx_list}'\n")
    tool.active_ips = lambda: ["203.0.113.5"]
    check(tool.sync(reload=False) and listed.read_text().splitlines()[0].startswith("#")
          and listed.read_text().splitlines()[1:] == ["198.51.100.20", "198.51.100.21", "203.0.113.0/24", tool.MARK, "203.0.113.5"],
          "Admin IPs: permanent list follows the host Nginx allowlist, /0 and 'all' dropped, temporary entries kept")
    nginx_list.write_text("deny all;\n")
    before = listed.read_text()
    check(not tool.sync(reload=False) and listed.read_text() == before,
          "Admin IPs: an empty or unreadable Nginx allowlist leaves the current list (no lockout)")
    (app / ".env").unlink()

    # UI-managed mode: the admin UI list drives the WAF and writes the host Nginx allowlist.
    rendered = tool.render_nginx([("198.51.100.20", "김 사무실"), ("203.0.113.0/24", "x;\n}\nallow all; # 'q\" $v {")])
    check(rendered.splitlines()[1:] == ["allow 198.51.100.20; # 김 사무실", "allow 203.0.113.0/24; # x allow all q v", "deny all;"]
          and rendered.startswith("#"), "Admin IPs: Nginx allowlist rendered with memos stripped of line breaks and config punctuation")
    written = app / "nginx-written.conf"
    written.unlink(missing_ok=True)  # The output folder survives between runs
    calls = []
    tool.host_nginx = lambda *args: calls.append(args) or subprocess.CompletedProcess(args, 0, "ok")
    entries = [("198.51.100.20", "a"), ("198.51.100.21", "b")]
    check(tool.write_nginx(written, entries) and written.read_text() == tool.render_nginx(entries)
          and calls == [("-t",), ("-s", "reload")] and not tool.write_nginx(written, entries),
          "Admin IPs: Nginx allowlist written, checked, reloaded, and left alone when unchanged")
    tool.host_nginx = lambda *args: subprocess.CompletedProcess(args, 1 if args == ("-t",) else 0, "bad")
    try:
        tool.write_nginx(written, entries[:1])
        restored = False
    except SystemExit:
        restored = written.read_text() == tool.render_nginx(entries)
    check(restored, "Admin IPs: a failed nginx -t puts the previous allowlist back")
    (app / ".env").write_text(f"ADMIN_IPS_NGINX_WRITE={written}\n")
    tool.active_entries = lambda: [("198.51.100.30", "c"), ("203.0.113.5", "d")]
    check(tool.sync(reload=False) and listed.read_text().splitlines()[1:] == [tool.MARK, "198.51.100.30", "203.0.113.5"]
          and listed.read_text().startswith("#") and written.read_text() == tool.render_nginx(entries),
          "Admin IPs: UI-managed list replaces the Git list; Nginx is written only on reload runs")
    before = listed.read_text()
    tool.active_entries = lambda: []
    try:
        tool.sync(reload=False)
        guarded = False
    except SystemExit:
        guarded = listed.read_text() == before
    check(guarded, "Admin IPs: an empty UI list changes nothing in UI-managed mode (no lockout)")
    (app / ".env").unlink()
    middle = admin.pager("/access", {"x": "1"}, "page", 2, 120)
    check("51–100 / 총 120건" in middle and "/access?x=1&amp;page=3" in middle and 'href="/access?x=1"' in middle
          and admin.pager("/access", {}, "page", 1, 50) == "", "Admin: pager shows the range, links both ways, hides for one page")
    drawn = admin.trend_chart("t", ["a", "b", "c"], [("탐지", "s1", [0, 7, 3]), ("차단", "s2", [0, 1, 0])])
    check(drawn.count("<polyline") == 2 and "b · 탐지 7 · 차단 1" in drawn and admin.nice_ceiling(7) == 10 and admin.nice_ceiling(130) == 200,
          "Admin: trend chart draws each series with hover numbers on a round scale")
    for bad in ("0.0.0.0/0", "203.0.0.0/16", "x"):
        try:
            admin.parse_admin_ip(bad)
            refused = False
        except ValueError:
            refused = True
        check(refused, f"Admin IPs: UI refuses {bad}")

    # Ingestion and alert retry against a scratch database.
    for name in ("unit.db", "unit.db-wal", "unit.db-shm", "unit-audit.log"):
        (output / name).unlink(missing_ok=True)
    admin.DB_PATH, admin.AUDIT_LOG, admin.LIMIT_LOG = (str(output / n) for n in ("unit.db", "unit-audit.log", "unit-limited.log"))
    admin.ARCHIVE_DAYS, admin.READ_BYTES = 0, 1024
    admin.init_db()
    limited = {"time": time.time(), "ip": "198.51.100.9", "method": "GET", "path": "/a", "auth": 0, "result": "REJECTED/-"}
    (output / "unit-limited.log").write_text("x" * 3000 + "\n" + json.dumps(limited) + "\n")
    for _ in range(5):
        admin.ingest_once()
    with admin.connect() as db:
        check(db.execute("SELECT COUNT(*) FROM limited").fetchone()[0] == 1 and admin.meta(db, "parse_errors") >= 2,
              "Ingest: a line longer than one read is skipped and later lines still arrive")
    posts, webhook_up = [], [False]
    admin.alert_conditions = lambda: {"waf_down": "down"}
    admin.ALERT_WEBHOOK = "https://example.invalid/hook"
    admin.webhooks.send = lambda url, text: posts.append(text) or int(webhook_up[0])
    admin.check_alerts()
    webhook_up[0] = True
    admin.check_alerts()
    with admin.connect() as db:
        check(len(posts) == 2 and [r[0] for r in db.execute("SELECT sent FROM alerts")] == [1],
              "Alert: a failed webhook post is retried on the next check")


def admin_checks(base_env, output):
    """Run the real WAF and admin UI together; every audit value here is attacker-shaped."""
    sys.path.insert(0, str(ROOT))
    from admin import app as admin
    project = "waf-admin-test-" + uuid.uuid4().hex[:8]
    password = uuid.uuid4().hex
    port, tls_port, admin_port = free_port(), free_port(), free_port()
    users = f"alice={admin.hash_password(password)},bob={admin.hash_password(uuid.uuid4().hex)}"
    env = dict(base_env, MODSEC_RULE_ENGINE="On", NGINX_ALWAYS_TLS_REDIRECT="off", SERVER_NAME="localhost",
               HTTP_PORT=str(port), HTTPS_PORT=str(tls_port), ADMIN_PORT=str(admin_port),
               ADMIN_USERS=users, ADMIN_ROTATE_BYTES="1", GEOIP_DIR=str(ROOT / "tests" / "geoip"),
               ALERT_WEBHOOK_URL="http://origin:8000/hook", ALERT_INTERVAL="2", ALERT_SPIKE_EVENTS="3")
    compose = ["docker", "compose", "--env-file", "/dev/null", "-p", project, "-f", "compose.yaml",
               "-f", "compose.demo.yaml", "-f", "compose.admin.yaml", "-f", "compose.policy.yaml"]

    def dc(*args):
        result = subprocess.run(compose + list(args), cwd=ROOT, env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode:
            raise RuntimeError(f"{' '.join(compose + list(args))}\n{result.stdout}")
        return result.stdout

    unit_checks(admin, output)

    def ui(path="/", method="GET", body=None, cookie=None, host="localhost"):
        conn = http.client.HTTPConnection("127.0.0.1", admin_port, timeout=10)
        headers = {"Host": host}
        if cookie:
            headers["Cookie"] = f"waf_admin={cookie}"
        if body:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read().decode()
        result = (response.status, response.headers, data)
        conn.close()
        return result

    def login():
        status, headers, _ = ui("/login", "POST", urlencode({"user": "alice", "password": password}))
        check(status == 303, "Admin: correct user and password accepted")
        return headers["Set-Cookie"].split(";")[0].split("=", 1)[1], headers["Set-Cookie"]

    def send(path, method="GET", body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request(method, path, body=body, headers={"Host": "localhost", "User-Agent": "WAF-Test/1.0", "Accept": "*/*", **(headers or {})})
        status = conn.getresponse().status
        conn.close()
        return status, None

    def attack(path, body=None):
        return send(path, "POST" if body else "GET", body, {"Content-Type": "application/json"} if body else None)[0]

    def hooks(text):
        """Wait until the alert webhook received a message containing text; read from inside the network."""
        read = "import urllib.request; print(urllib.request.urlopen('http://localhost:8000/hooks').read().decode())"
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            received = json.loads(dc("exec", "-T", "origin", "python", "-c", read))["hooks"]
            if any(text in h for h in received):
                return received
            time.sleep(1)
        raise RuntimeError(f"alert webhook never received {text!r}")

    def wait_for(cookie, text, path="/"):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            data = ui(path, cookie=cookie)[2]
            if text in data:
                return data
            time.sleep(1)
        raise RuntimeError(f"admin page never showed {text!r}")

    try:
        dc("up", "-d", "--wait", "--wait-timeout", "120")
        admin_id = dc("ps", "-q", "admin").strip()
        info = json.loads(subprocess.check_output(["docker", "inspect", admin_id], env=env, text=True))[0]
        binding = info["HostConfig"]["PortBindings"]["8090/tcp"][0]
        check(binding["HostIp"] == "127.0.0.1", "Admin: published on loopback only")
        check(info["HostConfig"]["ReadonlyRootfs"] and info["Config"]["User"] == "101:101"
              and all("docker.sock" not in b for b in info["HostConfig"]["Binds"]),
              "Admin: non-root, read-only, no Docker socket")

        status, headers, _ = ui("/")
        check(status == 303 and headers["Location"] == "/login", "Admin: dashboard requires login")
        check(all(ui(p)[0] == 303 for p in ("/rules", "/events/1", "/reports", "/map", "/agent", "/agent/preview", "/agent/1", "/alerts", "/access", "/admin-ips", "/export.csv")),
              "Admin: every page requires login")
        check(ui("/login", host="evil.invalid")[0] == 421, "Admin: unknown Host rejected")
        status, headers, _ = ui("/login", "POST", urlencode({"user": "alice", "password": "wrong"}))
        check(status == 401 and not headers.get("Set-Cookie"), "Admin: wrong password rejected")
        check(ui("/login", "POST", urlencode({"user": "mallory", "password": password}))[0] == 401,
              "Admin: unknown user rejected even with another user's password")
        cookie, set_cookie = login()
        check("HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie, "Admin: session cookie protected")
        csp = ui("/", cookie=cookie)[1]["Content-Security-Policy"]
        check("default-src 'none'" in csp and "script" not in csp, "Admin: CSP forbids scripts")

        def save_policy(**changes):
            fields = dict(csrf=admin.csrf_token(cookie), cmd="save", id=0, name="fixture", enabled=1,
                          priority=20, kind="body", path="/fixture", op="contains", value="demo-match", action="block")
            fields.update(changes)
            return ui("/policies", "POST", urlencode(fields), cookie)[0]

        status, headers, markup = ui("/policies?country=KR", cookie=cookie)
        check(status == 200 and 'data-open="1"' in markup and 'name="value" value="KR"' in markup
              and admin.policy.SCRIPT_HASH in headers["Content-Security-Policy"], "Policies: country dialog and script hash")
        check(ui("/policies/asn?q=test")[0] == 303, "Policies: ASN search requires login")
        check(save_policy(path="/combo", kind="agent", value="WAF-Test", kind1="query", op1="contains",
                          value1="sample", logic="AND") == 303 and send("/combo")[0] == 200
              and send("/combo?q=sample")[0] == 403, "Policies: compound conditions on live requests")
        check(save_policy(csrf="wrong") == 403, "Policies: reject invalid CSRF")
        check(save_policy() == 303 and attack("/fixture", '{"k":"demo-match"}') == 403
              and attack("/fixture", '{"k":"ok"}') == 200, "Policies: inspect request body before origin")
        check(save_policy(kind="rate", action="ban", limit=2, window=60, duration=300) == 303
              and send("/fixture")[0] == 200 and send("/fixture")[0] == 403
              and send("/other")[0] == 403, "Policies: temporary ban crosses paths")
        active = ui("/policies?tab=bans", cookie=cookie)[2]
        release = re.search('<form method="post" action="/policies">(.*?)해제</button>', active)[1]
        fields = dict(re.findall('name="(.*?)" value="(.*?)"', release))
        check(ui("/policies", "POST", urlencode(fields), cookie)[0] == 303
              and send("/other")[0] == 200, "Policies: manual release")
        check(any("정책 #" in h for h in hooks("정책 #")), "Policies: webhook delivery")

        check(attack("/a<img/src=x>?" + urlencode({"q": "<script>alert(1)</script>"})) == 403, "Admin fixture: path XSS blocked")
        check(attack("/search?" + urlencode({"q": "hong@example.com 010-1234-5678 <script>alert(2)</script>"})) == 403,
              "Admin fixture: PII attack blocked")
        check(attack("/login", json.dumps({"password": "S3cretValue<script>alert(3)</script>"})) == 403,
              "Admin fixture: credential attack blocked")
        check(attack("/search?" + urlencode({"token": "S3cretToken", "q": "' OR 1=1 UNION SELECT password FROM users--"})) == 403,
              "Admin fixture: SQLi blocked")
        data = wait_for(cookie, "942100")
        check("&lt;img/src=x&gt;" in data and "<img/src=x>" not in data, "Admin: attacker path escaped on dashboard")
        check("S3cretToken" not in data and "?q=" not in data, "Admin: query strings not shown")
        check("/healthz" not in data, "Admin: health checks not recorded")

        details = ""
        for event_id in re.findall(r'href="/events/(\d+)"', data):
            details += ui(f"/events/{event_id}", cookie=cookie)[2]
        check("&lt;script&gt;" in details and "<script>" not in details, "Admin: attack payload escaped on detail page")
        check("[masked]" in details and "S3cretValue" not in details and "S3cretToken" not in details, "Admin: credential values masked")
        check("hong@example.com" not in details and "010-1234-5678" not in details, "Admin: personal data masked")
        dump = "import sqlite3\nfor row in sqlite3.connect('/data/admin.db').execute('SELECT * FROM events'): print(tuple(row))"
        stored = dc("exec", "-T", "admin", "python", "-c", dump)
        check("S3cretValue" not in stored and "S3cretToken" not in stored and "hong@example.com" not in stored,
              "Admin: sensitive values never stored")

        filtered = ui("/?" + urlencode({"rule": "942100"}), cookie=cookie)[2]
        check("/search" in filtered and "&lt;img/src=x&gt;" not in filtered, "Admin: rule filter applied")
        check("' OR" not in ui("/?" + urlencode({"ip": "' OR 1=1--"}), cookie=cookie)[2].split("</form>")[1], "Admin: IP filter value treated as data")
        check("before-crs" in ui("/rules", cookie=cookie)[2], "Admin: exception rules shown")
        check("alice" in data.split("<main")[0] and 'href="/" aria-current="page" title="대시보드"' in data and 'class="sidebar"' in data, "Admin: signed-in user and current menu in the sidebar")
        check("<svg" in data and "<title>" in data and "<script" not in data, "Admin: trend chart drawn as inline SVG without scripts")
        check(data.count('href="/events/') <= 10 and all(ui(p, cookie=cookie)[0] == 200 for p in (
            "/events", "/events?page=2&rule=942100", "/alerts/history", "/admin-ips/history", "/admin-ips/blocked")),
            "Admin: overview cards show at most 10 rows; their full lists open as paged pages")
        reported = ui("/reports?days=7", cookie=cookie)[2]
        check(reported.count('class="card chart"') == 1 and 'class="rank"' in reported, "Admin: report shows the daily chart and ranked bars")

        def allowed():
            return dc("exec", "-T", "admin", "python", "-B", "/app/app.py", "active-ips").split()
        csrf = re.search(r'name="csrf" value="([0-9a-f]{64})"', ui("/admin-ips", cookie=cookie)[2]).group(1)
        until = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 9 * 3600))  # Today in KST: valid through its last day.
        entry = {"ip": "203.0.113.5", "until": until, "note": "재택 <b>x</b>"}
        check(ui("/admin-ips", "POST", urlencode(entry))[0] == 303 and ui("/admin-ips", "POST", urlencode(entry), cookie=cookie)[0] == 403
              and ui("/admin-ips", "POST", urlencode(dict(entry, csrf="0" * 64)), cookie=cookie)[0] == 403 and allowed() == [],
              "Admin IPs: adding needs a session and its CSRF token")
        check(ui("/admin-ips", "POST", urlencode(dict(entry, csrf=csrf)), cookie=cookie)[0] == 303 and allowed() == ["203.0.113.5"],
              "Admin IPs: entry added from the UI is handed to the host script")
        shown = ui("/admin-ips", cookie=cookie)[2]
        check("203.0.113.5" in shown and "적용 대기" in shown and "&lt;b&gt;" in shown and "<b>x</b>" not in shown and "alice" in shown,
              "Admin IPs: entry listed with its state, note escaped")
        check(all(ui("/admin-ips", "POST", urlencode(dict(entry, csrf=csrf, **bad)), cookie=cookie)[0] == 400
                  for bad in ({"ip": "0.0.0.0/0"}, {"ip": "203.0.0.0/16"}, {"until": "2020-01-01"}, {"until": "2999-01-01"}, {"until": "x"}))
              and allowed() == ["203.0.113.5"], "Admin IPs: wide ranges and out-of-range dates refused")
        check(ui("/admin-ips", "POST", urlencode({"ip": "203.0.113.5", "action": "remove", "csrf": csrf}), cookie=cookie)[0] == 303
              and allowed() == [], "Admin IPs: entry removed from the UI")
        add = {"csrf": csrf, "ip": "198.51.100.40", "note": "상시 테스트", "period": "permanent"}
        check(ui("/admin-ips", "POST", urlencode(dict(add, note=" ")), cookie=cookie)[0] == 400 and allowed() == [],
              "Admin IPs: an entry without who/where is refused")
        check(ui("/admin-ips", "POST", urlencode(add), cookie=cookie)[0] == 303
              and ui("/admin-ips", "POST", urlencode(dict(add, ip="198.51.100.42", period="7")), cookie=cookie)[0] == 303
              and allowed() == ["198.51.100.40", "198.51.100.42"] and "상시" in ui("/admin-ips", cookie=cookie)[2],
              "Admin IPs: permanent and preset-period entries added from the UI")
        markup = ui("/admin-ips", cookie=cookie)[2]
        check('<dialog id="add"' in markup and 'data-open="0"' in markup and 'name="lines"' not in markup,
              "Admin IPs: dialog initially closed, no import form")
        check(ui("/admin-ips", "POST", urlencode(dict(add, action="import", ip="198.51.100.41")), cookie=cookie)[0] == 400
              and allowed() == ["198.51.100.40", "198.51.100.42"], "Admin IPs: retired import action rejected")
        prefilled = ui("/admin-ips?ip=198.51.100.99", cookie=cookie)[2]
        check('value="198.51.100.99"' in prefilled and 'data-open="1"' in prefilled, "Admin IPs: allow link opens prefilled dialog")
        send("/admin")  # From the test host, which is not on the list: rule 10110 turns it away
        deadline, turned = time.monotonic() + 30, ""
        while time.monotonic() < deadline and 'href="/admin-ips?ip=' not in turned:
            time.sleep(1)
            turned = ui("/admin-ips?tab=blocked", cookie=cookie)[2].split('<dialog id="add"')[0]
        check('href="/admin-ips?ip=' in turned and "/admin" in turned, "Admin IPs: recently turned-away admin access listed with an allow link")
        for ip in ("198.51.100.40", "198.51.100.42"):
            ui("/admin-ips", "POST", urlencode({"ip": ip, "action": "remove", "csrf": csrf}), cookie=cookie)
        check(allowed() == [], "Admin IPs: test entries removed")
        check("허용 IP 추가" in ui("/access", cookie=cookie)[2] and "허용 IP 회수" in ui("/access", cookie=cookie)[2],
              "Admin IPs: changes recorded per user")
        access = ui("/access", cookie=cookie)[2]
        check("로그인 실패" in access and "mallory" in access and "alice" in access, "Admin: sign-ins and failures recorded per user")
        check("검사 경로 정상" in wait_for(cookie, "검사 경로 정상"),
              "Admin: canary proves inspection and audit logging end to end")
        check(any("공격 급증 발생" in h for h in hooks("공격 급증")), "Alert: attack spike posted to webhook")
        check("공격 급증" in ui("/alerts", cookie=cookie)[2], "Alert: spike shown on alerts page")

        statuses = login_burst(send)
        check(429 in statuses, "Admin fixture: login burst rate-limited")
        report = wait_for(cookie, "/api/auth/v1/client/sign-in", "/reports?days=1")
        check("XSS" in report and "SQL 주입" in report and "ZZ" in report, "Report: attack types and countries shown")
        status, headers, exported = ui("/export.csv?days=1", cookie=cookie)
        check(status == 200 and headers["Content-Type"].startswith("text/csv") and "attachment" in headers["Content-Disposition"]
              and exported.startswith("\ufeff시각(KST)") and "942100" in exported and "S3cretToken" not in exported,
              "Report: event CSV export, masked")
        limited_csv = ui("/export.csv?days=1&type=limited", cookie=cookie)[2]
        check("/api/auth/v1/client/sign-in" in limited_csv and ",예" in limited_csv, "Report: rate-limit CSV export")
        check("내보내기" in ui("/access", cookie=cookie)[2], "Admin: exports recorded")
        archived = dc("exec", "-T", "admin", "python", "-c",
                      "import glob; print(''.join(open(f).read() for f in glob.glob('/data/archive/events-*.ndjson')))")
        check('"type": "waf"' in archived and '"type": "rate_limit"' in archived and "S3cretValue" not in archived
              and "hong@example.com" not in archived, "Archive: masked daily NDJSON written")

        # Canary lines keep arriving every ALERT_INTERVAL, so "trimmed" means only the newest few lines remain.
        sizes = []
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and (not sizes or sizes[-1] >= 4096):
            sizes.append(int(dc("exec", "-T", "waf", "sh", "-c", "wc -c < /var/log/waf/audit.log").strip()))
            time.sleep(0.3)
        check(sizes[-1] < 4096, f"Admin: ingested audit log trimmed (last size {sizes[-1]} bytes)")
        check(attack("/after-trim?" + urlencode({"q": "<script>alert(4)</script>"})) == 403, "Admin fixture: attack after trim blocked")
        check("/after-trim" in wait_for(cookie, "/after-trim"), "Admin: new events ingested after trim")

        def event_count():
            return int(dc("exec", "-T", "admin", "python", "-c",
                          "import sqlite3; print(sqlite3.connect('/data/admin.db').execute('SELECT COUNT(*) FROM events').fetchone()[0])").strip())
        before = event_count()
        dc("restart", "admin")
        dc("up", "-d", "--wait", "--wait-timeout", "60")
        check(ui("/", cookie=cookie)[0] == 303, "Admin: sessions end on restart")
        cookie = login()[0]
        check(event_count() == before > len(stored.splitlines()), "Admin: events survive restart without duplicates")
        check(send("/api/member/v1/client/honey")[0] == 200
              and any("개인정보 유출 의심 발생" in h and "/honey" in h for h in hooks("개인정보 유출 의심")),
              "Alert: honeytoken in a client API response posted to webhook")
        dc("stop", "waf")
        check(any("WAF 중단 발생" in h for h in hooks("WAF 중단 발생")), "Alert: WAF down posted to webhook")
        dc("up", "-d", "--wait", "--wait-timeout", "120")
        check(any("WAF 중단 복구" in h for h in hooks("WAF 중단 복구")), "Alert: WAF recovery posted to webhook")

        status, headers, _ = ui("/logout", "POST", cookie=cookie)
        check(status == 303 and ui("/", cookie=cookie)[0] == 303, "Admin: logout ends the session")

        for _ in range(5):
            ui("/login", "POST", urlencode({"user": "alice", "password": "wrong"}))
        check(ui("/login", "POST", urlencode({"user": "alice", "password": password}))[0] == 429, "Admin: repeated failures lock login")
    finally:
        try:
            (output / "containers-admin.log").write_text(dc("logs", "--no-color"))
        finally:
            dc("down", "-v", "--remove-orphans")


def main():
    project = "waf-test-" + uuid.uuid4().hex[:8]
    port, tls_port = free_port(), free_port()
    while tls_port == port:
        tls_port = free_port()
    env = dict(os.environ, BACKEND="http://origin:8000", SERVER_NAME="localhost",
               BIND_ADDRESS="127.0.0.1", HTTP_PORT=str(port), HTTPS_PORT=str(tls_port),
               MODSEC_RULE_ENGINE="DetectionOnly", NGINX_ALWAYS_TLS_REDIRECT="off",
               REQUEST_BODY_LIMIT="65536", REQUEST_BODY_NOFILES_LIMIT="32768",
               WAF_MEMORY="1g", WAF_CPUS="2", HONEYTOKENS_FILE="./tests/honeytokens.txt")
    compose = ["docker", "compose", "--env-file", "/dev/null", "-p", project,
               "-f", "compose.yaml", "-f", "compose.demo.yaml", "-f", "tests/compose.rules.yaml"]

    def dc(*args, tls=False):
        command = compose + (["-f", "compose.tls.yaml"] if tls else []) + list(args)
        result = subprocess.run(command, cwd=ROOT, env=env, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode:
            raise RuntimeError(f"{' '.join(command)}\n{result.stdout}")
        return result.stdout

    def request(path="/", method="GET", body=None, headers=None, context=None):
        selected = tls_port if context else port
        conn = (http.client.HTTPSConnection("localhost", selected, timeout=10, context=context)
                if context else http.client.HTTPConnection("localhost", selected, timeout=10))
        request_headers = {"User-Agent": "WAF-Test/1.0", "Accept": "application/json"}
        request_headers.update(headers or {})
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        status, returned_headers, data = response.status, dict(response.getheaders()), response.read()
        conn.close()
        return status, returned_headers, data

    attacks = [
        ("/search?" + urlencode({"q": "' OR 1=1 UNION SELECT password FROM users--"}), "GET", None, {}),
        ("/api/test", "POST", json.dumps({"text": "<script>alert(1)</script>"}),
         {"Content-Type": "application/json"}),
    ]
    output = ROOT / ".test-output"
    output.mkdir(exist_ok=True)
    started = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    success = False
    try:
        dc("up", "-d", "--wait", "--wait-timeout", "120")
        check("successful" in dc("exec", "-T", "waf", "nginx", "-t"), "Nginx configuration valid")
        config = dc("exec", "-T", "waf", "nginx", "-T")
        check("zone=waf_auth:10m rate=10r/m" in config and "limit_req_dry_run off" in config, "Rate limits configured")
        check(request("/custom-rule", headers={"X-WAF-Test": "block"})[0] == 200,
              "Custom rule respects DetectionOnly mode")
        # Before the attack fixtures: they prove the per-request engine override does not leak into later requests.
        check(request("/admin", headers={"X-Test-ID": "detect-admin"})[0] == 403
              and request("/api/staff/v1/admin/sign-in", "POST", "{}", {"Content-Type": "application/json"})[0] == 403
              and not json.loads(request("/seen/detect-admin")[2])["seen"],
              "Admin paths blocked from unlisted address even in DetectionOnly")
        check(request("/api/staff/v1/client/sign-in")[0] == 200 and request("/program/admin")[0] == 200,
              "DetectionOnly still forwards non-admin paths")
        override = {"X-Middleware-Subrequest": "middleware", "X-Original-URL": "/admin", "X-Rewrite-URL": "/admin"}
        status, _, data = request("/headers", headers=override)
        check(status == 200 and not {k.lower() for k in json.loads(data)["headers"]} & {k.lower() for k in override},
              "DetectionOnly: routing-override headers never reach the origin")
        for i, (path, method, body, headers) in enumerate(attacks):
            marker = f"detect-{i}"
            status, _, _ = request(path, method, body, dict(headers, **{"X-Test-ID": marker}))
            check(status == 200, f"DetectionOnly forwards attack fixture {i}")
            check(json.loads(request(f"/seen/{marker}")[2])["seen"], f"DetectionOnly origin received fixture {i}")
        logs = dc("logs", "--no-color", "waf")
        check("941" in logs and "942" in logs, "Real CRS XSS and SQLi audit events recorded")

        env["MODSEC_RULE_ENGINE"] = "On"
        dc("up", "-d", "--wait", "--wait-timeout", "120")
        check(request("/custom-rule", headers={"X-WAF-Test": "block"})[0] == 403,
              "Mounted custom rule is active in blocking mode")
        for i, (path, method, body, headers) in enumerate(attacks):
            marker = f"block-{i}"
            status, _, _ = request(path, method, body, dict(headers, **{"X-Test-ID": marker}))
            check(status == 403, f"Blocking mode rejects attack fixture {i}")
            check(not json.loads(request(f"/seen/{marker}")[2])["seen"], f"Blocked fixture {i} never reaches origin")

        probes = ["/wp-login.php", "/.env", "/.git/config", "/phpmyadmin/", "/backup.SQL", "/%2Eenv"]
        check(all(request(p)[0] == 403 for p in probes), "Scanner probes blocked")
        check(all(request(p)[0] == 200 for p in ("/program/list", "/robots.txt", "/.well-known/security.txt", "/envelope")),
              "Normal paths not mistaken for probes")
        chunks = ["/_next/static/chunks/app/program/%5BprogramId%5D/page-cd8e3b353ddbee1e.js",
                  "/_next/static/chunks/app/partners/%5Bcompany%5D/%5Bname%5D/page-8372f6727bd9a14e.js"]
        check(all(request(p)[0] == 200 for p in chunks), "Next.js dynamic-route chunks allowed (10012)")
        check(request(chunks[0] + "?" + urlencode({"v": "$(cat /etc/passwd)"}))[0] == 403,
              "Shell expression in a /_next/static query arg still blocked")
        admin_paths = ["/admin", "/admin/program", "/ko/admin", "/en/Admin/notice",
                       "/api/staff/v1/admin/sign-in", "/api//program/v1/admin/list",
                       "/api/program/v1/admin%2Flist", "/api/assistant/v1/internal/admin/datasets"]
        check(all(request(p)[0] == 403 for p in admin_paths), "Admin paths blocked from unlisted address")
        check(all(request(p)[0] == 200 for p in ("/api/staff/v1/client/sign-in", "/adminx", "/program/admin")),
              "Client paths with similar names allowed")

        statuses = login_burst(request)
        check(statuses[0] == 200 and 10 <= statuses.count(200) <= 11 and statuses[-1] == 429
              and statuses[statuses.index(429):] == [429] * (len(statuses) - statuses.index(429)),
              "Rate limit: login burst over the bucket refused with 429")
        check(all(request(p, "POST", "{}", {"Content-Type": "application/json"})[0] == 429
                  for p in ("/api//AUTH/v1/client/sign-in/", "/api/auth/v1/client/forget-password/certification-link",
                            "/api/auth/v1/client/sign%2Din")),
              "Rate limit: case, slash and encoding variants share the login bucket")
        check(request("/api/program/v1/client/list")[0] == 200, "Rate limit: other paths unaffected by the login bucket")
        upload = (b"--waf-test\r\nContent-Disposition: form-data; name=\"files\"; filename=\"plan.pdf\"; filename*=UTF-8''shell.php\r\n"
                  b"Content-Type: application/pdf\r\n\r\n%PDF-1.4\r\n--waf-test--\r\n")
        check(request("/upload", "POST", upload, {"Content-Type": "multipart/form-data; boundary=waf-test"})[0] == 403
              and 'id "10120"' in dc("logs", "--no-color", "waf"), "RFC 2231 filename* upload blocked by rule 10120 (GHSA-5pww)")

        def upload(filename, content_type, content=b"x"):
            body = (f'--waf-test\r\nContent-Disposition: form-data; name="files"; filename="{filename}"\r\n'
                    f"Content-Type: {content_type}\r\n\r\n").encode() + content + b"\r\n--waf-test--\r\n"
            return request("/api/file/v1/upload", "POST", body, {"Content-Type": "multipart/form-data; boundary=waf-test"})[0]
        check(upload("x.html", "text/html", b"<p>hi</p>") == 403 and upload("logo.svg", "image/svg+xml", b"<svg/>") == 403
              and upload("a.xhtml", "application/xhtml+xml") == 403, "Uploads with active content types blocked (10121)")
        check(upload("x.html", "application/pdf") == 403 and upload("run.EXE ", "application/octet-stream") == 403,
              "Uploads with active or executable file names blocked (10122)")
        check(upload("plan.pdf", "application/pdf", b"%PDF-1.4") == 200 and upload("photo.png", "image/png", b"\x89PNG") == 200
              and upload("data.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet") == 200,
              "Normal document and image uploads allowed")
        check(request("/api/program\\v1\\admin\\list")[0] == 400 and request("/api/program%5Cv1%5Cadmin%5Clist")[0] == 400,
              "Backslash paths refused before Node can turn them into admin paths")
        check(request("/search?" + urlencode({"q": "C:\\docs"}))[0] == 200, "Backslash in a query string still allowed")

        for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
            body = json.dumps({"message": "정상 요청 테스트", "count": 1}) if method in ("POST", "PUT", "PATCH") else None
            status, _, _ = request("/api/test", method, body, {"Content-Type": "application/json"})
            check(status == 200, f"Normal {method} allowed")

        check('id "10131"' not in dc("logs", "--no-color", "waf"), "Leak rule silent on ordinary JSON responses")
        status, _, data = request("/api/member/v1/client/honey", headers={"Accept-Encoding": "gzip"})
        logs = dc("logs", "--no-color", "waf")
        check(status == 200 and b"someone.real@example.com" in data and 'id "10131"' in logs,
              "Honeytoken in a client API response logged, response still delivered in blocking mode (10131)")
        check("someone.real@example.com" not in logs and "010-1234-5678" not in logs and "7c2e9a" not in logs,
              "Leak log carries no response excerpt")

        headers = {"Authorization": "Bearer fixture-token", "Cookie": "fixture-session=test",
                   "X-Forwarded-For": "203.0.113.99", "X-Real-IP": "203.0.113.99",
                   "X-Forwarded-Proto": "https", "X-Forwarded-Host": "evil.invalid",
                   "X-Request-ID": "untrusted-request-id", "Forwarded": "for=203.0.113.99"}
        status, response_headers, data = request("/headers", headers=headers)
        forwarded = {key.lower(): value for key, value in json.loads(data)["headers"].items()}
        check(status == 200 and forwarded.get("authorization") == headers["Authorization"]
              and forwarded.get("cookie") == headers["Cookie"], "Authentication headers preserved")
        check(forwarded.get("x-forwarded-for") != "203.0.113.99"
              and forwarded.get("x-real-ip") != "203.0.113.99"
              and forwarded.get("x-forwarded-proto") == "http"
              and forwarded.get("x-forwarded-host") == f"localhost:{port}"
              and "forwarded" not in forwarded, "Spoofed forwarding headers replaced")
        check(response_headers["X-Request-ID"] == forwarded["x-request-id"]
              and forwarded["x-request-id"] != "untrusted-request-id", "Request ID generated and propagated")
        check("fixture=ok" in response_headers.get("Set-Cookie", ""), "Response cookie preserved")
        check(request(headers={"Host": "evil.invalid"})[0] == 421, "Unknown host rejected")
        status, _, data = request("/headers", headers={"Upgrade": "websocket", "Connection": "Upgrade",
                                                       "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="})
        forwarded = {key.lower() for key in json.loads(data)["headers"]}
        check(status == 200 and not forwarded & {"upgrade", "sec-websocket-key"},
              "WebSocket upgrade headers never reach the origin")
        big = "; ".join(f"legacy{n}={'a' * 4000}" for n in range(3))
        check(request("/", headers={"Cookie": big})[0] == 200, "12 KB request cookie accepted (large legacy cookies)")
        status, response_headers, _ = request("/big-cookie")
        # Undersized proxy buffers make Nginx answer 502 "upstream sent too big header".
        check(status == 200 and response_headers.get("Set-Cookie", "").startswith("legacy=" + "b" * 4000),
              "12 KB of response Set-Cookie headers passed through")

        multipart = (b"--waf-test\r\nContent-Disposition: form-data; name=\"files\"; filename=\"test.txt\"\r\n"
                     b"Content-Type: text/plain\r\n\r\n" + b"a" * 16384 + b"\r\n--waf-test--\r\n")
        status, _, data = request("/upload", "POST", multipart, {"Content-Type": "multipart/form-data; boundary=waf-test"})
        check(status == 200 and json.loads(data)["sha256"] == hashlib.sha256(multipart).hexdigest(),
              "Multipart file upload arrives intact")
        check(request("/upload", "POST", b"a" * 70000, {"Content-Type": "application/octet-stream"})[0] == 413,
              "Oversized request rejected")

        conn = http.client.HTTPConnection("localhost", port, timeout=10)
        start = time.monotonic()
        conn.request("GET", "/events", headers={"User-Agent": "WAF-Test/1.0", "Accept": "text/event-stream"})
        response = conn.getresponse()
        first = response.readline()
        elapsed = time.monotonic() - start
        rest = response.read()
        conn.close()
        check(response.status == 200 and first == b"data: first\n" and elapsed < 1.5
              and b"data: second" in rest, "SSE first event streams before origin completes")
        latency = load_tests_module_path(ROOT / "scripts" / "latency_report.py")
        total, overhead = latency.summarize(dc("logs", "--no-log-prefix", "--no-color", "waf").splitlines())
        check(len(total) > 20 and 0 < len(overhead) < len(total), "Access log records upstream time for latency reports")
        origin_id = dc("ps", "-q", "origin").strip()
        inspection = json.loads(subprocess.check_output(
            ["docker", "inspect", origin_id], env=env, text=True))[0]
        check(not inspection["HostConfig"]["PortBindings"], "Origin has no published host ports")

        # Keep bind mounts under the workspace, shared by Docker Desktop/Colima.
        with tempfile.TemporaryDirectory(prefix="tls-", dir=output) as temp:
            cert, key = Path(temp) / "cert.pem", Path(temp) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", str(key), "-out", str(cert), "-days", "1",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # Synthetic, one-day test key only; actual production keys need scoped permissions.
            key.chmod(0o644)
            env.update(TLS_CERT_FILE=str(cert), TLS_KEY_FILE=str(key))
            dc("up", "-d", "--wait", "--wait-timeout", "120", tls=True)
            trusted = ssl.create_default_context(cafile=str(cert))
            status, _, data = request("/secure", context=trusted)
            forwarded = {k.lower(): v for k, v in json.loads(data)["headers"].items()}
            check(status == 200 and forwarded["x-forwarded-proto"] == "https", "Mounted TLS certificate verified, HTTPS forwarded correctly")
            status, headers, _ = request("/redirect?test=1", "POST", b"ok", {"Content-Type": "text/plain"})
            check(status == 308 and headers.get("Location") == f"https://localhost:{tls_port}/redirect?test=1",
                  "HTTP redirects to configured HTTPS port with method-preserving 308")
            check(request(attacks[0][0], context=trusted)[0] == 403, "WAF blocks attacks over HTTPS")
        lb_checks(env, output)
        admin_checks(env, output)
        success = True
    finally:
        try:
            (output / "containers.log").write_text(dc("logs", "--no-color"))
        finally:
            dc("down", "--remove-orphans")
        report = {"started": started, "success": success, "checks_passed": len(RESULTS), "checks": RESULTS}
        (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(f"\n{len(RESULTS)} checks passed. Temporary containers removed.")


if __name__ == "__main__":
    main()
