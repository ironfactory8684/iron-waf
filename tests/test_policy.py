import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from admin import app, policy


class PolicyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.patch(app, "DB_PATH", str(root / "db"))
        self.patch(app, "ARCHIVE_DAYS", 0)
        self.patch(app, "ALERT_WEBHOOK", "")
        self.patch(policy, "SOCKET", "test")
        app.init_db()
        self.form = {
            "id": "0",
            "cmd": "save",
            "priority": "10",
            "enabled": "1",
            "path": "/",
            "kind": "network",
            "action": "block",
            "name": "<rule>",
            "op": "contains",
            "value": "192.0.2.0/24",
        }
        self.ip = "192.0.2.1"

    def patch(self, obj, key, value):
        mock = patch.object(obj, key, value)
        self.addCleanup(mock.stop)
        mock.start()

    def add(self, **kw):
        policy.change(app, dict(self.form, **kw), "tester")

    def check_request(self, ip=None, path="/", **kw):
        with app.connect() as db:
            return policy.evaluate(app, db, ip or self.ip, path, **kw)

    def test_order_and_expiry(self):
        self.add()
        self.add(priority="1", action="allow", value=self.ip, expiry="2030-01-01T00:00")
        self.assertFalse(self.check_request(now=1))
        self.assertTrue(self.check_request(now=2000000000))
        self.assertTrue(self.check_request("192.0.2.2"))
        self.assertFalse(self.check_request("2001:db8::1"))
        self.add(id="1", revision="1", enabled="0")
        self.assertFalse(self.check_request("192.0.2.2"))
        with self.assertRaises(ValueError):
            self.add(id="1", revision="1")
        html = policy.page(app, "session", {"edit": "1"})[1]
        self.assertIn("&lt;rule&gt;", html)
        self.assertNotIn("<rule>", html)

    def test_geo_asn(self):
        for kind, target, value in (("asn", policy, "AS64500"), ("country", app, "KR")):
            filename = Path(app.DB_PATH).with_suffix(".csv")
            filename.write_text(f"2001:db8::,2001:db8::ff,{value}\n")
            self.patch(
                target,
                "ASN" if kind == "asn" else "GEO",
                app.load_geo(str(filename), asn=kind == "asn"),
            )
            self.add(kind=kind, value=value, path="/" + kind)
            self.assertTrue(self.check_request("2001:db8::a", "/" + kind))
            self.assertFalse(self.check_request("2001:db8::100", "/" + kind))

    def test_rate_exception_and_rearm(self):
        self.add(
            kind="rate",
            action="ban",
            limit="2",
            window="60",
            duration="10",
            exception="192.0.2.2",
            path="/api",
        )
        for t in range(3):
            self.assertFalse(self.check_request("192.0.2.2", "/api", now=t))
        self.assertFalse(self.check_request(path="/api", now=1))
        self.assertTrue(self.check_request(path="/api", now=2))
        self.assertTrue(self.check_request(now=11))
        self.assertFalse(self.check_request(path="/api", now=12))
        self.assertTrue(self.check_request(path="/api", now=13))

    def test_audit_only_counts_distinct_detections(self):
        self.add(kind="attack", action="ban", limit="2", window="60", duration="10")
        tx = {
            "unique_id": "a",
            "client_ip": self.ip,
            "time_stamp": "Wed Dec 16 09:30:00 2026",
            "request": {"method": "GET", "uri": "/"},
            "response": {"http_code": 403},
            "messages": [{"details": {"ruleId": 942100}}] * 2,
        }
        for uid, blocked in (("a", False), ("a", False), ("b", True)):
            tx["unique_id"] = uid
            with app.connect() as db:
                app.store_audit(db, json.dumps({"transaction": tx}))
            self.assertEqual(self.check_request(), blocked)

    def test_patterns_privacy_and_alerts(self):
        self.add(kind="body", op="rrn", action="alert")
        self.add(kind="query", op="ip")
        self.add(kind="agent", value="demo")
        self.add(kind="body", op="url")
        for _ in range(2):
            self.assertFalse(self.check_request(body="000000-3000000"))
        self.assertTrue(self.check_request(query="addr=192.0.2.10"))
        self.assertTrue(self.check_request(agent="DEMO/1"))
        self.assertTrue(self.check_request(body='{"u":"https://example.invalid"}'))
        with app.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM alerts").fetchone()[0], 1)
            self.assertNotIn("000000-3000000", "".join(db.iterdump()))

    def test_invalid_inputs(self):
        for invalid in (
            {"value": "garbage"},
            {"value": "192.0.2.1/24"},
            {"priority": "-1"},
            {"action": "ban"},
            {"kind": "query", "action": "allow"},
            {"kind": "rate", "action": "block"},
        ):
            with self.assertRaises(ValueError):
                self.add(**invalid)

    def test_monitoring_never_denies_unreadable_body(self):
        self.add(kind="body", op="rrn", action="log")
        self.assertFalse(self.check_request(body=None))
        self.add(kind="body", op="rrn", action="block", path="/forms/")
        self.assertTrue(self.check_request(path="/forms/new", body=None))
        self.assertFalse(self.check_request(path="/upload", body=None))
        with app.connect() as db:
            self.assertEqual(
                db.execute("SELECT action FROM policy_events").fetchone()[0],
                "unreadable",
            )

    def test_paths_and_template_values(self):
        self.assertEqual(policy.request_path("/files//a%20b/"), "/files/a b/")
        self.assertEqual(policy.request_path("/a+b/"), "/a+b/")
        with self.assertRaises(ValueError):
            self.add(kind="body", value="000000-3000000")
        self.add(kind="network", value="2001:db8::/32")
        self.assertTrue(self.check_request("2001:db8::1"))
        self.assertFalse(self.check_request("2001:db9::1"))

    def test_multiple_countries_asns_and_operators(self):
        providers = {}
        self.patch(policy, "PROVIDERS", providers)
        filename = Path(app.DB_PATH).with_suffix(".csv")
        filename.write_text("192.0.2.0,192.0.2.255,KR\n")
        self.patch(app, "GEO", app.load_geo(str(filename)))
        filename.write_text("192.0.2.0,192.0.2.255,64501,Example ISP\n")
        self.patch(policy, "ASN", app.load_geo(str(filename), asn=True))
        self.assertEqual(policy.lookup("example"), [["64501", "AS64501 · Example ISP"]])
        self.assertEqual(policy.lookup("AS64501"), policy.lookup("example"))
        form = {
            "kind": "country",
            "value": "JP KR",
            "kind1": "asn",
            "value1": "AS64500 64501",
            "op1": "contains",
            "kind2": "agent",
            "op2": "contains",
            "value2": "test",
        }
        self.add(**form)
        self.assertTrue(self.check_request(agent="Test Client"))
        self.assertFalse(self.check_request(agent="ordinary"))
        self.assertFalse(self.check_request(ip="198.51.100.1", agent="test"))
        self.add(**form, id="1", revision="1", logic="OR")
        self.assertTrue(self.check_request(agent="ordinary"))
        self.assertTrue(self.check_request(ip="198.51.100.1", agent="test"))
        self.assertFalse(self.check_request(ip="198.51.100.1"))
        html = policy.page(app, "session", {"edit": "1"})[1]
        self.assertIn('name="value1" value="64500 64501"', html)
        self.assertIn('data-open="1"', html)
        self.assertIn("Example ISP", html)
        with app.connect() as db:
            for blocked in (0, 1):
                db.execute(
                    "INSERT INTO events(ip,blocked) VALUES (?,?)", (self.ip, blocked)
                )
            report = app.asn_ranking(db, "1", [])
            self.assertIn("50.0%", report)
            self.assertIn("/policies?asn=64501", report)
            self.assertNotIn("Example ISP", app.asn_ranking(db, "e.blocked=?", [2]))

    def test_conditional_counting(self):
        form = {
            "kind": "rate",
            "action": "ban",
            "limit": "2",
            "window": "60",
            "duration": "10",
            "kind1": "agent",
            "op1": "contains",
            "value1": "demo",
        }
        with self.assertRaises(ValueError):
            self.add(**form, logic="OR")
        self.add(**form)
        self.assertFalse(self.check_request(agent="demo"))
        self.assertFalse(self.check_request(agent="other"))
        self.assertTrue(self.check_request(agent="demo"))

    def test_body_unreadable_combination(self):
        self.add(kind1="body", op1="rrn")
        self.assertFalse(self.check_request(ip="198.51.100.9", body=None))
        self.assertTrue(self.check_request(body=None))
        with self.assertRaises(ValueError):
            self.add(action="allow", kind1="body", op1="rrn")

    def test_map_and_modal(self):
        self.assertIn("/policies?country=KR", app.map_page({"mode": "policy"})[1])
        self.assertIn('data-open="0"', policy.page(app, "session", {})[1])
        html = policy.page(app, "session", {"country": "KR"})[1]
        self.assertIn('data-open="1"', html)
        self.assertIn('name="value" value="KR"', html)

    def test_independent_tabs(self):
        self.add(kind="rate", action="ban", limit="1", window="60", duration="600")
        self.assertTrue(self.check_request())
        with app.connect() as db:
            db.executemany(
                "INSERT INTO policy_events VALUES(NULL,1,1,?,'log')", [(self.ip,)] * 100
            )

        def render(tab):
            return policy.page(app, "session", {"tab": tab})[1]

        self.assertIn('id="new-policy"', render("rules"))
        self.assertNotIn('value="release"', render("rules"))
        self.assertIn('value="release"', render("bans"))
        self.assertNotIn("<dialog", render("bans"))
        self.assertIn('aria-current="page">정책 이벤트 이력', render("events"))
        self.assertIn("tab=events&amp;events=2", render("events"))
        self.assertNotIn('value="release"', render("events"))
        self.assertIn("자동 차단", render("history"))

    def test_summary_and_policy_pages_share_navigation(self):
        for key, (url, label) in policy.TABS.items():
            if key == "summary":
                body = app.rules_page()[1]
                self.assertIn("적용 상태", body)
                self.assertNotIn("<dialog", body)
            else:
                body = policy.page(app, "session", {"tab": key})[1]
            self.assertIn(f'href="{url}" aria-current="page">{label}</a>', body)
            self.assertEqual(body.count('aria-current="page"'), 1)
            for _, name in policy.TABS.values():
                self.assertIn(f">{name}</a>", body)
