"""Offline regression tests. No Docker daemon, API keys, bucket or listening socket needed."""
import gzip
import http.client
import io
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch, MagicMock
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from admin import agent, app


# Feed real HTTP requests directly to BaseHTTPRequestHandler. No network listener.
def request(path, data=None, cookie=""):
    body = urlencode(data).encode() if data else b""
    method = "POST" if data else "GET"
    raw = (f"{method} {path} HTTP/1.0\r\nHost: localhost\r\nCookie: {cookie}\r\n"
           f"Content-Length: {len(body)}\r\n\r\n").encode() + body
    client = MagicMock()
    client.makefile.return_value = io.BytesIO(raw)
    app.Handler(client, ("127.0.0.1", 1234), MagicMock())
    reply = b"".join(call.args[0] for call in client.sendall.call_args_list).decode()
    return int(reply.split()[1]), reply


class AgentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.enter(patch.object(app, "DB_PATH", str(self.root / "admin.db")))
        self.enter(patch.dict(os.environ, {"AGENT_OLLAMA_URL": "http://model:11434",
                                           "AGENT_OLLAMA_MODELS": "qwen3:8b, local"}, clear=True))
        app.init_db()
        self.now = int(datetime(2026, 12, 14, 8, 0, tzinfo=agent.KST).timestamp())  # Monday
        self.form = dict(task="review", target="ollama:qwen3:8b", days="7", frequency="daily",
                         clock="08:00", weekday="0", action="save")

    def enter(self, mock):
        self.addCleanup(mock.stop)
        return mock.start()

    def save(self, **overrides):
        with app.connect() as db:
            agent.configure(db, dict(self.form, **overrides), "alice", self.now)

    def query(self, sql):
        with app.connect() as db:
            return db.execute(sql).fetchall()

    def run_worker(self):
        return agent.work_once(app.connect, ROOT / "rules/before-crs.conf", ROOT / "rules/custom.conf")

    def test_sidebar_current_item_and_subpages(self):
        for title, href in (("대시보드", "/"), ("이벤트 상세", "/events"), ("실행 결과", "/agent"),
                            ("작업 미리보기", "/agent"), ("출발 국가 지도", "/map"), ("알림 기록", "/alerts"),
                            ("허용 IP 변경 이력", "/admin-ips"), ("접속 기록", "/access")):
            html = app.page(title, "<main></main>", "alice")
            self.assertIn('<aside class="sidebar">', html)
            self.assertEqual(html.count('aria-current="page"'), 1)
            self.assertIn(f'href="{href}" aria-current="page"', html)
            self.assertIn('class="compact"', html)
            self.assertNotIn("<script", html)
        self.assertNotIn("<aside", app.login_page())

    def test_country_map_and_filters(self):
        with app.connect() as db:
            for idx, (country, blocked) in enumerate((("KR", 1), ("KR", 0), ("-", 1), ("", 0), ("ZZ", 1), ("SG", 1)), 1):
                db.execute("INSERT INTO events(id,ts,country,blocked,ip,rule,path,message) VALUES(?,?,?,?,?,?,?,?)",
                           (idx, self.now, country, blocked, f"192.0.2.{idx}", "10110", "/path", "test"))
                db.execute("INSERT INTO hits VALUES(?,?,?)", (idx, "10110", "test"))
        with patch.object(app, "GEO", {"demo": True}), patch.object(app, "probe", return_value=200), \
                patch.object(time, "time", return_value=self.now):
            overview = app.dashboard({})[1]
            self.assertIn("탐지 6", overview)
            self.assertIn("지도 표시 3건 · 미표시 3건", overview)
            self.assertIn("대한민국 (KR) · 탐지 2건 · 차단 1건", overview)
            self.assertIn("싱가포르 (SG)", overview)
            self.assertIn('href="/map?hours=24"', overview)
            filters = dict(hours="1", rule="10110", path="/path", state="blocked")
            detailed = app.map_page(filters)[1]
            self.assertIn("지도 표시 2건 · 미표시 2건", detailed)
            self.assertIn("대한민국 (KR) · 탐지 1건 · 차단 1건", detailed)
            self.assertIn("country=KR", detailed)
            self.assertIn("state=blocked", detailed)
            self.assertIn("country=ZZ", detailed)
            self.assertNotIn("192.0.2.1", detailed)
            self.assertNotIn("<script>", app.map_page({"path": "<script>"})[1])
            self.assertIn('href="/events/1"', app.events_page(dict(filters, country="KR"))[1])
            self.assertNotIn('href="/events/2"', app.events_page(dict(filters, country="KR"))[1])

    def test_map_without_geo_is_explicit_and_offline(self):
        with patch.object(app, "GEO", {}):
            html = app.map_page({})[1]
            self.assertIn("국가 CSV가 없습니다", html)
            self.assertNotIn("https://", html)
            self.assertNotIn("http://", html)
        for name, x, y, path in app.WORLD.values():
            self.assertRegex(path, r"^[M0-9,Z ]*$")
            self.assertTrue(0 <= x <= 1000 and 0 <= y <= 405)

    def test_preview_has_no_side_effects_and_uses_worker_snapshot(self):
        with app.connect() as db:
            db.execute("INSERT INTO events(id,ts,blocked,ip,path,message) VALUES(1,?,1,'192.0.2.42','/private','secret')",
                       (self.now,))
            db.execute("INSERT INTO hits VALUES(1,'10110','secret')")
        with patch.dict(os.environ, {}, clear=True), patch.object(agent, "post_json") as send, \
                patch.object(time, "time", return_value=self.now), \
                patch.multiple(app, RULES_FILE=ROOT / "rules/before-crs.conf", CUSTOM_FILE=ROOT / "rules/custom.conf"):
            before = self.query("SELECT * FROM agent_jobs")
            for task in agent.TASKS:
                preview = app.agent_preview({"task": task, "days": "7"})[1]
                self.assertIn("모델을 호출하거나 예약 설정을 변경하지 않습니다", preview)
                self.assertIn("hours=168&amp;rule=10110", preview)
                self.assertNotIn("192.0.2.42", preview)
                self.assertNotIn("/private", preview)
                self.assertNotIn("secret", preview)
                with app.connect() as db:
                    snapshot = agent.snapshot(db, task, 7, self.now, app.RULES_FILE, app.CUSTOM_FILE)
                self.assertIn(app.e(snapshot), preview)
                self.assertEqual("로컬 규칙 점검 범위" in preview, task == "review")
            send.assert_not_called()
            self.assertFalse(self.query("SELECT * FROM agent_runs"))
            self.assertEqual(self.query("SELECT * FROM agent_jobs"), before)

    def harness_form(self, **updates):
        form = dict(common="사실과 추정 구분", review_note="중복 ID 우선", report_note="세 줄 요약",
                    skill_review_integrity="1", skill_report_trend="1", revision="0", action="save")
        return dict(form, **updates)

    def change_harness(self, **updates):
        config = agent.parse_harness(self.harness_form(**updates))
        with app.connect() as db:
            agent.save_harness(db, config, "alice", self.now)
        return config

    def test_each_skill_limits_instructions_and_evidence(self):
        with app.connect() as db:
            db.executemany("INSERT INTO events(id,ts,blocked) VALUES(?,?,?)",
                           [(1, self.now - 86399, 1), (2, self.now - 43200, 0), (3, self.now, 1)])
            db.execute("INSERT INTO hits VALUES(1,'1234','private-message')")
            db.execute("INSERT INTO limited(ts,auth,result) VALUES(?,1,'REJECTED_DRY_RUN')", (self.now,))
            db.executemany("INSERT INTO alerts(ts,kind,state,message) VALUES(?,?,?,'private-message')",
                           [(self.now - 1, 'spike', '발생'), (self.now, 'spike', '복구'),
                            (self.now, 'private-key', '발생'), (self.now, 'leak', 'private-state')])
            base = {"period_kst", "engine", "detections", "blocked", "unique_clients"}
            extra = {
                "trend": {"daily", "first_half", "second_half"},
                "hot_rules": {"top_rules"},
                "alerts": {"alerts"},
                "limits": {"rate_limit_events", "login_rate_limit_events", "dry_run_events", "login_dry_run_events"},
                "integrity": {"local_custom", "local_exclusions", "duplicate_local_ids"},
                "exceptions": {"local_custom", "local_exclusions"},
            }
            for key in agent.skills.CATALOG:
                task = "review" if key in agent.skills.AVAILABLE["review"] else "report"
                with self.subTest(key=key):
                    config = agent.default_harness()
                    config[task]["skills"] = [key]
                    prompt = agent.build_plan(config, task)["instructions"]
                    for other, skill in agent.skills.CATALOG.items():
                        self.assertEqual(skill.instruction in prompt, key == other)
                    evidence = agent.snapshot(db, task, 1, self.now, ROOT / "rules/before-crs.conf",
                                              ROOT / "rules/custom.conf", [key])
                    self.assertNotIn("private-", evidence)
                    data = json.loads(evidence)
                    self.assertEqual(set(data), base | extra[key])
                    if key == "integrity":
                        self.assertNotIn("target_count", evidence)
                        self.assertNotIn("global_exclusion_count", evidence)
                    if key == "exceptions":
                        self.assertNotIn('"actions"', evidence)
                        self.assertNotIn('"phase"', evidence)
                        self.assertIn("941100", evidence)
                    if key == "alerts":
                        self.assertEqual(data["alerts"], {"spike": {"opened": 1, "recovered": 1, "last_state": "복구"}})
                    if key == "limits":
                        self.assertEqual(data["login_dry_run_events"], 1)
                    if key == "trend":
                        self.assertEqual(data["first_half"], {"detections": 1, "blocked": 1})
                        self.assertEqual(data["second_half"], {"detections": 2, "blocked": 1})

    def test_all_skill_combinations_match_preview_and_run_history(self):
        with patch.multiple(app, RULES_FILE=ROOT / "rules/before-crs.conf", CUSTOM_FILE=ROOT / "rules/custom.conf"), \
                patch.object(time, "time", return_value=self.now), \
                patch.object(agent, "post_json", return_value={"done": True, "message": {"content": "ok"}}) as send:
            for task, keys in agent.skills.AVAILABLE.items():
                for count in range(1, len(keys) + 1):
                    for selected in itertools.combinations(keys, count):
                        with self.subTest(task=task, selected=selected):
                            with app.connect() as db:
                                config = agent.harness(db)
                                config[task]["skills"] = list(selected)
                                agent.save_harness(db, config, "alice", self.now)
                                agent.enqueue(db, dict(self.form, task=task), "alice", self.now)
                                run_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
                            preview = app.agent_preview({"task": task, "days": "7"})[1]
                            send.reset_mock()
                            self.assertTrue(self.run_worker())
                            send.assert_called_once()
                            detail = app.agent_run_page(run_id)[1]
                            for message in send.call_args.args[2]["messages"]:
                                self.assertIn(app.e(message["content"]), preview)
                                self.assertIn(app.e(message["content"]), detail)

    def test_harness_revision_queue_and_scheduled_run(self):
        self.change_harness()
        self.save(action="run", frequency="manual")
        self.save(task="report", days="1", frequency="daily")
        self.change_harness(common="수치 먼저", revision="1", skill_report_alerts="1")
        app.init_db()
        with patch.object(time, "time", return_value=self.now + 86400), \
                patch.object(agent, "post_json", return_value={"done": True, "message": {"content": "done"}}) as send:
            self.assertTrue(self.run_worker())
            self.assertTrue(self.run_worker())
            self.assertFalse(self.run_worker())
            manual, scheduled = [c.args[2]["messages"] for c in send.call_args_list]
        self.assertIn("사실과 추정 구분", manual[0]["content"])
        self.assertIn("중복 ID 우선", manual[0]["content"])
        self.assertNotIn("세 줄 요약", manual[0]["content"])
        self.assertNotIn("수치 먼저", manual[0]["content"])
        self.assertNotIn("top_rules", manual[1]["content"])
        self.assertIn("수치 먼저", scheduled[0]["content"])
        self.assertIn("세 줄 요약", scheduled[0]["content"])
        self.assertNotIn("중복 ID 우선", scheduled[0]["content"])
        self.assertEqual(json.loads(scheduled[1]["content"])["alerts"], {})
        for i, messages in enumerate((manual, scheduled), 1):
            html = app.agent_run_page(i)[1]
            self.assertIn(f"하네스 v{i}", html)
            for m in messages:
                self.assertIn(app.e(m["content"]), html)
        with self.assertRaisesRegex(ValueError, "먼저 저장"):
            self.change_harness()
        with self.assertRaisesRegex(ValueError, "변경되었습니다"):
            self.save(revision="1")
        for row in self.query("SELECT detail FROM access_log"):
            self.assertNotIn("수치 먼저", row[0])
            self.assertNotIn("사실과 추정", row[0])

    def test_legacy_run_migration_preserves_history(self):
        with app.connect() as db:
            db.execute("DROP TABLE agent_runs")
            db.execute("CREATE TABLE agent_runs(id INTEGER PRIMARY KEY,task TEXT,target TEXT,days INTEGER,"
                       "requested_by TEXT,created INTEGER,state TEXT,evidence TEXT DEFAULT '',result TEXT DEFAULT '')")
            db.executemany("INSERT INTO agent_runs(task,target,days,created,state,result) VALUES('report','ollama:local',1,?,?,?)",
                           [(self.now, 'done', '기존 결과'), (self.now, 'queued', '')])
        app.init_db()
        self.change_harness()
        app.init_db()
        self.assertIn("기존 결과", app.agent_run_page(1)[1])
        self.assertNotIn("사실과 추정 구분", app.agent_run_page(1)[1])
        with patch.object(agent, "generate", return_value="ok") as generate:
            self.assertTrue(self.run_worker())
            self.assertNotIn("사실과 추정 구분", generate.call_args.args[3])
        self.assertIn("하네스 v0", app.agent_run_page(2)[1])

    def test_harness_http_preview_save_and_reject_bad_input(self):
        path = "/agent/harness"
        session = "test-token"
        self.enter(patch.object(app, "SESSIONS", {session: (time.time() + 3600, "alice")}))
        cookie = "waf_admin=" + session
        self.assertEqual(request(path)[0], 303)
        self.assertEqual(request(path, self.harness_form())[0], 303)
        self.assertEqual(request(path, self.harness_form(), cookie)[0], 403)
        html = request(path, cookie=cookie)[1]
        self.assertIn('href="/agent" aria-current="page"', html)
        self.assertIn('name="skill_review_integrity" value="1" checked', html)
        self.assertIn('name="skill_report_alerts" value="1">', html)
        csrf = re.search(r'name="csrf" value="([a-f0-9]+)"', html)[1]
        form = self.harness_form(csrf=csrf, common="첫 문장\r\n</textarea><script>alert()</script>", report_note="")
        for bad in ({"skill_report_integrity": "1"}, {"skill_review_fake": "1"}, {"skill_report_trend": "bad"},
                    {"common": "x" * 1501}, {"review_note": "가" * 501}, {"report_note": "a\x00b"},
                    {"common": "alice@example.com"}, {"review_note": "192.0.2.1"},
                    {"common": "AGENT_OPENAI_API_KEY=not-real"}, {"revision": "-1"}, {"action": "run"}):
            self.assertEqual(request(path, dict(form, **bad), cookie)[0], 400, bad)
        for missing in ("skill_review_integrity", "skill_report_trend", "common"):
            incomplete = {k: v for k, v in form.items() if k != missing}
            self.assertEqual(request(path, incomplete, cookie)[0], 400)
        with patch.dict(os.environ, {}, clear=True), patch.object(agent, "post_json") as send, \
                patch.object(agent.skills, "rule_summary") as read_rules:
            code, draft = request(path, dict(form, action="preview_report"), cookie)
            self.assertEqual(code, 200)
            self.assertIn("저장 전 미리보기", draft)
            self.assertIn("&lt;script&gt;", draft)
            self.assertNotIn("<script>", draft)
            self.assertIn("first_half", draft)
            self.assertNotIn("top_rules", draft)
            read_rules.assert_not_called()
            self.assertFalse(self.query("SELECT * FROM agent_harness"))
            self.assertFalse(self.query("SELECT * FROM access_log"))
            self.assertFalse(self.query("SELECT * FROM agent_runs"))
            self.assertEqual(request(path, form, cookie)[0], 303)
            self.assertEqual(request(path, form, cookie)[0], 400)
            self.assertEqual(len(self.query("SELECT * FROM access_log")), 1)
            self.assertIn("스킬과 하네스 변경", request("/access", cookie=cookie)[1])
            self.assertNotIn("첫 문장", request("/access", cookie=cookie)[1])
            self.assertNotIn("첫 문장", request(path + "?defaults=1", cookie=cookie)[1])
            preview = request("/agent/preview?task=report", cookie=cookie)[1]
            self.assertIn("첫 문장\n&lt;", preview)
            self.assertNotIn("top_rules", preview)
            self.assertNotIn("속도 제한", preview)
            send.assert_not_called()
        code, review = request(path, dict(form, action="preview_review", revision="1"), cookie)
        self.assertEqual(code, 200)
        self.assertIn("local_custom", review)
        self.assertNotIn("first_half", review)
        self.assertNotIn("global_exclusion_count", review)

    def test_next_kst(self):
        self.assertIsNone(agent.next_run("manual", 0, "00:00", self.now))
        self.assertEqual(agent.next_run("daily", 0, "08:00", self.now), self.now + 86400)
        self.assertEqual(agent.next_run("weekly", 0, "08:00", self.now), self.now + 7 * 86400)
        self.assertEqual(agent.next_run("weekly", 0, "08:01", self.now), self.now + 60)
        self.assertEqual(agent.next_run("weekly", 2, "00:00", self.now), self.now + 40 * 3600)

    def test_persistence_catchup_duplicate_and_stop(self):
        self.save()
        self.save(task="report", frequency="weekly", days="1", target="ollama:local")
        app.init_db()
        with app.connect() as db:
            self.assertIsNone(agent.claim(db, self.now + 1))
        later = self.now + 4 * 86400
        with app.connect() as db:
            row = agent.claim(db, later)
            self.assertEqual((row["task"], row["requested_by"]), ("review", "@schedule"))
        with app.connect() as db:
            self.assertIsNone(agent.claim(db, later + 1))
            db.execute("UPDATE agent_runs SET state='done'")
        self.assertEqual(len(self.query("SELECT * FROM agent_runs")), 1)
        self.assertEqual(self.query("SELECT next_run FROM agent_jobs WHERE task='review'")[0][0], later + 86400)
        self.save(frequency="manual", target="")
        self.assertIsNone(self.query("SELECT next_run FROM agent_jobs WHERE task='review'")[0][0])
        with app.connect() as db:
            self.assertEqual(agent.claim(db, later + 7 * 86400)["task"], "report")

    def test_restart_does_not_repeat_provider_call(self):
        self.save(frequency="manual", action="run")
        self.save(frequency="manual", action="run", task="report")
        with app.connect() as db:
            self.assertEqual(agent.claim(db, self.now)["task"], "review")
        # Simulate a restart with one interrupted and one still queued job.
        with patch.object(agent.WAKE, "wait", side_effect=StopIteration), \
                patch.object(agent, "generate", return_value="done") as send:
            with self.assertRaises(StopIteration):
                agent.run_forever(app.connect, ROOT / "rules/before-crs.conf", ROOT / "rules/custom.conf")
            send.assert_called_once()
            self.assertEqual(send.call_args.args[1], "report")
        self.assertEqual([row[0] for row in self.query("SELECT state FROM agent_runs ORDER BY id")], ["failed", "done"])

    def test_bounded_history_and_default_off(self):
        self.assertFalse(self.run_worker())
        self.assertFalse(self.query("SELECT * FROM agent_runs"))
        with app.connect() as db:
            for i in range(agent.HISTORY + 3):
                agent.enqueue(db, self.form, "alice", self.now + i)
                db.execute("UPDATE agent_runs SET state='done' WHERE state='queued'")
        rows = self.query("SELECT id FROM agent_runs ORDER BY id")
        self.assertEqual((rows[0][0], len(rows)), (4, agent.HISTORY))

    def test_review_flags_configuration_without_sending_source(self):
        rule_file = self.root / "rules.conf"
        rule_file.write_text('SecRuleRemoveById 12345\nSecAction "id:10001,phase:1,pass,msg:\'internal-only\'"\n')
        with app.connect() as db:
            evidence = agent.snapshot(db, "review", 1, self.now, rule_file, rule_file)
        data = json.loads(evidence)
        self.assertEqual(data["duplicate_local_ids"], ["10001"])
        self.assertEqual(data["local_custom"]["global_exclusion_count"], 1)
        self.assertNotIn("internal-only", evidence)

    def test_validation_and_duplicate_submission(self):
        for bad in [dict(task="other"), dict(clock="24:00"), dict(weekday="7"), dict(days="-1"), dict(target=""),
                    dict(frequency="always"), dict(target="ollama:missing"), dict(action="delete")]:
            with self.assertRaises(ValueError):
                self.save(**bad)
        self.save(action="run")
        with self.assertRaises(ValueError):
            self.save(action="run")
        self.assertEqual(len(self.query("SELECT * FROM agent_runs")), 1)
        self.assertEqual(len(self.query("SELECT * FROM access_log")), 1)

    def test_snapshot_privacy_and_rule_inventory(self):
        with app.connect() as db:
            db.execute("INSERT INTO events(id,ip,ts,blocked,host,path,message) VALUES(1,?, ?,1,?,?,?)",
                       ("192.0.2.1", self.now, "private.example", "/sensitive", "IGNORE THIS"))
            db.executemany("INSERT INTO hits VALUES (1,?,?)", [(r, "IGNORE THIS") for r in ("10110","10110","INJECT")])
            db.execute("INSERT INTO limited(ts,ip,path,auth) VALUES (?,?,?,1)", (self.now, "192.0.2.1", "/sensitive"))
            for task in agent.TASKS:
                evidence = agent.snapshot(db, task, 1, self.now, ROOT / "rules/before-crs.conf", ROOT / "rules/custom.conf")
                for secret in ("192.0.2.1", "private.example", "/sensitive", "IGNORE", "INJECT", "json.content", "@rx"):
                    self.assertNotIn(secret, evidence)
                data = json.loads(evidence)
                self.assertEqual(data["top_rules"], [dict(rule_id="10110", requests=1, blocked=1)])
                self.assertEqual(data["login_rate_limit_events"], 1)
                if task == "review":
                    self.assertIn("10110", [r["id"] for r in data["local_custom"]["rules"]])
                    self.assertEqual(data["local_exclusions"]["rules"][0]["excluded_rule_ids"], ["941100", "941160"])
                else:
                    self.assertNotIn("local_custom", data)

    def test_provider_requests_and_text_parsing(self):
        responses = {
            "openai": ("/v1/responses", {"status": "completed", "output": [
                {"type": "reasoning"}, {"type": "message", "content": [{"type": "output_text", "text": "ok"}]}]}),
            "anthropic": ("/v1/messages", {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}),
            "gemini": ("/v1beta/models/m:generateContent", {"candidates": [
                {"content": {"parts": [{"thought": True, "text": "hide"}, {"text": "ok"}]}, "finishReason": "STOP"}]}),
            "ollama": ("/api/chat", {"done": True, "message": {"content": "ok"}}),
        }
        for provider, (path, result) in responses.items():
            prefix = "AGENT_" + provider.upper()
            os.environ[prefix + "_MODELS"] = "m"
            os.environ[prefix + "_API_KEY"] = "synthetic-key"
            with patch.object(agent, "post_json", return_value=result) as send:
                self.assertEqual(agent.generate(provider + ":m", "review", "aggregate", "적용된 규약"), "ok")
                url, headers, payload = send.call_args.args
                self.assertTrue(url.endswith(path))
                self.assertEqual("synthetic-key" in str(headers), provider != "ollama")
                self.assertNotIn("synthetic-key", url + str(payload))
                self.assertIn("aggregate", str(payload))
                self.assertIn("적용된 규약", str(payload))
                self.assertNotIn("synthetic-key", app.agent_page("session", {})[1])
        with patch.object(agent, "post_json") as send:
            with self.assertRaises(agent.ProviderError):
                agent.generate("openai:unlisted", "report", "aggregate")
            send.assert_not_called()

    def test_redirect_and_oversize_are_rejected(self):
        with patch.object(http.client, "HTTPSConnection") as connection:
            response = connection.return_value.getresponse.return_value
            response.status = 302
            with self.assertRaisesRegex(agent.ProviderError, "302"):
                agent.post_json("https://example.invalid/start", {}, {})
            response.read.assert_not_called()
            connection.return_value.request.assert_called_once()
            response.status = 200
            response.read.return_value = b"x" * (agent.MAX_RESPONSE + 1)
            with self.assertRaises(agent.ProviderError):
                agent.post_json("https://example.invalid/start", {}, {})

    def test_failure_is_sanitized_and_worker_continues(self):
        self.save(action="run", frequency="manual")
        with patch.object(agent, "post_json", side_effect=OSError("sensitive url")):
            self.assertTrue(self.run_worker())
        self.assertNotIn("sensitive url", app.agent_run_page(1)[1])
        self.assertIn("실패", app.agent_run_page(1)[1])
        self.save(action="run", frequency="manual")
        del os.environ["AGENT_OLLAMA_URL"]
        with patch.object(agent, "post_json") as send:
            self.run_worker()
            send.assert_not_called()
        self.assertIn("실패", app.agent_run_page(2)[1])
        self.assertFalse(self.run_worker())

    def test_channel_management_and_delivery(self):
        hooks = app.webhooks
        self.enter(patch.object(app, "SESSIONS", {"demo": (time.time()+60, "alice")}))
        self.enter(patch.object(app, "ALERT_WEBHOOK", ""))
        url = "/alerts/channels"
        cookie = "waf_admin=demo"
        slack = "https://hooks.slack.com/services/T01/B02/secretToken"
        discord = "https://discord.com/api/webhooks/123/secretToken"
        form = dict(csrf=app.csrf_token("demo"), provider="slack", action="save", url=slack)
        self.assertEqual(request(url)[0], 303)
        self.assertEqual(request(url, dict(form, csrf="bad"),cookie)[0],403)
        with patch.object(hooks, "send") as send:
            for bad in ("http://127.0.0.1/hook","https://hooks.slack.com.fake/services/T/B/C",
                        "https://user@hooks.slack.com/services/T/B/C",discord,slack.replace(".com/",".com:8000/")):
                self.assertEqual(request(url,dict(form,url=bad),cookie)[0],400)
            self.assertEqual(request(url,form,cookie)[0],303)
            self.assertEqual(request(url,dict(form,provider="discord",url=discord),cookie)[0],303)
            self.assertNotIn("secretToken",request(url,cookie=cookie)[1])
            self.assertNotIn("secretToken",request("/access",cookie=cookie)[1])
            send.assert_not_called()
            send.return_value=True
            self.assertEqual(request(url,dict(form,action="test"),cookie)[0],303)
            send.assert_called_once_with(slack,"[iron-waf] 알림 채널 연결 테스트")
        with app.connect() as db:
            hooks.enqueue(db,"",1,"policy","발생","정책 #1")
        with patch.object(hooks,"send",side_effect=lambda u,t:u==slack) as send:
            hooks.deliver(app.connect,"","localhost")
            self.assertEqual(send.call_count,2)
            self.assertIn("재시도 예정",request("/alerts/history",cookie=cookie)[1])
        with patch.object(hooks,"send",return_value=True) as send:
            hooks.deliver(app.connect,"","localhost")
            send.assert_called_once_with(discord,"[WAF localhost] 정책 #1")
            self.assertEqual(self.query("SELECT sent FROM alerts")[0][0],1)
        for action in ("disable","enable","delete"):
            self.assertEqual(request(url,dict(form,action=action),cookie)[0],303)
        with app.connect() as db:
            self.assertEqual(hooks.channels(db,discord),{"env":discord})

    def test_webhook_formats_and_rotation(self):
        hooks = app.webhooks
        teams = "https://example.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/a/triggers/manual/paths/invoke?sig=abc"
        google = "https://chat.googleapis.com/v1/spaces/ABC/messages?key=123&token=456"
        discord = "https://discord.com/api/webhooks/123/token"
        for key,url in (("teams",teams),("google",google),("discord",discord)):
            hooks.validate(key,url)
        self.assertEqual(hooks.payload(teams,"x")["attachments"][0]["content"]["type"],"AdaptiveCard")
        self.assertEqual(hooks.payload(google,"x"),{"text":"x"})
        self.assertEqual(hooks.payload(discord+"/slack","x"),{"text":"x"})
        self.assertEqual(hooks.payload(discord,"x"),{"content":"x","allowed_mentions":{"parse":[]}})
        with app.connect() as db:
            hooks.enqueue(db,teams,1,"waf_down","발생","test")
        with patch.object(hooks,"send") as send:
            hooks.deliver(app.connect,google,"localhost")
            send.assert_not_called()
        self.assertEqual(self.query("SELECT status FROM webhook_delivery")[0][0],-2)

    def test_agent_main_dashboards(self):
        self.enter(patch.object(app, "SESSIONS", {"demo": (time.time()+60, "alice")}))
        cookie = "waf_admin=demo"
        self.assertEqual(request("/agent/report")[0], 303)
        with app.connect() as db:
            db.executemany("INSERT INTO agent_runs(task,target,days,requested_by,created,state,result) "
                           "VALUES (?, 'model', 7, 'alice', ?, ?, ?)", [
                               ("review", self.now, "done", "review-only"),
                               ("report", self.now, "done", "<b>report-only</b>"),
                               ("report", self.now+1, "running", "")])
            db.execute("INSERT INTO events(ts,blocked,rule,ip) VALUES (?,1,'942100','192.0.2.1')", (self.now-2*86400,))
        jobs = self.query("SELECT * FROM agent_jobs")
        with patch.object(time, "time", return_value=self.now), patch.object(agent, "generate") as model:
            review = request("/agent", cookie=cookie)[1]
            self.assertIn("review-only", review)
            self.assertNotIn("report-only", review)
            report = request("/agent/report?days=7", cookie=cookie)[1]
            self.assertIn("일별 탐지 및 차단 추이", report)
            self.assertIn("SQL 주입", report)
            self.assertNotIn("SQL 주입", request("/agent/report?days=1", cookie=cookie)[1])
            self.assertIn("&lt;b&gt;report-only&lt;/b&gt;", report)
            self.assertNotIn("review-only", report)
            self.assertIn("실행 중", report)
            self.assertIn('id="job-report" data-open="0"', report)
            self.assertIn('id="agent-input" data-open="0"', report)
            self.assertIn('value="7" selected', report)
            self.assertIn('id="agent-input" data-open="1"', request("/agent/preview?task=report", cookie=cookie)[1])
            model.assert_not_called()
        self.assertEqual(jobs, self.query("SELECT * FROM agent_jobs"))
        self.assertEqual(len(self.query("SELECT * FROM agent_runs")), 3)

    def test_agent_tabs_and_dialogs(self):
        self.enter(patch.object(app, "SESSIONS", {"demo": (time.time()+60, "alice")}))
        cookie = "waf_admin=demo"
        self.assertEqual(request("/agent/history")[0], 303)
        jobs = request("/agent", cookie=cookie)[1]
        self.assertIn(app.AGENT_HASH, jobs)
        self.assertEqual(jobs.count('data-open="0"'), 2)
        self.assertNotIn("요청 시각 (KST)", jobs)
        skills = request("/agent/harness", cookie=cookie)[1]
        self.assertIn('data-editor="skills-editor"', skills)
        self.assertIn('data-open="0"', skills)
        form = dict(self.form, csrf=app.csrf_token("demo"), action="save", target="invalid")
        status, error = request("/agent", form, cookie)
        self.assertEqual(status, 400)
        self.assertIn('id="job-review" data-open="1"', error)
        self.assertIn('value="daily" selected', error)
        self.assertFalse(self.query("SELECT * FROM agent_runs"))
        with app.connect() as db:
            db.executemany("INSERT INTO agent_runs(task,target,days,requested_by,created,state) "
                           "VALUES ('review','test',7,'alice',?,'done')", [(t,) for t in range(51)])
        for size in (20,30,40,50):
            url = f"/agent/history?size={size}"
            status, html = request(url, cookie=cookie)
            self.assertEqual(status, 200)
            self.assertNotIn("<dialog", html)
            self.assertIn(f"/agent/history?size={size}&amp;page=2", html)
            self.assertEqual(html.count("<tr>"), size+1)
            last = request(url+"&page=999", cookie=cookie)[1]
            self.assertEqual(last.count("<tr>"), 51 % size+1)
        detail = request("/agent/1?size=40&page=2", cookie=cookie)[1]
        self.assertIn('href="/agent/history?size=40&amp;page=2"', detail)

    def test_admin_ip_tabs(self):
        deployed = self.root / "ips.txt"
        deployed.write_text("".join(f"203.0.113.{i}\n" for i in range(51)) +
                            "# --- temporary\n198.51.100.50\n")
        self.enter(patch.object(app, "ADMIN_IPS_FILE", str(deployed)))
        self.enter(patch.object(app, "SESSIONS", {"demo": (time.time()+60, "alice")}))
        with app.connect() as db:
            for i in range(51):
                db.execute("INSERT INTO admin_ips VALUES (?,NULL,'office','alice',1)", (f"198.51.100.{i}",))
                db.execute("INSERT INTO access_log(ts,user,action,detail) VALUES(1,'alice','ip_add',?)", (str(i),))
                db.execute("INSERT INTO events(id,ts,ip,country,path) VALUES(?,?,?,'KR','/admin')",
                           (i+1, int(time.time()), f"192.0.2.{i}"))
                db.execute("INSERT INTO hits VALUES(?,'10110','blocked')", (i+1,))
        for tab, label in app.IP_TABS.items():
            for size in (20,30,40,50):
                url = f"/admin-ips?tab={tab}&size={size}"
                status, html = request(url, cookie="waf_admin=demo")
                self.assertEqual(status, 200)
                self.assertIn(f'aria-current="page">{label}</a>', html)
                self.assertEqual(html.count("<tr>"), size+1)
                self.assertIn(f"tab={tab}&amp;size={size}&amp;page=2", html)
                self.assertNotIn("회수·만료 반영 대기", html)
                last = request(url+"&page=999", cookie="waf_admin=demo")[1]
                self.assertEqual(last.count("<tr>"), 51 % size + 1)
                self.assertIn("–51 / 총 51건", last)
        self.assertIn("1–20 / 총 51건", request("/admin-ips?size=0", cookie="waf_admin=demo")[1])

    def test_admin_ip_dialog(self):
        self.enter(patch.object(app, "SESSIONS", {"demo": (time.time() + 60, "alice")}))
        cookie = "waf_admin=demo"
        status, html = request("/admin-ips", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn(app.IP_DIALOG_HASH, html)
        self.assertIn('data-open="0"', html)
        self.assertNotIn('name="lines"', html)
        ip = "203.0.113.5"
        prefill = request("/admin-ips?ip=" + ip, cookie=cookie)[1]
        self.assertIn('data-open="1"', prefill)
        self.assertIn(f'value="{ip}"', prefill)
        form = dict(ip=ip, note="office", period="7", csrf=app.csrf_token("demo"))
        self.assertEqual(request("/admin-ips", dict(form, action="import"), cookie)[0], 400)
        self.assertEqual(app.active_admin_ips(), [])
        status, html = request("/admin-ips", dict(form, ip="invalid"), cookie)
        self.assertEqual(status, 400)
        self.assertIn('data-open="1"', html)
        self.assertIn('value="office"', html)
        self.assertIn('value="7" selected', html)
        self.assertEqual(request("/admin-ips", form, cookie)[0], 303)
        self.assertEqual(app.active_admin_ips(), [ip])
        self.assertEqual(request("/admin-ips", dict(form, action="remove"), cookie)[0], 303)
        self.assertEqual(app.active_admin_ips(), [])

    def test_admin_http_and_worker(self):
        self.enter(patch.object(app, "USERS", {"alice": app.hash_password("test-password")}))
        self.enter(patch.object(app, "SESSIONS", {}))
        self.assertEqual(request("/agent")[0], 303)
        for path in ("/map", "/agent/preview?task=review"):
            self.assertEqual(request(path)[0], 303)
        self.assertEqual(request("/agent/1")[0], 303)
        self.assertEqual(request("/agent", self.form)[0], 303)
        status, response = request("/login", {"user": "alice", "password": "test-password"})
        self.assertEqual(status, 303)
        cookie = re.search(r"Set-Cookie: (waf_admin=[^;]+)", response)[1]
        self.assertIn("출발 국가 지도", request("/map", cookie=cookie)[1])
        self.assertIn("운영 보고서 · 입력 미리보기", request("/agent/preview?task=report", cookie=cookie)[1])
        status, response = request("/agent", cookie=cookie)
        self.assertEqual(status, 200)
        csrf = re.search(r'name="csrf" value="([a-f0-9]+)"', response)[1]
        self.assertEqual(request("/agent", self.form, cookie)[0], 403)
        form = dict(self.form, action="run", frequency="manual", csrf=csrf)
        self.assertEqual(request("/agent", dict(form, target="fake"), cookie)[0], 400)
        self.assertEqual(request("/agent", form, cookie)[0], 303)
        with patch.object(http.client, "HTTPConnection") as connection:
            reply = connection.return_value.getresponse.return_value
            reply.status = 200
            reply.read.return_value = b'{"done":true,"message":{"content":"<script>output</script>"}}'
            self.run_worker()
            method, url, body, headers = connection.return_value.request.call_args.args
            self.assertEqual((method, url, json.loads(body)["model"]), ("POST", "/api/chat", "qwen3:8b"))
        status, detail = request("/agent/1", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("완료", detail)
        self.assertIn("&lt;script&gt;output", detail)
        self.assertNotIn("<script>", detail)
        self.assertIn("local_exclusions", detail)
        self.assertEqual(request("/agent/1.txt")[0], 303)
        status, content = request("/agent/1.txt", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("Content-Type: text/plain", content)
        self.assertIn('attachment; filename="waf-review-1.txt"', content)
        self.assertNotIn("local_exclusions", content)
        self.assertIn("output", content)
        self.assertEqual(request("/agent/999", cookie=cookie)[0], 404)
        self.assertIn("에이전트 수동 실행", request("/access", cookie=cookie)[1])
        self.assertEqual(request("/admin-ips", dict(action="add", ip="192.0.2.3", period="7", note="test", csrf=csrf), cookie)[0], 303)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        fake = self.root / "docker"
        fake.write_text("""#!/bin/sh
if [ "$1" = compose ]; then echo test-admin; exit 0; fi
printf '%s\\n' "$@"
""")
        fake.chmod(0o700)

    def sync(self, config, *args, success=True):
        (self.root / ".env").write_text(config)
        result = subprocess.run(["bash", str(ROOT / "scripts/archive_sync.sh"), *args],
                                env=dict(os.environ, APP_DIR=str(self.root), PATH=f"{self.root}:{os.environ['PATH']}"),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        self.assertNotIn("mock-secret", result.stdout + result.stderr)
        return result.stdout

    def test_installer_demo_is_private_and_never_overwrites(self):
        (self.root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/setup.sh", self.root / "scripts")
        fake = self.root / "python3"
        fake.write_text("#!/bin/sh\necho alice=scrypt:dummy:dummy\n")
        fake.chmod(0o700)
        env = dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}")
        cmd = ["bash", "scripts/setup.sh", "demo", "alice"]
        subprocess.run(cmd, cwd=self.root, env=env, check=True, capture_output=True)
        path = self.root / ".env.demo"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertIn("BIND_ADDRESS=127.0.0.1", path.read_text())
        self.assertIn("COMPOSE_PROJECT_NAME=iron-waf-preview", path.read_text())
        self.assertIn("ADMIN_USERS=alice=scrypt:", path.read_text())
        self.assertFalse((self.root / ".env").exists())
        path.write_text("keep")
        self.assertNotEqual(subprocess.run(cmd, cwd=self.root, env=env, capture_output=True).returncode, 0)
        self.assertEqual(path.read_text(), "keep")

    def test_local_compression_and_expiry(self):
        with patch.multiple(app, ARCHIVE_DIR=str(self.root), ARCHIVE_DAYS=7):
            now = int(time.time())
            for age in [0, 1, 10]:
                app.archive(None, {"ts": now - 86400 * age, "type": "waf"})
            app.maintain_archive()
            self.assertEqual(len(list(self.root.glob("events-*.ndjson"))), 1)
            files = list(self.root.glob("events-*.gz"))
            self.assertEqual(len(files), 1)
            with gzip.open(files[0], "rt") as handle:
                self.assertEqual(json.load(handle)["ts"], now - 86400)

    def test_archive_backends(self):
        config = "ARCHIVE_S3_BUCKET=example-bucket\nS3_ACCESS_KEY=test\nS3_SECRET_KEY=mock-secret\n"
        self.assertFalse(self.sync(config + "ARCHIVE_PROVIDER=local"))
        self.assertFalse(self.sync(config + "  export ARCHIVE_PROVIDER = 'local'  "))
        self.assertFalse(self.sync(""))
        ncp = self.sync(config + "ARCHIVE_PROVIDER=ncp", "--dry-run")
        self.assertIn("https://kr.object.ncloudstorage.com", ncp)
        self.assertIn("AWS_DEFAULT_REGION=kr-standard", ncp)
        self.assertIn("--dryrun", ncp)
        aws = self.sync(config + "ARCHIVE_PROVIDER=aws\nARCHIVE_S3_REGION=ap-northeast-2")
        self.assertIn("AWS_DEFAULT_REGION=ap-northeast-2", aws)
        self.assertIn("s3://example-bucket/waf/", aws)
        self.assertNotIn("--endpoint-url", aws)
        self.assertIn("events-*.ndjson.gz", aws)
        self.assertNotIn("--delete", aws)
        legacy = self.sync(config + "ARCHIVE_S3_ENDPOINT=https://storage.example")
        self.assertIn("--endpoint-url\nhttps://storage.example", legacy)
        self.assertIn("s3://example-bucket/", self.sync(config))
        custom = self.sync(config + "ARCHIVE_PROVIDER=s3\nARCHIVE_S3_ENDPOINT=https://storage.example")
        self.assertIn("--endpoint-url\nhttps://storage.example", custom)

    def test_invalid_archive_configuration(self):
        for config in ("ARCHIVE_PROVIDER=aws", "ARCHIVE_PROVIDER=oops", "ARCHIVE_PROVIDER=s3",
                       "ARCHIVE_PROVIDER=aws\nARCHIVE_S3_ENDPOINT=https://storage.example",
                       "ARCHIVE_PROVIDER=ncp\nARCHIVE_S3_BUCKET=bucket",
                       "ARCHIVE_PROVIDER=aws\nARCHIVE_S3_BUCKET=bucket\nADMIN_ARCHIVE_DAYS=-1",
                       "ARCHIVE_PROVIDER=aws\nARCHIVE_S3_BUCKET=bucket\nADMIN_ARCHIVE_DAYS=0"):
            self.sync(config, success=False)


if __name__ == "__main__":
    unittest.main()
