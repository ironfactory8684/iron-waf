"""Offline regression tests. No Docker daemon, API keys, bucket or listening socket needed."""
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from admin import app, skills


class AgentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.enter(patch.object(app, "DB_PATH", str(self.root / "admin.db")))
        app.init_db()
        self.now = int(datetime(2026, 12, 14, 8, 0, tzinfo=app.KST).timestamp())  # Monday

    def enter(self, mock):
        self.addCleanup(mock.stop)
        return mock.start()

    def test_sidebar_current_item_and_subpages(self):
        for title, href in (("대시보드", "/"), ("이벤트 상세", "/events"),
                            ("출발 국가 지도", "/map"), ("알림 기록", "/alerts"),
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
            for key in skills.CATALOG:
                task = "review" if key in skills.AVAILABLE["review"] else "report"
                with self.subTest(key=key):
                    evidence = skills.snapshot(db, task, 1, self.now, ROOT / "rules/before-crs.conf",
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
