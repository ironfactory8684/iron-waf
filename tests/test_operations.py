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
from admin import app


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
