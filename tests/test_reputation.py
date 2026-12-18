import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from admin import app, reputation, threat_intel as ti
from scripts import reputation as host


class ReputationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for module,key,value in ((app,"DB_PATH",str(self.root/"db")), (host,"DATA",self.root)):
            ctx = patch.object(module,key,value)
            ctx.start()
            self.addCleanup(ctx.stop)
        app.init_db()
        self.data = (["8.8.8.0/24","2606:4700::/32"],[dict(timestamp=1,copyright="test")]*2)

    def state(self):
        with app.connect() as db:
            return ti.snapshot(db)

    def change(self, cmd, **kw):
        reputation.change(app,dict(cmd=cmd,revision=str(self.state()["revision"]),**kw),"test")

    def update(self, now, data):
        with patch.dict(ti.PROVIDERS,spamhaus=lambda:data), patch.object(ti.time,"time",return_value=now):
            ti.refresh(app.connect)

    def test_parse(self):
        rows = [dict(cidr=f"8.8.{i}.0/24") for i in range(100)]
        rows.append(rows[0])
        rows.append(dict(type="metadata",timestamp=1,records=101,copyright="source"))
        def parse():
            return ti.parse(b"\n".join(json.dumps(r).encode() for r in rows),4)
        self.assertEqual(len(parse()[0]),100)
        rows[0]["cidr"]="0.0.0.0/0"
        with self.assertRaises(ValueError):
            parse()
        rows.pop()
        with self.assertRaises(ValueError):
            parse()

    def test_modes(self):
        self.update(1,self.data)
        self.assertFalse(self.state()["stamp"])
        self.change("observe")
        self.update(2,self.data)
        with self.assertRaises(ValueError):
            self.change("block")
        reputation.sync(app.connect,[self.state()["revision"]])
        self.change("block")
        self.change("add",network="8.8.8.8")
        s = self.state()
        self.assertIn("8.8.8.8/32",host.render(s)["except"])
        self.assertIn("2606:4700::/32",host.render(s)["block"])
        self.assertEqual(ti.lookup(s,"8.8.8.8")["networks"],["8.8.8.0/24"])
        self.assertIn("8.8.8.0/24",reputation.page(app,"t",dict(q="8.8.8.8"))[1])
        self.change("remove",network="8.8.8.8")
        self.assertFalse(self.state()["exceptions"])

    def test_schedule_failure_and_rollback(self):
        self.change("observe")
        self.update(1,self.data)
        self.update(2,([],[]))
        self.assertFalse(self.state()["error"])
        self.update(90000,([],self.data[1]))
        self.assertTrue(self.state()["error"])
        self.assertEqual(self.state()["stamp"],1)
        with patch.dict(ti.PROVIDERS,spamhaus=lambda:1/0), patch.object(ti.time,"time",return_value=180000):
            ti.refresh(app.connect)
        self.assertEqual(self.state()["stamp"],1)
        self.update(270000,self.data)
        self.change("rollback")
        self.assertEqual(self.state()["stamp"],1)

    def test_invalid_change_and_stale_confirmation(self):
        self.change("observe")
        with self.assertRaises(ValueError):
            self.change("add", network="fe80::1%en0")
        with self.assertRaises(ValueError):
            reputation.change(app, dict(cmd="off", revision="0"), "test")
        reputation.sync(app.connect, ["0"])
        self.assertNotEqual(self.state()["revision"], self.state()["applied"])
        with self.assertRaises(ValueError):
            host.render(dict(mode="block", networks=["0.0.0.0/0"], exceptions=[]))

    def test_off_retains_local_data(self):
        self.change("observe")
        self.update(1, self.data)
        self.change("off")
        s = self.state()
        self.assertEqual(s["networks"], self.data[0])
        self.assertEqual(set(host.render(s).values()), {"# Empty\n"})

    def test_failed_reload(self):
        (self.root/"default").mkdir()
        (self.root/"current").symlink_to("default")
        for file in ("except","block","observe"):
            (self.root/"default"/(file+".txt")).write_text("# Empty\n")
        self.change("observe")
        self.update(1,self.data)
        with patch.object(host,"reload_waf",side_effect=RuntimeError), self.assertRaises(RuntimeError):
            host.apply(self.state())
        self.assertEqual((self.root/"current").resolve(),self.root/"default")
