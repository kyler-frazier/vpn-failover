"""Webhook body formats and posting (curl and dig are stubbed)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from stub import StubSh  # noqa: E402
from vpn_failover import notify, util  # noqa: E402


class Body(unittest.TestCase):
    def test_discord(self):
        none = {"parse": []}
        self.assertEqual(notify.body("discord", "debug", "p", "hi"),
                         {"content": "**p**: hi", "allowed_mentions": none})
        self.assertEqual(notify.body("discord", "alert", "p", "hi"),
                         {"content": "\U0001F534 **p**: hi", "allowed_mentions": none})

    def test_discord_never_pings(self):
        b = notify.body("discord", "alert", "p", "@everyone <@123> <@&456> @here")
        self.assertEqual(b["allowed_mentions"], {"parse": []})

    def test_slack(self):
        self.assertEqual(notify.body("slack", "debug", "p", "hi"), {"text": "*p*: hi"})
        self.assertEqual(notify.body("slack", "alert", "p", "hi"), {"text": "\U0001F534 *p*: hi"})

    def test_slack_escapes_mentions(self):
        self.assertEqual(notify.body("slack", "debug", "p", "<!channel> <@U1> a&b")["text"],
                         "*p*: &lt;!channel&gt; &lt;@U1&gt; a&amp;b")

    def test_json(self):
        self.assertEqual(notify.body("json", "alert", "p", "x" * 3000),
                         {"kind": "alert", "prefix": "p", "text": "x" * 3000})

    def test_truncated(self):
        self.assertEqual(len(notify.body("discord", "debug", "p", "x" * 3000)["content"]), notify.MAX_LEN)

    def test_unknown(self):
        with self.assertRaises(ValueError):
            notify.body("irc", "debug", "p", "hi")


class Post(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.hook = os.path.join(d, "alert.webhook")
        with open(self.hook, "w") as f:
            f.write("https://hooks.example.com/abc\n")
        self.runs = []
        patches = [mock.patch.object(util, "log", lambda *a: None),
                   mock.patch.object(subprocess, "run", self.fake_run)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def fake_run(self, cmd, **kw):
        self.runs.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    def test_no_webhook_file_no_post(self):
        notify.post({}, "alert", "hi")
        self.assertEqual(self.runs, [])

    def test_posts_body(self):
        notify.post({"alert_webhook_file": self.hook, "message_prefix": "box", "webhook_format": "slack"},
                    "alert", "down")
        cmd = self.runs[0]
        self.assertEqual(cmd[-1], "https://hooks.example.com/abc")
        self.assertEqual(json.loads(cmd[cmd.index("-d") + 1]), {"text": "\U0001F534 *box*: down"})
        self.assertNotIn("--resolve", cmd)

    def test_discord_post_disables_mentions(self):
        notify.post({"alert_webhook_file": self.hook}, "alert", "@everyone down")
        cmd = self.runs[0]
        self.assertEqual(json.loads(cmd[cmd.index("-d") + 1])["allowed_mentions"], {"parse": []})

    def test_webhook_dns_pins_host(self):
        stub = StubSh([(("dig",), 0, "192.0.2.10\n")])
        with mock.patch.object(util, "sh", stub):
            notify.post({"alert_webhook_file": self.hook, "webhook_dns": "192.0.2.53"}, "alert", "x")
        self.assertIn("@192.0.2.53", stub.calls[0])
        cmd = self.runs[0]
        self.assertEqual(cmd[cmd.index("--resolve") + 1], "hooks.example.com:443:192.0.2.10")

    def test_post_level(self):
        sent = []
        for level in ("all", "unexpected", "alerts"):
            cfg = {"alert_webhook_file": self.hook, "debug_webhook_file": self.hook, "post_level": level}
            for kind, routine in (("debug", True), ("debug", False), ("alert", False)):
                self.runs.clear()
                notify.post(cfg, kind, "x", routine)
                sent.append(len(self.runs))
        self.assertEqual(sent, [1, 1, 1, 0, 1, 1, 0, 0, 1])

    def test_never_raises(self):
        notify.post({"alert_webhook_file": "/nonexistent/file"}, "alert", "x")


if __name__ == "__main__":
    unittest.main()
