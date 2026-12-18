"""Input checks on data from the network and on secret files: server records, fetched files,
URLs, webhook posting, the checker's key file and the env file hook."""
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from vpn_failover import __version__, checker, cli, notify, providers, servers, util  # noqa: E402

PUB = "A" * 43 + "="  # 32 zero bytes, base64
GOOD = {"name": "CH#1", "host": "node-ch-01.example.net", "ip": "192.0.2.1", "pubkey": PUB}
WEBHOOK = "https://hooks.example.com/secret-token"


class Quiet(unittest.TestCase):
    def setUp(self):
        self.logs = []
        p = mock.patch.object(util, "log", self.logs.append)
        p.start()
        self.addCleanup(p.stop)
        self.tmp = tempfile.mkdtemp()


class ServerRecords(unittest.TestCase):
    def test_good(self):
        self.assertEqual(servers.check_server(dict(GOOD)), GOOD)
        self.assertEqual(servers.check_server({**GOOD, "port": 443})["port"], 443)

    def test_bad(self):
        bad = [
            {**GOOD, "host": "node.example.net\nFOO=1"},  # would add a line to the env file
            {**GOOD, "host": "node.example.net\n"},
            {**GOOD, "host": "-o.example.net"},
            {**GOOD, "host": "a b"},
            {**GOOD, "name": "x\ny"},
            {**GOOD, "ip": "192.0.2.1:51820"},
            {**GOOD, "ip": "192.0.2.001"},
            {**GOOD, "ip": "127.0.0.1"},
            {**GOOD, "ip": "0.0.0.0"},  # noqa: S104 (a server address, not a bind)
            {**GOOD, "ip": "224.0.0.1"},
            {**GOOD, "ip": "2001:db8::1"},
            {**GOOD, "pubkey": "remove"},
            {**GOOD, "pubkey": "A" * 44},
            {**GOOD, "pubkey": "A" * 42 + "=="},
            {**GOOD, "port": 0},
            {**GOOD, "port": "51820"},
            {**GOOD, "port": True},
            {k: v for k, v in GOOD.items() if k != "pubkey"},
            "not a dict",
        ]
        for s in bad:
            with self.subTest(s=s), self.assertRaises(ValueError):
                servers.check_server(s)


class ProviderList(Quiet):
    def raw(self, **kw):
        r = {"vpn": "wireguard", "server_name": "CH#1", "hostname": "node-ch-01.example.net",
             "ips": ["192.0.2.1"], "wgpubkey": PUB, "country": "Switzerland"}
        return {**r, **kw}

    def test_malformed_records_skipped_and_logged(self):
        data = {"servers": [self.raw(), self.raw(hostname="evil\nX=1", server_name="CH#2"),
                            self.raw(wgpubkey="nope", server_name="CH#3"), self.raw(ips=None)]}
        cfg = {"groups": {"ch": {"country": "Switzerland"}}}
        out = servers.build_servers(cfg, providers.get("proton"), data, "https://example.com/list.json")
        self.assertEqual([s["name"] for s in out["groups"]["ch"]], ["CH#1"])
        self.assertTrue(any("skipped 3 malformed" in m for m in self.logs))

    def test_named_host_must_be_valid(self):
        data = {"servers": [self.raw(wgpubkey="nope")]}
        cfg = {"groups": {}, "check_extra_hosts": ["node-ch-01.example.net"]}
        with self.assertRaises(SystemExit):
            servers.build_servers(cfg, providers.get("proton"), data, "https://example.com/list.json")


class Urls(unittest.TestCase):
    def test_only_http(self):
        for url in ("file:///etc/shadow", "ftp://example.com/x", "-K/etc/passwd", "", None, "https://"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                util.http_url(url)
        self.assertEqual(util.http_url("http://192.0.2.1:8098/"), "http://192.0.2.1:8098/")

    def test_get_json_refuses_file_urls(self):
        with self.assertRaises(ValueError):
            util.get_json("file:///etc/hostname", timeout=1)

    def test_ipv4s(self):
        self.assertEqual(util.ipv4s("cname.example.\n192.0.2.1\n1..2\n١.2.3.4\n192.0.2.2\n"),
                         ["192.0.2.1", "192.0.2.2"])


class Fetch(Quiet):
    def files(self, **over):
        f = {"servers.json": {"updated": 1, "groups": {"g": [GOOD]}},
             "ranking.json": {"updated": 1, "groups": {"g": [{**GOOD, "mbps": 100, "rtt": 9}]}},
             "checks.json": {"updated": 1, "servers": {"192.0.2.1": {"ok_streak": 3}}}}
        f.update(over)
        return f

    def fetch(self, files):
        cfg = {"state_dir": self.tmp, "fetch_url": "http://checker.example:8098/"}
        with mock.patch.object(util, "get_json", lambda url, timeout: files[url.rsplit("/", 1)[1]]):
            cli.cmd_fetch(cfg)

    def test_good_copy_written(self):
        self.fetch(self.files())
        self.assertEqual(sorted(os.listdir(self.tmp)), ["checks.json", "ranking.json", "servers.json"])

    def test_bad_copy_writes_nothing(self):
        bad = [{"ranking.json": {"updated": 1, "groups": {"g": [{**GOOD, "pubkey": "x"}]}}},
               {"servers.json": {"updated": "soon", "groups": {}}},
               {"servers.json": []},
               {"checks.json": {"updated": 1, "servers": {"not-an-ip": {"ok_streak": 1}}}},
               {"checks.json": {"updated": 1, "servers": {"192.0.2.1": {"ok_streak": "9"}}}}]
        for over in bad:
            with self.subTest(over=over), self.assertRaises(SystemExit):
                self.fetch(self.files(**over))
            self.assertEqual(os.listdir(self.tmp), [])


class Webhook(Quiet):
    def setUp(self):
        super().setUp()
        self.hook = os.path.join(self.tmp, "alert.webhook")
        with open(self.hook, "w") as f:
            f.write(WEBHOOK + "\n")
        os.chmod(self.hook, 0o600)
        self.cfg = {"alert_webhook_file": self.hook}

    def run_with(self, fake):
        with mock.patch.object(subprocess, "run", fake):
            notify.post(self.cfg, "alert", "down")

    def assert_url_not_logged(self):
        self.assertFalse(any("secret-token" in m for m in self.logs), self.logs)

    def test_timeout_does_not_log_url(self):
        def fake(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, 30)
        self.run_with(fake)
        self.assertTrue(any("timed out" in m for m in self.logs))
        self.assert_url_not_logged()

    def test_other_errors_do_not_log_url(self):
        def fake(cmd, **kw):
            raise RuntimeError(f"boom {cmd}")
        self.run_with(fake)
        self.assertTrue(any("RuntimeError" in m for m in self.logs))
        self.assert_url_not_logged()

    def test_url_passed_as_url_option(self):
        runs = []
        self.run_with(lambda cmd, **kw: runs.append(cmd) or subprocess.CompletedProcess(cmd, 0, b"", b""))
        self.assertEqual(runs[0][-2:], ["--url", WEBHOOK])
        self.assertIn("=http,https", runs[0])

    def test_non_http_url_not_posted(self):
        with open(self.hook, "w") as f:
            f.write("file:///etc/passwd\n")
        runs = []
        self.run_with(lambda cmd, **kw: runs.append(cmd))
        self.assertEqual(runs, [])
        self.assertTrue(any("not an http(s) URL" in m for m in self.logs))

    def test_readable_file_warns_once_without_url(self):
        os.chmod(self.hook, 0o644)
        ok = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, b"", b"")  # noqa: E731
        self.run_with(ok)
        self.run_with(ok)
        self.assertEqual(sum("readable by group or others" in m for m in self.logs), 1)
        self.assert_url_not_logged()


class CheckerKey(Quiet):
    KEY = "B" * 43 + "="

    def cfg(self, text):
        p = os.path.join(self.tmp, "checker.key")
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, 0o600)
        return {"checker": {"key_file": p}, "gateway": "10.2.0.1"}

    def test_good(self):
        c = checker.Checker(self.cfg(f"{self.KEY}\n10.2.0.2/32\n"))
        self.assertEqual((c.key, c.addr), (self.KEY, "10.2.0.2/32"))

    def test_bad_key_file_message_hides_contents(self):
        for text in ("short\n10.2.0.2/32\n", f"{self.KEY}\n", f"{self.KEY}\nnot-an-address\n",
                     f"{self.KEY}\n10.2.0.2/32\nextra\n"):
            with self.subTest(text=text), self.assertRaises(SystemExit) as e:
                checker.Checker(self.cfg(text))
            self.assertNotIn(self.KEY, str(e.exception.code))

    def test_temporary_key_file_removed_when_wg_fails(self):
        run = os.path.join(self.tmp, "run")
        os.mkdir(run)
        seen = []

        def sh(*args, **kw):
            if args[:2] == ("wg", "set"):
                path = args[-1]
                with open(path) as f:
                    seen.append((os.stat(path).st_mode & 0o777, f.read().strip()))
                raise RuntimeError("wg: failed")
            return subprocess.CompletedProcess(list(args), 0, "", "")

        c = checker.Checker(self.cfg(f"{self.KEY}\n10.2.0.2/32\n"))
        with mock.patch.object(checker, "LOCK", os.path.join(self.tmp, "lock")), \
                mock.patch.object(checker.Checker, "RUN_DIR", run), mock.patch.object(util, "sh", sh):
            with self.assertRaises(RuntimeError):
                c.__enter__()
        c.lockf.close()
        self.assertEqual(seen, [(0o600, self.KEY)])
        self.assertEqual(os.listdir(run), [])


class EnvFileHook(Quiet):
    def test_refuses_non_hostname(self):
        from vpn_failover.hooks.server_env_file import ServerEnvFileHook
        envf = os.path.join(self.tmp, "server.env")
        util.write_json(os.path.join(self.tmp, "servers.json"),
                        {"updated": 1, "groups": {"g": [{**GOOD, "host": "x\nEVIL=1"}]}})
        inst = mock.Mock(cfg={"state_dir": self.tmp}, inst={"name": "t"})
        ServerEnvFileHook({"path": envf, "var": "SERVER_HOSTNAMES"}).write(inst, GOOD["ip"])
        self.assertFalse(os.path.exists(envf))


class Version(unittest.TestCase):
    def test_version_flag(self):
        for flag in ("--version", "-V"):
            out = io.StringIO()
            with redirect_stdout(out):
                cli.main([flag])
            self.assertEqual(out.getvalue(), f"vpn-failover {__version__}\n")

    def test_one_source(self):
        here = os.path.join(os.path.dirname(__file__), "..", "pyproject.toml")
        with open(here) as f:
            self.assertIn('version = {attr = "vpn_failover.__version__"}', f.read())


if __name__ == "__main__":
    unittest.main()
