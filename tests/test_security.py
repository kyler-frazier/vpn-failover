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
from stub import StubSh  # noqa: E402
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
        self.assertEqual(util.http_url("http://192.0.2.1:8080/"), "http://192.0.2.1:8080/")

    def test_get_json_refuses_file_urls(self):
        with self.assertRaises(ValueError):
            util.get_json("file:///etc/hostname", timeout=1)

    def test_ipv4s(self):
        self.assertEqual(util.ipv4s("cname.example.\n192.0.2.1\n1..2\n١.2.3.4\n192.0.2.2\n"),
                         ["192.0.2.1", "192.0.2.2"])


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class PlainHttp(Quiet):
    """https by default; plain http only to loopback or RFC 1918 IP literals, or with an opt-in."""

    def test_https_anywhere(self):
        self.assertEqual(util.download_url("https://lists.example.net/x.json"), "https://lists.example.net/x.json")
        self.assertEqual(self.logs, [])

    def test_http_to_private_ip_literal_allowed_with_warning(self):
        for url in ("http://127.0.0.1:8080/", "http://10.1.2.3/x", "http://172.16.0.9:80/",
                    "http://172.31.255.1/", "http://192.168.50.7:8080/checks.json", "http://[::1]:8080/"):
            with self.subTest(url=url):
                self.logs.clear()
                self.assertEqual(util.download_url(url), url)
                self.assertTrue(any("warning" in m and "plain http" in m for m in self.logs), self.logs)

    def test_http_elsewhere_refused(self):
        for url in ("http://192.0.2.1/", "http://lists.example.net/x.json", "http://localhost/",
                    "http://172.32.0.1/", "http://169.254.1.1/", "http://100.64.0.1/", "http://[fd00::1]/",
                    "http://[2001:db8::1]/", "http://10.1.2.3.example.net/"):
            with self.subTest(url=url), self.assertRaises(ValueError) as e:
                util.download_url(url, key="fetch_url_allow_http")
            self.assertIn("fetch_url_allow_http", str(e.exception))

    def test_opt_in_allows_any_http_with_warning(self):
        self.assertEqual(util.download_url("http://lists.example.net/x", allow_http=True), "http://lists.example.net/x")
        self.assertTrue(any("plain http" in m for m in self.logs))

    def test_other_schemes_still_refused(self):
        with self.assertRaises(ValueError):
            util.download_url("file:///etc/hostname", allow_http=True)

    def test_get_json_refuses_before_connecting(self):
        with mock.patch.object(util.urllib.request.OpenerDirector, "open", side_effect=AssertionError("opened")):
            with self.assertRaises(ValueError):
                util.get_json("http://lists.example.net/x.json", timeout=1)

    def test_get_json_over_allowed_http(self):
        with mock.patch.object(util.urllib.request.OpenerDirector, "open",
                               lambda self, url, timeout: FakeResponse(b'{"a": 1}')):
            self.assertEqual(util.get_json("http://192.168.50.7:8080/x.json", timeout=1), {"a": 1})

    def test_redirect_to_plain_http_refused(self):
        h = util._CheckedRedirect(False, "servers_url_allow_http")
        req = util.urllib.request.Request("https://lists.example.net/x.json")
        with self.assertRaises(ValueError):
            h.redirect_request(req, None, 302, "Found", {}, "http://lists.example.net/x.json")
        self.assertIsNotNone(h.redirect_request(req, None, 302, "Found", {}, "https://mirror.example.net/x.json"))

    def test_servers_refuses_public_http(self):
        cfg = {"provider": "proton", "servers_url": "http://lists.example.net/x.json", "state_dir": self.tmp}
        with self.assertRaises(SystemExit) as e:
            servers.cmd_servers(cfg)
        self.assertIn("servers_url_allow_http", str(e.exception.code))

    def test_fetch_refuses_public_http_and_writes_nothing(self):
        cfg = {"state_dir": self.tmp, "fetch_url": "http://checker.example.net:8080/"}
        with self.assertRaises(SystemExit) as e:
            cli.cmd_fetch(cfg)
        self.assertIn("fetch_url_allow_http", str(e.exception.code))
        self.assertEqual(os.listdir(self.tmp), [])

    def test_fetch_opt_in_passed_through(self):
        seen = []
        cfg = {"state_dir": self.tmp, "fetch_url": "http://checker.example.net:8080/", "fetch_url_allow_http": True}
        files = Fetch.files(None)

        def get_json(url, timeout, allow_http=False, key=None):
            seen.append((allow_http, key))
            return files[url.rsplit("/", 1)[1]]
        with mock.patch.object(util, "get_json", get_json):
            cli.cmd_fetch(cfg)
        self.assertEqual(seen, [(True, "fetch_url_allow_http")] * 3)

    def test_config_keys(self):
        from vpn_failover import config
        cfg = config.normalize({})
        self.assertEqual((cfg["servers_url_allow_http"], cfg["fetch_url_allow_http"]), (False, False))
        with self.assertRaises(SystemExit):
            config.normalize({"fetch_url_allow_http": "yes"})


class Fetch(Quiet):
    def files(self, **over):
        f = {"servers.json": {"updated": 1, "groups": {"g": [GOOD]}},
             "ranking.json": {"updated": 1, "groups": {"g": [{**GOOD, "mbps": 100, "rtt": 9}]}},
             "checks.json": {"updated": 1, "servers": {"192.0.2.1": {"ok_streak": 3}}}}
        f.update(over)
        return f

    def fetch(self, files):
        cfg = {"state_dir": self.tmp, "fetch_url": "http://checker.example:8080/"}
        with mock.patch.object(util, "get_json", lambda url, timeout, **kw: files[url.rsplit("/", 1)[1]]):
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


class CheckerCleanup(Quiet):
    """A setup that fails part-way removes what it made; a new run first removes what a crashed
    run left behind."""
    KEY = "B" * 43 + "="

    def setUp(self):
        super().setUp()
        self.run_dir = os.path.join(self.tmp, "run")
        os.mkdir(self.run_dir)
        p = os.path.join(self.tmp, "checker.key")
        with open(p, "w") as f:
            f.write(f"{self.KEY}\n10.2.0.2/32\n")
        os.chmod(p, 0o600)
        self.cfg = {"checker": {"key_file": p}, "gateway": "10.2.0.1"}
        for target, name, val in ((checker, "LOCK", os.path.join(self.tmp, "lock")),
                                  (checker.Checker, "RUN_DIR", self.run_dir)):
            m = mock.patch.object(target, name, val)
            m.start()
            self.addCleanup(m.stop)

    def enter(self):
        stub = StubSh()
        c = checker.Checker(self.cfg)
        with mock.patch.object(util, "sh", stub):
            c.__enter__()
        return c, stub

    CLEANUP = [["ip", "netns", "del", "vpnchk"], ["ip", "link", "del", "wgchk"]]

    def test_failure_after_netns_and_link_cleans_up(self):
        for step in (("ip", "-n", "vpnchk", "link", "set", "lo"), ("ip", "link", "add"), ("wg", "set"),
                     ("ip", "link", "set", "wgchk", "netns"), ("ip", "-n", "vpnchk", "addr"),
                     ("ip", "-n", "vpnchk", "route")):
            with self.subTest(step=step):
                stub = StubSh([(step, 1, "")])
                c = checker.Checker(self.cfg)
                with mock.patch.object(util, "sh", stub), self.assertRaises(RuntimeError):
                    c.__enter__()
                failed = next(i for i, cmd in enumerate(stub.calls) if tuple(cmd[:len(step)]) == step)
                self.assertEqual(stub.calls[failed + 1:], self.CLEANUP)
                self.assertTrue(c.lockf.closed)
                self.assertEqual(os.listdir(self.run_dir), [])

    def test_interrupt_during_setup_cleans_up(self):
        stub = StubSh([(("ip", "-n", "vpnchk", "addr"), KeyboardInterrupt(), "")])
        c = checker.Checker(self.cfg)
        with mock.patch.object(util, "sh", stub), self.assertRaises(KeyboardInterrupt):
            c.__enter__()
        self.assertEqual(stub.calls[-2:], self.CLEANUP)
        self.assertTrue(c.lockf.closed)

    def test_start_removes_stale_leftovers_first(self):
        stale = os.path.join(self.run_dir, "vpn-failover-wgchk-abc123.key")
        other = os.path.join(self.run_dir, "vpn-failover-gluetun-abc123.hdr")
        for p in (stale, other):
            with open(p, "w") as f:
                f.write("x\n")
        c, stub = self.enter()
        self.assertEqual(stub.calls[:2], self.CLEANUP)
        self.assertEqual(stub.calls[2], ["ip", "netns", "add", "vpnchk"])
        self.assertEqual(os.listdir(self.run_dir), [os.path.basename(other)])  # only our own files
        c.__exit__(None, None, None)
        self.assertTrue(c.lockf.closed)

    def test_cleanup_is_idempotent(self):
        # nothing to remove: ip's errors are ignored (check=False), no key files, no exception
        stub = StubSh([(("ip", "netns", "del"), 1, ""), (("ip", "link", "del"), 1, "")])
        c = checker.Checker(self.cfg)
        with mock.patch.object(util, "sh", stub):
            c.close()
            c.close()
        self.assertEqual(stub.calls, self.CLEANUP * 2)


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


class RunDir(unittest.TestCase):
    def test_runtime_directory_preferred(self):
        with mock.patch.dict(os.environ, {"RUNTIME_DIRECTORY": "/run/vpn-failover-x:/run/other"}):
            self.assertEqual(util.run_dir(), "/run/vpn-failover-x")

    def test_falls_back_to_run(self):
        env = {k: v for k, v in os.environ.items() if k != "RUNTIME_DIRECTORY"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(util.run_dir(), "/run")
        with mock.patch.dict(os.environ, {"RUNTIME_DIRECTORY": ""}):
            self.assertEqual(util.run_dir(), "/run")



class Caps(unittest.TestCase):
    def status(self, eff):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "status")
        with open(p, "w") as f:
            f.write(f"Name:\tx\nCapInh:\t0000000000000000\nCapEff:\t{eff}\n")
        return p

    def test_missing_caps(self):
        names = ("CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_SYS_ADMIN", "CAP_SYS_PTRACE")
        self.assertEqual(util.missing_caps(names, self.status("000001ffffffffff")), [])
        self.assertEqual(util.missing_caps(names, self.status("0000000000000000")), list(names))
        # NET_ADMIN (12) + NET_RAW (13) only
        self.assertEqual(util.missing_caps(names, self.status(f"{(1 << 12) | (1 << 13):016x}")),
                         ["CAP_SYS_ADMIN", "CAP_SYS_PTRACE"])

    def test_unknown_is_not_missing(self):
        self.assertEqual(util.missing_caps(("CAP_NET_ADMIN",), "/nonexistent/status"), [])

    def test_driver_caps(self):
        from vpn_failover.drivers import DRIVERS
        self.assertEqual(set(DRIVERS["wg"].CAPS), {"CAP_NET_ADMIN", "CAP_NET_RAW"})
        self.assertEqual(set(DRIVERS["gluetun"].CAPS), {"CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_NET_RAW"})
        for d in DRIVERS.values():
            self.assertTrue(set(d.CAPS) <= set(util.CAP_BITS))

    def test_run_refuses_without_caps(self):
        inst = mock.Mock()
        inst.drv.CAPS = ("CAP_NET_ADMIN", "CAP_NET_RAW")
        with mock.patch.object(cli, "Instance", return_value=inst), \
                mock.patch.object(cli.config, "load", return_value={}), \
                mock.patch.object(util, "missing_caps", return_value=["CAP_NET_RAW"]):
            with self.assertRaises(SystemExit) as e:
                cli.main(["run", "wg0"])
        self.assertIn("CAP_NET_RAW", str(e.exception))
        inst.run.assert_not_called()
        with mock.patch.object(cli, "Instance", return_value=inst), \
                mock.patch.object(cli.config, "load", return_value={}), \
                mock.patch.object(util, "missing_caps", return_value=[]):
            cli.main(["run", "wg0"])
        inst.run.assert_called_once()

if __name__ == "__main__":
    unittest.main()
