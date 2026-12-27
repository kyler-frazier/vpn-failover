"""The gluetun driver and the qbittorrent hook, with a stubbed util.sh (docker, nsenter, curl)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from vpn_failover import checks, util  # noqa: E402
from vpn_failover.drivers import DRIVERS  # noqa: E402
from vpn_failover.drivers.gluetun import GluetunDriver  # noqa: E402
from vpn_failover.hooks import HOOKS  # noqa: E402
from vpn_failover.hooks.qbittorrent import QbittorrentHook  # noqa: E402

API = "http://127.0.0.1:8000"
QBT = "http://127.0.0.1:8080"
NS = ["nsenter", "-t", "4242", "-n"]
KEY = "test-key-not-secret"
S = {"name": "CH#2", "host": "node-2.example", "ip": "192.0.2.2", "pubkey": "NEWKEY="}


class FakeGluetun:
    """Answers the commands the driver and hook run: docker inspect, and inside the container's
    namespace wg show, dig/ping and curl to the control server and qBittorrent."""

    def __init__(self):
        self.running = True
        self.endpoint = "192.0.2.1"
        self.vpn_status = "running"
        self.port = 51000
        self.public_ip = "198.51.100.7"
        self.qbt_port = 51000
        self.dns_ok = True
        self.put_code = "200"
        self.calls = []
        self.puts = []  # (header file contents, body) per PUT

    def r(self, args, rc=0, out=""):
        return subprocess.CompletedProcess(list(args), rc, out, "")

    def __call__(self, *args, check=True, ns=None, timeout=60):
        self.calls.append(list(args))
        if args[:2] == ("docker", "inspect"):
            return self.r(args, 0, "true 4242\n" if self.running else "false 0\n")
        if list(args[:4]) != NS:
            raise AssertionError(f"command outside the container's namespace: {args}")
        if not self.running:
            raise RuntimeError("nsenter: no such process")
        cmd = args[4:]
        if cmd[:2] == ("wg", "show"):
            return self.r(args, 0, f"KEY=\t{self.endpoint}:51820\n")
        if cmd[0] in ("dig", "ping"):
            return self.r(args, 0 if self.dns_ok else 1)
        if cmd[0] == "curl":
            url = cmd[-1]
            if "-X" in cmd and cmd[cmd.index("-X") + 1] == "PUT":
                hdr = cmd[cmd.index("-H") + 1]
                assert hdr.startswith("@")
                with open(hdr[1:]) as f:
                    self.puts.append((f.read(), json.loads(cmd[cmd.index("-d") + 1]), oct(os.stat(hdr[1:]).st_mode & 0o777)))
                return self.r(args, 0, f"{{}}\n{self.put_code}")
            if url.endswith("/api/v2/torrents/reannounce"):
                return self.r(args)
            answers = {f"{API}/v1/vpn/status": {"status": self.vpn_status},
                       f"{API}/v1/portforward": {"port": self.port},
                       f"{API}/v1/publicip/ip": {"public_ip": self.public_ip},
                       f"{QBT}/api/v2/app/preferences": {"listen_port": self.qbt_port}}
            if url in answers:
                return self.r(args, 0, json.dumps(answers[url]))
            return self.r(args, 22)
        raise AssertionError(f"unexpected command {args}")


class Base(unittest.TestCase):
    def setUp(self):
        self.g = FakeGluetun()
        self.t = 1000.0
        for name, val in (("sh", self.g), ("sleep", self.sleep), ("now", lambda: self.t)):
            p = mock.patch.object(util, name, val)
            p.start()
            self.addCleanup(p.stop)
        self.tmp = tempfile.mkdtemp()
        self.keyf = os.path.join(self.tmp, "apikey")
        with open(self.keyf, "w") as f:
            f.write(KEY + "\n")
        os.chmod(self.keyf, 0o600)
        self.logs = []
        for name, val in (("RUN_DIR", self.tmp),):
            p = mock.patch.object(GluetunDriver, name, val)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(util, "log", self.logs.append)
        p.start()
        self.addCleanup(p.stop)

    def sleep(self, s):
        self.t += s

    def drv(self, **opts):
        o = {**GluetunDriver.DEFAULTS, "api_key_file": self.keyf, **opts}
        return GluetunDriver(o, checks.Check("dns", "10.2.0.1", "example.com"))


class Driver(Base):
    def test_registered(self):
        self.assertIs(DRIVERS["gluetun"], GluetunDriver)
        self.assertTrue(GluetunDriver.reports_exit_ip())

    def test_netns_is_container_pid(self):
        self.assertEqual(self.drv().netns(), NS)
        self.g.running = False
        with self.assertRaises(RuntimeError):
            self.drv().netns()

    def test_current(self):
        self.assertEqual(self.drv().current(), ("KEY=", "192.0.2.1"))
        self.g.running = False
        self.assertEqual(self.drv().current(), (None, None))

    def test_exit_ip_and_port(self):
        d = self.drv()
        self.assertEqual(d.exit_ip(), "198.51.100.7")
        self.assertEqual(d.forwarded_port(), 51000)
        self.g.port = 0
        self.assertIsNone(d.forwarded_port())
        self.g.running = False  # container gone: unknown, not an exception
        self.assertIsNone(d.exit_ip())
        self.assertIsNone(d.forwarded_port())
        self.assertIsNone(self.drv(port_forward=False).forwarded_port())

    def test_paused(self):
        d = self.drv()
        self.assertIsNone(d.paused())
        self.g.vpn_status = "stopped"
        self.assertEqual(d.paused(), "gluetun VPN stopped")
        self.g.running = False
        self.assertEqual(d.paused(), "container gluetun not running")

    def test_liveness_runs_in_namespace(self):
        d = self.drv()
        self.assertTrue(d.alive())
        self.assertEqual(self.g.calls[-1][:5], NS + ["dig"])
        self.g.dns_ok = False
        self.assertFalse(d.alive())
        self.g.running = False
        self.assertFalse(d.alive())

    def test_set_server_key_in_header_file_only(self):
        self.drv().set_server(S)
        (hdr, body, mode), = self.g.puts
        self.assertEqual(hdr, f"X-API-Key: {KEY}\n")
        self.assertEqual(mode, "0o600")
        self.assertEqual(body, {"provider": {"server_selection": {"hostnames": ["node-2.example"]}}})
        put = [c for c in self.g.calls if "PUT" in c][0]
        self.assertFalse(any(KEY in a for a in put))  # never on a command line
        self.assertEqual(put[-1], f"{API}/v1/vpn/settings")
        self.assertEqual(os.listdir(self.tmp), ["apikey"])  # header file removed

    def test_set_server_http_error(self):
        self.g.put_code = "401"
        with self.assertRaisesRegex(RuntimeError, "HTTP 401"):
            self.drv().set_server(S)
        self.assertEqual(os.listdir(self.tmp), ["apikey"])

    def test_set_server_empty_key(self):
        open(self.keyf, "w").close()
        with self.assertRaisesRegex(RuntimeError, "empty"):
            self.drv().set_server(S)
        self.assertEqual(self.g.puts, [])

    def test_set_server_key_with_newline_refused(self):
        with open(self.keyf, "w") as f:
            f.write(KEY + "\nX-Other: 1\n")
        with self.assertRaisesRegex(RuntimeError, "printable"):
            self.drv().set_server(S)
        self.assertEqual(self.g.puts, [])
        self.assertEqual(os.listdir(self.tmp), ["apikey"])

    def test_readable_key_file_warns_without_the_key(self):
        os.chmod(self.keyf, 0o644)
        self.drv().set_server(S)
        self.assertTrue(any("readable by group or others" in m for m in self.logs))
        self.assertFalse(any(KEY in m for m in self.logs))

    def test_exit_ip_must_be_an_address(self):
        for bad in ("not an ip", "198.51.100.7\nx", 42, ["198.51.100.7"]):
            self.g.public_ip = bad
            self.assertIsNone(self.drv().exit_ip())
        self.g.public_ip = "2001:db8::7"
        self.assertEqual(self.drv().exit_ip(), "2001:db8::7")

    def test_wait_up(self):
        self.g.endpoint = S["ip"]
        self.assertTrue(self.drv().wait_up(S))

    def test_wait_up_needs_new_endpoint(self):
        self.assertFalse(self.drv(switch_timeout_s=10).wait_up(S))  # still on the old server
        self.assertGreaterEqual(self.t, 1010)

    def test_wait_up_needs_port(self):
        self.g.endpoint = S["ip"]
        self.g.port = 0
        self.assertFalse(self.drv(switch_timeout_s=10).wait_up(S))
        self.assertTrue(self.drv(switch_timeout_s=10, port_forward=False).wait_up(S))


class Inst:
    def __init__(self, drv):
        self.drv = drv
        self.inst = {"name": "gluetun"}
        self.posts = []

    def post(self, kind, text, routine=False):
        self.posts.append((kind, text))


class Qbittorrent(Base):
    def hook(self, **o):
        return QbittorrentHook({**QbittorrentHook.DEFAULTS, "url": QBT, **o})

    def test_registered(self):
        self.assertIs(HOOKS["qbittorrent"], QbittorrentHook)

    def test_listening_then_reannounce(self):
        self.assertTrue(self.hook().after_switch(Inst(self.drv()), S))
        last = self.g.calls[-1]
        self.assertEqual(last[:4], NS)
        self.assertEqual(last[-1], f"{QBT}/api/v2/torrents/reannounce")
        self.assertIn("hashes=all", last)

    def test_timeout_alerts_and_keeps_server(self):
        self.g.qbt_port = 40000
        inst = Inst(self.drv())
        self.assertTrue(self.hook(timeout_s=20).after_switch(inst, S))
        self.assertGreaterEqual(self.t, 1020)
        self.assertEqual(inst.posts[0][0], "alert")
        self.assertIn("server kept", inst.posts[0][1])
        self.assertFalse(any(c[-1].endswith("reannounce") for c in self.g.calls))

    def test_timeout_rejects_when_asked(self):
        self.g.qbt_port = 40000
        inst = Inst(self.drv())
        self.assertFalse(self.hook(timeout_s=20, reject_on_timeout=True).after_switch(inst, S))
        self.assertEqual(inst.posts, [])

    def test_no_forwarded_port_nothing_to_do(self):
        self.assertTrue(self.hook().after_switch(Inst(self.drv(port_forward=False)), S))
        self.assertFalse(any("8080" in c[-1] for c in self.g.calls))


if __name__ == "__main__":
    unittest.main()
