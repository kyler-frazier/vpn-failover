"""Liveness checks with a stubbed util.sh."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from stub import StubSh  # noqa: E402
from vpn_failover import checks, util  # noqa: E402


class Drv:
    def __init__(self, prefix=None, iface="wg0"):
        self.prefix, self.iface = prefix, iface

    def netns(self):
        if isinstance(self.prefix, Exception):
            raise self.prefix
        return self.prefix


class Alive(unittest.TestCase):
    def run_check(self, check, drv, rules=()):
        stub = StubSh(rules)
        with mock.patch.object(util, "sh", stub):
            return check.alive(drv), stub.calls

    def test_host_ping(self):
        ok, calls = self.run_check(checks.Check("ping", "10.2.0.1"), Drv())
        self.assertTrue(ok)
        self.assertEqual(calls, [["ping", "-n", "-c1", "-W1", "-I", "wg0", "10.2.0.1"]])

    def test_host_ping_fails(self):
        ok, _ = self.run_check(checks.Check("ping", "10.2.0.1"), Drv(), [(("ping",), 1, "")])
        self.assertFalse(ok)

    def test_host_dns_binds_iface_ip(self):
        addr = "5: wg0    inet 10.2.0.2/32 scope global wg0\\       valid_lft forever\n"
        ok, calls = self.run_check(checks.Check("dns", "10.2.0.1", "localhost"), Drv(),
                                   [(("ip",), 0, addr)])
        self.assertTrue(ok)
        self.assertEqual(calls[1], ["dig", "-b", "10.2.0.2", "+time=1", "+tries=1", "@10.2.0.1", "localhost", "A"])

    def test_host_dns_no_iface_ip(self):
        ok, calls = self.run_check(checks.Check("dns", "10.2.0.1"), Drv(), [(("ip",), 1, "")])
        self.assertFalse(ok)
        self.assertEqual(len(calls), 1)

    def test_netns_prefix(self):
        pre = ["nsenter", "-t", "42", "-n"]
        ok, calls = self.run_check(checks.Check("dns", "10.2.0.1"), Drv(pre, "tun0"))
        self.assertTrue(ok)
        self.assertEqual(calls, [pre + ["dig", "+time=1", "+tries=1", "@10.2.0.1", "localhost", "A"]])
        ok, calls = self.run_check(checks.Check("ping", "10.2.0.1"), Drv(pre, "tun0"))
        self.assertEqual(calls, [pre + ["ping", "-n", "-c1", "-W1", "-I", "tun0", "10.2.0.1"]])

    def test_netns_missing(self):
        ok, calls = self.run_check(checks.Check("ping", "10.2.0.1"), Drv(RuntimeError("gone")))
        self.assertFalse(ok)
        self.assertEqual(calls, [])

    def test_netns_command_error(self):
        ok, _ = self.run_check(checks.Check("ping", "10.2.0.1"), Drv(["nsenter"]),
                               [(("nsenter",), RuntimeError("timeout"), "")])
        self.assertFalse(ok)

    def test_bad_type(self):
        with self.assertRaises(SystemExit):
            checks.Check("icmp", "10.2.0.1")


if __name__ == "__main__":
    unittest.main()
