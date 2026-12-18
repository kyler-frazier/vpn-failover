"""The wg driver with a stubbed util.sh."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from stub import StubSh  # noqa: E402
from vpn_failover import checks, util  # noqa: E402
from vpn_failover.drivers import DRIVERS  # noqa: E402
from vpn_failover.drivers.wg import WgDriver  # noqa: E402

OLD = "OLDKEY="
S = {"name": "n2", "ip": "192.0.2.2", "pubkey": "NEWKEY="}


def drv():
    return WgDriver({"iface": "wg0"}, checks.Check("ping", "10.2.0.1"))


class Wg(unittest.TestCase):
    def setUp(self):
        self.stub = StubSh([(("wg", "show"), 0, f"{OLD}\t192.0.2.1:51820\n")])
        p = mock.patch.object(util, "sh", self.stub)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(util, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def test_registered(self):
        self.assertIs(DRIVERS["wg"], WgDriver)

    def test_current(self):
        self.assertEqual(drv().current(), (OLD, "192.0.2.1"))
        self.assertEqual(self.stub.calls, [["wg", "show", "wg0", "endpoints"]])

    def test_current_needs_one_peer(self):
        self.stub.rules = [(("wg", "show"), 0, "A=\t192.0.2.1:51820\nB=\t192.0.2.2:51820\n")]
        with self.assertRaises(RuntimeError):
            drv().current()

    def test_set_server(self):
        drv().set_server(S)
        self.assertEqual(self.stub.calls[1:], [
            ["wg", "set", "wg0", "peer", "NEWKEY=", "endpoint", "192.0.2.2:51820", "allowed-ips", "0.0.0.0/0",
             "persistent-keepalive", "25"],
            ["wg", "set", "wg0", "peer", OLD, "remove"]])

    def test_set_server_custom_port(self):
        drv().set_server({**S, "port": 443})
        self.assertIn("192.0.2.2:443", self.stub.calls[1])

    def test_set_same_server_noop(self):
        drv().set_server({**S, "pubkey": OLD})
        self.assertEqual(len(self.stub.calls), 1)

    def test_wait_up(self):
        self.assertTrue(drv().wait_up(S))
        self.stub.rules.append((("ping",), 1, ""))
        self.assertFalse(drv().wait_up(S))
        self.assertEqual(sum(c[0] == "ping" for c in self.stub.calls), 7)

    def test_host_side(self):
        d = drv()
        self.assertIsNone(d.netns())
        self.assertIsNone(d.exit_ip())
        self.assertIsNone(d.forwarded_port())
        self.assertFalse(WgDriver.reports_exit_ip())
        self.assertTrue(DRIVERS["gluetun"].reports_exit_ip())


if __name__ == "__main__":
    unittest.main()
