"""Config loader: the old flat keys normalise to the same nested shape."""
import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from vpn_failover import config  # noqa: E402

HERE = os.path.dirname(__file__)

# a flat config in the shape live configs used before the nested form existed
FLAT = {
    "state_dir": "/var/lib/vpn-failover",
    "gateway": "10.2.0.1",
    "servers_url": "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json",
    "groups": {"fast-nl": {"country": "Netherlands"}},
    "checker": {"key_file": "/etc/vpn-failover/checker.key"},
    "checker_stale_s": 900,
    "debug_webhook_file": "/etc/vpn-failover/debug.webhook",
    "alert_webhook_file": "/etc/vpn-failover/alert.webhook",
    "webhook_dns": "192.0.2.53",
    "instances": [
        {"name": "wg0", "iface": "wg0", "group": "fast-nl", "pool_size": 10, "driver": "wg",
         "check": "dns", "trigger_s": 5, "readmit_after": 2, "switch_back": "05:00",
         "allow_ips_file": "/etc/vpn-failover/allowed.txt"},
        {"name": "gluetun", "driver": "gluetun", "container": "gluetun", "iface": "tun0",
         "api_key_file": "/etc/vpn-failover/gluetun.apikey", "qbittorrent_url": "http://127.0.0.1:8080",
         "check": "dns", "servers": ["node-xx-01.example.net", "node-xx-02.example.net"],
         "trigger_s": 30, "readmit_after": 2, "max_ips": 3, "window_h": 24, "switch_back": "on_recover",
         "switch_back_hold_s": 600, "switch_back_max_per_day": 2,
         "server_env_file": "/opt/stack/vpn-server.env"},
    ],
}

EXPECTED_INSTANCES = [
    {"name": "wg0", "group": "fast-nl", "pool_size": 10, "trigger_s": 5, "readmit_after": 2,
     "allow_ips_file": "/etc/vpn-failover/allowed.txt",
     "driver": {"type": "wg", "iface": "wg0"},
     "check": {"type": "dns", "target": "10.2.0.1", "name": "localhost"},
     "limits": {"max_locations": None, "window_h": 24, "note": None},
     "switch_back": {"mode": "daily", "at": "05:00", "hold_s": 600, "max_per_server_per_day": 2},
     "hooks": []},
    {"name": "gluetun", "servers": ["node-xx-01.example.net", "node-xx-02.example.net"],
     "pool_size": 10, "trigger_s": 30, "readmit_after": 2, "allow_ips_file": None,
     "driver": {"type": "gluetun", "container": "gluetun", "iface": "tun0",
                "control_url": "http://127.0.0.1:8000", "port_forward": True, "switch_timeout_s": 120,
                "api_key_file": "/etc/vpn-failover/gluetun.apikey"},
     "check": {"type": "dns", "target": "10.2.0.1", "name": "localhost"},
     "limits": {"max_locations": 3, "window_h": 24, "note": None},
     "switch_back": {"mode": "on_recover", "at": None, "hold_s": 600, "max_per_server_per_day": 2},
     "hooks": [{"type": "qbittorrent", "url": "http://127.0.0.1:8080", "timeout_s": 120, "reject_on_timeout": False},
               {"type": "server_env_file", "path": "/opt/stack/vpn-server.env", "var": "SERVER_HOSTNAMES"}]},
]


def strip(cfg):
    cfg = dict(cfg)
    cfg.pop("_legacy")
    return cfg


class FlatToNested(unittest.TestCase):
    def test_flat_live_shape(self):
        cfg = config.normalize(FLAT)
        self.assertEqual(cfg["instances"], EXPECTED_INSTANCES)
        self.assertEqual(cfg["provider"], "proton")
        self.assertEqual(cfg["webhook_format"], "discord")
        self.assertEqual(cfg["webhook_dns"], "192.0.2.53")

    def test_legacy_keys_recorded(self):
        cfg = config.normalize(FLAT)
        self.assertEqual(set(cfg["_legacy"]), {"wg0", "gluetun"})
        self.assertIn("max_ips", cfg["_legacy"]["gluetun"])
        self.assertIn("qbittorrent_url", cfg["_legacy"]["gluetun"])

    def test_input_not_changed(self):
        before = copy.deepcopy(FLAT)
        config.normalize(FLAT)
        self.assertEqual(FLAT, before)

    def test_nested_form_same_result(self):
        nested = copy.deepcopy(FLAT)
        nested["instances"] = copy.deepcopy(EXPECTED_INSTANCES)
        cfg = config.normalize(nested)
        self.assertEqual(cfg["_legacy"], {})
        self.assertEqual(strip(cfg), strip(config.normalize(FLAT)))

    def test_normalize_is_idempotent(self):
        once = config.normalize(FLAT)
        self.assertEqual(strip(config.normalize(strip(once))), strip(once))

    def test_example_matches_flat_equivalent(self):
        with open(os.path.join(HERE, "..", "config.example.json")) as f:
            example = json.load(f)
        flat = copy.deepcopy(example)
        flat["instances"] = [
            {"name": "exit", "iface": "wg0", "group": "fast-nl", "pool_size": 10, "driver": "wg",
             "check": "ping", "trigger_s": 5, "readmit_after": 2, "max_ips": None, "window_h": 24,
             "switch_back": "05:00", "allow_ips_file": None},
            {"name": "torrents", "driver": "gluetun", "container": "gluetun", "iface": "tun0",
             "api_key_file": "/etc/vpn-failover/gluetun.apikey", "qbittorrent_url": "http://127.0.0.1:8080",
             "check": "dns", "servers": ["node-xx-01.example.net", "node-xx-02.example.net"],
             "trigger_s": 30, "readmit_after": 2, "max_ips": 3, "window_h": 24,
             "limits": {"note": "The tracker allows 3 locations per 24 h."},
             "switch_back": "on_recover", "switch_back_hold_s": 600, "switch_back_max_per_day": 2,
             "server_env_file": "/opt/stack/vpn-server.env", "server_env_var": "SERVER_HOSTNAMES"},
        ]
        self.assertEqual(strip(config.normalize(example)), strip(config.normalize(flat)))


class Details(unittest.TestCase):
    def inst(self, **kw):
        base = {"name": "x", "group": "g", "driver": {"type": "wg", "iface": "wg0"}}
        base.update(kw)
        return config.normalize({"instances": [base]})["instances"][0]

    def test_defaults(self):
        i = self.inst()
        self.assertEqual(i["check"], {"type": "ping", "target": "10.2.0.1", "name": "localhost"})
        self.assertEqual(i["switch_back"]["mode"], "off")
        self.assertEqual(i["limits"]["max_locations"], None)
        self.assertEqual((i["trigger_s"], i["readmit_after"], i["pool_size"]), (5, 2, 10))

    def test_top_level_gateway(self):
        cfg = config.normalize({"gateway": "192.0.2.1", "instances": [
            {"name": "x", "group": "g", "driver": {"type": "wg", "iface": "wg0"}},
            {"name": "y", "group": "g", "driver": {"type": "wg", "iface": "wg1"}, "gateway": "192.0.2.2"}]})
        self.assertEqual([i["check"]["target"] for i in cfg["instances"]], ["192.0.2.1", "192.0.2.2"])

    def test_switch_back_null_is_off(self):
        self.assertEqual(self.inst(switch_back=None)["switch_back"]["mode"], "off")

    def test_server_env_var_without_file_ignored(self):
        self.assertEqual(self.inst(server_env_var="X")["hooks"], [])

    def test_flat_and_nested_conflict(self):
        with self.assertRaises(SystemExit):
            self.inst(max_ips=3, limits={"max_locations": 4})

    def test_flat_and_nested_mix_other_fields(self):
        i = self.inst(max_ips=3, limits={"note": "n"})
        self.assertEqual((i["limits"]["max_locations"], i["limits"]["note"]), (3, "n"))

    def test_bad_values(self):
        for kw in ({"check": "icmp"}, {"driver": "nope"}, {"switch_back": {"mode": "daily"}},
                   {"driver": {"type": "gluetun"}}, {"hooks": [{"type": "qbittorrent"}]},
                   {"group": None}):
            with self.subTest(kw=kw), self.assertRaises(SystemExit):
                self.inst(**kw)

    def test_post_level(self):
        self.assertEqual(config.normalize({})["post_level"], "all")
        with self.assertRaises(SystemExit):
            config.normalize({"post_level": "quiet"})

    def test_bad_webhook_format(self):
        with self.assertRaises(SystemExit):
            config.normalize({"webhook_format": "irc"})

    def test_duplicate_names(self):
        i = {"name": "x", "group": "g", "driver": {"type": "wg", "iface": "wg0"}}
        with self.assertRaises(SystemExit):
            config.normalize({"instances": [i, i]})


if __name__ == "__main__":
    unittest.main()
