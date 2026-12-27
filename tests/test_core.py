"""Core loop tests on a fake driver: switching, location window, switch-back policies, hooks,
outside changes, state compatibility. Run: python3 -m unittest discover -s tests"""
import copy
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from vpn_failover import config, core, util  # noqa: E402
from vpn_failover.drivers import DRIVERS, Driver  # noqa: E402
from vpn_failover.hooks import HOOKS, Hook  # noqa: E402

SERVERS = [("node-a", "192.0.2.1"), ("node-b", "192.0.2.2"), ("node-c", "192.0.2.3")]
EXITS = {"192.0.2.1": "198.51.100.1", "192.0.2.2": "198.51.100.2", "192.0.2.3": "198.51.100.3"}


class FakeDriver(Driver):
    def __init__(self, opts, check):
        super().__init__(opts, check)
        self.ip = "192.0.2.2"
        self.exits = dict(EXITS)
        self.sets = []
        self.up = True
        self.pause = None
        self.fail_ips = set()

    def current(self):
        return "pub", self.ip

    def exit_ip(self):
        return self.exits.get(self.ip)

    def paused(self):
        return self.pause

    def alive(self):
        return self.up

    def set_server(self, s):
        self.sets.append(s["ip"])
        self.ip = s["ip"]

    def wait_up(self, s):
        return s["ip"] not in self.fail_ips


class EndpointDriver(FakeDriver):
    """Like FakeDriver, but doesn't report exit IPs (like the wg driver)."""
    exit_ip = Driver.exit_ip


class RecordingHook(Hook):
    calls = []
    reject = set()

    def after_switch(self, instance, server):
        RecordingHook.calls.append(("after_switch", server["ip"]))
        return server["ip"] not in RecordingHook.reject

    def server_changed(self, instance, ip):
        RecordingHook.calls.append(("server_changed", ip))

    def tick(self, instance):
        RecordingHook.calls.append(("tick", None))


DRIVERS["fake"] = FakeDriver
DRIVERS["fake-endpoint"] = EndpointDriver
HOOKS["recording"] = RecordingHook


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.t = 1_000_000.0
        for name, fn in (("now", lambda: self.t), ("sleep", lambda s: None)):
            p = mock.patch.object(util, name, fn)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(util, "log", lambda m: None)
        p.start()
        self.addCleanup(p.stop)
        RecordingHook.calls, RecordingHook.reject = [], set()
        self.envf = os.path.join(self.tmp, "server.env")
        self.inst = {"name": "g", "driver": {"type": "fake"}, "servers": [h for h, _ in SERVERS],
                     "readmit_after": 2,
                     "limits": {"max_locations": 3, "window_h": 24},
                     "switch_back": {"mode": "on_recover"},
                     "hooks": [{"type": "server_env_file", "path": self.envf}]}
        self.raw = {"state_dir": self.tmp, "instances": [self.inst], "checker_stale_s": 900}
        rows = [{"host": h, "name": h, "ip": ip} for h, ip in SERVERS]
        util.write_json(os.path.join(self.tmp, "servers.json"), {"updated": self.t, "groups": {"_named": rows}})
        util.write_json(os.path.join(self.tmp, "ranking.json"), {"updated": self.t, "groups": {}})
        self.ready(*[ip for _, ip in SERVERS])

    def ready(self, *ips):
        util.write_json(os.path.join(self.tmp, "checks.json"), {"updated": self.t, "servers": {
            ip: {"ok_streak": 5 if ip in ips else 0, "checked": self.t} for _, ip in SERVERS}})

    def instance(self):
        self.cfg = config.normalize(copy.deepcopy(self.raw))
        i = core.Instance(self.cfg, "g")
        i.note_outside_change()  # first start: records the current server
        return i

    def env(self):
        with open(self.envf) as f:
            return [ln for ln in f.read().splitlines() if not ln.startswith("#")]


class EnvFile(Base):
    def test_seeded_at_start(self):
        i = self.instance()
        i.tick_hooks()
        self.assertEqual(self.env(), ["SERVER_HOSTNAMES=node-b"])

    def test_written_on_switch(self):
        i = self.instance()
        i.try_switch("test")
        self.assertEqual(i.drv.ip, "192.0.2.1")
        self.assertEqual(self.env(), ["SERVER_HOSTNAMES=node-a"])

    def test_written_on_outside_change(self):
        i = self.instance()
        i.drv.ip = "192.0.2.3"
        i.note_outside_change()
        self.assertEqual(self.env(), ["SERVER_HOSTNAMES=node-c"])

    def test_not_written_while_paused(self):
        i = self.instance()
        os.unlink(self.envf)  # written by the first-start record
        i.drv.pause = "container not running"
        i.tick_hooks()
        self.assertFalse(os.path.exists(self.envf))

    def test_repairs_hand_edit(self):
        i = self.instance()
        i.tick_hooks()
        with open(self.envf, "w") as f:
            f.write("SERVER_HOSTNAMES=node-a,node-c\n")
        i.tick_hooks()
        self.assertEqual(self.env(), ["SERVER_HOSTNAMES=node-b"])

    def test_unknown_server_not_written(self):
        i = self.instance()
        i.drv.ip = "192.0.2.99"
        i.note_outside_change()
        self.assertEqual(self.env(), ["SERVER_HOSTNAMES=node-b"])  # left as it was

    def test_custom_var(self):
        self.inst["hooks"][0]["var"] = "SERVER_NAMES"
        self.instance()
        self.assertEqual(self.env(), ["SERVER_NAMES=node-b"])

    def test_off_without_option(self):
        self.inst["hooks"] = []
        i = self.instance()
        i.try_switch("test")
        self.assertFalse(os.path.exists(self.envf))

    def test_flat_keys_still_work(self):
        self.raw["instances"] = [{"name": "g", "driver": "fake", "servers": [h for h, _ in SERVERS],
                                  "max_ips": 3, "window_h": 24, "readmit_after": 2,
                                  "switch_back": "on_recover", "server_env_file": self.envf}]
        i = self.instance()
        i.try_switch("test")
        self.assertEqual(self.env(), ["SERVER_HOSTNAMES=node-a"])


class RecoverBack(Base):
    def tick(self, i, dt):
        self.t += dt
        self.ready(*[ip for _, ip in SERVERS])
        i.maybe_switch_back()

    def test_switches_back_after_hold(self):
        i = self.instance()  # on node-b (rank 2), node-a ready
        self.tick(i, 0)
        self.assertEqual(i.drv.sets, [])
        self.tick(i, 300)
        self.assertEqual(i.drv.sets, [])
        self.tick(i, 301)
        self.assertEqual(i.drv.sets, ["192.0.2.1"])
        self.assertEqual(self.env(), ["SERVER_HOSTNAMES=node-a"])

    def test_hold_counts_from_local_failure(self):
        i = self.instance()
        self.tick(i, 0)
        i.state["local_fail"]["192.0.2.1"] = self.t + 500
        self.tick(i, 601)
        self.assertEqual(i.drv.sets, [])  # failed here 101 s ago
        self.tick(i, 600)
        self.assertEqual(i.drv.sets, ["192.0.2.1"])

    def test_custom_hold(self):
        self.inst["switch_back"]["hold_s"] = 60
        i = self.instance()
        self.tick(i, 0)
        self.tick(i, 61)
        self.assertEqual(i.drv.sets, ["192.0.2.1"])

    def test_not_ready_resets_hold(self):
        i = self.instance()
        self.tick(i, 0)
        self.t += 400
        self.ready("192.0.2.2", "192.0.2.3")  # node-a down at the checker
        i.maybe_switch_back()
        self.tick(i, 400)  # ready again: hold starts over
        self.assertEqual(i.drv.sets, [])
        self.tick(i, 601)
        self.assertEqual(i.drv.sets, ["192.0.2.1"])

    def test_needs_free_location_slot(self):
        i = self.instance()
        i.state["history"] = [{"ip": "192.0.2.1", "exit": "198.51.100.1", "since": self.t - 100, "until": self.t - 50},
                              {"ip": "192.0.2.3", "exit": "198.51.100.3", "since": self.t - 50, "until": self.t - 10},
                              {"ip": "192.0.2.2", "exit": "198.51.100.2", "since": self.t - 10, "until": None}]
        i.state["exits"] = dict(EXITS)
        self.tick(i, 0)
        self.tick(i, 700)
        self.assertEqual(i.drv.sets, [])  # 3/3 used, even though node-a's exit is in the window
        self.t += 24 * 3600  # node-a's entry ages out
        self.tick(i, 0)
        self.tick(i, 31)
        self.assertEqual(i.drv.sets, ["192.0.2.1"])

    def test_flap_guard(self):
        i = self.instance()
        self.tick(i, 0)
        self.tick(i, 601)
        self.assertEqual(i.drv.sets, ["192.0.2.1"])
        for _ in range(2):  # fail over to node-b again, then it recovers
            i.drv.set_server({"ip": "192.0.2.2"})
            i.note_outside_change()
            self.tick(i, 0)
            self.tick(i, 601)
        # 2 switch-backs to node-a done, 3rd held (max 2 per server / 24 h)
        self.assertEqual(i.drv.sets.count("192.0.2.1"), 2)
        self.assertEqual(i.drv.ip, "192.0.2.2")

    def test_flap_guard_is_per_server(self):
        i = self.instance()
        i.drv.ip = "192.0.2.3"  # on node-c, the lowest
        i.note_outside_change()
        i.state["switch_backs"] = {"192.0.2.1": [self.t - 60, self.t - 30]}  # node-a used up today
        self.tick(i, 0)
        self.tick(i, 601)
        self.assertEqual(i.drv.sets, ["192.0.2.2"])  # node-b still allowed

    def test_old_shared_list_state_ignored(self):
        i = self.instance()
        i.state["switch_backs"] = [self.t - 60, self.t - 30]
        self.tick(i, 0)
        self.tick(i, 601)
        self.assertEqual(i.drv.sets, ["192.0.2.1"])

    def test_on_top_server_nothing_to_do(self):
        self.inst["servers"] = ["node-b", "node-a", "node-c"]
        i = self.instance()
        self.tick(i, 0)
        self.tick(i, 700)
        self.assertEqual(i.drv.sets, [])

    def test_off_mode_untouched(self):
        self.inst["switch_back"] = {"mode": "off"}
        i = self.instance()
        self.tick(i, 0)
        self.tick(i, 700)
        self.assertEqual(i.drv.sets, [])


class DailyBack(Base):
    def setUp(self):
        super().setUp()
        self.inst["switch_back"] = {"mode": "daily", "at": "00:00"}
        self.inst["limits"] = {}

    def test_daily_once_per_day(self):
        i = self.instance()  # on node-b, node-a better and ready
        i.maybe_switch_back()
        self.assertEqual(i.drv.sets, ["192.0.2.1"])
        i.drv.ip = "192.0.2.2"
        i.maybe_switch_back()  # same day: not again
        self.assertEqual(i.drv.sets, ["192.0.2.1"])

    def test_daily_switch_back_is_routine(self):
        i = self.instance()
        posts = []
        with mock.patch.object(i, "post", lambda kind, text, routine=False: posts.append((kind, routine))):
            i.maybe_switch_back()
        self.assertEqual(i.drv.sets, ["192.0.2.1"])
        self.assertEqual(posts, [("debug", True)])


class Failover(Base):
    def setUp(self):
        super().setUp()
        self.inst["switch_back"] = {"mode": "off"}

    def test_failed_switch_tries_next(self):
        i = self.instance()
        i.drv.fail_ips = {"192.0.2.1"}
        self.assertTrue(i.try_switch("test"))
        self.assertEqual(i.drv.sets, ["192.0.2.1", "192.0.2.3"])
        self.assertIn("192.0.2.1", i.state["local_fail"])

    def test_hook_can_reject_server(self):
        self.inst["hooks"].append({"type": "recording"})
        RecordingHook.reject = {"192.0.2.1"}
        i = self.instance()
        self.assertTrue(i.try_switch("test"))
        self.assertEqual(i.drv.ip, "192.0.2.3")
        self.assertIn(("after_switch", "192.0.2.1"), RecordingHook.calls)
        self.assertIn(("server_changed", "192.0.2.3"), RecordingHook.calls)
        self.assertNotIn(("server_changed", "192.0.2.1"), RecordingHook.calls)

    def test_nothing_ready_alerts_and_stays(self):
        i = self.instance()
        self.ready()
        posts = []
        with mock.patch.object(i, "post", lambda kind, text, routine=False: posts.append(kind)):
            self.assertFalse(i.try_switch("test"))
        self.assertEqual(posts, ["alert"])
        self.assertTrue(i.no_server_alerted)

    def test_stale_checker_exits(self):
        i = self.instance()
        self.t += 901
        with self.assertRaises(SystemExit) as e:
            i.try_switch("test")
        self.assertEqual(e.exception.code, 2)

    def test_exit_ip_counts_as_location(self):
        i = self.instance()
        i.try_switch("test")
        self.assertEqual(i.state["history"][-1]["exit"], "198.51.100.1")
        self.assertEqual(i.window_ips(), {"198.51.100.1", "198.51.100.2"})

    def test_endpoint_driver_uses_endpoint(self):
        self.inst["driver"] = {"type": "fake-endpoint"}
        i = self.instance()
        self.assertFalse(i.has_exit)
        i.try_switch("test")
        self.assertIsNone(i.state["history"][-1]["exit"])
        self.assertEqual(i.window_ips(), {"192.0.2.1", "192.0.2.2"})

    def test_full_window_only_known_locations(self):
        self.inst["limits"] = {"max_locations": 2}
        i = self.instance()
        i.state["history"].insert(0, {"ip": "192.0.2.3", "exit": "198.51.100.3", "since": self.t - 9, "until": self.t - 5})
        i.state["exits"]["192.0.2.3"] = "198.51.100.3"
        i.try_switch("test")
        self.assertEqual(i.drv.ip, "192.0.2.3")  # node-a would be a third location

    def test_exit_drift_alert_over_cap(self):
        self.inst["limits"] = {"max_locations": 1, "note": "Check the tracker."}
        i = self.instance()
        posts = []
        with mock.patch.object(i, "post", lambda kind, text, routine=False: posts.append((kind, text))):
            i.drv.exits["192.0.2.2"] = "198.51.100.9"
            i.note_outside_change()
        self.assertEqual(posts[0][0], "debug")
        self.assertIn("exit IP changed", posts[0][1])
        self.assertEqual(posts[1][0], "alert")
        self.assertTrue(posts[1][1].endswith("Check the tracker."))


class AtStart(Base):
    def test_change_found_at_start_is_recorded_as_routine(self):
        self.inst["limits"] = {}
        i = self.instance()
        i.drv.ip = "192.0.2.3"
        posts = []
        with mock.patch.object(i, "post", lambda kind, text, routine=False: posts.append((kind, routine))):
            i.note_outside_change(at_start=True)
        self.assertEqual(posts, [("debug", True)])
        self.assertEqual(i.state["history"][-1]["ip"], "192.0.2.3")

    def test_change_found_at_start_over_cap_still_alerts(self):
        self.inst["limits"] = {"max_locations": 1}
        i = self.instance()
        i.drv.ip = "192.0.2.3"
        posts = []
        with mock.patch.object(i, "post", lambda kind, text, routine=False: posts.append(kind)):
            i.note_outside_change(at_start=True)
        self.assertEqual(posts, ["debug", "alert"])


class Metrics(Base):
    def test_streak_histogram(self):
        i = self.instance()
        i.state.setdefault("pings", {"ok": 3, "fail": 4, "since": 5})
        i.end_streak(4, "recovered")
        i.end_streak(0, "recovered")
        with open(os.path.join(self.tmp, "metrics-g.prom")) as f:
            text = f.read()
        self.assertIn('vpn_failover_miss_streak_bucket{instance="g",outcome="recovered",le="3"} 0', text)
        self.assertIn('vpn_failover_miss_streak_bucket{instance="g",outcome="recovered",le="4"} 1', text)
        self.assertIn('vpn_failover_pings_total{instance="g",result="fail"} 4', text)


class StateCompat(Base):
    def test_old_state_file_loads(self):
        """A state file as the single-file version wrote it."""
        old = {"history": [{"ip": "192.0.2.2", "exit": "198.51.100.2", "since": self.t - 50, "until": None}],
               "local_fail": {"192.0.2.3": self.t - 100}, "last_switch_back": "",
               "exits": {"192.0.2.2": "198.51.100.2"}, "switch_backs": {"192.0.2.1": [self.t - 10]},
               "miss_streaks": {"recovered": {"2": 7}}, "pings": {"ok": 10, "fail": 2, "since": 1}}
        util.write_json(os.path.join(self.tmp, "state-g.json"), old)
        i = self.instance()
        self.assertEqual(i.state, old)  # same server, same exit: nothing to record
        i.save()
        self.assertEqual(util.read_json(os.path.join(self.tmp, "state-g.json")), old)


if __name__ == "__main__":
    unittest.main()
