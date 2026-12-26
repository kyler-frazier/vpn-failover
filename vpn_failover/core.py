"""The failover daemon for one instance: watch the tunnel, switch servers, keep the location
window, switch back to better servers, count metrics, notice changes made outside the daemon.
Nothing here knows which driver or hooks it runs with."""
import os
import sys
from datetime import datetime

from . import checks, notify, util
from .drivers import DRIVERS
from .hooks import HOOKS
from .servers import pool


class Instance:
    def __init__(self, cfg, name):
        """cfg: a normalised config (config.normalize / config.load)."""
        self.cfg = cfg
        found = [i for i in cfg["instances"] if i["name"] == name]
        if not found:
            raise SystemExit(f"no instance {name} in config")
        self.inst = inst = found[0]
        d = inst["driver"]
        if d["type"] not in DRIVERS:
            raise SystemExit(f"unknown driver {d['type']}")
        self.check = checks.from_config(inst["check"])
        self.drv = DRIVERS[d["type"]]({k: v for k, v in d.items() if k != "type"}, self.check)
        self.has_exit = self.drv.reports_exit_ip()
        self.hooks = [HOOKS[h["type"]]({k: v for k, v in h.items() if k != "type"}) for h in inst["hooks"]]
        self.iface = self.drv.iface or ""
        self.trigger = inst["trigger_s"]
        self.readmit = inst["readmit_after"]
        lim = inst["limits"]
        self.max_ips = lim["max_locations"]
        self.window = lim["window_h"] * 3600
        self.cap_note = lim.get("note")
        sb = inst["switch_back"]
        self.sb_mode = sb["mode"]  # "off", "daily" or "on_recover"
        self.sb_at = sb["at"]  # "HH:MM" for daily
        self.sb_hold = sb["hold_s"]
        self.sb_max = sb["max_per_server_per_day"]
        self.sb_checked, self.sb_ready_since, self.sb_blocked = 0, {}, None
        self.stale = cfg.get("checker_stale_s", 900)
        self.state_file = util.path(cfg, f"state-{name}.json")
        self.state = util.read_json(self.state_file, {"history": [], "local_fail": {}, "last_switch_back": ""})
        self.down_since = None
        self.no_server_alerted = False
        legacy = cfg.get("_legacy", {}).get(name)
        if legacy:
            util.log(f"{name}: config uses old flat keys ({', '.join(legacy)}); they still work, "
                     "but see the README for the nested form")

    def save(self):
        util.write_json(self.state_file, self.state)

    def post(self, kind, text):
        notify.post(self.cfg, kind, text)

    def current(self):
        """(public key, endpoint IP) now; falls back to the last IP we recorded while the
        tunnel is between servers."""
        pub, ip = self.drv.current()
        if ip is None and self.state["history"]:
            return None, self.state["history"][-1]["ip"]
        return pub, ip

    def alive(self):
        return self.drv.alive()

    # -- hooks --
    def tick_hooks(self):
        for h in self.hooks:
            h.tick(self)

    # -- choice --
    def fresh_data(self):
        checks_ = util.read_json(util.path(self.cfg, "checks.json"))
        ranking = util.read_json(util.path(self.cfg, "ranking.json"))
        if not checks_ or not ranking:
            return None, None
        if util.now() - checks_["updated"] > self.stale:
            return None, None
        return ranking, checks_

    @staticmethod
    def loc(h):
        """The address that counts as a location: the exit IP if known, else the endpoint."""
        return h.get("exit") or h["ip"]

    def window_ips(self):
        cut = util.now() - self.window
        self.state["history"] = [h for h in self.state["history"] if h["until"] is None or h["until"] > cut]
        return {self.loc(h) for h in self.state["history"]}

    def known_loc(self, ip):
        """The location a server gave last time (exit IP), or its endpoint if never seen."""
        return self.state.get("exits", {}).get(ip, ip)

    def note_use(self, ip, exit_ip=None):
        t = util.now()
        for h in self.state["history"]:
            if h["until"] is None:
                h["until"] = t
        self.state["history"].append({"ip": ip, "exit": exit_ip, "since": t, "until": None})
        if exit_ip:
            self.state.setdefault("exits", {})[ip] = exit_ip
        self.save()
        for h in self.hooks:
            h.server_changed(self, ip)

    def read_exit(self, before=None, wait_s=30):
        """The exit IP now. Right after a switch the driver may still report the old one: wait for
        a different answer (up to wait_s), then take what it says. None if the driver doesn't
        report exit IPs (the endpoint is the location)."""
        if not self.has_exit:
            return None
        end, ip = util.now() + wait_s, None
        while True:
            try:
                ip = self.drv.exit_ip()
            except Exception:
                ip = None
            if (ip and ip != before) or util.now() >= end:
                return ip
            util.sleep(1)

    def check_cap(self, why):
        if self.max_ips and len(self.window_ips()) > self.max_ips:
            used = sorted(self.window_ips())
            self.post("alert", f"{self.inst['name']}: {len(used)} locations in {self.window // 3600} h "
                      f"(limit {self.max_ips}) after {why}: {', '.join(used)}."
                      + (f" {self.cap_note}" if self.cap_note else ""))

    def candidates(self, ranking, checks_, exclude_ip):
        rows = pool(self.cfg, ranking, self.inst)
        ok = []
        for s in rows:
            if s["ip"] == exclude_ip:
                continue
            c = checks_["servers"].get(s["ip"])
            if not c or c["ok_streak"] < self.readmit:
                continue
            lf = self.state["local_fail"].get(s["ip"])
            if lf and c.get("checked", 0) < lf + 1:  # failed here since the checker last looked
                continue
            ok.append(s)
        if self.max_ips:
            used = self.window_ips()
            if len(used) >= self.max_ips:
                ok = [s for s in ok if self.known_loc(s["ip"]) in used]
        return ok

    def checker_down(self, why):
        # exit non-zero; systemd OnFailure posts the alert with this last log line
        util.log(f"checker results {why}; failover stopped, tunnel stays on its current server. "
                 f"Fix `vpn-failover-check`, then `systemctl start vpn-failover@{self.inst['name']}`")
        sys.exit(2)

    def switch_to(self, s):
        """Swap to s; True once it answers (the driver decides how long to wait) and every hook
        accepts it."""
        try:
            self.drv.set_server(s)
            if self.drv.wait_up(s) and all(h.after_switch(self, s) is not False for h in self.hooks):
                return True
        except Exception as e:  # a failed switch is a failed server, not a crashed daemon
            util.log(f"switch to {util.server_label(s)} failed: {e}")
        self.state["local_fail"][s["ip"]] = util.now()
        self.save()
        util.log(f"{util.server_label(s)} did not answer after switch")
        return False

    def try_switch(self, reason, only_best=False, target=None, routine=False):
        """routine: a switch we expect (the daily switch back), logged instead of posted."""
        ranking, checks_ = self.fresh_data()
        if not ranking:
            self.checker_down("missing or older than %d min" % (self.stale // 60))
        cur_pub, cur_ip = self.current()
        original = {"name": "previous", "ip": cur_ip, "pubkey": cur_pub}
        cands = self.candidates(ranking, checks_, cur_ip)
        if target:
            cands = [c for c in cands if c["ip"] == target]
        for s in cands[:1] if only_best else cands:
            t0 = util.now()
            if not self.switch_to(s):
                continue
            prev = cur_ip
            prev_exit = self.state["history"][-1].get("exit") if self.state["history"] else None
            self.note_use(s["ip"], self.read_exit(before=prev_exit))
            self.check_cap(f"switch to {util.server_label(s)}")
            gap = f"{util.now() - self.down_since:.1f} s down" if self.down_since else f"{util.now() - t0:.1f} s"
            used = len(self.window_ips())
            ex = self.state["history"][-1].get("exit")
            lim = (f", exit {ex}" if ex else "") + (f", {used}/{self.max_ips} locations in {self.window // 3600} h" if self.max_ips else "")
            msg = f"{self.inst['name']}: {reason}: {prev} → {util.server_label(s)} ({gap}{lim})"
            util.log(msg) if routine else self.post("debug", msg)
            if self.no_server_alerted:
                self.post("alert", f"{self.inst['name']}: back up on {util.server_label(s)}")
                self.no_server_alerted = False
            return True
        # nothing worked: go back to the server we were on, so its recovery is noticed
        back = next((x for x in pool(self.cfg, ranking, self.inst) if x["ip"] == cur_ip), None)
        if back or cur_pub:
            try:
                self.drv.set_server(back or original)
            except Exception as e:
                util.log(f"could not go back to {cur_ip}: {e}")
        if only_best:
            return False
        if not self.no_server_alerted:
            self.post("alert", f"{self.inst['name']}: no usable server (current {cur_ip} down; none ready"
                      + (f" within the {self.max_ips}-IP limit" if self.max_ips else "") + "). Staying down.")
            self.no_server_alerted = True
        return False

    # -- switch back --
    def maybe_switch_back(self):
        if self.sb_mode == "off":
            return
        if self.sb_mode == "on_recover":
            return self.maybe_recover_back()
        today = datetime.now().strftime("%Y-%m-%d")
        if datetime.now().strftime("%H:%M") < self.sb_at or self.state["last_switch_back"] == today:
            return
        self.state["last_switch_back"] = today
        self.save()
        ranking, checks_ = self.fresh_data()
        if not ranking:
            self.checker_down("missing or stale at the daily switch-back")
        _, cur_ip = self.current()
        cands = self.candidates(ranking, checks_, None)
        if cands and cands[0]["ip"] != cur_ip:
            rows = pool(self.cfg, ranking, self.inst)
            ranks = {s["ip"]: i for i, s in enumerate(rows)}
            if ranks.get(cands[0]["ip"], 99) < ranks.get(cur_ip, 99):
                self.down_since = None
                self.try_switch("daily switch back to faster server", only_best=True, routine=True)

    def sb_block(self, why):
        if why != self.sb_blocked and why:
            util.log(f"{self.inst['name']}: switch back held: {why}")
        self.sb_blocked = why

    def maybe_recover_back(self):
        """`switch_back.mode: on_recover`: move back to a higher-ranked server once it has been
        ready (checker) for `hold_s` and not failed here in that time; only while the location
        window has a free slot (a reconnect can bring a new exit IP), and at most
        `max_per_server_per_day` tries per server per 24 h (stops flapping)."""
        t = util.now()
        if t - self.sb_checked < 30:
            return
        self.sb_checked = t
        ranking, checks_ = self.fresh_data()
        if not ranking:
            return  # the main loop's freshness check stops the daemon
        _, cur_ip = self.current()
        rows = pool(self.cfg, ranking, self.inst)
        ranks = {s["ip"]: i for i, s in enumerate(rows)}
        cur_rank = ranks.get(cur_ip, len(rows))
        better = [s for s in self.candidates(ranking, checks_, cur_ip) if ranks[s["ip"]] < cur_rank]
        if not better:
            self.sb_ready_since = {}
            self.sb_block(None)
            return
        # hold timer per server: ready (checker) and not failed here for hold_s
        self.sb_ready_since = {x["ip"]: self.sb_ready_since.get(x["ip"], t) for x in better}
        held = [(x, max(self.sb_ready_since[x["ip"]], self.state["local_fail"].get(x["ip"], 0))) for x in better]
        held = [(x, since) for x, since in held if t - since >= self.sb_hold]
        if not held:
            return
        if self.max_ips and len(self.window_ips()) >= self.max_ips:
            return self.sb_block(f"{util.server_label(held[0][0])} ready, but {len(self.window_ips())}/{self.max_ips} "
                                 f"locations used in {self.window // 3600} h")
        # at most max_per_server_per_day switch-backs to each server; a capped server is skipped,
        # so the next higher-ranked one can still be used
        per = self.state.get("switch_backs")
        per = per if isinstance(per, dict) else {}  # older state: one shared list
        per = {ip: [x for x in v if x > t - 86400] for ip, v in per.items()}
        per = {ip: v for ip, v in per.items() if v}
        self.state["switch_backs"] = per
        pick = next(((x, since) for x, since in held if len(per.get(x["ip"], [])) < self.sb_max), None)
        if not pick:
            return self.sb_block(f"{util.server_label(held[0][0])} ready, but every higher-ranked server already had "
                                 f"{self.sb_max} switch-backs in 24 h")
        s, since = pick
        self.sb_block(None)
        per[s["ip"]] = per.get(s["ip"], []) + [t]
        self.save()
        self.down_since = None
        self.try_switch(f"switch back to higher-ranked server (ready {int((t - since) // 60)} min)",
                        only_best=True, target=s["ip"])

    # -- outside changes --
    def note_outside_change(self, at_start=False):
        """Record a server or exit-IP change we didn't make (container restart, interface restart,
        a reconnect that got a new exit IP), so the location window stays true. A change found at
        startup (after a reboot or restart) is expected, so it is only logged."""
        if self.drv.paused():
            return
        ip = self.drv.current()[1]
        if not ip:
            return
        last = self.state["history"][-1] if self.state["history"] else None
        try:
            ex = self.drv.exit_ip()
        except Exception:
            ex = None
        if last and last["ip"] == ip:
            if not ex or ex == last.get("exit"):
                return
            if not last.get("exit"):  # first exit IP seen for this connection: fill it in
                last["exit"] = ex
                self.state.setdefault("exits", {})[ip] = ex
                self.save()
                return
            what = f"exit IP changed on {ip}: {last['exit']} → {ex}"
        else:
            what = f"server changed outside vpn-failover: {last['ip'] if last else None} → {ip}" + (f" (exit {ex})" if ex else "")
        self.note_use(ip, ex)
        if last is None:  # first start: nothing changed, just recorded
            return
        lim = f" ({len(self.window_ips())}/{self.max_ips} locations in {self.window // 3600} h)" if self.max_ips else ""
        msg = f"{self.inst['name']}: {what}{lim}"
        util.log(msg) if at_start else self.post("debug", msg)
        self.check_cap("an outside change")

    # -- metrics --
    BUCKETS = (1, 2, 3, 4, 5, 10, 30, 60, 120, 300)

    def end_streak(self, misses, outcome):
        """Count a run of failed checks that just ended ('recovered' on its own, or 'switched'),
        and rewrite the Prometheus text file. Counts live in the state file, so they survive restarts."""
        if not misses:
            return
        h = self.state.setdefault("miss_streaks", {}).setdefault(outcome, {})
        h[str(misses)] = h.get(str(misses), 0) + 1
        self.save()
        self.write_metrics()

    def write_metrics(self):
        name = self.inst["name"]
        m = "vpn_failover_miss_streak"
        out = [f"# HELP {m} Runs of consecutive failed pings (about 1 s each) through the tunnel, by how the run ended.",
               f"# TYPE {m} histogram"]
        pg = self.state.get("pings", {})
        out += ["# HELP vpn_failover_pings_total Pings through the tunnel (about 1 per s), by result. Flushed every 60 s.",
                "# TYPE vpn_failover_pings_total counter"]
        for res in ("ok", "fail"):
            out.append(f'vpn_failover_pings_total{{instance="{name}",result="{res}"}} {pg.get(res, 0)}')
        out += ["# HELP vpn_failover_pings_since_seconds Unix time the ping counters started.",
                "# TYPE vpn_failover_pings_since_seconds gauge",
                f'vpn_failover_pings_since_seconds{{instance="{name}"}} {int(pg.get("since", 0))}']
        for outcome, h in sorted(self.state.get("miss_streaks", {}).items()):
            lab = f'instance="{name}",outcome="{outcome}"'
            counts = {int(k): v for k, v in h.items()}
            for b in self.BUCKETS:
                out.append(f'{m}_bucket{{{lab},le="{b}"}} {sum(v for k, v in counts.items() if k <= b)}')
            out.append(f'{m}_bucket{{{lab},le="+Inf"}} {sum(counts.values())}')
            out.append(f"{m}_sum{{{lab}}} {sum(k * v for k, v in counts.items())}")
            out.append(f"{m}_count{{{lab}}} {sum(counts.values())}")
        p = util.path(self.cfg, f"metrics-{name}.prom")
        with open(p + ".tmp", "w") as f:
            f.write("\n".join(out) + "\n")
        os.replace(p + ".tmp", p)

    # -- main loop --
    def run(self):
        self.state.setdefault("pings", {"ok": 0, "fail": 0, "since": int(util.now())})
        self.write_metrics()
        self.note_outside_change(at_start=True)
        self.tick_hooks()
        if self.sb_mode == "daily" and datetime.now().strftime("%H:%M") >= self.sb_at:
            self.state["last_switch_back"] = datetime.now().strftime("%Y-%m-%d")  # no switch at start
            self.save()
        cur_ip = self.state["history"][-1]["ip"] if self.state["history"] else None
        util.log(f"{self.inst['name']}: watching {self.iface}, on {cur_ip}, trigger {self.trigger} s")
        misses, last_fresh_check, paused = 0, 0, None
        while True:
            t = util.now()
            if t - last_fresh_check > 60:
                last_fresh_check = t
                if not self.fresh_data()[0]:
                    self.checker_down("missing or older than %d min" % (self.stale // 60))
                self.note_outside_change()
                self.tick_hooks()
                self.save()  # flushes the ping counters
                self.write_metrics()
            if self.alive():
                self.state["pings"]["ok"] += 1
                if paused:
                    util.log(f"{self.inst['name']}: resumed ({paused} ended)")
                    paused = None
                if self.down_since and self.no_server_alerted:
                    self.post("alert", f"{self.inst['name']}: current server answers again")
                    self.no_server_alerted = False
                self.end_streak(misses, "recovered")
                misses, self.down_since = 0, None
                self.maybe_switch_back()
            else:
                why = self.drv.paused()
                if why:
                    if why != paused:
                        util.log(f"{self.inst['name']}: not judging: {why}")
                    paused, misses, self.down_since = why, 0, None
                    util.sleep(5)
                    continue
                self.state["pings"]["fail"] += 1
                misses += 1
                if misses == 1:
                    self.down_since = t
                if misses >= self.trigger:
                    _, cur_ip = self.current()
                    self.state["local_fail"][cur_ip] = util.now()
                    self.save()
                    if self.try_switch(f"{cur_ip} not answering"):
                        self.end_streak(misses, "switched")
                        misses, self.down_since = 0, None
                    else:
                        util.sleep(10)
            util.sleep(max(0, 1 - (util.now() - t)))
