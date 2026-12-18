"""The background checker: a throwaway WireGuard tunnel in its own network namespace, used to
speed-rank servers (`rank`) and to test which servers are ready (`check`)."""
import fcntl
import glob
import ipaddress
import os
import tempfile

from . import notify, util
from .servers import is_wg_key, known_servers, pool

LOCK = "/run/vpn-failover-checker.lock"


class Checker:
    """A throwaway WireGuard interface in its own network namespace, with the checker's own key.
    The UDP socket stays in the host namespace (WireGuard keeps it where the interface was created),
    so encrypted traffic leaves normally while the test traffic stays inside the namespace."""
    RUN_DIR = "/run"  # where the private key sits, 0600, for the one `wg set` that reads it

    def __init__(self, cfg):
        c = cfg["checker"]
        self.ns = c.get("netns", "vpnchk")
        self.dev = c.get("iface", "wgchk")
        lines = util.read_secret(c["key_file"]).split()
        # the messages never quote the file, which holds a private key
        if len(lines) != 2 or not is_wg_key(lines[0]):
            raise SystemExit(f"{c['key_file']}: want a WireGuard private key on line 1 and the tunnel "
                             "address on line 2")
        try:
            ipaddress.ip_interface(lines[1])
        except ValueError:
            raise SystemExit(f"{c['key_file']}: line 2 is not an address like 10.2.0.2/32") from None
        self.key, self.addr = lines
        self.peer = None
        self.gw = cfg["gateway"]

    def __enter__(self):
        # check (5 min) and rank (monthly) share the namespace: wait for each other
        self.lockf = open(LOCK, "w")
        fcntl.flock(self.lockf, fcntl.LOCK_EX)
        try:
            self.close()  # leftovers of a run that crashed or was killed
            self._setup()
        except BaseException:
            try:
                self.close()  # whatever this run created before the failing step
            finally:
                self.lockf.close()
            raise
        return self

    def _setup(self):
        sh = util.sh
        sh("ip", "netns", "add", self.ns)
        sh("ip", "-n", self.ns, "link", "set", "lo", "up")
        sh("ip", "link", "add", self.dev, "type", "wireguard")
        # mkstemp: a new 0600 file with an unpredictable name; removed even if `wg set` fails
        fd, keyfile = tempfile.mkstemp(prefix=self._key_prefix(), suffix=".key", dir=self.RUN_DIR)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(self.key + "\n")
            sh("wg", "set", self.dev, "private-key", keyfile)
        finally:
            os.unlink(keyfile)
        sh("ip", "link", "set", self.dev, "netns", self.ns)
        sh("ip", "-n", self.ns, "addr", "add", self.addr, "dev", self.dev)
        sh("ip", "-n", self.ns, "link", "set", self.dev, "up")
        sh("ip", "-n", self.ns, "route", "add", "default", "dev", self.dev)

    def _key_prefix(self):
        return f"vpn-failover-{self.dev}-"

    def close(self):
        """Remove the namespace, the interface (in case it never moved into the namespace) and
        key files left by a process that was killed between writing and removing one. Safe to
        run when none of them exist."""
        util.sh("ip", "netns", "del", self.ns, check=False)
        util.sh("ip", "link", "del", self.dev, check=False)
        for p in glob.glob(os.path.join(glob.escape(self.RUN_DIR), glob.escape(self._key_prefix()) + "*.key")):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass

    def __exit__(self, *a):
        self.close()
        self.lockf.close()

    def use(self, s):
        if self.peer:
            util.sh("wg", "set", self.dev, "peer", self.peer, "remove", ns=self.ns)
        util.sh("wg", "set", self.dev, "peer", s["pubkey"], "endpoint", f"{s['ip']}:{s.get('port', 51820)}",
                "allowed-ips", "0.0.0.0/0", ns=self.ns)
        self.peer = s["pubkey"]

    def ping(self, count=3):
        """Returns (replies, avg_rtt_ms)."""
        r = util.sh("ping", "-n", "-c", str(count), "-W", "1", "-i", "0.3", self.gw, check=False, ns=self.ns)
        got, rtt = 0, None
        for line in r.stdout.splitlines():
            if "received" in line:
                got = int(line.split(",")[1].split()[0])
            if line.startswith("rtt"):
                rtt = float(line.split("=")[1].split("/")[1])
        return got, rtt

    def speed(self, nbytes):
        r = util.sh("dig", "+short", "+time=3", "+tries=2", f"@{self.gw}", "speed.cloudflare.com", "A",
                    check=False, ns=self.ns)
        ips = util.ipv4s(r.stdout)
        if not ips:
            return 0.0
        r = util.sh("curl", "-s", "-o", "/dev/null", "-m", "40", "--resolve", f"speed.cloudflare.com:443:{ips[0]}",
                    "-w", "%{speed_download}", f"https://speed.cloudflare.com/__down?bytes={nbytes}",
                    check=False, ns=self.ns, timeout=60)
        try:
            return round(float(r.stdout) * 8 / 1e6, 1)
        except ValueError:
            return 0.0


def cmd_rank(cfg):
    servers = util.read_json(util.path(cfg, "servers.json"))
    if not servers:
        raise SystemExit("no servers.json: run `servers` first")
    nbytes = cfg.get("rank_bytes", 25_000_000)
    ranking = {"updated": util.now(), "groups": {}}
    with Checker(cfg) as chk:
        for gname, sel in servers["groups"].items():
            if gname.startswith("_"):  # _named: explicit lists, not ranked
                continue
            rows = []
            for s in sel:
                chk.use(s)
                got, rtt = chk.ping(5)
                mbps = chk.speed(nbytes) if got == 5 else 0.0
                util.log(f"{gname} {util.server_label(s)}: {got}/5 pings, rtt {rtt}, {mbps} Mbit/s")
                if got == 5 and mbps > 0:
                    rows.append({**s, "mbps": mbps, "rtt": rtt})
            rows.sort(key=lambda r: (-r["mbps"], r["rtt"]))
            ranking["groups"][gname] = rows
    util.write_json(util.path(cfg, "ranking.json"), ranking)
    for gname, rows in ranking["groups"].items():
        top = ", ".join(f"{r['name']} {r['mbps']:.0f}" for r in rows[:5])
        notify.post(cfg, "debug", f"ranking {gname}: {len(rows)} usable; top 5 (Mbit/s): {top}")


def cmd_check(cfg):
    ranking = util.read_json(util.path(cfg, "ranking.json"))
    if not ranking:
        raise SystemExit("no ranking.json: run `rank` first")
    targets = {}
    for inst in cfg["instances"]:
        for s in pool(cfg, ranking, inst):
            targets[s["ip"]] = s
    for extra in cfg.get("check_extra_groups", []):
        for s in ranking["groups"].get(extra, [])[: cfg.get("check_extra_size", 10)]:
            targets[s["ip"]] = s
    if cfg.get("check_extra_hosts"):  # servers another host's instances name explicitly
        known = known_servers(cfg)
        for h in cfg["check_extra_hosts"]:
            if h in known:
                targets[known[h]["ip"]] = known[h]
            else:
                util.log(f"check_extra_hosts: {h} not in servers.json")
    old = util.read_json(util.path(cfg, "checks.json"), {}).get("servers", {})
    res = {}
    with Checker(cfg) as chk:
        for ip, s in targets.items():
            chk.use(s)
            got, rtt = chk.ping(5)  # first reply waits for the handshake
            ok = got >= 2
            prev = old.get(ip, {})
            streak = prev.get("ok_streak", 0) + 1 if ok else 0
            res[ip] = {"name": s["name"], "ok": ok, "ok_streak": streak, "rtt": rtt, "checked": util.now(),
                       "last_fail": prev.get("last_fail") if ok else util.now()}
            if not ok:
                util.log(f"FAIL {util.server_label(s)}: {got}/5")
    util.write_json(util.path(cfg, "checks.json"), {"updated": util.now(), "servers": res})
    bad = [v["name"] for v in res.values() if not v["ok"]]
    util.log(f"checked {len(res)}, failing: {', '.join(bad) or 'none'}")
