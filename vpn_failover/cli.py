"""vpn-failover: WireGuard server failover with a speed-ranked server list.

Usage: vpn-failover COMMAND
       vpn-failover --version

Commands:
  servers   download the provider server list, keep the groups named in the config
  rank      speed-test every server in each group through the checker tunnel, write the ranking
  check     one readiness pass (handshake + pings) over the ranked servers each instance may use
  run NAME  failover daemon for one instance from the config
  status    print the ranking, readiness and each instance's state
  fetch     copy servers.json, ranking.json and checks.json from another host's checker (`fetch_url`)
  metrics   print each instance's Prometheus metrics (also in state_dir/metrics-NAME.prom)
  alert TXT post TXT to the alert webhook (used by systemd OnFailure)

Config: JSON file (default /etc/vpn-failover/config.json, or $VPN_FAILOVER_CONFIG).
Python 3 stdlib only. Needs root, `ip`, `wg`, `ping`, `curl`, `dig` (gluetun driver: also `docker`, `nsenter`).
"""
import sys

from . import __version__, checker, config, notify, servers, util
from .core import Instance


def cmd_status(cfg):
    ranking = util.read_json(util.path(cfg, "ranking.json"), {})
    checks = util.read_json(util.path(cfg, "checks.json"), {})
    if ranking:
        age_d = int((util.now() - ranking["updated"]) // 86400)
        print(f"ranking: {util.fmt_ts(ranking['updated'])} ({age_d} d old; speed ranking, refreshed by vpn-failover-rank.timer)")
    if checks:
        print(f"checks:  {util.fmt_ts(checks['updated'])}")
    cs = checks.get("servers", {})
    for inst in cfg["instances"]:
        st = util.read_json(util.path(cfg, f"state-{inst['name']}.json"), {})
        cur = st["history"][-1]["ip"] if st.get("history") else "?"
        print(f"\n{inst['name']} ({inst.get('group', 'explicit list')}), on {cur}")
        for i, s in enumerate(servers.pool(cfg, ranking, inst) if ranking else []):
            c = cs.get(s["ip"], {})
            mark = "*" if s["ip"] == cur else " "
            print(f" {mark}{i + 1:2} {s['name']:12} {s['ip']:16} {s.get('mbps', 0):6.0f} Mbit/s  "
                  f"{'ready' if c.get('ok_streak', 0) >= inst['readmit_after'] else 'NOT ready'}")


def cmd_fetch(cfg):
    """Copy the checker's files from another host (`fetch_url`, a directory URL). Freshness is
    judged by the daemon from checks.json's own timestamp, so a broken fetch shows up as stale.
    All three files are fetched and checked before any is written, so a bad copy changes nothing."""
    base = cfg["fetch_url"].rstrip("/")
    got = {}
    for name in ("servers.json", "ranking.json", "checks.json"):
        try:
            data = util.get_json(f"{base}/{name}", timeout=20, allow_http=cfg.get("fetch_url_allow_http", False),
                                 key="fetch_url_allow_http")
            got[name] = servers.check_fetched(name, data)
        except ValueError as e:
            raise SystemExit(f"fetch: {e}") from None
    for name, data in got.items():
        util.write_json(util.path(cfg, name), data)


def cmd_metrics(cfg):
    for inst in cfg["instances"]:
        try:
            with open(util.path(cfg, f"metrics-{inst['name']}.prom")) as f:
                print(f.read(), end="")
        except OSError:
            pass


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-h", "--help", "help"):
        print(__doc__, end="")
        return
    if argv and argv[0] in ("-V", "--version", "version"):
        print(f"vpn-failover {__version__}")
        return
    if not argv:
        raise SystemExit(__doc__)
    cmd = argv[0]
    simple = {"servers": servers.cmd_servers, "rank": checker.cmd_rank, "check": checker.cmd_check,
              "status": cmd_status, "metrics": cmd_metrics, "fetch": cmd_fetch}
    if cmd in simple:
        simple[cmd](config.load())
    elif cmd == "run" and len(argv) == 2:
        inst = Instance(config.load(), argv[1])
        missing = util.missing_caps(inst.drv.CAPS)
        if missing:
            raise SystemExit(f"run {argv[1]}: missing capabilities {' '.join(missing)}; allow them in the "
                             "unit's CapabilityBoundingSet= (README: systemd sandbox)")
        inst.run()
    elif cmd == "alert" and len(argv) == 2:
        notify.post(config.load(), "alert", argv[1])
    else:
        raise SystemExit(__doc__)
