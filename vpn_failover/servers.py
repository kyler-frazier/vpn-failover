"""The provider's server list (`servers`), and the pool of servers each instance may use.

Server records come from the network (the provider's list, or another host's files via `fetch`),
and their fields end up in `wg set` and curl arguments, a gluetun request and a Compose env file.
So every record is checked with `check_server` before it is stored."""
import base64
import ipaddress
import re

from . import providers, util

HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 #._+-]{0,63}$")


def check_server(s):
    """Raise ValueError unless s is a sane {"name", "host", "ip", "pubkey"[, "port"]} record:
    a plain name, an RFC 1123 hostname, a unicast IPv4 address and a WireGuard public key."""
    if not isinstance(s, dict):
        raise ValueError("server record is not an object")
    for k in ("name", "host", "ip", "pubkey"):
        if not isinstance(s.get(k), str):
            raise ValueError(f"server record without a string {k!r}")
    if not NAME.fullmatch(s["name"]):
        raise ValueError(f"bad server name {s['name']!r}")
    if not HOSTNAME.fullmatch(s["host"]):
        raise ValueError(f"bad hostname {s['host']!r}")
    if not util.is_ipv4(s["ip"]):
        raise ValueError(f"bad IPv4 address {s['ip']!r}")
    ip = ipaddress.IPv4Address(s["ip"])
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        raise ValueError(f"unusable endpoint address {s['ip']}")
    if not is_wg_key(s["pubkey"]):
        raise ValueError(f"bad WireGuard public key for {s['host']}")
    port = s.get("port", 51820)
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError(f"bad port {port!r} for {s['host']}")
    return s


def is_wg_key(k):
    """True for a base64 WireGuard key (32 bytes, 44 characters)."""
    if not isinstance(k, str) or len(k) != 44:
        return False
    try:
        return len(base64.b64decode(k, validate=True)) == 32
    except ValueError:
        return False


def cmd_servers(cfg):
    """Download the provider's server list and keep the groups named in the config."""
    prov = providers.get(cfg["provider"])
    url = cfg["servers_url"]
    try:
        data = util.get_json(url, timeout=60, allow_http=cfg.get("servers_url_allow_http", False),
                             key="servers_url_allow_http")
    except ValueError as e:
        raise SystemExit(f"servers: {e}") from None
    out = build_servers(cfg, prov, data, url)
    util.write_json(util.path(cfg, "servers.json"), out)


def _entry(prov, raw, bad):
    """prov.entry(raw) if it passes check_server, else None (counted in bad)."""
    try:
        e = prov.entry(raw)
        return check_server(e) if e else None
    except (KeyError, TypeError, ValueError, AttributeError) as err:
        bad.append(str(err))
        return None


def build_servers(cfg, prov, data, url):
    allsrv = prov.wireguard_servers(data)
    out = {"updated": util.now(), "source": url, "source_timestamp": prov.timestamp(data), "groups": {}}
    bad = []
    for gname, flt in cfg["groups"].items():
        sel = []
        for s in allsrv:
            if not prov.matches(s, flt):
                continue
            e = _entry(prov, s, bad)
            if e:
                sel.append(e)
        if not sel:
            raise SystemExit(f"group {gname}: no servers match {flt}")
        out["groups"][gname] = sel
        util.log(f"{gname}: {len(sel)} servers")
    # servers named explicitly (check_extra_hosts) are kept whatever their labels say: the list's
    # flags can lag reality (e.g. a server that forwards ports but isn't marked port_forward)
    want = cfg.get("check_extra_hosts", [])
    if want:
        by_host = {prov.hostname(s): s for s in allsrv}
        extra = []
        for h in want:
            e = _entry(prov, by_host[h], bad) if h in by_host else None
            if not e:
                raise SystemExit(f"check_extra_hosts: {h} not in the server list")
            extra.append(e)
        out["groups"]["_named"] = extra
        util.log(f"_named: {len(extra)} servers")
    if bad:
        util.log(f"skipped {len(bad)} malformed server records, e.g. {bad[0]}")
    return out


def check_fetched(name, data):
    """Raise ValueError unless data looks like our own servers.json, ranking.json or checks.json.
    Used on files copied from another host (`fetch`)."""
    if not isinstance(data, dict) or not isinstance(data.get("updated"), (int, float)):
        raise ValueError(f"{name}: no numeric 'updated' field")
    if name == "checks.json":
        rows = data.get("servers")
        if not isinstance(rows, dict):
            raise ValueError(f"{name}: no 'servers' object")
        for ip, c in rows.items():
            if not util.is_ipv4(ip) or not isinstance(c, dict) or not isinstance(c.get("ok_streak"), int):
                raise ValueError(f"{name}: bad entry for {ip!r}")
        return data
    groups = data.get("groups")
    if not isinstance(groups, dict):
        raise ValueError(f"{name}: no 'groups' object")
    for gname, rows in groups.items():
        if not isinstance(rows, list):
            raise ValueError(f"{name}: group {gname!r} is not a list")
        for s in rows:
            try:
                check_server(s)
            except ValueError as e:
                raise ValueError(f"{name}: group {gname!r}: {e}") from None
    return data


def known_servers(cfg):
    """hostname -> server, from servers.json (all groups)."""
    data = util.read_json(util.path(cfg, "servers.json"), {}) or {}
    return {s["host"]: s for rows in data.get("groups", {}).values() for s in rows}


def read_ip_list(p):
    """One IP per line; '#' starts a comment."""
    with open(p) as f:
        return {ln.split("#")[0].strip() for ln in f if ln.split("#")[0].strip()}


def pool(cfg, ranking, inst):
    """The servers an instance may use, best first: its explicit `servers` (hostnames, in that
    order) if given, else its group's ranking; minus IPs missing from `allow_ips_file` (e.g. the
    host firewall's allow list); top `pool_size`."""
    if inst.get("servers"):
        known = known_servers(cfg)
        missing = [h for h in inst["servers"] if h not in known]
        if missing:
            raise RuntimeError(f"{inst['name']}: not in servers.json: {', '.join(missing)}")
        rows = [known[h] for h in inst["servers"]]
    else:
        rows = ranking["groups"].get(inst["group"], [])
    if inst.get("allow_ips_file"):
        allowed = read_ip_list(inst["allow_ips_file"])
        rows = [s for s in rows if s["ip"] in allowed]
    return rows[: inst.get("pool_size", 10)]
