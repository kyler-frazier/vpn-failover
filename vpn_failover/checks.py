"""Liveness checks: is the tunnel answering right now? One probe, about one second.

  ping  one ICMP echo to the target, sent out of the tunnel interface (`ping -I <iface>`)
  dns   one UDP DNS query to the target (`dig +time=1 +tries=1 @<target> <name> A`); any reply
        counts, even an error code, because the target answered

The probe runs where the driver says: inside the command prefix from `driver.netns()`
(e.g. `nsenter -t PID -n`), or on this host when that is None. On the host, the dns probe
binds to the interface's IPv4 address so the query goes through the tunnel.
"""
from . import util

TYPES = ("ping", "dns")


class Check:
    def __init__(self, type="ping", target=None, name="localhost"):
        if type not in TYPES:
            raise SystemExit(f"check type must be one of {TYPES}, not {type!r}")
        self.type, self.target, self.name = type, target, name

    def dns_cmd(self, src=None):
        b = ("-b", src) if src else ()
        return ["dig", *b, "+time=1", "+tries=1", f"@{self.target}", self.name, "A"]

    def ping_cmd(self, iface):
        return ["ping", "-n", "-c1", "-W1", "-I", iface, self.target]

    def alive(self, driver):
        """True if the tunnel of `driver` answers. False if its namespace isn't there."""
        try:
            prefix = driver.netns()
        except RuntimeError:
            return False
        if prefix is not None:
            cmd = self.dns_cmd() if self.type == "dns" else self.ping_cmd(driver.iface)
            try:
                return util.sh(*prefix, *cmd, check=False, timeout=30).returncode == 0
            except RuntimeError:
                return False
        if self.type == "dns":
            src = iface_ipv4(driver.iface)
            if not src:
                return False
            return util.sh(*self.dns_cmd(src), check=False).returncode == 0
        return util.sh(*self.ping_cmd(driver.iface), check=False).returncode == 0


def iface_ipv4(iface):
    """The interface's first IPv4 address on this host, or None."""
    r = util.sh("ip", "-4", "-o", "addr", "show", iface, check=False)
    parts = r.stdout.split()
    if r.returncode != 0 or len(parts) <= 3:
        return None
    return parts[3].split("/")[0] or None


def from_config(c):
    return Check(c["type"], c["target"], c["name"])
