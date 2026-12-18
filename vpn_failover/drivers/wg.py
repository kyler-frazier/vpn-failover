"""A WireGuard interface on this host: swap its single peer with `wg set`."""
from .. import util
from .base import Driver


class WgDriver(Driver):
    """Options: iface (required): the WireGuard interface, e.g. "wg0"."""
    REQUIRED = ("iface",)

    def current(self):
        """(public key, endpoint IP) of the server in use."""
        r = util.sh("wg", "show", self.iface, "endpoints")
        lines = [ln.split() for ln in r.stdout.splitlines() if ln.strip()]
        if len(lines) != 1:
            raise RuntimeError(f"{self.iface} has {len(lines)} peers, expected 1")
        pub, ep = lines[0]
        return pub, ep.rsplit(":", 1)[0]

    def set_server(self, s):
        old_pub, _ = self.current()
        if old_pub == s["pubkey"]:
            return
        util.sh("wg", "set", self.iface, "peer", s["pubkey"], "endpoint", f"{s['ip']}:{s.get('port', 51820)}",
                "allowed-ips", "0.0.0.0/0", "persistent-keepalive", "25")
        util.sh("wg", "set", self.iface, "peer", old_pub, "remove")

    def wait_up(self, s):
        for _ in range(6):
            if self.alive():
                return True
            util.sleep(0.5)
        return False
