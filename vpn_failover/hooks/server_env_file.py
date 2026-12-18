"""Keep a Compose `env_file` pointed at the server in use.

Writes `<var>=<hostname>` (default var SERVER_HOSTNAMES), so a container recreate (image update,
config change) comes back on the server in use instead of picking one at random from a list.
Live switches still go through the driver; the file only matters when the container is created.
A plain `docker restart` or a reboot keeps the environment the container was created with; the
next recreate brings it in line.

Options: path (required), var ("SERVER_HOSTNAMES").
"""
import os

from .. import servers, util
from .base import Hook


class ServerEnvFileHook(Hook):
    DEFAULTS = {"var": "SERVER_HOSTNAMES"}
    REQUIRED = ("path",)

    def server_changed(self, instance, ip):
        self.write(instance, ip)

    def tick(self, instance):
        """Re-assert the file for the server in use (seeds it at start, repairs hand edits)."""
        if instance.state["history"] and not instance.drv.paused():
            self.write(instance, instance.state["history"][-1]["ip"])

    def write(self, instance, ip):
        f = self.opts["path"]
        if not ip:
            return
        names = instance.inst.get("servers") or []
        hosts = [h for h, s in servers.known_servers(instance.cfg).items() if s["ip"] == ip]
        host = next((h for h in names if h in hosts), hosts[0] if hosts else None)
        if not host:
            util.log(f"{f}: no hostname known for {ip}, not written")
            return
        if not servers.HOSTNAME.fullmatch(host):  # a newline here would add a variable
            util.log(f"{f}: {host!r} is not a hostname, not written")
            return
        var = self.opts["var"]
        text = (f"# Written by vpn-failover ({instance.inst['name']}): the server in use, so a container\n"
                f"# recreate comes back on it. Don't edit: the next switch overwrites it.\n{var}={host}\n")
        try:
            with open(f) as fh:
                if fh.read() == text:
                    return
        except OSError:
            pass
        with open(f + ".tmp", "w") as fh:
            fh.write(text)
        os.chmod(f + ".tmp", 0o644)
        os.replace(f + ".tmp", f)
        util.log(f"{f}: {var}={host}")
