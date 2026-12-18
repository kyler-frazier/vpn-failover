"""After a switch, wait until qBittorrent listens on the new forwarded port, then make it
re-announce all torrents from the new IP:port.

Something else must set qBittorrent's listen port (e.g. gluetun's port-forward up command);
this hook only waits for it. Requests run where the driver's netns() says (so a qBittorrent that
shares a container's network namespace is reached on its localhost), with no login: enable
qBittorrent's localhost auth bypass. If the driver gives no forwarded port, the hook does nothing.

Options: url (required, e.g. "http://127.0.0.1:8080"), timeout_s (120), reject_on_timeout (false).
qBittorrent missing the port is not the VPN server's fault: by default a timeout alerts and keeps
the server (moving on could use up a location). reject_on_timeout: true makes it a failed switch.
"""
import json

from .. import util
from .base import Hook


class QbittorrentHook(Hook):
    DEFAULTS = {"timeout_s": 120, "reject_on_timeout": False}
    REQUIRED = ("url",)

    def run(self, drv, *args, timeout=30):
        return util.sh(*(drv.netns() or []), *args, check=False, timeout=timeout)

    def get(self, drv, url, timeout=10):
        r = self.run(drv, "curl", "-sf", "-m", str(timeout), url, timeout=timeout + 5)
        if r.returncode != 0:
            return None
        try:
            return json.loads(r.stdout)
        except ValueError:
            return None

    def after_switch(self, instance, server):
        drv, url = instance.drv, self.opts["url"]
        port = drv.forwarded_port()
        if not port:
            return True
        end = util.now() + self.opts["timeout_s"]
        while util.now() < end:
            prefs = self.get(drv, f"{url}/api/v2/app/preferences", timeout=5) or {}
            if prefs.get("listen_port") == port:
                break
            util.sleep(1)
        else:
            msg = f"qBittorrent not listening on forwarded port {port} within {self.opts['timeout_s']} s"
            if self.opts["reject_on_timeout"]:
                util.log(msg)
                return False
            instance.post("alert", f"{instance.inst['name']}: {msg} (server kept)")
            return True
        self.run(drv, "curl", "-sf", "-m", "10", "-X", "POST", "-d", "hashes=all",
                 f"{url}/api/v2/torrents/reannounce")
        return True
