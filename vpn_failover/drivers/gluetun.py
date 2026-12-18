"""A gluetun container (https://github.com/qdm12/gluetun) running a WireGuard VPN."""
import json
import os
import tempfile

from .. import util
from .base import Driver


class GluetunDriver(Driver):
    """The liveness check runs inside the container's network namespace (netns() = nsenter into
    the container's PID). A switch goes through gluetun's control server (PUT /v1/vpn/settings
    with the new hostname), because gluetun's own firewall only lets the current server through
    and port forwarding must be requested again. wait_up() then waits for the tunnel to answer on
    the new server and, if `port_forward`, for a forwarded port, all within `switch_timeout_s`.

    The location others see is gluetun's public IP lookup (exit_ip()), not the endpoint: one
    server can exit from several IPs.

    The control server needs an API-key role allowing PUT /v1/vpn/settings, and GET
    /v1/vpn/status, /v1/portforward and /v1/publicip/ip without a key (gluetun auth config).
    The key is sent from a 0600 header file, never on a command line.

    Options: container ("gluetun"), iface ("tun0"), control_url ("http://127.0.0.1:8000"),
    api_key_file (required), port_forward (true), switch_timeout_s (120)."""
    DEFAULTS = {"container": "gluetun", "iface": "tun0", "control_url": "http://127.0.0.1:8000",
                "port_forward": True, "switch_timeout_s": 120}
    REQUIRED = ("api_key_file",)
    # nsenter into the container's netns: SYS_ADMIN (setns) and SYS_PTRACE (the container has
    # capabilities this process lacks); ping -I inside it: NET_RAW.
    CAPS = ("CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_NET_RAW")
    RUN_DIR = None  # where the 0600 header file with the API key lives during a PUT; None: util.run_dir()

    def __init__(self, opts, check):
        super().__init__(opts, check)
        self.container = opts["container"]
        self.api = opts["control_url"]
        self.key_file = opts["api_key_file"]
        self.port_forward = opts["port_forward"]
        self.timeout = opts["switch_timeout_s"]

    def pid(self):
        r = util.sh("docker", "inspect", "-f", "{{.State.Running}} {{.State.Pid}}", self.container, check=False)
        parts = r.stdout.split()
        if r.returncode != 0 or len(parts) != 2 or parts[0] != "true":
            return None
        return parts[1]

    def netns(self):
        pid = self.pid()
        if not pid:
            raise RuntimeError(f"container {self.container} not running")
        return ["nsenter", "-t", pid, "-n"]

    def ns(self, *args, check=True, timeout=30):
        return util.sh(*self.netns(), *args, check=check, timeout=timeout)

    def get(self, url, timeout=10):
        """GET a control-server URL from inside the container's namespace; None if the container
        is gone, the request fails or the answer isn't JSON."""
        try:
            r = self.ns("curl", "-sf", "-m", str(timeout), url, check=False, timeout=timeout + 5)
        except RuntimeError:
            return None
        if r.returncode != 0:
            return None
        try:
            return json.loads(r.stdout)
        except ValueError:
            return None

    def current(self):
        try:
            r = self.ns("wg", "show", self.iface, "endpoints", check=False)
        except RuntimeError:
            return None, None
        lines = [ln.split() for ln in r.stdout.splitlines() if ln.strip()]
        if r.returncode != 0 or len(lines) != 1:
            return None, None
        pub, ep = lines[0]
        return pub, ep.rsplit(":", 1)[0]

    def exit_ip(self):
        """The public IP others see (gluetun's own lookup), or None if unknown right now."""
        ip = (self.get(f"{self.api}/v1/publicip/ip", timeout=5) or {}).get("public_ip")
        return ip if isinstance(ip, str) and util.is_ip(ip) else None

    def forwarded_port(self):
        if not self.port_forward:
            return None
        return (self.get(f"{self.api}/v1/portforward", timeout=3) or {}).get("port") or None

    def paused(self):
        """Not ours to judge while the container is down or its VPN was stopped on purpose
        (updates, reboots, a deliberate reconnect): other checks own those cases."""
        if not self.pid():
            return f"container {self.container} not running"
        st = self.get(f"{self.api}/v1/vpn/status", timeout=3)
        if st and st.get("status") != "running":
            return f"gluetun VPN {st.get('status')}"
        return None

    def set_server(self, s):
        key = util.read_secret(self.key_file)
        if not key:
            raise RuntimeError(f"{self.key_file} is empty")
        if not key.isprintable():
            raise RuntimeError(f"{self.key_file}: the key must be one line of printable text")
        # mkstemp: a new 0600 file with an unpredictable name, never an existing one
        fd, hdr = tempfile.mkstemp(prefix=f"vpn-failover-{self.container}-", suffix=".hdr",
                                   dir=self.RUN_DIR or util.run_dir())
        try:
            with os.fdopen(fd, "w") as f:
                f.write(f"X-API-Key: {key}\n")
            body = json.dumps({"provider": {"server_selection": {"hostnames": [s["host"]]}}})
            r = self.ns("curl", "-sS", "-m", "30", "-X", "PUT", "-H", f"@{hdr}", "-H",
                        "Content-Type: application/json", "-w", "\n%{http_code}", "-d", body,
                        f"{self.api}/v1/vpn/settings", check=False, timeout=40)
        finally:
            os.unlink(hdr)
        code = r.stdout.strip().rsplit("\n", 1)[-1]
        if code != "200":
            raise RuntimeError(f"gluetun settings PUT: HTTP {code}: {r.stdout.strip()[:200]} {r.stderr.strip()[:200]}")

    def wait_up(self, s):
        end = util.now() + self.timeout
        while util.now() < end:  # tunnel on the new server and answering
            if self.current()[1] == s["ip"] and self.alive():
                break
            util.sleep(1)
        else:
            return False
        if not self.port_forward:
            return True
        while util.now() < end:
            if self.forwarded_port():
                return True
            util.sleep(1)
        util.log(f"{util.server_label(s)}: no forwarded port within {self.timeout} s")
        return False
