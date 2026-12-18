"""Driver base class. A driver owns one tunnel: it says which server the tunnel uses, where to
run the liveness check, and how to move the tunnel to another server. The core loop only talks
to drivers through these methods.

A server `s` is a dict from servers.json: {"name", "host", "ip", "pubkey"} (and "port" if the
provider gives one; default 51820).
"""


class Driver:
    # Options (the instance's `driver` block, minus `type`) and their defaults. The config loader
    # fills these in. Keys in REQUIRED must be given.
    DEFAULTS = {}
    REQUIRED = ()
    # Capabilities the daemon needs for this driver; `run` refuses to start without them (the
    # systemd unit's CapabilityBoundingSet= must allow them). wg set: NET_ADMIN; ping -I: NET_RAW.
    CAPS = ("CAP_NET_ADMIN", "CAP_NET_RAW")

    def __init__(self, opts, check):
        """opts: the driver block from the config, with defaults filled in.
        check: the instance's checks.Check, used by alive()."""
        self.opts = opts
        self.check = check
        self.iface = opts.get("iface")

    def current(self):
        """(public key, endpoint IP) of the server in use; (None, None) if unknown right now
        (e.g. between servers). Raise RuntimeError only for a broken setup."""
        raise NotImplementedError

    def netns(self):
        """Command prefix that runs a command inside the tunnel's network namespace
        (e.g. ["nsenter", "-t", "1234", "-n"]), or None to run on this host. Raise RuntimeError
        if the namespace isn't there right now (the check then counts as failed)."""
        return None

    def paused(self):
        """A reason string while the tunnel is down on purpose (container stopped, VPN stopped
        by hand), so the daemon doesn't judge it; else None."""
        return None

    def set_server(self, s):
        """Point the tunnel at server s. Raise on failure."""
        raise NotImplementedError

    def wait_up(self, s):
        """After set_server(s): wait until the tunnel answers on s. True if it does in time."""
        raise NotImplementedError

    def exit_ip(self):
        """The public IP others see, or None if not known yet. Leave this method alone if the
        endpoint IP is what others see: then the location is the endpoint. A driver that
        overrides it is read after each switch (up to 30 s for a new value) and every 60 s."""
        return None

    def forwarded_port(self):
        """The port forwarded to the tunnel (provider port forwarding), or None."""
        return None

    # -- provided --
    def alive(self):
        """One liveness probe through the tunnel (see checks.py)."""
        return self.check.alive(self)

    @classmethod
    def reports_exit_ip(cls):
        """True if the driver overrides exit_ip()."""
        return getattr(cls.exit_ip, "__func__", cls.exit_ip) is not Driver.exit_ip
