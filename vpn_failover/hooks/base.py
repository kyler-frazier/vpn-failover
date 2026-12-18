"""Hook base class. Every method has a do-nothing default; override the ones you need.
`instance` is the core.Instance: `instance.drv` is its driver, `instance.inst` its config,
`instance.cfg` the whole config, `instance.state` its state (history of servers used)."""


class Hook:
    # Options (the hook's config block, minus `type`) and their defaults; the loader fills them in.
    DEFAULTS = {}
    REQUIRED = ()

    def __init__(self, opts):
        self.opts = opts

    def after_switch(self, instance, server):
        """Called after the daemon moved the tunnel to `server` and the tunnel answers, before the
        switch is recorded. Return False to reject the server: it then counts as a failed switch
        and the next server is tried. Exceptions count the same way."""
        return True

    def server_changed(self, instance, ip):
        """Called whenever a server is recorded as in use (own switch, a change made outside the
        daemon, first start). `ip` is the server's endpoint IP."""

    def tick(self, instance):
        """Called at start and about every 60 s."""
