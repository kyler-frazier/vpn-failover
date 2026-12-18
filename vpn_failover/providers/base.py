"""Provider base class."""


class Provider:
    """What vpn-failover needs to know about a VPN provider.

    gateway         in-tunnel address that answers ping and DNS on every server (str)
    dns_probe_name  a name the gateway's resolver answers itself (str)
    servers_url     JSON server list to download (str)
    """
    name = "base"
    gateway = None
    dns_probe_name = "localhost"
    servers_url = None

    def wireguard_servers(self, data):
        """The raw WireGuard server records in the downloaded list `data`."""
        raise NotImplementedError

    def entry(self, raw):
        """A raw record as {"name", "host", "ip", "pubkey"} (IPv4 endpoint), or None if unusable."""
        raise NotImplementedError

    def hostname(self, raw):
        raise NotImplementedError

    def matches(self, raw, flt):
        """True if the raw record matches a group filter from the config (`groups`)."""
        return all(raw.get(k) == v for k, v in flt.items())

    def timestamp(self, data):
        return None
