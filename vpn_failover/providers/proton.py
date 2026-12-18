"""Proton VPN, with the server list from the gluetun-servers project."""
from .base import Provider


class Proton(Provider):
    name = "proton"
    gateway = "10.2.0.1"  # answers ping and DNS on every Proton server
    dns_probe_name = "localhost"  # Proton's resolver answers it itself
    servers_url = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json"

    def wireguard_servers(self, data):
        return [s for s in data["servers"] if s.get("vpn") == "wireguard" and not s.get("secure_core")]

    def hostname(self, raw):
        return raw["hostname"]

    def entry(self, raw):
        ip4 = [i for i in raw.get("ips", []) if "." in i]
        if not ip4:
            return None
        return {"name": raw["server_name"], "host": raw["hostname"], "ip": ip4[0], "pubkey": raw["wgpubkey"]}

    def matches(self, raw, flt):
        if any(raw.get(k) != v for k, v in flt.items()):
            return False
        if raw.get("free") and not flt.get("free"):  # free-tier servers only if asked for
            return False
        return True

    def timestamp(self, data):
        return data.get("timestamp")
