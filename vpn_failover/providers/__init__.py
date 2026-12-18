"""VPN providers: where the server list comes from, how to read it, and the provider's
in-tunnel defaults. Add a provider by writing a module with a `Provider` subclass and
registering it in PROVIDERS."""
from .base import Provider
from .proton import Proton

PROVIDERS = {"proton": Proton}


def get(name):
    try:
        return PROVIDERS[name]()
    except KeyError:
        raise SystemExit(f"unknown provider {name!r} (known: {', '.join(sorted(PROVIDERS))})") from None


__all__ = ["Provider", "PROVIDERS", "get"]
