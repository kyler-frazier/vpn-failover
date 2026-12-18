"""Drivers: how to read, check and switch one tunnel. Register new ones in DRIVERS."""
from .base import Driver
from .gluetun import GluetunDriver
from .wg import WgDriver

DRIVERS = {"wg": WgDriver, "gluetun": GluetunDriver}

__all__ = ["Driver", "DRIVERS", "WgDriver", "GluetunDriver"]
