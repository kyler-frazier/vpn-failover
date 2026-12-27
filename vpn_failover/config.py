"""Config loader. Reads the JSON file, fills in defaults, and turns the old flat per-instance
keys into the nested shape the rest of the code uses:

  {"name", "group" | "servers", "pool_size", "trigger_s", "readmit_after", "allow_ips_file",
   "driver":      {"type", ...driver options},
   "check":       {"type": "ping"|"dns", "target", "name"},
   "limits":      {"max_locations", "window_h", "note"},
   "switch_back": {"mode": "off"|"daily"|"on_recover", "at", "hold_s", "max_per_server_per_day"},
   "hooks":       [{"type", ...hook options}]}

Old flat keys still work. Each field may come from the flat key or the nested one, not both.
The names of instances that use flat keys go to cfg["_legacy"] (name -> keys), so the daemon can
log one deprecation line.
"""
import copy
import json
import os

from . import checks, notify, providers
from .drivers import DRIVERS
from .hooks import HOOKS

DEFAULT_PATH = "/etc/vpn-failover/config.json"

# per-instance flat key -> (block, field)
FLAT = {
    "gateway": ("check", "target"),
    "dns_probe_name": ("check", "name"),
    "max_ips": ("limits", "max_locations"),
    "window_h": ("limits", "window_h"),
    "switch_back_hold_s": ("switch_back", "hold_s"),
    "switch_back_max_per_day": ("switch_back", "max_per_server_per_day"),
}
# per-instance flat keys that belong to the driver block
FLAT_DRIVER = ("iface", "container", "control_url", "api_key_file", "port_forward", "switch_timeout_s")
FLAT_HOOKS = ("qbittorrent_url", "server_env_file", "server_env_var")

INSTANCE_DEFAULTS = {"pool_size": 10, "trigger_s": 5, "readmit_after": 2, "allow_ips_file": None}
LIMITS_DEFAULTS = {"max_locations": None, "window_h": 24, "note": None}
SWITCH_BACK_DEFAULTS = {"mode": "off", "at": None, "hold_s": 600, "max_per_server_per_day": 2}
SWITCH_BACK_MODES = ("off", "daily", "on_recover")


def load(p=None):
    """Read and normalise the config file; create state_dir."""
    p = p or os.environ.get("VPN_FAILOVER_CONFIG", DEFAULT_PATH)
    with open(p) as f:
        cfg = normalize(json.load(f))
    os.makedirs(cfg["state_dir"], exist_ok=True)
    return cfg


def normalize(raw):
    """A normalised deep copy of a parsed config."""
    cfg = copy.deepcopy(raw)
    cfg.setdefault("provider", "proton")
    prov = providers.get(cfg["provider"])
    cfg.setdefault("state_dir", "/var/lib/vpn-failover")
    if not cfg.get("gateway"):
        cfg["gateway"] = prov.gateway
    if not cfg.get("servers_url"):
        cfg["servers_url"] = prov.servers_url
    for k in ("servers_url_allow_http", "fetch_url_allow_http"):
        cfg.setdefault(k, False)
        if not isinstance(cfg[k], bool):
            raise SystemExit(f"{k} must be true or false, not {cfg[k]!r}")
    cfg.setdefault("webhook_format", "discord")
    if cfg["webhook_format"] not in notify.FORMATS:
        raise SystemExit(f"webhook_format must be one of {notify.FORMATS}, not {cfg['webhook_format']!r}")
    cfg.setdefault("post_level", "all")
    if cfg["post_level"] not in notify.POST_LEVELS:
        raise SystemExit(f"post_level must be one of {notify.POST_LEVELS}, not {cfg['post_level']!r}")
    cfg.setdefault("groups", {})
    cfg.setdefault("instances", [])
    cfg["_legacy"] = {}
    names = set()
    for i, inst in enumerate(cfg["instances"]):
        new, legacy = normalize_instance(inst, cfg, prov)
        if new["name"] in names:
            raise SystemExit(f"instance {new['name']}: name used twice")
        names.add(new["name"])
        cfg["instances"][i] = new
        if legacy:
            cfg["_legacy"][new["name"]] = legacy
    return cfg


def _set(block, field, value, name, flat_key):
    if field in block and block[field] != value:
        raise SystemExit(f"instance {name}: {flat_key} and its nested form both given; keep the nested one")
    block[field] = value


def _options(kind, registry, block, name):
    """Check the type, fill a driver's or hook's defaults, check required options."""
    t = block.get("type")
    if t not in registry:
        raise SystemExit(f"instance {name}: unknown {kind} type {t!r} (known: {', '.join(sorted(registry))})")
    cls = registry[t]
    out = {"type": t, **copy.deepcopy(cls.DEFAULTS), **block}
    missing = [k for k in cls.REQUIRED if out.get(k) is None]
    if missing:
        raise SystemExit(f"instance {name}: {kind} {t} needs {', '.join(missing)}")
    return out


def normalize_instance(inst, cfg, prov):
    """(nested instance, list of the flat keys it used)."""
    inst = dict(inst)
    name = inst.get("name")
    if not name:
        raise SystemExit("every instance needs a name")
    legacy = []

    def take(k):
        legacy.append(k)
        return inst.pop(k)

    # nested blocks given as such (a string or null in these keys is the flat form)
    driver = inst.pop("driver") if isinstance(inst.get("driver"), dict) else None
    check = inst.pop("check") if isinstance(inst.get("check"), dict) else None
    sb = inst.pop("switch_back") if isinstance(inst.get("switch_back"), dict) else None
    driver, check, sb = dict(driver or {}), dict(check or {}), dict(sb or {})
    limits = dict(inst.pop("limits", None) or {})
    hooks = [dict(h) for h in (inst.pop("hooks", None) or [])]
    blocks = {"check": check, "limits": limits, "switch_back": sb}

    if "driver" in inst:
        _set(driver, "type", take("driver"), name, "driver")
    if "check" in inst:
        _set(check, "type", take("check"), name, "check")
    if "switch_back" in inst:
        v = take("switch_back")
        if not v:
            _set(sb, "mode", "off", name, "switch_back")
        elif v == "on_recover":
            _set(sb, "mode", "on_recover", name, "switch_back")
        else:
            _set(sb, "mode", "daily", name, "switch_back")
            _set(sb, "at", v, name, "switch_back")
    for k, (blk, field) in FLAT.items():
        if k in inst:
            _set(blocks[blk], field, take(k), name, k)
    for k in FLAT_DRIVER:
        if k in inst:
            _set(driver, k, take(k), name, k)
    if "qbittorrent_url" in inst:
        h = {"type": "qbittorrent", "url": take("qbittorrent_url")}
        if driver.get("switch_timeout_s") is not None:  # the old code shared one deadline
            h["timeout_s"] = driver["switch_timeout_s"]
        hooks.append(h)
    if "server_env_file" in inst or "server_env_var" in inst:
        h = {"type": "server_env_file"}
        if "server_env_file" in inst:
            h["path"] = take("server_env_file")
        if "server_env_var" in inst:
            h["var"] = take("server_env_var")
        if h.get("path"):  # the old code ignored server_env_var without a file
            hooks.append(h)

    driver.setdefault("type", "wg")
    check.setdefault("type", "ping")
    if check["type"] not in checks.TYPES:
        raise SystemExit(f"{name}: check must be one of {checks.TYPES}, not {check['type']!r}")
    if not check.get("target"):
        check["target"] = cfg["gateway"]
    if not check.get("name"):
        check["name"] = prov.dns_probe_name
    limits = {**LIMITS_DEFAULTS, **limits}
    sb = {**SWITCH_BACK_DEFAULTS, **sb}
    if sb["mode"] not in SWITCH_BACK_MODES:
        raise SystemExit(f"{name}: switch_back mode must be one of {SWITCH_BACK_MODES}, not {sb['mode']!r}")
    if sb["mode"] == "daily" and not sb.get("at"):
        raise SystemExit(f"{name}: switch_back mode daily needs at (\"HH:MM\")")
    if not inst.get("servers") and not inst.get("group"):
        raise SystemExit(f"{name}: needs group or servers")

    out = {**INSTANCE_DEFAULTS, **inst}
    out["driver"] = _options("driver", DRIVERS, driver, name)
    out["check"] = {"type": check["type"], "target": check["target"], "name": check["name"]}
    out["limits"] = limits
    out["switch_back"] = sb
    out["hooks"] = [_options("hook", HOOKS, h, name) for h in hooks]
    return out, legacy
