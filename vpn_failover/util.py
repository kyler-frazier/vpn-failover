"""Small helpers shared by every module. Other modules call these through the module
(`util.now()`, `util.sh(...)`), so tests can patch them in one place."""
import ipaddress
import json
import os
import stat
import subprocess
import time
import urllib.parse
import urllib.request
from datetime import datetime

MAX_DOWNLOAD = 50_000_000  # bytes; the Proton list is about 2 MB
_warned_modes = set()


def path(cfg, name):
    """A file in the state directory."""
    return os.path.join(cfg["state_dir"], name)


def read_json(p, default=None):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(p, data):
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, p)


def read_secret(p):
    """The stripped contents of a key or webhook file. Logs once per file if group or others
    can read it (the contents are never logged)."""
    with open(p) as f:
        mode = os.fstat(f.fileno()).st_mode
        text = f.read().strip()
    if mode & (stat.S_IRWXG | stat.S_IRWXO) and p not in _warned_modes:
        _warned_modes.add(p)
        log(f"warning: {p} is readable by group or others (mode {stat.S_IMODE(mode):o}); chmod 600 it")
    return text


def http_url(url):
    """url, if it is http(s) with a host; else ValueError. Keeps file:// and other schemes away
    from urllib and curl, and a value starting with '-' away from curl's options."""
    u = urllib.parse.urlsplit(url or "")
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("not an http(s) URL")
    return url


def get_json(url, timeout):
    """GET url (http or https only) and parse it as JSON, reading at most MAX_DOWNLOAD bytes."""
    # S310: the scheme is checked by http_url just before
    with urllib.request.urlopen(http_url(url), timeout=timeout) as r:  # noqa: S310
        raw = r.read(MAX_DOWNLOAD + 1)
    if len(raw) > MAX_DOWNLOAD:
        raise ValueError(f"{url}: more than {MAX_DOWNLOAD} bytes")
    return json.loads(raw)


def sh(*args, check=True, ns=None, timeout=60):
    """Run a command and capture its output. `ns`: a named network namespace (`ip netns exec`).
    With check=True a non-zero exit raises RuntimeError."""
    cmd = (["ip", "netns", "exec", ns] if ns else []) + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(args)}: {r.stderr.strip()}")
    return r


def log(msg):
    print(msg, flush=True)


def now():
    return time.time()


def sleep(s):
    time.sleep(s)


def fmt_ts(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def server_label(s):
    return f"{s['name']} ({s['ip']})"


def is_ip(text):
    """True for an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def is_ipv4(text):
    try:
        return str(ipaddress.IPv4Address(text)) == text
    except ValueError:
        return False


def ipv4s(text):
    """IPv4 addresses in dig +short output (skips CNAMEs and anything else)."""
    return [w for w in text.split() if is_ipv4(w)]
