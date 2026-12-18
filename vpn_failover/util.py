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


# Plain http is allowed without an opt-in only to these: an IP literal can't be redirected by DNS,
# and loopback or RFC 1918 traffic stays on networks the operator controls.
_PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def plain_http_ok(host):
    """True if host is a loopback or RFC 1918 IP literal (not a name)."""
    try:
        ip = ipaddress.ip_address(host or "")
    except ValueError:
        return False
    return ip.is_loopback or (ip.version == 4 and any(ip in n for n in _PRIVATE_NETS))


def download_url(url, allow_http=False, key=None):
    """url if it may be downloaded: https, or http to a loopback or private IP literal, or http
    anywhere with `allow_http` (the source's `*_allow_http` config key, named by `key` in the
    error). Logs a warning for plain http. Else ValueError."""
    u = urllib.parse.urlsplit(http_url(url))
    if u.scheme == "https":
        return url
    if not (allow_http or plain_http_ok(u.hostname)):
        hint = f", or set {key}: true" if key else ""
        raise ValueError(f"{url}: plain http is only allowed to a loopback or private IP address; "
                         f"use https{hint}")
    log(f"warning: {url}: plain http, so anyone on the path can change what is downloaded")
    return url


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    """Applies download_url's rule to every redirect, so https can't be bounced to http."""

    def __init__(self, allow_http, key):
        self.allow_http, self.key = allow_http, key

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        download_url(newurl, self.allow_http, self.key)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get_json(url, timeout, allow_http=False, key=None):
    """GET url and parse it as JSON, reading at most MAX_DOWNLOAD bytes. https only, unless
    download_url allows plain http (see there); redirects follow the same rule."""
    opener = urllib.request.build_opener(_CheckedRedirect(allow_http, key))
    with opener.open(download_url(url, allow_http, key), timeout=timeout) as r:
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


CAP_BITS = {"CAP_DAC_OVERRIDE": 1, "CAP_NET_ADMIN": 12, "CAP_NET_RAW": 13, "CAP_SYS_PTRACE": 19,
            "CAP_SYS_ADMIN": 21}


def missing_caps(names, status="/proc/self/status"):
    """The capabilities in `names` this process doesn't have (effective set). [] if unknown."""
    try:
        with open(status) as f:
            line = next(ln for ln in f if ln.startswith("CapEff:"))
        eff = int(line.split()[1], 16)
    except (OSError, StopIteration, IndexError, ValueError):
        return []
    return [n for n in names if not eff >> CAP_BITS[n] & 1]


def run_dir():
    """Where to put short-lived private files: the unit's RuntimeDirectory= when systemd set one
    ($RUNTIME_DIRECTORY, first entry), else /run."""
    d = os.environ.get("RUNTIME_DIRECTORY", "").split(":")[0]
    return d or "/run"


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
