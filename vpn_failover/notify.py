"""Webhook messages. Two channels: `debug` (every switch, rankings) and `alert` (no usable
server, back up, daemon stopped). Each is a URL in a file (`debug_webhook_file`,
`alert_webhook_file`). `webhook_format` picks the body:

  discord (default)  {"content": "<tag>**<prefix>**: <text>", "allowed_mentions": {"parse": []}}
  slack              {"text": "<tag>*<prefix>*: <text>"}, with &, < and > escaped
  json               {"kind": "debug|alert", "prefix": "<prefix>", "text": "<text>"}

`post_level` picks how much is posted; every message is logged whatever it says:

  all (default)  everything
  unexpected     leaves out routine messages: the daily switch back, a change found at startup
  alerts         alerts only, nothing to the debug webhook
"""
import json
import subprocess
import urllib.parse

from . import util

FORMATS = ("discord", "slack", "json")
POST_LEVELS = ("all", "unexpected", "alerts")
MAX_LEN = 1900


def body(fmt, kind, prefix, text):
    tag = "\U0001F534 " if kind == "alert" else ""
    # Messages quote names from the network and outside tools, so neither format may turn them
    # into @everyone, @here, user or role pings.
    if fmt == "discord":
        return {"content": f"{tag}**{prefix}**: {text}"[:MAX_LEN], "allowed_mentions": {"parse": []}}
    if fmt == "slack":
        return {"text": _slack_escape(f"{tag}*{prefix}*: {text}"[:MAX_LEN])}
    if fmt == "json":
        return {"kind": kind, "prefix": prefix, "text": text}
    raise ValueError(f"webhook_format must be one of {FORMATS}, not {fmt!r}")


def _slack_escape(text):
    """Slack's control characters, so <!channel> or <@U123> in a message is shown, not run."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def post(cfg, kind, text, routine=False):
    """kind = 'debug' or 'alert'. Logs the text, then posts it if a webhook is set and `post_level`
    lets it through (alerts always are). routine marks a debug message that is expected. With
    `webhook_dns`, the webhook's host is resolved through that DNS server and pinned with curl
    --resolve (the host's own DNS may ride the tunnel that is down). Never raises.

    The webhook URL is a secret (it is all it takes to post), so it never goes into a log line,
    not even inside an exception message."""
    util.log(f"[{kind}] {text}")
    level = cfg.get("post_level", "all")
    if kind != "alert" and (level == "alerts" or (routine and level == "unexpected")):
        return
    wfile = cfg.get(f"{kind}_webhook_file")
    if not wfile:
        return
    try:
        url = util.http_url(util.read_secret(wfile))
        host = urllib.parse.urlsplit(url).hostname
        prefix = cfg.get("message_prefix", "vpn-failover")
        data = json.dumps(body(cfg.get("webhook_format", "discord"), kind, prefix, text))
        resolve = []
        dns = cfg.get("webhook_dns")
        if dns:
            r = util.sh("dig", "+short", "+time=3", "+tries=1", f"@{dns}", host, "A", check=False)
            ips = util.ipv4s(r.stdout)
            if ips:
                resolve = ["--resolve", f"{host}:443:{ips[0]}"]
        r = subprocess.run(["curl", "-sf", "-m", "20", "--proto", "=http,https", *resolve,
                            "-H", "Content-Type: application/json", "-d", data, "--url", url],
                           capture_output=True, timeout=30)
        if r.returncode != 0:
            util.log(f"webhook post failed (curl {r.returncode})")
    except subprocess.TimeoutExpired:  # its message holds the command line, URL included
        util.log("webhook post failed: curl timed out")
    except OSError as e:  # file missing or unreadable, curl missing: names a path, not the URL
        util.log(f"webhook post failed: {e}")
    except ValueError as e:  # bad URL or format; these messages don't quote the URL
        util.log(f"webhook post failed: {wfile}: {e}")
    except Exception as e:  # posting must never take the daemon down
        util.log(f"webhook post failed: {type(e).__name__} in {wfile}")
