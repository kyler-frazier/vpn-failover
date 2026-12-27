# vpn-failover

[![CI](https://github.com/kyler-frazier/vpn-failover/actions/workflows/ci.yml/badge.svg)](https://github.com/kyler-frazier/vpn-failover/actions/workflows/ci.yml)
[![CodeQL](https://github.com/kyler-frazier/vpn-failover/actions/workflows/codeql.yml/badge.svg)](https://github.com/kyler-frazier/vpn-failover/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/kyler-frazier/vpn-failover/badge)](https://scorecard.dev/viewer/?uri=github.com/kyler-frazier/vpn-failover)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

Automatic server failover for a WireGuard VPN, with a server list ranked by measured speed.
Built for Proton VPN. Python 3 standard library only.

## What it does

With most WireGuard VPN providers, one key works on every server. A tunnel config only names one
server (its IP and public key). So when that server stops answering, you can keep the same
tunnel and point it at another server. vpn-failover does this for you.

- **Failover.** A daemon tests the tunnel about once a second. After `trigger_s` seconds of
  failed tests it moves the tunnel to the next good server. It never falls back to "no VPN";
  that is your kill switch's job.
- **Ranking.** `vpn-failover rank` measures every server in a group (latency and a download test)
  and writes them fastest first. Run it about once a month.
- **Checker.** `vpn-failover check` tests every server the daemons may use, every 5 minutes, in a
  throwaway tunnel inside its own network namespace. A server that failed is used again only
  after `readmit_after` good checks in a row. So a fast server that comes back takes its ranked
  place again.
- **Location cap.** Some services limit how many places you connect from (for example, a
  tracker that allows 3 IPs per 24 hours). With `limits.max_locations`, the daemon uses at most
  that many distinct exit IPs in a sliding window. When the window is full, it only moves to
  servers whose exit IP is already in it. If nothing fits, it stays down and alerts. It never
  breaks the limit on its own.
- **Switch-back.** After a failover you are on a slower server. The daemon can move back to a
  better one once a day at a quiet hour (`daily`), or as soon as a better server has been ready
  for a while (`on_recover`).
- **Messages.** Every switch goes to a debug webhook (`post_level` turns this down). Outages, recoveries and a stopped daemon go
  to an alert webhook. Discord, Slack and plain JSON bodies are built in.
- **Fails loudly.** If the checker's results are missing or old, the daemon exits with an error
  and no restart. systemd's `OnFailure` then posts an alert.

## Commands

```
vpn-failover servers    download the provider's server list, keep the groups in the config
vpn-failover rank       speed-test every server in each group, write ranking.json
vpn-failover check      one readiness pass over the servers the instances may use
vpn-failover run NAME   the failover daemon for one instance
vpn-failover status     ranking, readiness and each instance's current server
vpn-failover fetch      copy the checker's results from another host (fetch_url)
vpn-failover metrics    print each instance's Prometheus metrics
vpn-failover alert TXT  post TXT to the alert webhook
vpn-failover --version  print the version
```

All commands need root (they create interfaces and namespaces). They need `ip`, `wg`, `ping`,
`curl` and `dig`. The `gluetun` driver also needs `docker` and `nsenter`.

## Install

Either download `vpn-failover.pyz` from the [latest release](https://github.com/kyler-frazier/vpn-failover/releases/latest) and check it:

```
sha256sum -c SHA256SUMS
gh attestation verify vpn-failover.pyz -R kyler-frazier/vpn-failover   # optional: built by this repo's CI
install -m755 vpn-failover.pyz /usr/local/sbin/vpn-failover
```

or build one file yourself:

```
./build.sh                                   # writes dist/vpn-failover.pyz
install -m755 dist/vpn-failover.pyz /usr/local/sbin/vpn-failover
```

or install with pip, which gives a `vpn-failover` command:

```
pip install .
```

Then:

1. Copy `systemd/*.service` and `systemd/*.timer` to `/etc/systemd/system/`. The units expect
   `/usr/local/sbin/vpn-failover`; edit `ExecStart` if yours is elsewhere. They are sandboxed;
   a gluetun instance, the `server_env_file` hook or another `state_dir` need a drop-in (see
   [systemd sandbox](#systemd-sandbox)).
2. Write `/etc/vpn-failover/config.json` (start from `config.example.json`). Another path can be
   set with `VPN_FAILOVER_CONFIG`.
3. Write the checker key file (mode 600; the daemon warns about secret files others can read): line 1 is a WireGuard private key, line 2 the tunnel address that
   goes with it (e.g. `10.2.0.2/32`). Use a different key from your real tunnels.
4. Write the webhook URLs, one per file (`debug_webhook_file`, `alert_webhook_file`).
5. Build the lists: `vpn-failover servers && vpn-failover rank && vpn-failover check && vpn-failover check`
   (two checks, so servers reach `readmit_after: 2`).
6. `systemctl enable --now vpn-failover-check.timer vpn-failover-rank.timer vpn-failover@NAME`

A host without its own checker can copy the results from one that has one: serve the checker
host's `state_dir` over HTTP, set `fetch_url`, and enable `vpn-failover-fetch.timer` instead of
the check and rank timers. The copied files choose which servers and public keys the tunnel
uses, so fetch over HTTPS or a network you trust. Every record is validated and a bad copy
changes nothing, but over plain HTTP someone on the path could still send a valid-looking list
of their own servers; `allow_ips_file` limits the damage.

Downloads (`fetch_url`, `servers_url`) use HTTPS. Plain HTTP is allowed only to a loopback or
private (RFC 1918) IP address written as a literal, such as `http://192.168.1.10:8080/`, and
logs a warning on every download. Anything else over HTTP, including a host name, is refused
unless the source's opt-in key (`fetch_url_allow_http`, `servers_url_allow_http`) is `true`.
Redirects follow the same rule.

### systemd sandbox

The shipped units run as root but with a narrow sandbox: a read-only file system except the
state directory (`StateDirectory=vpn-failover`), no access to home directories, a private
`/tmp`, no new privileges, protected kernel settings, only `AF_UNIX`, `AF_INET`, `AF_INET6` and
`AF_NETLINK` sockets, and a capability bounding set that holds only what each command needs:

| Unit | Capabilities | Writable | Why |
|---|---|---|---|
| `vpn-failover@NAME` (wg driver) | `CAP_NET_ADMIN`, `CAP_NET_RAW` | state dir, `/run/vpn-failover-NAME` | `wg set` changes the peer; `ping -I` binds to the interface. |
| `vpn-failover@NAME` (gluetun driver) | adds `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE` | same | `nsenter` joins the container's network namespace: `setns()` needs `CAP_SYS_ADMIN`, and the container's processes hold capabilities the daemon lacks, so reading their namespace needs `CAP_SYS_PTRACE`. |
| `vpn-failover-check`, `vpn-failover-rank` | `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_ADMIN` | state dir, `/run` | The checker makes a network namespace (`ip netns` mounts it under `/run/netns`) and a WireGuard interface, and keeps its lock and a short-lived key file in `/run`. |
| `vpn-failover-fetch`, `vpn-failover-alert@` | none | state dir | Download, read the journal, post a webhook. These also get a system call filter and no namespaces. |

`vpn-failover run` checks its capabilities at start and exits, naming the missing ones, if the
unit doesn't allow what its driver needs. Root without `CAP_DAC_OVERRIDE` can't read files
owned by other users, so keep the config, key and webhook files owned by root.

Drop-in examples are in `systemd/examples/`. Install one as
`/etc/systemd/system/<unit>.d/<name>.conf`, then `systemctl daemon-reload`:

- `gluetun-driver.conf`: for a gluetun instance. Adds the two capabilities, orders the unit
  after Docker, and gives the docker CLI an empty `/root` (`ProtectHome=tmpfs`).
- `server-env-file-hook.conf`: makes the directory of the hook's `path` writable. If that
  directory or file belongs to another user, also allow `CAP_DAC_OVERRIDE`.
- `state-dir.conf`: for a `state_dir` other than `/var/lib/vpn-failover`. Create the
  directory first, and add the drop-in to every unit.

`systemd-analyze security` rates the units 2.1 (fetch, alert), 4.7 (daemon) and 5.0 (check,
rank); the checker's score is the price of making namespaces.

## Config reference

The config is one JSON file. See `config.example.json` for a full example.

### Top level

| Key | Type | Default | Meaning |
|---|---|---|---|
| `provider` | string | `"proton"` | VPN provider. Only `proton` is built in. |
| `state_dir` | string | `"/var/lib/vpn-failover"` | Where server lists, rankings, checks, state and metrics go. |
| `servers_url` | string | the provider's | JSON server list to download. Proton: the gluetun-servers list. HTTPS, or HTTP only as described in Install. |
| `servers_url_allow_http` | boolean | `false` | Allow plain HTTP to any host for `servers_url`. |
| `gateway` | string | the provider's (`10.2.0.1`) | In-tunnel address that answers ping and DNS on every server. Used by the checker and as the default check target. |
| `groups` | object | `{}` | Group name to a filter. A server joins a group if every field in the filter equals the field in the provider's list (e.g. `{"country": "Sweden", "port_forward": true}`). Proton free-tier servers are left out unless the filter says `"free": true`. |
| `rank_bytes` | integer | `25000000` | Bytes downloaded per server by `rank`. |
| `checker` | object | required for `rank`/`check` | `key_file` (required), `netns` (`"vpnchk"`), `iface` (`"wgchk"`). |
| `checker_stale_s` | integer | `900` | The daemon exits if `checks.json` is older than this. |
| `check_extra_groups` | list | `[]` | Extra groups the checker tests (for another host's instances). |
| `check_extra_size` | integer | `10` | How many servers of each extra group to test. |
| `check_extra_hosts` | list | `[]` | Hostnames the checker tests even if no group has them. Needed for instances with an explicit `servers` list. |
| `fetch_url` | string | none | Directory URL that `fetch` copies `servers.json`, `ranking.json` and `checks.json` from. HTTPS, or HTTP to a loopback or private IP address literal; see Install. |
| `fetch_url_allow_http` | boolean | `false` | Allow plain HTTP to any host for `fetch_url` (e.g. a host name on a network you trust). |
| `debug_webhook_file` | string | none | File holding the debug webhook URL. No file, no debug posts. |
| `alert_webhook_file` | string | none | File holding the alert webhook URL. |
| `post_level` | string | `"all"` | What gets posted. `all`: everything. `unexpected`: not the routine messages (daily switch back, change found at startup). `alerts`: alerts only. Alerts are always posted and everything is always logged. |
| `webhook_format` | string | `"discord"` | `discord`, `slack` or `json`. |
| `webhook_dns` | string | none | DNS server used to look up the webhook host, so a post still works while the host's own DNS is down with the tunnel. |
| `message_prefix` | string | `"vpn-failover"` | Shown at the start of each message. |
| `instances` | list | `[]` | One entry per tunnel; see below. |

### Instance

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | required | Used in `run NAME`, file names and messages. |
| `group` | string | one of `group`/`servers` | Use this group's speed ranking. |
| `servers` | list | | Hostnames in order of preference, instead of a ranking. Add them to `check_extra_hosts`. |
| `pool_size` | integer | `10` | Use only the top N servers. |
| `trigger_s` | integer | `5` | Seconds of failed tests before a switch. |
| `readmit_after` | integer | `2` | Good checks in a row before a failed server is used again. |
| `allow_ips_file` | string | none | One IP per line. Servers not in it are never used (e.g. your firewall's allow list). |
| `driver` | object | `{"type": "wg"}` | How to test and switch the tunnel. See Drivers. |
| `check` | object | see below | How the daemon tests the tunnel. |
| `limits` | object | see below | Location cap. |
| `switch_back` | object | see below | When to move back to a better server. |
| `hooks` | list | `[]` | Extra steps around a switch. See Hooks. |

`check`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `type` | string | `"ping"` | `ping`: one ICMP echo to `target` out of the tunnel interface. `dns`: one DNS query to `target` (`dig +time=1 +tries=1 @target name A`); any reply counts, even an error code. Use `dns` if your devices resolve names through the gateway, since a dead resolver means no internet and a ping would not notice. |
| `target` | string | top-level `gateway` | Address to test. |
| `name` | string | `"localhost"` | Name looked up by the `dns` check. |

`limits`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `max_locations` | integer or null | `null` (no cap) | Distinct exit IPs allowed in the window. |
| `window_h` | number | `24` | Window length in hours. |
| `note` | string | none | Added to the alert when the cap is broken by a change the daemon didn't make. |

A location is the exit IP others see. For drivers that report it (`gluetun`), that is the
tunnel's public IP, read after each switch and every 60 s, because one server can exit from more
than one IP. For other drivers it is the server's endpoint IP. A change the daemon did not make
(a restart, a reconnect with a new exit IP) is recorded and posted (as routine if found when the
daemon starts, as after a reboot; see `post_level`). If it takes the window over
the cap, the daemon alerts; it does not undo it.

`switch_back`:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `mode` | string | `"off"` | `off`, `daily` or `on_recover`. |
| `at` | string | none | `daily` only: `"HH:MM"` local time to move back to the best ready server. |
| `hold_s` | integer | `600` | `on_recover` only: a better server must be ready this long, with no failure here, first. |
| `max_per_server_per_day` | integer | `2` | `on_recover` only: switch-backs to one server per 24 h. |

`on_recover` only switches while the location window has a free slot, since a reconnect can bring
a new exit IP even on a server used before.

### Drivers

`wg`: a WireGuard interface on this host. It swaps the single peer with `wg set`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `iface` | string | required | The interface, e.g. `wg0`. It must have exactly one peer. |

`gluetun`: a [gluetun](https://github.com/qdm12/gluetun) container. Tests run inside the
container's network namespace. A switch goes through gluetun's control server
(`PUT /v1/vpn/settings` with the new hostname), because gluetun's firewall and port forwarding
need that. The control server needs an auth role with an API key for that route.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `container` | string | `"gluetun"` | Container name. |
| `iface` | string | `"tun0"` | Tunnel interface inside the container. |
| `control_url` | string | `"http://127.0.0.1:8000"` | Control server, as seen from inside the container. |
| `api_key_file` | string | required | File holding the API key. |
| `port_forward` | boolean | `true` | Wait for a forwarded port after a switch. |
| `switch_timeout_s` | integer | `120` | How long a switch may take. |

While the container is stopped, or its VPN is stopped by hand, the daemon waits and does not judge.

### Hooks

`qbittorrent`: after a switch, wait until qBittorrent listens on the new forwarded port, then
make it re-announce all torrents. Something else must set the port (e.g. gluetun's port-forward
command). Requests run in the driver's namespace, without login, so turn on qBittorrent's
localhost auth bypass. If the driver has no forwarded port, the hook does nothing.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `url` | string | required | qBittorrent Web UI, e.g. `http://127.0.0.1:8080`. |
| `timeout_s` | integer | `120` | How long to wait for the port. On timeout it alerts and keeps the server. |
| `reject_on_timeout` | boolean | `false` | Count a timeout as a failed switch and move on. Off by default: a qBittorrent problem is not the server's fault, and moving on can use up a location. |

`server_env_file`: keep a Compose `env_file` pointed at the server in use (`VAR=<hostname>`).
It is written on every server change and checked every 60 s. Point the container's `env_file:`
at it and remove the variable from `environment:`. Then a recreated container comes back on the
server in use instead of a random one. Compose sees the change as a config change, so the next
`docker compose up -d` recreates the container.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `path` | string | required | The file to write. |
| `var` | string | `"SERVER_HOSTNAMES"` | Variable name. |

### Legacy flat keys

Older configs put everything straight in the instance. These still work, and the daemon logs one
line at start when it finds them. Give each setting in one form only; giving both with different
values is an error.

| Flat key | Nested form |
|---|---|
| `driver: "wg"` | `driver.type` |
| `check: "dns"` | `check.type` |
| `gateway` | `check.target` |
| `dns_probe_name` | `check.name` |
| `iface`, `container`, `control_url`, `api_key_file`, `port_forward`, `switch_timeout_s` | same keys in `driver` |
| `max_ips` | `limits.max_locations` |
| `window_h` | `limits.window_h` |
| `switch_back: "HH:MM"` | `switch_back: {"mode": "daily", "at": "HH:MM"}` |
| `switch_back: "on_recover"` | `switch_back.mode: "on_recover"` |
| `switch_back: null` | `switch_back.mode: "off"` |
| `switch_back_hold_s` | `switch_back.hold_s` |
| `switch_back_max_per_day` | `switch_back.max_per_server_per_day` |
| `qbittorrent_url` | hook `{"type": "qbittorrent", "url": ...}` (its `timeout_s` copies `switch_timeout_s`) |
| `server_env_file`, `server_env_var` | hook `{"type": "server_env_file", "path": ..., "var": ...}` |

## Writing a driver

A driver owns one tunnel. Subclass `vpn_failover.drivers.base.Driver` and add it to `DRIVERS` in
`vpn_failover/drivers/__init__.py`. Its config block (minus `type`) arrives as `self.opts`, with
`DEFAULTS` filled in and `REQUIRED` keys checked.

```python
class MyDriver(Driver):
    DEFAULTS = {"iface": "tun0"}
    REQUIRED = ("something",)

    def current(self):            # (public key, endpoint IP) in use; (None, None) if unknown now
    def netns(self):              # command prefix to run inside the tunnel's namespace, or None for this host
    def paused(self):             # a reason string while the tunnel is down on purpose, else None
    def set_server(self, s):      # point the tunnel at server s; raise on failure
    def wait_up(self, s):         # True once the tunnel answers on s
    def exit_ip(self):            # public IP others see; leave it out to use the endpoint IP
    def forwarded_port(self):     # forwarded port, or None
```

A server `s` is `{"name", "host", "ip", "pubkey"}`, plus `"port"` if the provider gives one
(default 51820). `self.alive()` runs the instance's check through `netns()`. Run commands with
`util.sh()` so tests can stub them.

## Writing a hook

Subclass `vpn_failover.hooks.base.Hook`, add it to `HOOKS` in `vpn_failover/hooks/__init__.py`,
and override what you need:

```python
class MyHook(Hook):
    DEFAULTS = {}
    REQUIRED = ()

    def after_switch(self, instance, server):  # return False to reject the server (counts as failed)
    def server_changed(self, instance, ip):    # any server change, including ones made outside the daemon
    def tick(self, instance):                  # at start and about every 60 s
```

`instance.drv` is the driver, `instance.inst` the instance config, `instance.cfg` the whole config.

## Metrics

Each daemon writes Prometheus text to `<state_dir>/metrics-<name>.prom`. Point node_exporter's
textfile collector at it, or run `vpn-failover metrics`.

- `vpn_failover_miss_streak` (histogram): runs of failed tests in a row, by how the run ended
  (`recovered` on its own, or `switched`). Use it to see how close normal blips come to
  `trigger_s`.
- `vpn_failover_pings_total{result="ok|fail"}`: every test, by result (the name says pings for
  either check type).
- `vpn_failover_pings_since_seconds`: when the counters started.

Counts live in the state file and survive restarts. Test counts are saved every 60 s, so a crash
loses at most a minute of them.

## Limits and caveats

- Linux only. Needs root.
- One peer per WireGuard interface. One key for all servers, as with Proton.
- Only Proton is built in as a provider. Others need a class in `vpn_failover/providers/`.
- Only IPv4 endpoints are used.
- The checker shares one namespace between `check` and `rank`; they wait for each other.
- When nothing is usable, the tunnel stays down until a server is ready again. That is on purpose.
- The daemon does not restart itself. A crash or stale checker stops it; systemd posts the alert.
- Real configs, keys and webhook URLs belong outside this repo.

## Security

The daemon runs as root and handles a WireGuard key and webhook URLs. The systemd units limit
what it can touch (see [systemd sandbox](#systemd-sandbox)). Server lists from the provider and
from `fetch` are validated before use, downloads use HTTPS unless they go to a private address,
and secrets are kept out of logs. Webhook posts can't ping anyone (`@everyone`, roles, users). To report
a vulnerability, see [SECURITY.md](SECURITY.md). Please don't open a public issue.

## Contributing

Bug reports, ideas and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md),
including the policy on AI tools. Tests need no root and no network:

```
python3 -m unittest discover -s tests
```

## Licence

[MIT](LICENSE)
