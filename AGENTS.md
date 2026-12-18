# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository.

## What this is

A Linux command-line tool and daemon that moves a WireGuard tunnel to another VPN server when
its server stops answering, using a server list ranked by measured speed. It runs as root and
drives `ip`, `wg`, `ping`, `curl`, `dig` and, for gluetun, `docker` and `nsenter`. It is Python
3.9+ standard library only, and ships as one zipapp (`dist/vpn-failover.pyz`) or a pip install.
There are no runtime dependencies. Keep it that way.

## Layout

| Path                         | Purpose                                                                 |
| ---------------------------- | ----------------------------------------------------------------------- |
| `vpn_failover/cli.py`        | Commands (`servers`, `rank`, `check`, `run`, `status`, `fetch`, ...).   |
| `vpn_failover/config.py`     | Loads the JSON config, fills defaults, maps legacy flat keys.           |
| `vpn_failover/core.py`       | The failover daemon for one instance. Knows no driver or hook.          |
| `vpn_failover/checks.py`     | One-shot liveness probes (`ping`, `dns`).                               |
| `vpn_failover/checker.py`    | Throwaway tunnel in its own namespace for `rank` and `check`.           |
| `vpn_failover/servers.py`    | Server lists, groups, pools, and validation of server records.          |
| `vpn_failover/notify.py`     | Webhook messages (Discord, Slack, JSON).                                |
| `vpn_failover/util.py`       | `sh()` (every command goes through it), JSON files, secrets, URLs.      |
| `vpn_failover/drivers/`      | How to test and switch a tunnel: `wg`, `gluetun`.                       |
| `vpn_failover/hooks/`        | Extra steps around a switch: `qbittorrent`, `server_env_file`.          |
| `vpn_failover/providers/`    | Server list parsers: `proton`.                                          |
| `tests/`                     | unittest suite; `stub.py` stands in for `util.sh`.                      |
| `systemd/`                   | Units and timers for the daemon, checker, ranking and fetch.            |
| `build.sh`                   | Builds `dist/vpn-failover.pyz`.                                         |
| `.github/workflows/`         | CI, CodeQL, secret scan, Scorecard, release.                            |

## Commands

```sh
python3 -m unittest discover -s tests     # tests: no root, no network
ruff check .                              # lint (pip install --require-hashes -r requirements-dev.txt)
./build.sh                                # dist/vpn-failover.pyz
python3 dist/vpn-failover.pyz --help
```

Run the tests and `ruff check .` before considering a change done. Behavior changes need a
test.

## How it works

- `vpn-failover run NAME` builds an `Instance` (`core.py`) from the config: a driver, a check
  and hooks. It probes about once a second and, after `trigger_s` seconds of failures, picks the
  next server from the pool (ranking, minus servers the checker hasn't readmitted, minus the
  `allow_ips_file` filter, within the location cap) and calls `driver.set_server()`.
- The checker (`check`, `rank`) owns a separate key and namespace, so it never touches a live
  tunnel. Its results (`checks.json`, `ranking.json`) live in `state_dir`; `fetch` copies them
  from another host.
- Drivers, hooks and providers are registered in their package's `__init__.py`.

## Invariants (each one has a test)

- **Never fall back to no VPN.** With no usable server the tunnel stays down and the daemon
  alerts.
- **Never break the location cap on its own.** It may only be broken by changes made outside
  the daemon, and those are reported.
- **Fail loudly.** Missing or stale checker results stop the daemon with an error; systemd's
  `OnFailure` posts the alert. No silent fallbacks.
- **Data from the network is checked before use.** Server records go through
  `servers.check_server()` before they reach `wg set`, curl, gluetun or a file. Fetched files are
  all checked before any is written.
- **Secrets stay secret.** Keys, API keys and webhook URLs are read with `util.read_secret()`
  and never logged, not even inside an exception message. Key material goes to the tools in a
  mode-600 temporary file that is always removed.

## Conventions

- Standard library only. Commands go through `util.sh()` as argument lists, never a shell.
- Tests must run without root, network access or the real tools: stub `util.sh` (`tests/stub.py`)
  and use temporary directories. Use documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`) and `example.net` hostnames.
- Keep site-specific facts out of the repo: real hostnames, IPs, keys, webhook URLs, server
  choices and anything about the machines it runs on.
- Ruff (`pyproject.toml`): pyflakes, pycodestyle errors, bugbear and bandit rules. Prefer
  fixing a finding over ignoring it; a `noqa` needs a reason next to it.
- Keep comments concise. A comment should explain why the code is written the way it is, not
  repeat what the code does (unless that's unobvious).
- [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, ...).
- Update `CHANGELOG.md` under _Unreleased_ for user-visible changes.
