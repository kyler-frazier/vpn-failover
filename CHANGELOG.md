# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-26

### Added

- `post_level` (`all`, `unexpected` or `alerts`) sets what is posted to the webhooks.

### Changed

- The daily switch-back and a change found at startup are posted again by default. For the 0.1.2
  behaviour, set `"post_level": "unexpected"`.

## [0.1.2] - 2026-12-26

### Changed

- Fewer routine debug posts: the daily switch-back, and a server or exit IP change found when the
  daemon starts (as after a reboot), are now only logged. Alerts, failover switches, `on_recover`
  switch-backs and changes found while running are posted as before.

## [0.1.1] - 2026-12-17

### Security

- Downloads (`fetch_url`, `servers_url`) use HTTPS. Plain HTTP is allowed only to a loopback or
  private (RFC 1918) IP address literal, with a warning on each download, or when the new
  `fetch_url_allow_http` / `servers_url_allow_http` key is `true`. Redirects follow the same rule.
- The systemd units are sandboxed: read-only file system except the state directory, no home
  directories, private `/tmp`, no new privileges, restricted socket families, and a capability
  bounding set per unit. Drop-in examples for the gluetun driver, the `server_env_file` hook and
  another `state_dir` are in `systemd/examples/`.
- `run` checks at start that it has the capabilities its driver needs and exits naming the
  missing ones.
- Discord posts set `allowed_mentions` to none, and Slack posts escape `&`, `<` and `>`, so a
  message can't ping anyone.
- The checker removes what it created if its setup fails part-way (including on Ctrl-C), and
  removes leftovers of an earlier run (namespace, interface, key files) before it starts.

### Fixed

- `vpn-failover-rank.service` had `OnFailure=` in `[Service]`, where systemd ignores it, so a
  failed ranking posted no alert. It is in `[Unit]` now.
- `build.sh` passes ShellCheck.

### Changed

- The gluetun driver writes its short-lived API key header file to the unit's
  `RuntimeDirectory=` when there is one, else `/run`.
- CI tests Python 3.9 as well and runs ShellCheck on every shell script.

## [0.1.0] - 2026-12-17

First public release.

### Added

- Failover daemon (`run NAME`): tests the tunnel about once a second and moves it to the next good
  server after `trigger_s` seconds of failed tests. It never falls back to no VPN.
- `wg` driver (a WireGuard interface on the host) and `gluetun` driver (a gluetun container,
  switched through its control server).
- Proton VPN provider: `servers` downloads the server list and keeps the groups in the config.
- `rank`: speed-tests every server in a group and writes them fastest first.
- `check`: tests the servers the daemons may use in a throwaway tunnel in its own network
  namespace. A failed server is used again only after `readmit_after` good checks.
- `fetch`: copies the checker's results from another host.
- Location cap (`limits.max_locations`): at most N distinct exit IPs in a sliding window.
- Switch-back to a better server, daily at a set time or once it has been ready for a while.
- Hooks: `qbittorrent` (re-announce after a switch) and `server_env_file` (keep a Compose
  `env_file` pointed at the server in use).
- Debug and alert webhooks with Discord, Slack and JSON bodies.
- Prometheus metrics, `status`, and `--version`.
- Single-file build (`build.sh` writes `dist/vpn-failover.pyz`) and systemd units.

### Security

- Server records from the provider list and from `fetch` are validated before use, and a bad
  `fetch` copy changes nothing.
- Webhook URLs and keys are kept out of logs, and a warning is logged when a secret file is
  readable by group or others.

[Unreleased]: https://github.com/kyler-frazier/vpn-failover/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/kyler-frazier/vpn-failover/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/kyler-frazier/vpn-failover/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/kyler-frazier/vpn-failover/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kyler-frazier/vpn-failover/releases/tag/v0.1.0
