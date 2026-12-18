# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/kyler-frazier/vpn-failover/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/kyler-frazier/vpn-failover/releases/tag/v0.1.0
