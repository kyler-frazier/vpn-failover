# Security policy

## Supported versions

Only the latest release gets security fixes.

## Reporting a vulnerability

Please report security issues privately through
[GitHub's security advisories](https://github.com/kyler-frazier/vpn-failover/security/advisories/new)
rather than in a public issue. Include the version (`vpn-failover --version`), what an attacker
needs (for example, a position on the network or write access to a file) and what they gain.
Leave out real keys, webhook URLs and IP addresses.

## Scope

vpn-failover runs as root and changes WireGuard tunnels, so these matter most:

- Data from the network (the provider's server list, copies made by `fetch`, the gluetun control
  server) that can make it run an unexpected command, write an unexpected file, or point a
  tunnel at a server that didn't come from the provider.
- Secrets (the WireGuard key, webhook URLs, the gluetun API key) that end up in logs, messages,
  command lines other users can see, or files other users can read.

The config file is trusted: whoever can write it already controls what the daemon does as root.
