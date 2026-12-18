# Contributing

Thanks for helping out! Bug reports, ideas and pull requests are all welcome.

## Reporting bugs

Please use the [bug report form](https://github.com/kyler-frazier/vpn-failover/issues/new/choose)
and include the version (`vpn-failover --version`), the driver, your VPN provider, the OS, and
the relevant part of your config and logs. Remove keys, webhook URLs and IP addresses first.

Security issues go through [SECURITY.md](SECURITY.md), not a public issue.

## Using AI tools

AI tools are welcome here: this project itself is written with AI assistance. What matters is
that a person stands behind every contribution.

- **Disclose it.** If AI helped with a pull request, say which tool and roughly how much in the
  pull request description.
- **Understand it.** You should be able to explain every change you submit and how it fits the
  rest of the tool without the AI's help.
- **Verify it.** Run the tests, and try changes that touch tunnels on a real host. For bug
  reports, reproduce the problem yourself.
- **Edit it.** AI-written issues and descriptions tend to be long and padded. Trim them to what a
  maintainer needs to know.

Contributions that don't meet this bar may be closed without detailed review.

## Development setup

Requirements: Python 3.9+ on Linux. vpn-failover uses only the standard library, so there is
nothing to install to run it or its tests. The linter is optional locally:

```sh
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt
```

The tests stub every command (`ip`, `wg`, `curl`, ...) and need neither root nor a network. To
try a change for real, use a host or VM you don't mind losing the tunnel on, with a separate key.

## Before opening a pull request

```sh
python3 -m unittest discover -s tests   # tests
.venv/bin/ruff check .                  # lint, including security rules
./build.sh && python3 dist/vpn-failover.pyz --help
```

- Add or update tests for behavior changes. `tests/stub.py` stubs commands.
- Add a line to `CHANGELOG.md` under _Unreleased_.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

[AGENTS.md](AGENTS.md) describes how the tool works and the rules changes must keep.

## Releasing (maintainers)

1. Set `__version__` in `vpn_failover/__init__.py` and move the _Unreleased_ changelog entries
   under a heading for that version.
2. Push a `vX.Y.Z` tag. The release workflow runs CI, checks the tag matches `__version__`,
   builds `vpn-failover.pyz`, and attaches it to a GitHub release with `SHA256SUMS` and a build
   provenance attestation (`gh attestation verify vpn-failover.pyz -R kyler-frazier/vpn-failover`).
