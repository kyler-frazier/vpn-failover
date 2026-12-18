#!/bin/sh
# Build dist/vpn-failover.pyz: one executable file that runs with any Python 3.9+.
set -eu
cd "$(dirname "$0")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p dist
cp -r vpn_failover "$stage/"
find "$stage" -name __pycache__ -type d -prune -exec rm -rf {} +
printf 'from vpn_failover.cli import main\nmain()\n' > "$stage/__main__.py"
python3 -m zipapp "$stage" -o dist/vpn-failover.pyz -p "/usr/bin/env python3"
chmod +x dist/vpn-failover.pyz
echo "built dist/vpn-failover.pyz"
