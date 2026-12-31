#!/bin/sh
# Container entrypoint for the headless Limnium image (#305).
# Initializes the vault once on first start, then execs the given command
# (default: `limniumd run`).
set -eu
VAULT="${LIMNIUM_VAULT:-/vault}"
if [ ! -f "$VAULT/catalog.json" ]; then
    limnium --vault "$VAULT" init >/dev/null
fi
exec "$@"
