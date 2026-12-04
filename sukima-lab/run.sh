#!/bin/sh
# Runs sukima-lab in a disposable privileged container, so namespaces, XDP programs and processes
# never outlive the run on the host. Build first: `cargo build`. Each case's configs and logs end
# up in target/sukima-lab.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
docker build -q -t sukima-lab "$repo/sukima-lab" >/dev/null
exec docker run --rm --init --privileged --network none -v "$repo:$repo" -w "$repo" sukima-lab \
    "$repo/target/debug/sukima-lab" "$@"
