#!/bin/sh
# Runs sukima-lab in a disposable privileged container, so namespaces, XDP programs and processes
# never outlive the run on the host. Build first: `cargo build`. Each case's configs and logs, and
# results.json, end up in target/sukima-lab.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$repo/target/sukima-lab
docker build -t sukima-lab "$repo/sukima-lab"

# Interrupted or not, the lab's files go to the user afterwards; a trapped
# signal still reaches docker, unlike an ignored one.
trap : INT TERM
status=0
docker run --rm --init --privileged --network none -v "$repo:$repo" -w "$repo" sukima-lab \
    "$repo/target/debug/sukima-lab" "$@" || status=$?
docker run --rm --network none -v "$repo:$repo" sukima-lab \
    sh -c '[ ! -e "$1" ] || chown -R "$2" "$1"' sh "$work" "$(id -u):$(id -g)"
exit "$status"
