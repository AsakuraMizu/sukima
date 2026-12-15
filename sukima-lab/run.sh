#!/bin/sh
# Runs sukima-lab in a disposable privileged container, so namespaces, XDP programs and processes
# never outlive the run on the host. Build first: `cargo build`. Each case's configs and logs, and
# results.json, end up in target/sukima-lab.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$repo/target/sukima-lab
image=sukima-lab
if [ "${1:-}" = --vm ]; then
    image=sukima-lab-vm
    docker build --target vm -t "$image" "$repo/sukima-lab"
else
    docker build -t "$image" "$repo/sukima-lab"
fi

# Interrupted or not, the lab's files go to the user afterwards; a trapped
# signal still reaches docker, unlike an ignored one.
trap : INT TERM
status=0
docker run --rm --init --privileged --network none -v "$repo:$repo" -w "$repo" "$image" \
    "$repo/target/debug/sukima-lab" "$@" || status=$?
docker run --rm --network none -v "$repo:$repo" --entrypoint sh "$image" \
    -c '[ ! -e "$1" ] || chown -R "$2" "$1"' sh "$work" "$(id -u):$(id -g)"
exit "$status"
