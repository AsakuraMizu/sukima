#!/bin/sh
set -e
ip link add link eth0 name cmp0 type ipvlan mode l2
ip link set cmp0 netns "$1"
ip -n "$1" link set lo up
ip -n "$1" link set cmp0 up
ip -n "$1" addr add 192.0.2.11/24 dev cmp0
ip -n "$1" route add default via 192.0.2.1
