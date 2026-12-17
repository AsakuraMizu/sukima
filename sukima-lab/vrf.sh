#!/bin/sh
set -e
ip link add vrf7 type vrf table 107
ip link set vrf7 up
ip link add link eth0 name cmp0 type macvlan mode bridge
ip link set cmp0 master vrf7
ip link set cmp0 up
ip addr add 192.0.2.11/24 dev cmp0
ip route add table 107 default via 192.0.2.1 dev cmp0
