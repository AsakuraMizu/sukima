# sukima

`sukima` keeps a software out-of-band control channel alive on a single Linux host.

When an AI agent (or operator) modifies a host's network configuration, a bad route, firewall rule, `tc` qdisc, or `/etc/resolv.conf` edit can sever the agent's own connection to its model API before it can see the error and recover. `sukima` splits control-plane frames off the shared NIC at the XDP layer into AF_XDP sockets backed by a userspace TCP/IP stack (`smoltcp`), while regular host traffic remains on the kernel stack. The control channel survives host misconfiguration, and commands the agent runs still observe the broken host network as-is.
The same stack can also carry a management channel the other way in, such as SSH to the host or the Linux router it runs on.

## How it works

```text
harness ──(loopback TCP / Unix socket)──▶ sukima ingress ──▶ smoltcp ──▶ AF_XDP ──▶ XDP ──▶ NIC
                                       (reverse / CONNECT / SOCKS5)

local service ◀──(loopback TCP / Unix socket)── sukima forward ◀── smoltcp ◀── AF_XDP ◀── XDP ◀── NIC ◀── remote peer
(e.g. sshd)
```

- **Ingress**: listens on a loopback TCP address, a Unix socket, or both, and detects each connection's protocol from its opening bytes:
  - Plain HTTP with a request path is reverse-proxied to `upstream` (e.g. `ANTHROPIC_BASE_URL`), over `http://` or `https://`.
    `sukima` verifies an `https://` upstream against public root certificates built into the binary, never the host's certificate store, so certificates from private or enterprise CAs are not accepted.
  - `CONNECT` and SOCKS5 (`socks5h://` semantics, DNS resolved by `sukima`) open TCP tunnels to the requested target.
  - Plain HTTP forward proxying is rejected with `400 Bad Request`.
- **Forwarded ports (management channel)**: each `[[forward]]` entry listens on a TCP port of `sukima`'s address and relays every connection, byte for byte, to a local service such as `sshd`, so remote access keeps working when the host's routes, firewall, or `tc` are broken.
  The host's firewall never sees these ports, so access control rests on the service itself. See [SSH through a forwarded port](#ssh-through-a-forwarded-port).
- **Userspace stack & data plane**: `smoltcp` (IPv4) runs over copy-mode AF_XDP sockets (`xdpilone`) fed by an XDP program (`aya`) in generic mode, or optionally in native mode. `sukima` performs its own ARP, DNS, and TCP, bypassing kernel routing, neighbor tables, netfilter, `tc`, and `/etc/resolv.conf`.
- **Reattachment**: `sukima` tracks the interface by name via netlink, and periodically compares its receive queues and MAC address with those it is bound to, since some drivers change them without a notification. Such a change rebuilds the AF_XDP sockets while keeping XDP attached. Replacing the interface rebuilds both, preserving the userspace stack.

See [docs/design.md](docs/design.md) for system invariants, trade-offs, and known residual dependencies.

## Building

Requires Linux, `rustup` (the nightly toolchain and components are pinned in `rust-toolchain.toml`), and [`bpf-linker`](https://github.com/aya-rs/bpf-linker):

```sh
cargo install bpf-linker
cargo build
```

`cargo build` compiles `sukima` (automatically building and embedding `sukima-ebpf`) and `sukima-lab`.

## Running

Both address modes require Linux 5.8 or later with BPF ring buffer support. Copy and edit [`config.example.toml`](config.example.toml), then start `sukima` with `CAP_BPF` and `CAP_NET_ADMIN` (or as root):

```sh
sudo ./target/debug/sukima config.toml
```

Log verbosity is controlled by `RUST_LOG` (default: `info`).

Current scope: static IPv4 address on a single interface; reverse-proxy upstreams over `http://` or `https://` (HTTP/1.1 only, each request on a fresh upstream connection; use `CONNECT` or SOCKS5 when the client handles TLS end-to-end); forwarded ports relay plain TCP, with no source allowlist.

### Sharing the host's IPv4 address

By default `address` must be a separate address on the same subnet. To share the host's static IPv4 address, set both of these fields in the top level of the config. The gateway must be inside the configured prefix; a `/32` with an off-prefix on-link gateway is unsupported.

```toml
address = "192.0.2.2/24"
shared-ports = [50000, 50127]
```

Reserve the entire inclusive range for both TCP and UDP before starting `sukima`, in the host network namespace's `net.ipv4.ip_local_reserved_ports`. `sukima` never changes the sysctl. For example, in `/etc/sysctl.d/60-sukima.conf`:

```ini
net.ipv4.ip_local_reserved_ports = 50000-50127
```

The last file to set a sysctl wins, so add any existing reservations to the same value, separated by commas, then apply it with `sudo sysctl --system`.
The reservation only excludes automatic allocation: check for existing users and keep other programs from explicitly binding these ports.
Allow room for concurrent connections and TCP `TIME_WAIT`: each reverse-proxied request opens a fresh upstream connection, and one that `sukima` closes first holds its port in `TIME_WAIT` for at least 10 seconds afterwards. Forwarded ports (`[[forward]]`) must lie inside the range, as only its ports reach `sukima`.

The host keeps ARP, ICMP and traffic outside the range. `sukima` independently learns and answers ARP with the same MAC, so both stacks may answer a request. In either address mode, gateway probes run at startup, on rebind and while there is traffic, not during idle periods.

`sukima` does not reassemble IPv4 fragments. In shared mode XDP drops the first fragment of reserved traffic or an incomplete header that prevents classification. Other first fragments and all later fragments pass to the host. Later fragments can occupy the kernel's reassembly cache until they expire.

### Native XDP

By default the XDP program runs in generic mode, which works with any driver but turns GRO off on the interface, both the driver's hardware GRO and LRO and the kernel's own, so the host's own traffic is no longer merged, and the kernel copies nonlinear packets into one buffer for the program. With `xdp-mode = "native"` it runs in the driver before the kernel builds packets, and the host keeps software GRO. `sukima` refuses to start if the driver cannot attach it, and never falls back to generic mode. The driver then constrains the interface while `sukima` runs:

- Drivers without native XDP, such as `e1000e`, refuse it outright. The MTU must fit one receive buffer: about 3.5 KB on `virtio_net` (at most 3506 bytes in the tested guest with 4 KiB pages), about 3 KB on `igb`.
- `virtio_net` turns the hypervisor's receive offloads (hardware GRO and checksumming) off, refuses channel changes and attempts to turn `rx-gro-hw` off, and drops received frames that exceed one buffer if the MTU is raised later, the host's included.
- If `virtio_net` has a spare queue pair per vCPU, attaching adds queue pairs for XDP transmission. Unbinding the driver from such a device then never completes (seen on Linux 7.0). With as many queues as vCPUs, the usual VM setup, no queues are added.
- `igb` resets the device on attach and detach, so the link drops briefly, and refuses MTUs larger than its receive buffers.

## Deploying with systemd

### Service and harness socket

`sukima` makes its Unix socket accessible to everyone, so restrict access with its directory instead. Create a group for the harness users and install the binary:

```sh
cargo build --release
sudo install -m 0755 target/release/sukima /usr/local/bin/sukima
sudo groupadd --system sukima
sudo usermod -aG sukima "$USER"
```

In `/etc/sukima/config.toml`, set `socket = "/run/sukima/sukima.sock"`, then add `/etc/systemd/system/sukima.service`:

```ini
[Unit]
Description=sukima out-of-band channel

[Service]
ExecStart=/usr/local/bin/sukima /etc/sukima/config.toml
Group=sukima
RuntimeDirectory=sukima
RuntimeDirectoryMode=0750
Restart=always
# Waits out a missing interface at boot within the default start rate limit.
RestartSec=3s

[Install]
WantedBy=multi-user.target
```

systemd creates `/run/sukima` owned by `root:sukima` before each start, so only root and members of `sukima` can reach the socket. Group membership applies to new login sessions. Every local user can reach the loopback `listen` endpoint, so omit `listen` to keep the harness to the group.

### SSH through a forwarded port

A forwarded port that targets a loopback `ip:port` still depends on the host's loopback networking, such as firewall rules on `lo`. A Unix socket target does not. With systemd socket activation, `sshd` serves each connection on its own Unix socket, alongside the regular `sshd`.

`/etc/systemd/system/sshd-sukima.socket`:

```ini
[Unit]
Description=SSH for sukima's forwarded port

[Socket]
ListenStream=/run/sshd-sukima.sock
SocketMode=0600
Accept=yes

[Install]
WantedBy=sockets.target
```

`/etc/systemd/system/sshd-sukima@.service`:

```ini
[Unit]
Description=SSH connection through sukima

[Service]
ExecStart=-/usr/sbin/sshd -i
StandardInput=socket
RuntimeDirectory=sshd
RuntimeDirectoryPreserve=yes
```

Forward a port to the socket in `sukima`'s config. With a shared address, choose a port inside `shared-ports`.

```toml
[[forward]]
port = 22
to = "/run/sshd-sukima.sock"
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now sshd-sukima.socket sukima.service
```

`sshd` sees these connections as local, so source-based limits such as `fail2ban` do not apply to them; only `sukima`'s log records the remote peer.

## Testing

Run `cargo test` for the userspace tests and `cargo test -p sukima-ebpf --lib` for the packet classifier. Neither requires a network attachment.

`sukima-lab` breaks the host's network in disposable, offline topologies and checks that model-API requests and forwarded ports still work through `sukima` while direct access fails. It requires Docker:

```sh
cargo build
./sukima-lab/run.sh
```

See the [lab reference](sukima-lab/README.md) for options, plans, comparison transports, and results.

## Workspace layout

- `sukima/`: userspace daemon (ingress, outbound network layer, `smoltcp` stack, AF_XDP device, XDP loader).
- `sukima-ebpf/`: XDP program compiled to eBPF and embedded into `sukima` at build time.
- `sukima-lab/`: containerized test harness and case definitions.
