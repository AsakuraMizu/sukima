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
- **Forwarded ports (management channel)**: each `[[forward]]` entry listens on a TCP port of `sukima`'s address and relays every connection, byte for byte, to a local service on a loopback `ip:port` or a Unix socket.
  Remote access such as SSH thus keeps working when the host's routes, firewall, or `tc` are broken.
  A loopback TCP target still depends on the host's loopback networking (e.g. firewall rules on `lo`); a Unix socket target does not.
  The host's firewall never sees these ports, so access control rests on the service itself (e.g. `sshd` authentication).
  With a dedicated address any port can be forwarded; when sharing the host's address, the port must lie inside `shared-ports`.
- **Userspace stack & data plane**: `smoltcp` (IPv4) runs over copy-mode AF_XDP sockets (`xdpilone`) fed by a generic-mode XDP program (`aya`). `sukima` performs its own ARP, DNS, and TCP, bypassing kernel routing, neighbor tables, netfilter, `tc`, and `/etc/resolv.conf`.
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

Reserve the entire inclusive range for both TCP and UDP before starting `sukima`. Add it to the host network namespace's `net.ipv4.ip_local_reserved_ports` alongside any existing reservations. This only excludes automatic allocation: check for existing users and keep other programs from explicitly binding these ports. `sukima` never changes the sysctl. Allow room for concurrent connections and TCP `TIME_WAIT`: each reverse-proxied request opens a fresh upstream connection, and one that `sukima` closes first holds its port in `TIME_WAIT` for at least 10 seconds afterwards. Forwarded ports (`[[forward]]`) must lie inside the range, as only its ports reach `sukima`.

The host keeps ARP, ICMP and traffic outside the range. `sukima` independently learns and answers ARP with the same MAC, so both stacks may answer a request. In either address mode, gateway probes run at startup, on rebind and while there is traffic, not during idle periods.

`sukima` does not reassemble IPv4 fragments. In shared mode XDP drops the first fragment of reserved traffic or an incomplete header that prevents classification. Other first fragments and all later fragments pass to the host. Later fragments can occupy the kernel's reassembly cache until they expire.

## Testing

Run `cargo test` for the userspace tests and `cargo test -p sukima-ebpf --lib` for the packet classifier. Neither requires a network attachment.

`sukima-lab` runs perturbation cases inside a disposable privileged Docker container with no external network (`--network none`). By default, each run builds isolated `host` / `gw` / `origin` network namespaces, starts `sukima`, breaks the host's network, and sends streaming model-API requests (backed by `aimock`) both directly and through `sukima`.
In scenarios with an `https://` upstream, such as `reverse-https-tcp`, the origin serves the mock only over HTTPS, with a certificate from a CA the lab makes for the run.
Inbound scenarios, such as `forward-tcp`, test the management channel the other way round: the `origin` node sends concurrent requests to a local service on the host, both through a port `sukima` forwards and directly to the host's address.
`forward-shared` does the same on a shared address, where `sukima`'s forwarded port lies inside `shared-ports` and the local service's own port stays with the host.

Build first, then run the lab (requires Docker):

```sh
cargo build
./sukima-lab/run.sh
```

See the [lab configuration reference](sukima-lab/README.md) for plans, scenario and case fields, and results.

Useful flags:

- `<plan>...`: run only these plan files from [`sukima-lab/plans/`](sukima-lab/plans/).
- `--scenario <name>` (repeatable): select scenarios by name instead of each plan's defaults (in [`matrix.toml`](sukima-lab/plans/matrix.toml): `reverse-tcp`, `reverse-https-tcp`, `connect-unix`, `shared-unix`, `forward-tcp`). Use `--scenario all` for all non-comparison scenarios, `--scenario comparison` for comparisons, or `--scenario agent` for [agent recovery](sukima-lab/README.md#agent-recovery).
- `--filter <substr>`: run only cases whose name contains `<substr>`.
- `--vm` (pass first): run each host in a fresh VM to test global kernel settings and NIC drivers.
- `-j <n>`: parallel runs (default: `16`, or `2` with `--vm`).
- `--timeout <secs>`: per-probe timeout (default: `3` unless the scenario specifies a timeout).

Per-run configs, logs, and `results.json` are written to `target/sukima-lab/`.

### Comparison transports

To compare outbound connections, set `transport` under `[experiment]` in `sukima`'s configuration file.

| `transport` | Outbound TCP | DNS by default |
| --- | --- | --- |
| `"sukima"` (default) | Userspace stack | Userspace stack |
| `"kernel"` | Host network stack | Userspace stack |
| `"netns"` | Network namespace named by `netns` | Same namespace |
| `"vrf"` | VRF device named by `vrf` | Same VRF |

Set `resolver = "system"` to use the host's resolver with any transport.

This example sends outbound TCP and DNS queries through an existing network namespace named `lab`.

```toml
[experiment]
transport = "netns"
netns = "lab"
```

- `netns` accepts a name or an absolute path. Entering the namespace requires `CAP_SYS_ADMIN`.
- For `transport = "vrf"`, set `vrf` to the VRF master device name.
- With the default resolver, set `dns` at the top level. Otherwise `sukima` reads the host's `resolv.conf` at startup and may pick servers unreachable from the namespace or VRF.
- If you also use `[[forward]]`, give the namespace or VRF a separate IP address. Otherwise XDP may divert replies to `sukima`'s userspace stack before they reach the kernel.

## Workspace layout

- `sukima/`: userspace daemon (ingress, outbound network layer, `smoltcp` stack, AF_XDP device, XDP loader).
- `sukima-ebpf/`: XDP program compiled to eBPF and embedded into `sukima` at build time.
- `sukima-lab/`: containerized test harness and case definitions.
