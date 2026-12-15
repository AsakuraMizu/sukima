# sukima

`sukima` keeps a software out-of-band control channel alive on a single Linux host.

When an AI agent (or operator) modifies a host's network configuration, a bad route, firewall rule, `tc` qdisc, or `/etc/resolv.conf` edit can sever the agent's own connection to its model API before it can see the error and recover. `sukima` splits control-plane frames off the shared NIC at the XDP layer into AF_XDP sockets backed by a userspace TCP/IP stack (`smoltcp`), while regular host traffic remains on the kernel stack. The control channel survives host misconfiguration, and commands the agent runs still observe the broken host network as-is.

## How it works

```text
harness ──(loopback TCP / Unix socket)──▶ sukima ingress ──▶ smoltcp ──▶ AF_XDP ──▶ XDP ──▶ NIC
                                       (reverse / CONNECT / SOCKS5)
```

- **Ingress**: listens on a loopback TCP address, a Unix socket, or both, and detects each connection's protocol from its opening bytes:
  - Plain HTTP with a request path is reverse-proxied to `upstream` (e.g. `ANTHROPIC_BASE_URL`), over `http://` or `https://`.
    `sukima` verifies an `https://` upstream against public root certificates built into the binary, never the host's certificate store, so certificates from private or enterprise CAs are not accepted.
  - `CONNECT` and SOCKS5 (`socks5h://` semantics, DNS resolved by `sukima`) open TCP tunnels to the requested target.
  - Plain HTTP forward proxying is rejected with `400 Bad Request`.
- **Userspace stack & data plane**: `smoltcp` (IPv4) runs over copy-mode AF_XDP sockets (`xdpilone`) fed by a generic-mode XDP program (`aya`). `sukima` performs its own ARP, DNS, and TCP, bypassing kernel routing, neighbor tables, netfilter, `tc`, and `/etc/resolv.conf`.
- **Reattachment**: `sukima` tracks the interface by name via netlink. A receive queue count change rebuilds the AF_XDP sockets while keeping XDP attached. Replacing the interface rebuilds both, preserving the userspace stack.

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

Current scope: static IPv4 address on a single interface; reverse-proxy upstreams over `http://` or `https://` (HTTP/1.1 only; use `CONNECT` or SOCKS5 when the client handles TLS end-to-end).

### Sharing the host's IPv4 address

By default `address` must be a separate address on the same subnet. To share the host's static IPv4 address, set both of these fields in the top level of the config. The gateway must be inside the configured prefix; a `/32` with an off-prefix on-link gateway is unsupported.

```toml
address = "192.0.2.2/24"
shared-ports = [50000, 50127]
```

Reserve the entire inclusive range for both TCP and UDP before starting `sukima`. Add it to the host network namespace's `net.ipv4.ip_local_reserved_ports` alongside any existing reservations. This only excludes automatic allocation: check for existing users and keep other programs from explicitly binding these ports. `sukima` never changes the sysctl. Allow room for concurrent connections and TCP `TIME_WAIT`.

The host keeps ARP, ping and traffic outside the range. `sukima` independently learns and answers ARP with the same MAC, so both stacks may answer a request. Gateway probes run at startup, on rebind and while there is traffic, not during idle periods.

`sukima` does not reassemble IPv4 fragments. In shared mode XDP drops the first fragment of reserved traffic or an incomplete header that prevents classification. Other first fragments and all later fragments pass to the host. Later fragments can occupy the kernel's reassembly cache until they expire.

## Testing

Run `cargo test` for the userspace tests and `cargo test -p sukima-ebpf --lib` for the packet classifier. Neither requires a network attachment.

`sukima-lab` runs perturbation cases inside a disposable privileged Docker container with no external network (`--network none`). Each run builds isolated `host` / `gw` / `origin` network namespaces, starts `sukima`, breaks the host's network, and sends streaming model-API requests (backed by `aimock`) both directly and through `sukima`.
In scenarios with an `https://` upstream, such as `reverse-https-tcp`, the origin serves the mock only over HTTPS, with a certificate from a CA the lab makes for the run.

Build first, then run the lab (requires Docker):

```sh
cargo build
./sukima-lab/run.sh
```

Useful flags:

- `--scenario <name>` (repeatable) or `--scenario all`: select client scenarios from [`sukima-lab/lab.toml`](sukima-lab/lab.toml) instead of the defaults (`reverse-tcp`, `reverse-https-tcp`, `connect-unix`, `shared-unix`).
- `--scenario shared-unix`: run the regular cases with the host and `sukima` sharing an IP.
- `--filter <substr>`: run only cases whose name contains `<substr>`.
- `-j <n>`: parallel runs (default: `16`).
- `--timeout <secs>`: per-probe timeout (default: `3`).

Both the default and full matrices cover host ARP resolution, a cold gateway after address deletion, and a silent gateway MAC change. Per-run configs, logs, and `results.json` are written to `target/sukima-lab/`.

## Workspace layout

- `sukima/`: userspace daemon (ingress, outbound network layer, `smoltcp` stack, AF_XDP device, XDP loader).
- `sukima-ebpf/`: XDP program compiled to eBPF and embedded into `sukima` at build time.
- `sukima-lab/`: containerized network-namespace test harness and case definitions.
