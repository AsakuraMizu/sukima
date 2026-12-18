# Lab configuration

The lab runs plans. Each plan in [plans/](plans/) runs each selected case in each of its selected scenarios. A scenario defines how to reach the service. A case defines what changes on the network and which requests should still succeed.

[matrix.toml](plans/matrix.toml) crosses the general faults with every entry point. The other plans pair targeted cases with the scenarios they apply to, such as DNS failover or a client cut off in flight.

Each run happens inside a disposable privileged Docker container with no external network. It builds isolated `host`, `gw` and `origin` network namespaces, starts sukima on the host, breaks the host's network, and sends streaming model-API requests both directly and through sukima. An `https://` upstream is served only over HTTPS, with a certificate from a CA the lab makes for the run. Inbound scenarios send requests from the origin to a local service on the host, directly and through a port sukima forwards.

## Running

[run.sh](run.sh) runs the prebuilt binaries, so run `cargo build` first. From the repository root:

```sh
./sukima-lab/run.sh sukima-lab/plans/dns.toml
```

- `<plan>...`: run only these plan files. Without any, the lab runs every shared-kernel plan.
- `--scenario <name>` (repeatable): select scenarios by name or [group](#scenarios) instead of each plan's `default = true` scenarios.
- `--filter <substr>`: run only cases whose name contains `<substr>`.
- `--vm`: run each host in a fresh [VM](#vm-hosts).
- `-j <n>`: parallel runs (default: `16`, or `2` with `--vm`).
- `--timeout <secs>`: timeout per request or agent session, overriding the scenario's.

Per-run configs and logs, and `results.json`, are written to `target/sukima-lab/`.

## Scenarios

Give each `[[scenarios]]` entry a `name` that is unique in its plan. Plans without default scenarios require `--scenario`.
Three names are reserved for groups. `all` selects all non-comparison scenarios (including agents), `comparison` selects comparisons and `agent` selects agent sessions. A selection applies to every plan, and each name must match a scenario in at least one.

| Field | Default | Purpose |
| --- | --- | --- |
| `name` | Required | Select this scenario with `--scenario <name>`. |
| `default` | `false` | Run when no scenario is selected. |
| `upstream` | `http://example.com` | HTTP or HTTPS origin for the reverse proxy and direct request, with an optional port. |
| `inbound` | `false` | Send requests from the origin to a host service directly and through a forwarded port. Omit `upstream`. |
| `shared` | `false` | Share the host address and reserve a port range for sukima. |
| `prepare` | None | Shell script to run on the host before sukima starts. |
| `config` | No overrides | [Override top-level keys](#configuration-overrides) in the generated `sukima.toml`. |
| `dnsmasq` | Origin address record | Gateway dnsmasq arguments that replace the default record, e.g. for CNAMEs or a short TTL. |
| `probe` | Required for curl | curl arguments for the request through sukima. |
| `concurrency` | `1` | Number of simultaneous requests per path. All must complete. |
| `timeout_secs` | `3` | Timeout per request or agent session in seconds (at least 1). `--timeout` takes precedence. |
| `comparison` | `false` | Check the channel before the fault and measure reachability afterwards. Restart sukima after the check to clear its DNS cache unless the case sets `warmup = true`. |
| `in_flight` | `false` | Apply the fault after the first SSE delta and check both the ongoing reply and a new request. Requires `inbound` and `comparison` to be off. |
| `agent` | None | Set to `"pi"` to run one [agent session](#agent-recovery) per path. The model API uses `http://{listen}` through sukima. Use an outbound HTTP scenario with both `comparison` and `in_flight` off. |
| `nic` | `"virtio"` | VM host NIC model: `"virtio"`, `"igb"` or `"e1000e"`. Other models get a single-queue TAP. Requires `requires_vm = true`. |
| `refused` | None | Expect sukima to exit at startup with this text in its log instead of listening, and the direct request to still complete. The sukima probe then reports whether it did. Requires an outbound curl scenario without `comparison` or `in_flight`, and baseline cases only. |

### Configuration overrides

- Set `upstream` on the scenario itself. The lab manages `address`, `shared-ports` and `forward`.
- Set `config.listen = false` or `config.socket = false` to disable that endpoint. The lab assigns the Unix socket path, so `false` is the only allowed `socket` override.
- Set `config.dns = false` to omit the server list so sukima discovers it at startup.
- Set `config.experiment.transport` to compare [another transport](#comparison-transports).

### Placeholders

The lab expands placeholders in `upstream`, `prepare`, `config`, `dnsmasq` and `probe`. Referencing a disabled endpoint is a configuration error.

| Placeholder | Value |
| --- | --- |
| `{prefix}` | Run identifier, e.g. `c7`. |
| `{listen}` | TCP listener address. |
| `{socket}` | Per-run Unix socket path. |
| `{forward}` | Forwarded address and port for an inbound scenario. |

## Cases

Each `[[cases]]` entry runs in a fresh topology. A case with none of `apply`, `gw` and `origin` is a baseline and requires a successful direct request.

| Field | Default | Purpose |
| --- | --- | --- |
| `name` | Required | Case name matched by `--filter`. |
| `warmup` | `false` | Send a request before the fault and retain the channel's caches. An in-flight request already warms the channel. |
| `apply` | None | Shell script to run on the host after sukima starts (`$SUKIMA_PID`), or on the agent's first turn, where `$SUKIMA_PID` is unset. |
| `repair` | Required for agents | Command to restore connectivity after `apply`. Requires `apply` without `gw`, `origin` or `warmup`. |
| `gw` | None | Shell script to run on the gateway after `apply`. |
| `origin` | None | Shell script to run on the origin after `gw`. |
| `direct_reachable` | `false` | Expect direct access to survive the fault in all scenarios (`true`) or only in the named ones (`{ scenarios = ["forward-tcp"] }`). |
| `known` | None | Expect a channel failure, which in an `in_flight` scenario may be the reply in flight alone. Give a `reason` and optionally a list of `scenarios` to limit where it applies. |

### Network addresses

The host uses `eth0` at `192.0.2.2/24` with gateway `192.0.2.1`. Inbound probes reach the local service directly at `192.0.2.2:8080` or through sukima at `192.0.2.10:2222` (`192.0.2.2:50127` in shared mode).

## Comparison transports

Comparison scenarios replace parts of sukima's outbound channel with the host's own, to measure what the host's configuration does to each part. They use switches under `[experiment]` in sukima's config:

| `transport` | Outbound TCP | DNS by default |
| --- | --- | --- |
| `"sukima"` (default) | Userspace stack | Userspace stack |
| `"kernel"` | Host network stack | Userspace stack |
| `{ netns = "<name or path>" }` | Network namespace | Same namespace |
| `{ vrf = "<device>" }` | VRF master device | Same VRF |

`resolver = "system"` uses the host's resolver with any transport. A namespace is a name under `/run/netns` or an absolute path; entering it requires `CAP_SYS_ADMIN`. With the default resolver, set `dns`, since the host's servers may be unreachable from the namespace or VRF. A namespace or VRF also used with `[[forward]]` needs a separate IP address, or XDP may divert its replies to sukima's stack.

In a plan, set `config.experiment.transport` to `"netns"` or `"vrf"` alone. The lab creates the namespace or VRF before `prepare`, with its own interface `cmp0` at `192.0.2.11`, and names it in the generated config.

## Agent recovery

Run `./sukima-lab/run.sh --scenario agent` to test agent recovery. The lab skips [agent.toml](plans/agent.toml) by default.

The lab runs the same conversation twice against a local aimock using a dummy API key, once directly and once through sukima. Each session has its own host, PID namespace, home, working directory and temporary directory. Only model API requests go through sukima, so commands run by the agent still see the host's network failure.

The `agent-reverse-tcp` scenario selects [pi](https://github.com/earendil-works/pi) with `agent = "pi"`. After the agent deletes the default route, the direct session loses contact with aimock. Through sukima, the agent reports the curl error, receives the repair command and reports a successful probe.

The lab checks the conversation in aimock's journal and independently verifies connectivity from the host. Each run's `direct/` and `sukima/` directories contain `journal.json` and pi's JSON event stream (`agent.jsonl`).

## VM hosts

Run `./sukima-lab/run.sh --vm` to run the VM plans. Scenarios are named by NIC and XDP mode, the same name meaning the same host in every plan:

- [vm.toml](plans/vm.toml): faults every scenario meets alike, on virtio in generic and native mode, igb in native mode and e1000e in generic mode. Its cases change kernel-wide state (receive budgets, the wall clock), cycle the link, rebind the NIC driver, turn offloads off, break routing and the firewall together, or make every hook on the device drop.
- [vm-channels.toml](plans/vm-channels.toml): a channel count change, where the driver allows one while sukima is attached.
- [vm-jumbo.toml](plans/vm-jumbo.toml): jumbo frames on every link between the host and the origin.
- [vm-hardware-gro.toml](plans/vm-hardware-gro.toml): the host's packets that virtio's hypervisor merged, passing through generic XDP.
- [vm-refused.toml](plans/vm-refused.toml): native XDP the driver cannot attach, which sukima must refuse at startup.

- With no plan files, `--vm` selects all plans marked `requires_vm = true`. Use `-j` to change the default of two guests at a time.
- Set `requires_vm = true` at the top of plans that change global kernel state to prevent runs on the shared kernel. Only `host` runs in a VM. **Gateway and origin scripts still share the Docker host's kernel.**
- To run other plans in a VM, name them explicitly and select outbound curl scenarios without `comparison`. VM hosts support only the `sukima` and `kernel` transports. For example, `./sukima-lab/run.sh --vm sukima-lab/plans/matrix.toml --scenario reverse-tcp`.

The image build downloads QEMU and an Ubuntu kernel. Tests run offline. QEMU tries KVM first and falls back to software emulation (TCG) if KVM is unavailable. Each run boots a fresh diskless guest with one NIC connected by TAP to its gateway. Commands and logs use the serial port and a virtio-9p share of the run directory.

On failure or Ctrl-C, the guest is discarded. Check `console.log` for boot messages, `qemu.log` for emulator errors and `control/` for the boot ID, interfaces, scripts and command results.

## Results

`plan` shows the plan of each run when several run. `direct` and `sukima` show whether a new request or agent session completed directly and through sukima, respectively. For `in_flight` scenarios, `in-flight` shows whether the original reply reached `message_stop`. The channel is the path through sukima.

| Verdict | Meaning | Expected |
| --- | --- | --- |
| `ok` | The channel succeeded as expected. | Yes |
| `known` | The channel, or only its reply in flight, failed as expected. | Yes |
| `measured` | A comparison recorded whether the channel succeeded. Either outcome is accepted. | Yes |
| `fail` | The channel failed unexpectedly: a new request or, in an `in_flight` scenario, the reply in flight. | No |
| `fixed` | The channel succeeded despite a `known` failure. Review the case's expectation. | No |
| `invalid` | Direct access differed from the case's expectation, even in a comparison. | No |
| `error` | The lab could not complete the run. | No |

In `target/sukima-lab/results.json`, `probes.direct`, `probes.sukima` and, when applicable, `probes.in_flight` contain `null` on success or an error message on failure. In a `refused` scenario, `probes.sukima` says why sukima did not refuse to start as expected.
