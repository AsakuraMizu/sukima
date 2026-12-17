# Lab configuration

The lab runs plans. Each plan in [plans/](plans/) runs each selected case in each of its selected scenarios. A scenario defines how to reach the service. A case defines what changes on the network and which requests should still succeed.

[matrix.toml](plans/matrix.toml) crosses the general faults with every entry point. The other plans pair targeted cases with the scenarios they apply to, such as DNS failover or a client cut off in flight.

By default, [run.sh](run.sh) runs every plan. Pass plan files to run only those. For example, from the repository root after `cargo build`:

```sh
./sukima-lab/run.sh sukima-lab/plans/dns.toml
```

## Scenarios

Give each `[[scenarios]]` entry a `name` that is unique in its plan and a `probe`. Set `default = true` on at least one scenario per plan.
Two names are reserved for groups. `--scenario all` selects all non-comparison scenarios and `--scenario comparison` selects all comparisons. A selection applies to every plan, and each name must match a scenario in at least one.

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
| `probe` | Required | curl arguments for the request through sukima. The lab supplies the body and checks the streamed reply. |
| `concurrency` | `1` | Number of simultaneous requests per path. All must complete. |
| `timeout_secs` | `3` | Timeout per request in seconds (at least 1). `--timeout` takes precedence. |
| `comparison` | `false` | Check the channel before the fault and measure reachability afterwards. Restart sukima after the check to clear its DNS cache unless the case sets `warmup = true`. |
| `in_flight` | `false` | Apply the fault after the first SSE delta and check both the ongoing reply and a new request. Requires `inbound` and `comparison` to be off. |

### Configuration overrides

- Set `upstream` on the scenario itself. The lab manages `address`, `shared-ports` and `forward`.
- Set `config.listen = false` or `config.socket = false` to disable that endpoint. The lab assigns the Unix socket path, so `false` is the only allowed `socket` override.
- Set `config.dns = false` to omit the server list so sukima discovers it at startup.

### Placeholders

The lab expands placeholders in `upstream`, `prepare`, `config`, `dnsmasq` and `probe`. Referencing a disabled endpoint is a configuration error.

| Placeholder | Value |
| --- | --- |
| `{prefix}` | Run identifier, e.g. `c7`. |
| `{netns}` | Name of a network namespace the lab creates before `prepare` if any field references it. |
| `{listen}` | TCP listener address. |
| `{socket}` | Per-run Unix socket path. |
| `{forward}` | Forwarded address and port for an inbound scenario. |

## Cases

Each `[[cases]]` entry runs in a fresh topology. A case with neither `apply` nor `gw` is a baseline and requires a successful direct request.

| Field | Default | Purpose |
| --- | --- | --- |
| `name` | Required | Case name matched by `--filter`. |
| `warmup` | `false` | Send a request before the fault and retain the channel's caches. An in-flight request already warms the channel. |
| `apply` | None | Shell script to run on the host after sukima starts. `$SUKIMA_PID` identifies its process. |
| `gw` | None | Shell script to run on the gateway after `apply`. |
| `direct_reachable` | `false` | Expect direct access to survive the fault in all scenarios (`true`) or only in the named ones (`{ scenarios = ["forward-tcp"] }`). |
| `known` | None | Expect a channel failure, which in an `in_flight` scenario may be the reply in flight alone. Give a `reason` and optionally a list of `scenarios` to limit where it applies. |

### Network addresses

The host uses `eth0` at `192.0.2.2/24` with gateway `192.0.2.1`. Inbound probes reach the local service directly at `192.0.2.2:8080` or through sukima at `192.0.2.10:2222` (`192.0.2.2:50127` in shared mode).

## Results

`plan` shows the plan of each run when several run. `direct` and `channel` show whether a new request completed directly and through sukima, respectively. For `in_flight` scenarios, `in-flight` shows whether the original reply reached `message_stop`.

| Verdict | Meaning | Expected |
| --- | --- | --- |
| `ok` | The channel succeeded as expected. | Yes |
| `known` | The channel, or only its reply in flight, failed as expected. | Yes |
| `measured` | A comparison recorded whether the channel succeeded. Either outcome is accepted. | Yes |
| `fail` | The channel failed unexpectedly: a new request or, in an `in_flight` scenario, the reply in flight. | No |
| `fixed` | The channel succeeded despite a `known` failure. Review the case's expectation. | No |
| `invalid` | Direct access differed from the case's expectation, even in a comparison. | No |
| `error` | The lab could not complete the run. | No |

In `target/sukima-lab/results.json`, `probes.direct`, `probes.sukima` and, when applicable, `probes.in_flight` contain `null` on success or an error message on failure.
