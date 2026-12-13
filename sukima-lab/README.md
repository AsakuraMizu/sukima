# Lab configuration

The lab runs each selected case in each selected scenario. A scenario defines how to reach the service. A case defines what changes on the network and which requests should still succeed.

By default, [run.sh](run.sh) reads [lab.toml](lab.toml). Pass a [standalone test](tests/) as the first argument to use its scenarios and cases in place of the defaults. For example, from the repository root after `cargo build`:

```sh
./sukima-lab/run.sh sukima-lab/tests/dns-stale.toml
```

## Scenarios

Each `[[scenarios]]` entry needs a unique `name` and a `probe`. Mark at least one scenario as the default.

| Field | Default | Purpose |
| --- | --- | --- |
| `name` | Required | Select this scenario with `--scenario <name>`. |
| `default` | `false` | Run when no scenario is selected. |
| `probe` | Required | curl arguments for the request through sukima. The lab supplies the request body and checks the streamed reply. |
| `upstream` | `http://example.com` | HTTP or HTTPS origin for the reverse proxy and the direct request. An explicit port is optional. |
| `inbound` | `false` | Have the origin reach a local service on the host directly and through a forwarded port. Omit `upstream`. |
| `shared` | `false` | Share the host address and reserve a port range for sukima. |
| `concurrency` | `1` | Number of simultaneous requests per path. All must complete. |
| `timeout_secs` | `3` | Per-request timeout in seconds. The command-line `--timeout` takes precedence. |
| `prepare` | None | Shell script to run on the host before sukima starts. |
| `config` | No overrides | Replace top-level keys in the generated `sukima.toml`. Set `upstream` on the scenario itself. |
| `dnsmasq` | Origin address record | List of gateway dnsmasq arguments replacing the default record, e.g. for CNAMEs or a short TTL. |
| `comparison` | `false` | Check the channel before the fault, then restart sukima to clear its DNS cache unless the case sets `warmup`. Record reachability as `measured`. |
| `in_flight` | `false` | Wait for the first SSE delta before applying the fault, then check the rest of that reply and a new request. Requires an outbound scenario with `comparison` off. |

In `config`, set `listen` or `socket` to `false` to disable that endpoint. Set `dns = false` to omit the server list so sukima discovers it at startup.

In `probe`, use `{listen}` for TCP, `{socket}` for the per-run Unix socket path and `{forward}` for the inbound endpoint. In `prepare`, `config` and `probe`, `{prefix}` identifies the run. Setting `config.experiment.netns = "{netns}"` creates a namespace before `prepare` runs and makes its name available as `{netns}`.

## Cases

Each `[[cases]]` entry runs in a fresh topology. A case with neither `apply` nor `gw` is a baseline and requires a successful direct request.

| Field | Default | Purpose |
| --- | --- | --- |
| `name` | Required | Case name matched by `--filter`. |
| `warmup` | `false` | Send a request before the fault and retain the channel's caches. An in-flight request already warms the channel. |
| `apply` | None | Shell script to run on the host after sukima starts. `$SUKIMA_PID` identifies its process. |
| `gw` | None | Shell script to run on the gateway after `apply`. |
| `direct_reachable` | `false` | Expect direct access to survive the fault in all scenarios (`true`) or only in the named ones (`{ scenarios = ["forward-tcp"] }`). |
| `known` | None | Expect a channel failure. Give a `reason` and optionally a list of `scenarios` to limit where it applies. |

## Results

`direct` and `channel` show whether a new request completed directly and through sukima, respectively. For `in_flight` scenarios, `in-flight` shows whether the original reply reached `message_stop`. If only one of the two requests through sukima succeeds, the run fails.

A run is `invalid` if direct access differs from the case's expectation, even in a comparison. For a valid comparison, `measured` records either channel outcome. Otherwise, a successful channel gives `ok` and a failed channel gives `fail`. Where `known` applies, failure is expected and success gives `fixed` so the expectation can be reviewed.

The lab accepts `ok`, `known` and `measured`. A run that could not execute gives `error`. See `target/sukima-lab/results.json` and each run's directory for details.
