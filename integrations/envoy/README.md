# Envoy typed-JSON output contract

`typed-json-access-log.yaml` is an exact configuration example for the safe scalar contract consumed
by `profile.yaml`. The fixture and Rust parity test validate the declared keys and scalar types.

This repository does not claim a live Envoy runtime test. Envoy does not derive model attribution or
LLM token usage by itself; the operator must explicitly provide those values as reviewed dynamic
metadata. Do not add prompts, bodies, arbitrary headers, credentials, or raw URLs to the formatter.

Envoy verification covers formatter, fixture, and profile key/type parity; it does not run a live Envoy process.
The example is not a universal or native Envoy LLM log schema.

## Advisory placement bridge

`ext_proc_placement.py` maps Envoy request headers to one call of Bowline's standalone advisory
placement API, `POST /v1/placement/decision`, and maps the decision to advisory headers. It uses
the Python standard library only and reuses the bounded client of
`integrations/litellm/placement_hook.py`. The decision is advisory-only. Bowline holds no dispatch
authority on this path. The operator's own Envoy route rules decide whether to read the headers.

The bridge has two entry points:

| Entry point | Use |
| --- | --- |
| `serve_sidecar(bridge)` | A loopback HTTP service for an Envoy HTTP filter that sends request headers to a side service. `envoy-placement-example.yaml` uses `ext_authz` with `http_service`. |
| `BowlineEnvoyPlacementBridge.advisory_headers(headers)` | A function for an operator-owned gRPC `ext_proc` server. The server passes the header map and returns the result as header mutations. |

This repository ships no gRPC `ext_proc` server, because that needs packages outside the standard
library.

Start the sidecar from the Bowline repository root:

```sh
BOWLINE_PLACEMENT_AUTHORIZATION='<the listener Authorization value>' \
python3 -m integrations.envoy.ext_proc_placement \
  --placement-url http://127.0.0.1:9471/v1/placement/decision \
  --listen-port 9472 --stage-route-id chat-stage
```

The bridge reads only these request headers:

| Header | Wire field |
| --- | --- |
| `:path` (the request path at the sidecar) | `protocol` and `workload.route`; only `/v1/chat/completions`, `/v1/responses`, and `/v1/embeddings` are accepted |
| `authorization` | `workload.api_key_digest`: `sha256:` plus the SHA-256 hex digest of the bearer token; the raw value is never sent |
| `x-bowline-app`, `x-bowline-team`, `x-bowline-environment`, `x-bowline-cost-center` | `workload.app`, `workload.team`, `workload.environment`, `workload.cost_center` |
| `x-bowline-tags` | `workload.tags`, comma-separated |
| `x-bowline-task-class` | `declared_task_class` |
| `x-bowline-est-input-tokens`, `x-bowline-est-output-tokens` | `est_input_tokens`, `est_output_tokens`; both are required |
| `x-bowline-route-id` or `--stage-route-id`, `x-bowline-task-id`, `x-bowline-step-id`, `x-bowline-agent-signals`, `x-bowline-context-tokens` | `stage` |

The stage headers are the `bowline-tack-signals-v1` headers. `x-bowline-signals` is an accepted
alias of `x-bowline-agent-signals`; a request with both names is rejected. The header names for
team, environment, cost center, tags, and token estimates belong to this reference bridge. They are
not part of Bowline's API contract.

Every reply carries every advisory header. An absent value is the literal `none`:

| Header | Value |
| --- | --- |
| `x-bowline-placement-status` | `available` or `unavailable` |
| `x-bowline-placement-error` | a stable error code, or `none` |
| `x-bowline-authority` | `advisory-only` |
| `x-bowline-decision-id` | `decision_id` |
| `x-bowline-recommended-supply` | `recommended_supply_id` |
| `x-bowline-unplaceable-reason` | `unplaceable_reason` |
| `x-bowline-stage-target`, `x-bowline-stage-reason`, `x-bowline-stage-supply` | `stage_decision.target`, `.reason`, `.selected_supply_id` |
| `x-bowline-stage-policy-feasible` | `true` or `false`; do not dispatch a stage supply when the value is `false` |

The bridge has these bounds:

- The sidecar listens on a loopback address only. It answers 200 for every request that it handles
  and never denies one.
- The sidecar handles at most 32 connections at a time. It answers 503 to a connection above that
  limit. Envoy treats that reply as a side-service failure, so `failure_mode_allow: true` lets the
  request continue.
- The sidecar reads one request within 5.0 seconds and accepts at most 65536 bytes of header lines.
  A request with larger headers gets the `unavailable` result with the error `headers-too-large`.
- It never parses, stores, or forwards a request body. The example filter sends headers only.
- A repeated, malformed, or oversized header, or a header value with a control character such as CR
  or LF, makes the result `unavailable`. No request goes to Bowline.
- A decision value that is not a short printable token makes the result `unavailable`, so a response
  value cannot add a header.
- The client bounds are the bounds of the LiteLLM placement hook: loopback HTTP or `https://`, one
  `Authorization` header, no redirect following, 65536-byte request and response limits, and a total
  timeout of at most 5.0 seconds.
- When Bowline is unreachable, slow, or returns a non-200 status, an oversized body, invalid JSON, or
  a wrong authority value, the status header is `unavailable` and the request continues unchanged.

`envoy-placement-example.yaml` removes every client-supplied advisory output header in a
`header_mutation` filter that runs before `ext_authz`. A forged advisory header therefore cannot
reach the upstream when the sidecar is down or at its limit. A route-level
`request_headers_to_remove` list does not replace that filter: the router applies it after
`ext_authz`, so it also removes the headers that the bridge adds.

Remove the client-supplied `x-bowline-*` request headers at the edge too, or accept them only from
a trusted immediate peer. The bridge cannot tell a forged identity header from a real one.

Run the bridge tests from the Bowline repository root. The tests use loopback `http.server`
listeners, so they need permission to bind a loopback port:

```sh
python3 -m unittest integrations/envoy/test_ext_proc_placement.py -v
```

The golden vectors in `schemas/golden/placement-decision-v1.golden.json` pin the request that the
bridge builds. The bridge tests do not run a live Envoy process, and `envoy-placement-example.yaml`
is not validated against one. Validate the example against your Envoy version with
`envoy --mode validate` before use.
