# LiteLLM callback output contract

`bowline_callback.py` is a Bowline-defined, content-free serializer for an operator-configured
LiteLLM callback. It is not a parser for arbitrary LiteLLM logs. The serializer emits only the
scalar fields named by `profile.yaml`; prompts, messages, headers, credentials, request bodies, and
response bodies are omitted.

Run the synthetic contract test from the Bowline repository root:

```sh
python3 -m unittest integrations/litellm/test_bowline_callback.py -v
```

The LiteLLM serializer is tested only against Bowline synthetic callback objects. This is an exact
serializer-output contract, not a live LiteLLM integration test or compatibility claim for native,
internal, or version-specific LiteLLM logs.

The pointer denylist cannot detect a secret or content value deliberately aliased under an
innocuous field name. The operator remains responsible for wiring the callback and keeping such
metadata fields free of secrets or content.

## Advisory placement pre-call hook

`placement_hook.py` calls Bowline's standalone advisory placement API,
`POST /v1/placement/decision`, before a LiteLLM call. It uses the Python standard library only.
The decision is advisory-only. The hook attaches the result to
`data["metadata"]["bowline_placement"]` and changes no other field. The operator's own LiteLLM
configuration decides whether to read the result. Bowline holds no dispatch authority on this path.

```python
from integrations.litellm.placement_hook import BowlinePlacementHook

hook = BowlinePlacementHook(
    "http://127.0.0.1:9471/v1/placement/decision",
    authorization_env="BOWLINE_PLACEMENT_AUTHORIZATION",
    timeout_s=1.0,
    stage_route_id="chat-stage",
)

# Standalone client.
advisory = hook.decide(
    {"bowline": {"app": "billing-agent", "team": "payments"}},
    protocol="chat-completions",
    est_input_tokens=12000,
    est_output_tokens=800,
    api_key=raw_key,
    headers=request_headers,
)
if advisory.available:
    recommended = advisory.decision["recommended_supply_id"]
```

As a pre-call hook, call `await hook.async_pre_call_hook(user_api_key_dict, cache, data, call_type)`
from the operator's own LiteLLM callback class. The hook reads `data["metadata"]["bowline"]` and
the stage headers in `data["proxy_server_request"]["headers"]`.

| Input | Source | Wire field |
| --- | --- | --- |
| Workload identity | `metadata["bowline"]`: `route`, `app`, `team`, `environment`, `cost_center`, `tags` | `workload` |
| API key | `api_key` argument, or `user_api_key_dict.api_key` in the hook | `workload.api_key_digest` as `sha256:` plus the SHA-256 hex digest; the raw key is never sent |
| Token estimates | `est_input_tokens` and `est_output_tokens` | same names |
| Task class | `declared_task_class`, or `metadata["bowline"]["task_class"]` in the hook | `declared_task_class` |
| Stage | `x-bowline-route-id` or `stage_route_id`, `x-bowline-task-id`, `x-bowline-step-id`, `x-bowline-agent-signals`, `x-bowline-context-tokens` | `stage` |

The stage headers are the `bowline-tack-signals-v1` headers that a trusted harness or a Tack
Decision Pack projection emits. `x-bowline-signals` is an accepted alias of
`x-bowline-agent-signals`; a request with both names is rejected. Signals outside the eight
canonical values are rejected.

The hook has these bounds:

- It sends only the fields of `schemas/placement-decision-v1.schema.json`. It never reads or sends
  messages, inputs, or model output.
- It rejects an invalid or oversized identifier, tag, route, signal, or integer before any request.
  It does not drop the bad value and continue.
- `BowlinePlacementClient.decide()` checks every field and value type of a request against the
  schema before it opens a connection. A request that a caller builds by hand cannot carry a raw
  API key in `api_key_digest` or free text in a workload or stage field.
- Plain HTTP is accepted only for `127.0.0.1`, `::1`, or `localhost`. Any other endpoint requires
  `https://`. The endpoint path must be `/v1/placement/decision`.
- It sends one `Authorization` header from the configured environment variable. A missing value or
  a value with a control character such as CR or LF stops the call.
- It never follows a redirect. The request and the response are each limited to 65536 bytes. The
  whole call is limited by `timeout_s`: the default is 1.0 second and the maximum is 5.0 seconds.
- It accepts a response only when `schema_version` is 1, `authority` is `advisory-only`, and every
  field matches the schema.

When Bowline is unreachable, slow, or returns a non-200 status, an oversized body, invalid JSON, or
a wrong authority value, the result is `available=False` with a stable `error` code. The hook does
not raise, and the LiteLLM call continues unchanged.

Run the placement hook tests from the Bowline repository root. The tests use a loopback
`http.server` mock, so they need permission to bind a loopback port:

```sh
python3 -m unittest integrations/litellm/test_placement_hook.py -v
```

The golden vectors in `schemas/golden/placement-decision-v1.golden.json` pin the request that the
hook builds. The same vectors are pinned to the live placement API by
`crates/bowline/tests/oips_conformance.rs`.

The placement hook is tested only against Bowline synthetic call objects and a mock listener. This
is not a live LiteLLM test or a compatibility claim for any LiteLLM version. The hook hashes the key
value that the callback supplies. If the callback supplies an already-derived value, the digest is
the digest of that value, and a policy rule on `api_key_digest` must use the same derivation.
