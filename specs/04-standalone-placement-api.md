# Bowline Spec 04: Standalone Placement & Stage Decision API

> **Status:** Implemented Specification (v0.2)
> **Scope:** `crates/bowline-core/src/decision.rs`, `crates/bowline-gateway/src/routing_api.rs`, `integrations/` (Envoy / LiteLLM)
> **Problem Statement:** Bowline's positioning states that existing control planes, gateways, and routers execute Bowline's decisions rather than being replaced by Bowline. In v0.1, however, live policy/placement decisions only run inside Bowline's own OpenAI-compatible HTTP proxy, and `POST /v1/routing/decision` covers stage routing only.

## 1. Goal

Expose Bowline's deterministic, content-free policy/registry/TCO/stage-routing evaluation as a clean **loopback/sidecar Advisory Placement API** so existing gateways (Envoy `ext_proc`, LiteLLM, internal agent schedulers) can query Bowline synchronously off-path or inline without adopting Bowline's reverse proxy.

## 2. API Contract (`POST /v1/placement/decision`)

Mounted on the existing private authenticated advisory listener alongside `POST /v1/routing/decision`:
- **Auth & bounds**: Same strict single `Authorization` header (`authorization_env`), `<= 64 KiB` JSON body, unknown fields denied, loopback default.
- **Request (`schema_version: 1`)**:
  - `workload`: `{ api_key_digest?, route?, app?, team?, environment?, cost_center?, tags? }` (content-free workload identity only; raw API keys rejected).
  - `protocol`: `"chat-completions" | "responses" | "embeddings"`.
  - `declared_task_class`: optional operator task class.
  - `est_input_tokens`: `u64`, `est_output_tokens`: `u64`.
  - `stage`: optional `{ route_id, task_id, step_id, signals, context_tokens? }` to combine placement + deterministic stage routing in one atomic call.
- **Response (`schema_version: 1`)**:
  - `decision_id`: deterministic SHA-256 binding of policy, registry, and inputs.
  - `policy_digest`, `registry_digest`, `task_class`, `floor`.
  - `feasible_supply_ids`: ordered list of policy-compliant supplies.
  - `recommended_supply_id`: optional lowest-modeled-cost supply clearing floor (or `null` with explicit `unplaceable_reason`).
  - `stage_decision`: optional `{ target, selected_supply_id, reason, state_digest, task_ref }` when `stage` was supplied.
  - `authority`: `"advisory-only"` (explicitly non-authoritative; external routers enforce their own transport/fallback rules, while Bowline's in-process controlled gateway remains the sole holder of Bowline's sealed promotion authority in v0.2).

## 3. Evidence Recording
- Each placement API call writes one bounded, content-free shadow decision record to the managed ledger writer (tagged `source: "local-placement-api"`), so `bowline report` and `bowline economics` work seamlessly for Envoy/LiteLLM deployments without requiring offline JSONL file export/import.

## 4. Non-Claims & Trust Boundary
- This API is strictly content-free and advisory-only.
- Bowline has no route administration service. Policy, registry, and enforcement configuration remain immutable operator files validated at startup/preflight.
- External callers remain responsible for their own TLS, ingress auth, and upstream transport.

## 5. Acceptance Criteria
1. Pure library parity: `POST /v1/placement/decision` returns byte-equivalent decision fields to `bowline_core::decision::decide` + `select_stage`.
2. Raw secret/prompt rejection: unknown fields and oversized inputs fail closed with `400`/`413`; `writer` unavailability fails closed with `503`.
3. Active-passive file-lease lifecycle: standby never binds the placement listener; active drains listener cleanly before lease loss.
4. Reference integration fixture showing Envoy / LiteLLM calling `POST /v1/placement/decision` with Tack-emitted `bowline-tack-signals-v1` headers.
