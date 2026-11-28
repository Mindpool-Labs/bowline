# Bowline Spec 03: Observe-Only Advisory Adapter (`tack-v1`) & Offline Canary Pre-Judge

> **Status:** Implemented Specification (v0.2)
> **Scope:** `crates/bowline-gateway/src/switchyard_observe.rs` (generalization), `crates/bowline-core/src/config.rs`, `crates/bowline-gateway/src/canary.rs`, `crates/bowline-gateway/src/judge.rs`
> **Problem Statement:**
> 1. Bowline's current observe-only challenger (`switchyard_observe`) targets NVIDIA NeMo Relay 0.6.0's experimental Switchyard API, which NVIDIA removes in NeMo Relay 0.8.
> 2. Offline `bowline canary` currently requires either deterministic evaluators or a remote frontier judge (incurring per-token API spend and external content egress).

## 1. Part A — Generalized Observe-Only Advisory Adapter (`advisory_observe`)

### 1.1 Boundary Preservation
- Strictly **observe-only**: cannot alter plan, target, authority, dispatch, fallback, kill state, or native request results.
- Strictly **content-free**: sends only `{schema_version, task_ref, protocol, step_id, signals}` (already HMAC-salted `task_ref`, zero prompt/response bytes).
- Strictly bounded transport: `redirect::Policy::none()`, `.no_proxy()`, bounded timeout (`1..=1000 ms`, default `25 ms`), bounded response (`64 KiB`), bounded queue (`1..=1024`), loopback HTTP allowed, remote HTTPS requires `remote_acknowledged: true`.

### 1.2 Protocol Adapters
Keep `switchyard_observe` intact during deprecation window (backward compatibility), and introduce `advisory_observe` supporting explicit `protocol` kinds:
- `protocol: switchyard-v1` — existing NeMo Relay 0.6.0 wire contract (deprecated).
- `protocol: tack-v1` — posts a content-free `tack-core::DecisionInput` to Tack's loopback `POST /v1/decide` (or `POST /v1/pack/bowline-stage-observe-v1`) with `Authorization: Bearer <token>` from `authorization_env`:
  - `state`: `{"protocol": ..., "step_id": ..., "signals": [...], "recent_window_summary": {...}}` (strictly content-free, zero raw task IDs).
  - `questions`: 2-way `choice` (`capable` vs `efficient`) with operator-configured `ConfidenceControls`.
  - Tack response handling:
    - `DecisionStatus::Selected { label: "capable" | "efficient" }` → increments `proposed_capable` / `proposed_efficient` and `agreed` when matching Bowline's native target.
    - `DecisionStatus::Uncertain { .. }` → increments a new `proposed_uncertain` counter (treated conservatively as `capable` in agreement reporting, tracked separately so operators see Tack's abstention rate!).
    - `quality_accepted` field from Tack is recorded in local telemetry metadata so operators never confuse an unaccepted trial model with an accepted one.

### 1.3 Telemetry Aggregates (`AdvisoryObserveHealth`)
Extends existing counters with `proposed_uncertain: u64` and `protocol_kind: &'static str`. Public `/health/ready` remains unaffected by observe-only errors or timeouts.

## 2. Part B — Optional Local Tack Pre-Judge in Offline `bowline canary`

`bowline canary` already operates inside an explicit, offline, operator-acknowledged content boundary completely off the serving request path.

### 2.1 Tiered Pre-Judge Architecture (Zero Egress First)
Extend `canary.yaml`'s optional `judge` section with an optional local `pre_judge` block:

```yaml
judge:
  pre_judge:
    kind: tack-local-http
    base_url: http://127.0.0.1:9000
    authorization_env: TACK_SERVER_TOKEN
    pack_id: canary-rubric-v1
    minimum_top_probability: 0.90
    minimum_margin: 0.25
    request_timeout_ms: 2000
  # Existing optional escalation judge for Uncertain cases only:
  supply_id: vpc/frontier-judge
  base_url: https://judge.internal/v1
  authorization_env: BOWLINE_JUDGE_AUTH
  rubric_file: rubric.md
  required: true
  send_customer_content: true
  score_threshold: 0.85
  ...
```

### 2.2 Execution & Provenance Rules
1. For each canary case reaching the judge stage:
   - First invoke `pre_judge` on loopback (`127.0.0.1` / `[::1]` only unless `remote_acknowledged: true` + HTTPS).
   - If `pre_judge` returns `Selected` clearing both fitted and configured `ConfidenceControls`, record the outcome with `judge_tier: "local-pre-judge"` and skip the remote System 2 judge (zero external egress, zero API spend).
   - If `pre_judge` returns `Uncertain`, escalate to the configured System 2 judge (or mark sample inconclusive if no escalation judge is configured).
   - No silent fallback on `pre_judge` transport/schema error: errors follow existing required-judge failure accounting.
2. **Integrity & Non-Claims Preserved**:
   - Canary manifest binds `pre_judge` config digest, Tack `model_identity_sha256`, `fit_sha256`, and `quality_accepted` flag.
   - Persisted canary outcomes and reports remain strictly content-free (no prompts, responses, rubrics, or judge prose).
   - Pre-judge outcomes remain advisory canary evidence only — they never mutate registry ratings or grant promotion authority.

## 3. Acceptance Criteria
1. `advisory_observe` with `protocol: tack-v1` passes loopback integration tests against a mock/real `tackd` HTTP endpoint, including timeout, 401/403, redirect rejection, queue saturation, and `Uncertain` accounting.
2. Proof test that observe-only failures, timeouts, or proposals never alter Bowline's native target, authority handle, fallback, or kill state.
3. Offline `bowline canary` tiered judge test proving `Selected` skips System 2 escalation while `Uncertain` escalates and both bind exact provenance digests in the canary manifest.
