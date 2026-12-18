# Specification 05: Cache-Boundary Placement (`prefix_epoch`), `bowline-tack-signals-v2`, and Observed Cache-Hit Telemetry

**Status:** Target `v0.3` Public Specification  
**Scope:** `bowline-core`, `bowline-gateway`, `bowline` CLI  
**Related Specifications:** `specs/00-unified-architecture.md`, `specs/01-cache-aware-stage-routing.md`, `specs/02-routing-working-state-retention.md`, `specs/04-standalone-placement-api.md`

---

## 1. Trust Boundaries

The following invariants apply to every change in this specification.

- Bowline does not use learned routing.
- Controlled enforcement does not inspect prompt or response content.
- Startup never arms authority automatically.
- External services remain strictly observe-only and never gain candidate dispatch authority.
- Missing, malformed, or untrusted routing inputs fail closed by retaining `capable` (or denying dispatch when no authorized `capable` supply exists under policy).

---

## 2. Versioned Signal Contract (`bowline-tack-signals-v2`) & Capability Negotiation

- **`bowline-tack-signals-v1` (unchanged):** The eight canonical signals (`exploration`, `write`, `test-passed`, `test-failed`, `tool-error`, `no-progress`, `critical-error`, `context-pressure`).
- **`bowline-tack-signals-v2`:** Adds one new enumerated signal: **`review-requested`** (`RoutingSignal::ReviewRequested`), emitted strictly by a trusted host or orchestrator peer when entering an explicit review boundary.
- **Capability Advertisement & Fail-Closed Ingress:**
  - Bowline advertises supported signal schema versions on its authenticated placement/health capability metadata.
  - Untrusted ingress strips all reserved `x-bowline-*` headers (including duplicate header values).
  - Disagreement between header and JSON body or any unknown signal fails closed (`400` on placement/decision APIs; retain `capable` on gateway).

---

## 3. `StageCacheGuard` — Host-Computed Monotonic `prefix_epoch` Single-Use Window

### 3.1 Backward-Compatible Profile Extension
`StageCacheGuard` gains an optional nested `compaction_epoch_guard` block with `#[serde(default, skip_serializing_if = "Option::is_none")]` so existing `v0.2` profiles without it retain byte-identical canonical `profile_digest` values:

```yaml
cache_guard:
  max_switches_per_task: 2
  min_dwell_steps: 3
  max_switch_context_tokens: 16000
  compaction_epoch_guard:
    max_compacted_switch_context_tokens: 32000
```

**Validation Rules (Rejected Before Arming):**
- When `compaction_epoch_guard` is present, `max_switch_context_tokens` MUST also be present.
- `max_compacted_switch_context_tokens` MUST be strictly greater than `max_switch_context_tokens` and within `1..=10_000_000`.

### 3.2 Authoritative Step Persistence (`RoutingStateStore`)
- Every committed step record stores `prefix_epoch: Option<u64>`.
- `prefix_epoch` is included in idempotent step replay matching and, only when `Some(...)`, hashed under its own domain tag in `state_digest` so existing `v0.2` persisted state recovers byte-identically.
- Live task working state tracks `last_committed_prefix_epoch: u64` across both gateway dispatch and `POST /v1/placement/decision` (`decide_with_context` transaction).
- **Monotonic Single-Use Commit Rules:**
  - Absent `prefix_epoch` preserves `last_committed_prefix_epoch` unchanged and never opens a compaction bypass.
  - The first step of a task (or the first step after LRU/TTL eviction) adopts the incoming `prefix_epoch` (or `0` if absent) as `last_committed_prefix_epoch` (`DefaultCapable`) with no compaction bypass.
  - Any subsequent step with `prefix_epoch ∈ {last, last + 1}` commits `last_committed_prefix_epoch = prefix_epoch` atomically with the step—even when a higher-priority override (`CurrentReviewRequested`, `RecentErrors`, `SwitchDwellActive`, etc.) blocks a switch to `efficient`. Every `last + 1` transition is strictly single-use on that exact step and cannot be saved for a later step.
  - Same `(task_ref, step_id)` with identical `(signals, context_tokens, prefix_epoch)` returns the recorded idempotent decision. Differing `prefix_epoch` on a replayed `step_id`, or any new step with `prefix_epoch < last` or `prefix_epoch > last + 1`, fails with `StepConflict` (`409` on decision APIs; gateway retains `capable` without mutating state).

### 3.3 Deterministic Precedence in `select_stage`
1. **Priority 1 — Safety & Review Overrides (always retain `capable`; never bypassed):**
   `CurrentCriticalError`, `CurrentContextPressure`, `CurrentReviewRequested`, `RecentNoProgress`, `RecentErrors`, `RecentExploration`.
2. **Priority 2 — Policy, Arming, Kill State, Progress, Switch Budget & Dwell:**
   Enforcement arming, kill state, supply eligibility, `progress >= progress_threshold`, `prior_switches < max_switches_per_task`, and `steps_since_return >= min_dwell_steps` MUST all pass.
3. **Priority 3 — Context-Size Guard:**
   - Continuation on `efficient` retains existing `SwitchContextTooLarge` enforcement (no epoch bypass on continuation).
   - On a new `capable -> efficient` switch: if `compaction_epoch_guard` is configured AND trusted `prefix_epoch == last_committed_prefix_epoch + 1` AND trusted `context_tokens <= max_compacted_switch_context_tokens`, clear only `SwitchContextTooLarge` for that step, increment `prior_switches`, and emit `RoutingReason::CompactionEpochProgress`.
   - Register `CurrentReviewRequested -> Capable` and `CompactionEpochProgress -> Efficient` in `target_reason_coherent`.

---

## 4. `POST /v1/placement/decision` (`schema_version: 2`)

- Support `schema_version: 2` request/response payloads accepting `review-requested`, optional `prefix_epoch: Option<u64>`, and returning `CurrentReviewRequested` and `CompactionEpochProgress`.
- Callers sending `schema_version: 1` receive strictly v1-valid responses and reject v2-only fields or signals with HTTP `400`.
- `POST /v1/placement/decision` (`schema_version: 2`) commits `prefix_epoch` through the same `decide_with_context` transaction as `routing_api.rs`.

---

## 5. Observed Prefix-Cache Hit Telemetry (`bowline report --reprocessing`)

- Extend usage records (schema v4, backward-readable with v3) with strictly numeric metadata extracted solely from bound upstream OpenAI-compatible `usage` objects (excluded from live authority and billing; disabled whenever extraction would require reading message content):
  - Chat Completions: `usage.prompt_tokens` and `usage.prompt_tokens_details.cached_tokens`.
  - Responses API: `usage.input_tokens` and `usage.input_tokens_details.cached_tokens`.
- Deduplicate streaming final-chunk usage records by `decision_id`, preserve missing fields as `None`, count records where `cached_prompt_tokens > prompt_tokens` in `invalid_usage_records`, and compute checked `u128` weighted `observed_cache_hit_ppm` alongside `comparable_record_coverage_ppm`.
