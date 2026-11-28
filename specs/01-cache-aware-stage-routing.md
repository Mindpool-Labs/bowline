# Bowline Spec 01: Cache-Aware Stage Routing & Switch Hysteresis

> **Status:** Implemented Specification (v0.2)
> **Scope:** `crates/bowline-core/src/routing.rs`, `crates/bowline-core/src/enforcement.rs`, `crates/bowline-core/src/ledger.rs`, `crates/bowline-gateway/src/routing_state.rs`, `crates/bowline-gateway/src/proxy.rs`
> **Problem Statement:** `bowline report --reprocessing` models the prompt-cache miss penalty when a routed task switches between `capable` and `efficient` targets, but live deterministic selection in `select_stage` is currently blind to context size, current sticky target, and switch frequency. On large-context tasks, repeated `capable ↔ efficient` oscillation can produce a negative net modeled delta.

## 1. Design Principles
- **Strictly deterministic and content-free**: Uses only operator-configured numeric profile bounds and optional content-free numeric metadata (`x-bowline-context-tokens`). Bowline does not use learned routing. Controlled enforcement does not inspect prompt or response content.
- **Backward-compatible**: Existing enforcement bundle version-2 profiles with no `cache_guard` block behave identically to v0.1.
- **Fail-closed to `capable`**: Any missing, malformed, or overflowed numeric guard input retains `capable`.

## 2. Profile Extension (`StageCacheGuard`)

Add an optional `cache_guard` block to `StageRoutingProfile` (in enforcement bundle v2 as an optional field or v3 if breaking schema semantics; profile digest includes it canonically):

```yaml
routing_profiles:
  - profile_id: stage-main
    kind: stage
    recent_window: 8
    error_threshold: 2
    exploration_threshold: 2
    progress_threshold: 3
    default_target: capable
    cache_guard:
      max_switches_per_task: 2
      min_dwell_steps: 3
      max_switch_context_tokens: 64000
      min_break_even_steps: 4
```

### Field Validation Bounds
- `max_switches_per_task`: `1..=64` — hard cap on `capable → efficient` transitions per task; once reached, task stays on `capable` to prevent oscillation.
- `min_dwell_steps`: `1..=64` — minimum consecutive steps on `capable` after returning from `efficient` before another transition to `efficient` is eligible.
- `max_switch_context_tokens`: optional `1..=10_000_000` — if trusted immediate peer supplies `x-bowline-context-tokens` exceeding this bound (or if the gateway's own byte-bounded token estimate exceeds it when configured), do not initiate a new `capable → efficient` switch because cache reload dominates.
- `min_break_even_steps`: optional `1..=64` — informational/guard parameter paired with operator-supplied reprocessing ratios.

## 3. Deterministic Precedence Update (`select_stage`)

1. Existing safety overrides remain highest precedence and ALWAYS retain `capable` regardless of dwell or cache state:
   - `CurrentCriticalError`
   - `CurrentContextPressure`
   - `RecentNoProgress`
   - `RecentErrors`
   - `RecentExploration`
2. Before granting a **new** `capable → efficient` transition (when prior step's target was `capable` or no prior step exists and `progress >= progress_threshold`):
   - If prior transitions `>= max_switches_per_task` → retain `capable` with new `RoutingReason::SwitchBudgetExhausted`.
   - If steps since last `efficient → capable` transition `< min_dwell_steps` → retain `capable` with `RoutingReason::SwitchDwellActive`.
   - If trusted `context_tokens > max_switch_context_tokens` → retain `capable` with `RoutingReason::SwitchContextTooLarge`.
3. If the prior step was already `efficient` and no safety override fired, stay on `efficient` (`RoutingReason::RecentProgress`) without incurring a switch penalty.

## 4. Trusted Numeric Metadata & Evidence Binding
- Optional header from trusted immediate peer: `x-bowline-context-tokens` (unsigned decimal integer, stripped before upstream forwarding, ignored from untrusted peers).
- Update `target_reason_coherent` for the three new `RoutingReason` variants (all map strictly to `RoutingTarget::Capable`).
- Schema-v3 authority decision evidence records the new `RoutingReason` cleanly; `bowline report --reprocessing` counts cache-guard-blocked dispatched decisions separately (`cache_guard_blocked_decisions` and per-reason breakdown) so operators can audit how many guarded decisions were retained on `capable`.

## 5. Acceptance Criteria
1. Deterministic unit + proptest coverage proving hysteresis prevents `capable ↔ efficient` oscillation under alternating signals.
2. Exact backward compatibility when `cache_guard` is absent.
3. Missing/invalid/untrusted `x-bowline-context-tokens` never enables an `efficient` switch and fails safely to `capable` when a context cap is configured.
4. `bowline report --reprocessing` accurately accounts for tasks with `cache_guard`-blocked switches.
