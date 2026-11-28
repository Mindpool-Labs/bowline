# Bowline Progress & Wave Tracker

## Architecture & Specification Baseline
- [x] `specs/00-unified-architecture.md` — Unified Tack + Bowline architecture & `bowline-tack-signals-v1` contract
- [x] `specs/01-cache-aware-stage-routing.md` — Cache-aware live stage routing & hysteresis
- [x] `specs/02-routing-working-state-retention.md` — Non-wedging routing working-state retention & compaction
- [x] `specs/03-advisory-observe-and-canary-bridge.md` — `advisory_observe` (`tack-v1`) & offline canary pre-judge
- [x] `specs/04-standalone-placement-api.md` — Standalone advisory placement API

## Pending Branch Hygiene (Pre-Wave 1)
- [x] `fix/rustls-advisory` (`7bd0453`) — Integrated linearly onto `dev`; branch retained for PR to protected `main`
- [x] Delete already-incorporated branches (`feat/reprocessing-cost`, `docs/release-process-alignment`)
- [x] Fast-forward `dev` over `main`

## Planned Parallel Development Waves (v0.2)
- **Wave 0 (Serial — Lead):** [x] Landed `specs/`, `AGENTS.md`, `PROGRESS.md`, and `fix/rustls-advisory` on `dev`.
- **Wave 1 (Parallel Worktrees):**
  - [x] `wt-bowline-cache-routing`: Spec 01 (`StageCacheGuard`, hysteresis, `x-bowline-context-tokens`, reprocessing blocked-decision counts) — audited by Codex Astra 6.2, remediated, and integrated.
  - [x] `wt-bowline-state-retention`: Spec 02 (`RoutingRetentionConfig`, crash-safe two-phase snapshot + WAL compaction, `PrunedRoutingHistory`, `RoutingStateHealth` counters) — dual-lens audited by Codex Astra 6.2, remediated, and integrated.
  - [x] `wt-bowline-tack-observe`: Spec 03 Part A (`advisory_observe` supporting `tack-v1` aligned to `tackd` + `switchyard-v1`) — audited by Codex Astra 6.2, remediated, and integrated.
- **Wave 2 (Parallel Worktrees):**
  - `wt-bowline-canary-prejudge`: Spec 03 Part B (`crates/bowline-gateway/src/canary.rs`, `judge.rs`)
  - `wt-bowline-placement-api`: Spec 04 (`crates/bowline-gateway/src/routing_api.rs` + Envoy/LiteLLM fixtures)
