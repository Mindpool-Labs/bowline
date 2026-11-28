# Bowline Progress & Wave Tracker

## Architecture & Specification Baseline
- [x] `specs/00-unified-architecture.md` — Unified Tack + Bowline architecture & `bowline-tack-signals-v1` contract
- [x] `specs/01-cache-aware-stage-routing.md` — Cache-aware live stage routing & hysteresis
- [x] `specs/02-routing-working-state-retention.md` — Non-wedging routing working-state retention & compaction
- [x] `specs/03-advisory-observe-and-canary-bridge.md` — `advisory_observe` (`tack-v1`) & offline canary pre-judge
- [x] `specs/04-standalone-placement-api.md` — Standalone advisory placement API

## Pending Branch Hygiene (Pre-Wave 1)
- [ ] `fix/rustls-advisory` (`7bd0453`) — Review & rebase-merge `RUSTSEC-2026-0285` lockfile fix into `main`
- [ ] Delete already-incorporated branches (`feat/reprocessing-cost`, `docs/release-process-alignment`)
- [ ] Fast-forward `dev` to `main`

## Planned Parallel Development Waves (v0.2)
- **Wave 0 (Serial — Lead):** Land `specs/`, `AGENTS.md`, `PROGRESS.md`, and `fix/rustls-advisory` cleanly on `main`/`dev`.
- **Wave 1 (Parallel Worktrees):**
  - `wt-bowline-cache-routing`: Spec 01 (`crates/bowline-core/src/routing.rs`, `enforcement.rs`, `report.rs`)
  - `wt-bowline-state-retention`: Spec 02 (`crates/bowline-gateway/src/routing_state.rs`, `health.rs`)
  - `wt-bowline-tack-observe`: Spec 03 Part A (`crates/bowline-gateway/src/switchyard_observe.rs` → `advisory_observe`)
- **Wave 2 (Parallel Worktrees):**
  - `wt-bowline-canary-prejudge`: Spec 03 Part B (`crates/bowline-gateway/src/canary.rs`, `judge.rs`)
  - `wt-bowline-placement-api`: Spec 04 (`crates/bowline-gateway/src/routing_api.rs` + Envoy/LiteLLM fixtures)
