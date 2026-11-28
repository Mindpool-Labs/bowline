# Bowline — Agent & Session Guide

## Current Shipped Reality vs Specifications
- **Shipped (`main`, documented in `README.md` and `docs/`):** Content-free task-allocation intelligence and optional controlled enforcement on exact OpenAI-compatible Chat Completions and Responses routes, offline quality canaries (with optional calibrated local Tack pre-judge), billing/economics reconciliation, prompt-cache reprocessing reports (`bowline report --reprocessing`), cache-aware deterministic stage routing (`StageCacheGuard`), bounded working-state retention (`RoutingRetentionConfig`), vendor-neutral `advisory_observe` (`tack-v1` and `switchyard-v1`), and the standalone advisory `POST /v1/placement/decision` API.
- **Architecture Specifications (`specs/`):**
  - `specs/00-unified-architecture.md` — Shared System 1 + Control Plane (`bowline`) architecture and `bowline-tack-signals-v1` wire contract.
  - `specs/01-cache-aware-stage-routing.md` — Cache-aware stage routing & switch hysteresis.
  - `specs/02-routing-working-state-retention.md` — Non-wedging bounded working-state compaction & retention.
  - `specs/03-advisory-observe-and-canary-bridge.md` — Vendor-neutral observe-only adapter (`tack-v1` / `switchyard-v1`) + offline canary pre-judge.
  - `specs/04-standalone-placement-api.md` — Standalone advisory placement API alongside the reference proxy.

## Hard Trust Boundaries.

- Bowline does not use learned routing.
- Controlled enforcement does not inspect prompt or response content.
- Startup never arms authority automatically.
- External services (including Tack via `advisory_observe`) remain strictly observe-only and never gain candidate dispatch authority.

## Required Verification Gates
Before merging any branch into `main` (rebase merge policy per `RELEASE.md`):
```sh
unset ALL_PROXY all_proxy HTTP_PROXY http_proxy HTTPS_PROXY https_proxy
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
./scripts/check-docs.sh
./scripts/check-repo.sh
./scripts/check-deployment.sh
./scripts/check-security-workflow.sh
```
Note: `./scripts/check-docs.sh` scans **all** `.md` files in the repository (including `specs/`) for unsupported capability or authority claims. Always run it after editing any Markdown file.
