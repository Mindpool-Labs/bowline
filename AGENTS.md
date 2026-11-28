# Bowline — Agent & Session Guide

## Current Shipped Reality vs Target Specs
- **Shipped (`v0.1.0`, documented in `README.md` and `docs/`):** Content-free task-allocation intelligence and optional controlled enforcement on exact OpenAI-compatible Chat Completions and Responses routes, offline quality canaries, billing/economics reconciliation, prompt-cache reprocessing reports (`bowline report --reprocessing`), deterministic stage routing, and an observe-only Switchyard pilot.
- **Target v0.2+ Architecture (`specs/`):** Draft specifications for upcoming work. Do not claim target specs are already shipped in `README.md` or `docs/`.
  - `specs/00-unified-architecture.md` — Shared System 1 (`tack`) + Control Plane (`bowline`) architecture and `bowline-tack-signals-v1` wire contract.
  - `specs/01-cache-aware-stage-routing.md` — Cache-aware stage routing & switch hysteresis.
  - `specs/02-routing-working-state-retention.md` — Non-wedging bounded working-state compaction & retention.
  - `specs/03-advisory-observe-and-canary-bridge.md` — Vendor-neutral observe-only adapter (`tack-v1` replacing deprecated Switchyard) + offline canary pre-judge.
  - `specs/04-standalone-placement-api.md` — Standalone advisory placement API alongside the reference proxy.

## Hard Trust Boundaries.

- Bowline does not use learned routing.
- Controlled enforcement does not inspect prompt or response content.
- Startup never arms authority automatically.
- External services (including Tack via `advisory_observe`) remain strictly observe-only and never gain candidate dispatch authority.
- Sibling System 1 repository: `/Users/rajum/Development/Org/MindpoolLabs/Opensource/tack`.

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
