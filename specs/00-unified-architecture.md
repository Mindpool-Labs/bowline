# Unified Architecture: Tack (System 1) + Bowline (Control Plane)

> **Status:** Target Architecture Specification (v0.2+)
> **Applies to:** `tack` (System 1 local decision engine) and `bowline` (content-free task-allocation and evidence-bound authority engine)
> **Note:** Shipped v0.1 behavior is documented in each repository's `README.md` and `docs/`. This specification defines the shared architecture and contracts for upcoming work; it does not claim these capabilities are already shipped.

## 1. Core Thesis

Enterprise AI stacks need three distinct layers with clean trust boundaries:

1. **System 1 — Tack (Local Typed Decision Engine, Developer-First):**
   Runs locally inside the developer's machine, IDE/agent harness, or trusted application edge. Evaluates local JSON state, diagnostics, and caller-defined criteria to return typed `choice`, ordered `score`, and `yes_no` probability distributions with explicit calibrated abstention (`uncertain`). Useful standalone from Day 1 with zero cloud spend and zero data egress.
2. **Executive Control & Economics — Bowline (Strictly Content-Free Plane):**
   Operates outside the raw-content boundary. Joins workload identity, policy, sovereignty, offline quality evidence, billing reconciliation, prompt-cache reprocessing economics, and deterministic content-free stage signals to produce auditable placement decisions and narrowly scoped, reversible execution authority. Bowline does not use learned routing. Controlled enforcement does not inspect prompt or response content.
3. **System 2 — Execution Supply:**
   Owned hardware, VPC-hosted open weights, and frontier APIs that perform heavy reasoning and generation work, reached through existing routers, gateways, or Bowline's optional reference listener.

```mermaid
flowchart TB
    subgraph edge["System 1: Tack (Caller / Developer Content Boundary)"]
        caller["Developer CLI · Coding Agent (Claude Code / Codex) · App"]
        clients["Thin Clients: tack CLI · tack-mcp · Rust/HTTP SDK"]
        tackd["tackd (Shared Local Daemon)<br/>Quantized Fast Runtime · Prefix Cache · Calibrated Decision Packs"]
        caller --> clients --> tackd
    end

    subgraph ctrl["Executive Control: Bowline (Strictly Content-Free Plane)"]
        engine["Deterministic Decision & Authority Engine<br/>Policy · Registry · Cache-Aware Stage Router · Promotion / Kill / Circuits"]
        gateway["Reference OpenAI-Compatible Gateway<br/>(or External Router via Placement API)"]
        observe["Observe-Only Advisory Seam<br/>(Non-Authoritative Telemetry)"]
        ledger["CRC-Framed Authority Ledger &<br/>Reprocessing-Cost Economics"]
        canary["Offline bowline canary<br/>(Explicit Content Boundary)"]

        gateway --> engine --> ledger
        engine -. "Content-free task_ref, step, signals" .-> observe
    end

    subgraph exec["System 2: Execution Supply"]
        supply["Owned GPUs · VPC Open Weights · Frontier APIs"]
    end

    tackd -- "Content-free bowline-tack-signals-v1<br/>(enumerated signals only)" --> gateway
    observe -. "Shadow agreement & latency telemetry" .-> tackd
    canary -. "Zero-egress local pre-judge<br/>(escalate uncertain to System 2 judge)" .-> tackd
    ledger -. "Modeled reprocessing & error ratios →<br/>ConfidenceControls calibration inputs" .-> tackd
    gateway --> supply
```

## 2. Hard Trust Boundaries (Non-Negotiable)

| Boundary | Owner | Allowed Inputs | Forbidden Actions |
| --- | --- | --- | --- |
| **Local Content & Signal Extraction** | Tack (`tackd`, `tack-mcp`, `tack`) | Local diagnostics, workflow JSON state, caller-defined questions, pinned local weights & calibration fits | Cannot dispatch upstream inference, hold billing credentials, seal promotions, or arm/modify Bowline kill state. |
| **Serving Decision & Authority Plane** | Bowline (`bowline-core`, `bowline-gateway`) | Workload identity, policy, registry, TCO, sealed grants, kill state, and content-free enumerated signals | Deterministic rules and sealed grants only. Never grants external processes candidate dispatch authority. |
| **Observe-Only Challenger Seam** | Bowline `advisory_observe` → Tack `POST /v1/decide` | Content-free `{task_ref, protocol, step_id, signals}` only | Strictly telemetry (agreement, latency, uncertainty, error counters). Cannot alter plan, target, authority, fallback, kill state, or dispatch. |
| **Offline Quality Evaluation** | `bowline canary` → Optional local Tack pre-judge | Operator-selected offline canary cases inside the existing explicit canary content boundary | Stays completely off the serving request path. Does not mutate registry ratings or grant promotion authority. |

## 3. Shared Wire Contract: `bowline-tack-signals-v1`

Tack's developer-first presets (such as CI failed-check triage or agent-loop state checks) run inside the trusted immediate peer / developer harness and may optionally project their typed `DecisionResult` into Bowline's existing content-free header and advisory API vocabulary.

### 3.1 Canonical Bowline Signal Vocabulary

Bowline accepts only these 8 enumerated `RoutingSignal` values:

`exploration`, `write`, `test-passed`, `test-failed`, `tool-error`, `no-progress`, `critical-error`, `context-pressure`.

### 3.2 Fail-Closed Projection Rules

A Tack Decision Pack that declares a `bowline_signal_map` projects each question outcome deterministically:

1. **`DecisionStatus::Selected { label }`**: Maps `label` via an explicit static table in the hash-pinned Decision Pack to zero or more canonical `RoutingSignal` values.
2. **`DecisionStatus::Uncertain { reason }`**: Always fails closed. It MUST emit either `[]` (no progress claim) or an explicitly configured conservative signal (such as `critical-error` or `no-progress`), NEVER `write` or `test-passed`. In Bowline, absent/conservative signals always retain the `capable` target.
3. **Reference Mapping for Developer CI Triage (`triage-ci-v1` pack)**:

| Tack Triage Category | Projected Bowline `RoutingSignal` | Rationale |
| --- | --- | --- |
| `build` | `["test-failed"]` | Source compilation/type defect requires capable repair. |
| `test` | `["test-failed"]` | Test assertion or drift failure requires capable debugging. |
| `environment` | `["tool-error"]` | Missing build prerequisite or toolchain error. |
| `dependency-policy` | `["critical-error"]` | Policy/advisory/lockfile gate violation must retain `capable`. |
| `unclear` or `Uncertain` | `["no-progress"]` | Ambiguous failure fails closed to `capable`. |

4. **Header Emission (Trusted Immediate Peer Only)**:
   When forwarding to Bowline, the caller harness sends only:
   - `x-bowline-task-id`: bounded ASCII task identifier
   - `x-bowline-step-id`: monotonic unsigned integer step ID
   - `x-bowline-agent-signals`: JSON array of canonical `RoutingSignal` strings

   No raw diagnostic text, stack traces, Tack probabilities, or question rubrics cross this header boundary.

## 4. Adoption Ladder (Developer-First → Enterprise)

1. **Stage 1 — Standalone Developer System 1 (Tack only):**
   A developer installs one fast local runtime (`tackd` + `tack` CLI + thin `tack-mcp`) with a quantized, calibrated local model (<300 ms warm, <2.5 GB RAM on Apple Silicon). Used daily inside Claude Code, Codex, CI scripts, and local apps for typed triage and decisions.
2. **Stage 2 — Content-Free Signal Producer (Tack → Bowline Shadow):**
   Developer harnesses and internal agent platforms enable `bowline-tack-signals-v1` projection from Tack presets into Bowline shadow/observe deployments, measuring workload distribution and prompt-cache reprocessing economics without changing traffic.
3. **Stage 3 — Observe-Only Shadow & Offline Canary Bridge:**
   Bowline evaluates Tack via the isolated `advisory_observe` seam (replacing the deprecated NeMo Relay 0.6.0 Switchyard pilot) and optionally uses local calibrated Tack as a zero-egress pre-judge inside offline `bowline canary` runs (escalating `Uncertain` cases to a configured System 2 judge).
4. **Stage 4 — Evidence-Bound Controlled Authority (Bowline Only):**
   Only after operator-reviewed canary quality, reconciled economics, reprocessing-aware profile thresholds, `bowline promotion seal`, optional Minisign/approval artifacts, `preflight`, and explicit `bowline kill arm` does Bowline enact controlled `capable`/`efficient` execution — with Bowline retaining 100% of deterministic enforcement authority.

## 5. Specification Index

### Tack (`tack/specs/`)
- `00-unified-architecture.md` — This document (mirrored identically in `bowline/specs/`).
- `01-system1-runtime-performance.md` — Quantized/Metal runtime, offline LoRA merge, static-prefix KV caching, latency & RAM budgets.
- `02-tackd-daemon-and-decision-packs.md` — Shared `tackd` daemon, thin `tack-mcp` + CLI, calibrated `DecisionPackV1`, runtime vs lab separation.
- `03-model-architecture-and-distillation.md` — Canonical option markers, calibration gating, 4B→0.6B/1.7B distillation & order-invariant encoder track.

### Bowline (`bowline/specs/`)
- `00-unified-architecture.md` — This document (mirrored identically in `tack/specs/`).
- `01-cache-aware-stage-routing.md` — Bringing prompt-cache reprocessing cost and hysteresis into live deterministic stage selection.
- `02-routing-working-state-retention.md` — Decoupling bounded evictable task working state from append-only audit evidence so routing never wedges at capacity.
- `03-advisory-observe-and-canary-bridge.md` — Vendor-neutral `advisory_observe` (`tack-v1` adapter replacing Switchyard) + optional offline `bowline canary` local Tack pre-judge.
- `04-standalone-placement-api.md` — Extracting a clean standalone placement & stage decision API for external routers/gateways alongside the reference proxy.
