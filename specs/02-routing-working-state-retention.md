# Bowline Spec 02: Non-Wedging Routing Working State & Retention

> **Status:** Implemented Specification (v0.2)
> **Scope:** `crates/bowline-gateway/src/routing_state.rs`, `crates/bowline-core/src/config.rs`, `crates/bowline-gateway/src/health.rs`
> **Problem Statement:** In v0.1, `RoutingStateStore` uses one non-reclaiming segmented prefix for both live step lookup and durable task history. Once `max_active_tasks` (default 1,024; max 16,384) or `max_segments` is reached, the store permanently refuses new history and sets readiness false (`capacity_exhausted`) until an operator stops the gateway and deletes disk state.

## 1. Root Cause & Architectural Split

The v0.1 eviction attempt (`59392ca`) had to be reverted because one on-disk log tried to serve two conflicting roles:
1. **Immutable audit evidence** (must never be silently deleted or rewritten).
2. **Bounded live task working set** (only needs the last `recent_window` steps for currently active tasks).

**Architectural separation:**
- **Audit trail** already lives permanently in the append-only, CRC-framed **Authority Ledger** (`run-*-authority-*.bwl` at schema v3), which carries every committed `task_ref`, `step_id`, `profile_digest`, `target`, `reason`, and `state_digest`.
- **Routing working state** (`routing-state/`) is strictly a **bounded operational working set** keyed by salted HMAC-SHA256 `task_ref`, storing only active tasks and their bounded step window (`<= MAX_RECENT_WINDOW` steps per task) plus switch-history counters needed by Spec 01.

## 2. Deterministic Retention & Checkpoint Compaction

### 2.1 Explicit Retention Policy (`routing.retention`)
Add an optional `retention` block under `routing` config (default remains `mode: refuse-at-capacity` for strict backward compatibility until operators opt in):

```yaml
routing:
  version: 1
  listen: 127.0.0.1:8091
  authorization_env: BOWLINE_ROUTING_AUTH
  max_active_tasks: 4096
  segment_bytes: 1048576
  max_segments: 16
  retention:
    mode: compact-lru-ttl
    idle_task_ttl_ms: 86400000
    compact_at_segment_ratio_ppm: 750000
```

### 2.2 Crash-Safe Compaction Protocol
1. **Never delete the active salt or violate schema classification**:
   - Preserve schema classification before salt load and salt-fingerprint binding (`metadata.json` schema v5 when retention is enabled; v4 directories remain readable or cleanly refuse downgrade).
2. **Atomic snapshot + WAL rotation**:
   - When active task count approaches `max_active_tasks` or segment usage reaches `compact_at_segment_ratio_ppm`:
     1. Evict tasks whose last-seen monotonic/wall timestamp exceeds `idle_task_ttl_ms`, then oldest-idle tasks (LRU) until active count is `<= 75%` of `max_active_tasks`.
     2. For surviving tasks, retain only the most recent `MAX_RECENT_WINDOW` steps plus their committed switch-budget summary and highest `step_id`.
     3. Write a complete, CRC-checked snapshot segment (`snapshot-<gen>.bwl.tmp` → `fsync` → atomic rename), journal the transition in the existing two-phase `MetadataCommitJournal`, `fsync` directory, and only then unlink obsolete pre-snapshot WAL segments.
3. **Fail-closed conflict & crash invariants**:
   - If a task was evicted and a stale retry arrives later, it starts fresh with no prior progress (which deterministically selects `DefaultCapable` — never `Efficient` on step 1!).
   - If compaction fails (disk full / I/O error), the prior committed snapshot + WAL remain intact, the store enters `writer-failure`, readiness goes false, and all routed requests retain `capable`.
   - Active-passive file-lease ownership rules remain unchanged: only the lease holder compacts or writes.

## 3. Observability
Expose aggregate counters in `RoutingStateHealth` (no raw task IDs or identifiers):
- `evicted_tasks_total`, `compactions_completed_total`, `compactions_failed_total`, `active_tasks`, `active_task_capacity`, `segments`, `segment_capacity`.

## 4. Acceptance Criteria
1. Sustained load test exceeding `10x max_active_tasks` and `5x max_segments` maintains `ready: true`, bounded disk usage, and zero lost decisions for active tasks.
2. Fault-injection crash tests at every phase of two-phase compaction (`before snapshot rename`, `before journal commit`, `after journal commit / before unlink`) recover deterministically without corrupting salt or metadata.
3. Evicted task returning later always receives `DefaultCapable` (never spuriously promoted to `Efficient`).
4. Independent dual-lens review (durability/crash-consistency + logical correctness) before merge.
