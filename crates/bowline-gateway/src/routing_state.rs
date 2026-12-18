//! Private, append-only state for content-free routing decisions.
//!
//! The store is intentionally independent from circuit and admission state.  A bad store never
//! produces an efficient decision: callers receive an error and keep the configured capable
//! upstream.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
use std::cell::Cell;

use bowline_core::config::{
    RoutingRetentionConfig, RoutingRetentionMode, MAX_ROUTING_IDLE_TASK_TTL_MS,
};
use bowline_core::ledger::{RoutingDecisionSourceV3, RoutingUnavailableCauseV3};
use bowline_core::routing::{
    recent_window_steps, select_stage_with_epoch, task_reference, PrunedRoutingHistory,
    RoutingReason, RoutingSelection, RoutingSignal, RoutingStep, RoutingTarget,
    StageRoutingProfile, MAX_RECENT_WINDOW,
};
use crc32fast::Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::advisory_observe::RecentWindowSummary;

pub const DEFAULT_MAX_ACTIVE_TASKS: usize = 1_024;
pub const MAX_ACTIVE_TASKS: usize = 16_384;
pub const DEFAULT_MAX_REQUEST_SIGNALS: usize = 32;
pub const MAX_REQUEST_SIGNALS: usize = 32;
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const DEFAULT_ROUTING_SEGMENT_BYTES: u64 = 1_048_576;
pub const DEFAULT_ROUTING_MAX_SEGMENTS: u32 = 16;
// Bumped from 2 to 3 with the move to a salted, keyed task reference (bowline.routing.task.v2).
// A store recorded under an older schema used an unkeyed digest for every stored `task_ref`; its
// history is unreadable under a salted derivation, so recovery refuses it outright rather than
// silently minting new, unrelated task references over old history. Bumped again from 3 to 4 with
// the introduction of `salt_digest`: a schema-3 directory has no fingerprint to compare against,
// so without this bump it would reach `SaltFingerprintMismatch` — which reads as tampering —
// instead of an honest "predates this build" refusal.
const ROUTING_STATE_SCHEMA_VERSION: u32 = 4;
// Written only under `compact-lru-ttl` retention. A schema-5 directory can hold a snapshot, tasks
// whose oldest steps were removed, and tasks that resumed after eviction, none of which a schema-4
// reader understands. A build without this schema refuses it as newer; this build refuses it under
// `refuse-at-capacity` with a distinct error.
const ROUTING_STATE_RETENTION_SCHEMA_VERSION: u32 = 5;
const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
/// The prior state of the first step a task records after it was evicted or never seen.
const RESUMED_STATE: &str = "resumed";
const EMPTY_STATE: &str = "empty";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RoutingRetention {
    /// Refuse new history once the task or segment budget is spent.
    #[default]
    RefuseAtCapacity,
    /// Evict idle, then least-recently-used, tasks and compact the log into a snapshot.
    CompactLruTtl {
        idle_task_ttl_ms: u64,
        compact_at_segment_ratio_ppm: u32,
    },
}

impl RoutingRetention {
    pub fn from_config(config: Option<&RoutingRetentionConfig>) -> Self {
        match config {
            Some(config) if config.mode == RoutingRetentionMode::CompactLruTtl => {
                Self::CompactLruTtl {
                    idle_task_ttl_ms: config.idle_task_ttl_ms,
                    compact_at_segment_ratio_ppm: config.compact_at_segment_ratio_ppm,
                }
            }
            _ => Self::RefuseAtCapacity,
        }
    }

    fn compacts(self) -> bool {
        matches!(self, Self::CompactLruTtl { .. })
    }

    fn schema_version(self) -> u32 {
        if self.compacts() {
            ROUTING_STATE_RETENTION_SCHEMA_VERSION
        } else {
            ROUTING_STATE_SCHEMA_VERSION
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingStateLimits {
    pub max_active_tasks: usize,
    pub segment_bytes: u64,
    pub max_segments: u32,
    pub retention: RoutingRetention,
}

impl Default for RoutingStateLimits {
    fn default() -> Self {
        Self {
            max_active_tasks: DEFAULT_MAX_ACTIVE_TASKS,
            segment_bytes: DEFAULT_ROUTING_SEGMENT_BYTES,
            max_segments: DEFAULT_ROUTING_MAX_SEGMENTS,
            retention: RoutingRetention::RefuseAtCapacity,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRecord {
    task_ref: String,
    step_id: u64,
    route_digest: String,
    profile_digest: String,
    signals: Vec<RoutingSignal>,
    target: RoutingTarget,
    reason: RoutingReason,
    source: RoutingDecisionSourceV3,
    state_digest: String,
    decision_digest: String,
    /// Bind supplied context to the step even when the profile has no size cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    context_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prefix_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingStoredDecision {
    pub task_ref: String,
    pub step_id: u64,
    pub profile_digest: String,
    pub target: RoutingTarget,
    pub reason: RoutingReason,
    pub source: RoutingDecisionSourceV3,
    pub state_digest: String,
    pub decision_digest: String,
    pub replayed: bool,
    /// Class counts over the exact steps the threshold selection read, the current step
    /// included. `None` on a replay, which runs no selection.
    pub recent_window: Option<RecentWindowSummary>,
    /// The in-memory lifetime of the task entry that holds this step. Eviction ends a lifetime,
    /// so a confirmation for an evicted task never matches the task that replaces it.
    lifetime_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RoutingStateHealth {
    pub ready: bool,
    /// Set when the store refused new history because its task or segment budget is spent. Under
    /// `refuse-at-capacity` the store does not reclaim: an operator resets the routing state
    /// directory. Under `compact-lru-ttl` only a record larger than one segment sets it. Distinct
    /// from `failed`, which means the writer itself broke.
    pub capacity_exhausted: bool,
    pub active_tasks: usize,
    pub active_task_capacity: usize,
    pub segments: usize,
    pub segment_capacity: u32,
    /// Tasks removed by retention in this activation.
    pub evicted_tasks_total: u64,
    pub compactions_completed_total: u64,
    /// A failed compaction also sets the writer failure, so `ready` is false.
    pub compactions_failed_total: u64,
}

/// One task's bounded working state. Retention may remove the oldest steps; `base_step`,
/// `base_state`, and `pruned` then stand for them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TaskState {
    last_committed_prefix_epoch: u64,
    base_epoch: u64,
    /// The number of steps before `records[0]`.
    base_step: u64,
    /// The prior state of `records[0]`: `empty`, `resumed`, or the state digest of the last
    /// removed step.
    base_state: String,
    pruned: PrunedRoutingHistory,
    records: Vec<StoredRecord>,
    last_seen_unix_ms: u64,
    /// The order of last use in this activation. Lower is less recent.
    last_seen_seq: u64,
    /// Unique per task entry in this activation. Never persisted.
    lifetime_id: u64,
}

impl TaskState {
    fn new(base_step: u64, base_state: &str) -> Self {
        Self {
            last_committed_prefix_epoch: 0,
            base_epoch: 0,
            base_step,
            base_state: base_state.into(),
            pruned: PrunedRoutingHistory::default(),
            records: Vec::new(),
            last_seen_unix_ms: 0,
            last_seen_seq: 0,
            lifetime_id: 0,
        }
    }

    fn last_step(&self) -> u64 {
        self.base_step.saturating_add(self.records.len() as u64)
    }

    /// The step id that must come next, or `None` once the step space is spent.
    fn next_step(&self) -> Option<u64> {
        self.base_step
            .checked_add(self.records.len() as u64)?
            .checked_add(1)
    }

    fn record(&self, step_id: u64) -> Option<&StoredRecord> {
        let index = step_id.checked_sub(self.base_step.checked_add(1)?)?;
        self.records.get(usize::try_from(index).ok()?)
    }

    fn last_state(&self) -> &str {
        self.records
            .last()
            .map(|record| record.state_digest.as_str())
            .unwrap_or(&self.base_state)
    }

    /// Keeps the most recent `MAX_RECENT_WINDOW` steps. That covers every profile window and
    /// every dwell bound, and `pruned` keeps the switch count exact.
    fn retain_recent_window(&mut self) {
        let Some(removed) = self.records.len().checked_sub(MAX_RECENT_WINDOW) else {
            return;
        };
        if removed == 0 {
            return;
        }
        let dropped = self.records.drain(..removed).collect::<Vec<_>>();
        if let Some(epoch) = dropped.iter().rev().find_map(|r| r.prefix_epoch) {
            self.base_epoch = epoch;
        }
        self.pruned
            .extend(dropped.iter().map(|record| record.target));
        self.base_step += removed as u64;
        self.base_state = dropped
            .last()
            .expect("at least one step was removed")
            .state_digest
            .clone();
    }
}

#[derive(Default)]
struct StateData {
    tasks: BTreeMap<String, TaskState>,
    segments: Vec<SegmentState>,
    snapshot: Option<SnapshotRef>,
    next_seq: u64,
    /// The last task lifetime assigned in this activation.
    last_lifetime_id: u64,
    evicted_tasks_total: u64,
    compactions_completed_total: u64,
    compactions_failed_total: u64,
    failed: bool,
    /// Set by every refusal for capacity and cleared by the next successful commit. Never
    /// persisted: a restart re-derives it from the first refusal after recovery.
    capacity_exhausted: bool,
    /// The latest `efficient` step per task whose request reached the candidate in this
    /// activation. Never persisted: after a restart or failover no candidate cache is assumed
    /// warm, so a configured context cap applies again.
    candidate_dispatched: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SegmentState {
    index: u32,
    bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateMetadata {
    schema_version: u32,
    segments: Vec<MetadataSegment>,
    active_segment: Option<u32>,
    // Detects a replaced or lost `salt` file: this field binds `metadata.json` to the salt that
    // wrote it, not the segment history itself, which carries a CRC rather than a MAC. Absent
    // (default empty) only for a pre-3a schema-version-3 directory, which the schema_version
    // check above already refuses before this field is ever compared. Derived via
    // `salt_fingerprint`; never the salt itself, so it discloses nothing if it ever leaked.
    #[serde(default)]
    salt_digest: String,
    /// The committed snapshot, schema 5 only. Absent, it is not serialized, so schema-4 metadata
    /// keeps its earlier bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot: Option<SnapshotRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotRef {
    generation: u64,
    bytes: u64,
    /// CRC-32 over the whole snapshot file.
    crc32: u32,
    /// The index of the first log segment after this snapshot.
    next_segment: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotHeader {
    schema_version: u32,
    generation: u64,
    salt_digest: String,
    tasks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotTask {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base_epoch: Option<u64>,
    task_ref: String,
    base_step: u64,
    base_state: String,
    pruned: PrunedRoutingHistory,
    last_seen_unix_ms: u64,
    records: Vec<StoredRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataSegment {
    index: u32,
    bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataCommitJournal {
    schema_version: u32,
    phase: MetadataCommitPhase,
    committed: StateMetadata,
    pending: StateMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum MetadataCommitPhase {
    Rollback,
    Committed,
}

const METADATA_COMMIT_JOURNAL: &str = "metadata.pending.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataFailurePoint {
    BeforeJournalTempWrite,
    DuringJournalTempWrite,
    AfterJournalTempWrite,
    AfterJournalTempSync,
    AfterJournalRename,
    AfterJournalDirectorySync,
    BeforeSegmentMutation,
    AfterFrameSync,
    AfterMetadataPublish,
    AfterCommittedMarker,
    AfterJournalUnlink,
    AfterStaleMetadataUnlink,
    BeforeSnapshotRename,
    BeforeCompactionJournalCommit,
    AfterCompactionJournalCommit,
}

#[cfg(test)]
thread_local! {
    static TEST_METADATA_FAILURE: Cell<Option<MetadataFailurePoint>> = const { Cell::new(None) };
}

#[cfg(test)]
fn inject_metadata_failure(point: MetadataFailurePoint) {
    TEST_METADATA_FAILURE.with(|failure| failure.set(Some(point)));
}

fn fail_metadata_at(_point: MetadataFailurePoint) -> Result<(), RoutingStateError> {
    #[cfg(test)]
    if TEST_METADATA_FAILURE.with(|failure| {
        if failure.get() == Some(_point) {
            failure.set(None);
            true
        } else {
            false
        }
    }) {
        return Err(RoutingStateError::Io);
    }
    Ok(())
}

pub struct RoutingStateStore {
    root: PathBuf,
    limits: RoutingStateLimits,
    data: Mutex<StateData>,
    // Generated once at store creation and never sent anywhere. Every caller of `task_reference`
    // must go through this store rather than deriving its own, so a task reference cannot be
    // reproduced off-host.
    salt: [u8; 32],
    // The handle retains the advisory lock for this process lifetime.  A second active gateway
    // must fail closed rather than interleave frames with this writer.
    _writer_lock: File,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RoutingStateError {
    #[error("routing state path is unsafe")]
    UnsafePath,
    #[error("routing state capacity is exhausted")]
    Capacity,
    #[error("routing step conflicts with accepted state")]
    StepConflict,
    #[error("routing state is corrupt or undecodable")]
    Corrupt,
    #[error("routing state predates salted task references and must be reset")]
    LegacyTaskReferenceSchema,
    #[error(
        "routing state was written by a newer Bowline release and must not be deleted; roll forward instead"
    )]
    NewerRoutingStateSchema,
    #[error(
        "routing state was written under compact-lru-ttl retention; re-enable that mode rather than deleting the state"
    )]
    RetentionModeDowngrade,
    #[error("routing state salt does not match the fingerprint recorded in its metadata")]
    SaltFingerprintMismatch,
    #[error("routing state salt file is all zero and cannot be used as a key")]
    AllZeroRoutingStateSalt,
    #[error(
        "routing state salt file is missing; restore it from backup before considering a reset"
    )]
    MissingRoutingStateSalt,
    #[error("routing state I/O failed")]
    Io,
    #[error("routing state writer failed")]
    WriterFailure,
    #[error("routing state already has an active writer")]
    Locked,
    #[error("invalid routing input")]
    Invalid,
}

impl RoutingStateError {
    pub fn unavailable_cause(&self) -> Option<RoutingUnavailableCauseV3> {
        match self {
            Self::StepConflict => Some(RoutingUnavailableCauseV3::StepConflict),
            Self::Capacity => Some(RoutingUnavailableCauseV3::CapacityExhausted),
            Self::Corrupt => Some(RoutingUnavailableCauseV3::StateCorrupt),
            Self::WriterFailure => Some(RoutingUnavailableCauseV3::WriterFailure),
            Self::UnsafePath
            | Self::Io
            | Self::Locked
            | Self::Invalid
            | Self::LegacyTaskReferenceSchema
            | Self::NewerRoutingStateSchema
            | Self::RetentionModeDowngrade
            | Self::SaltFingerprintMismatch
            | Self::AllZeroRoutingStateSalt
            | Self::MissingRoutingStateSalt => None,
        }
    }

    pub fn startup_unavailable_cause(&self) -> RoutingUnavailableCauseV3 {
        match self {
            Self::Corrupt => RoutingUnavailableCauseV3::StateCorrupt,
            _ => RoutingUnavailableCauseV3::StartupUnavailable,
        }
    }
}

/// The v2 contract starts a task on capable even when its first epoch is omitted.
#[derive(Clone, Copy)]
pub enum StepEpoch {
    Legacy,
    V2(Option<u64>),
}

impl From<Option<u64>> for StepEpoch {
    fn from(epoch: Option<u64>) -> Self {
        match epoch {
            None => Self::Legacy,
            Some(value) => Self::V2(Some(value)),
        }
    }
}

impl RoutingStateStore {
    pub fn open(
        ledger_dir: impl AsRef<Path>,
        limits: RoutingStateLimits,
    ) -> Result<Self, RoutingStateError> {
        if limits.max_active_tasks == 0
            || limits.max_active_tasks > MAX_ACTIVE_TASKS
            || limits.segment_bytes == 0
            || limits.segment_bytes > bowline_core::ledger::MAX_SEGMENT_BYTES
            || limits.max_segments == 0
            || limits.max_segments > bowline_core::ledger::MAX_SEGMENTS
            || matches!(
                limits.retention,
                RoutingRetention::CompactLruTtl {
                    idle_task_ttl_ms,
                    compact_at_segment_ratio_ppm,
                } if idle_task_ttl_ms == 0
                    || idle_task_ttl_ms > MAX_ROUTING_IDLE_TASK_TTL_MS
                    || compact_at_segment_ratio_ppm == 0
                    || compact_at_segment_ratio_ppm > 1_000_000
            )
        {
            return Err(RoutingStateError::Invalid);
        }
        let root = ledger_dir.as_ref().join("routing-state");
        ensure_private_dir(&root)?;
        let writer_lock = acquire_writer_lock(&root)?;
        check_schema_direction_before_salt(&root, limits)?;
        let salt = load_or_create_salt(&root)?;
        let (data, recovered_schema) = recover(&root, limits, &salt)?;
        // Schema-4 history was validated under schema-4 rules. Retention converts it to a
        // snapshot before it writes any schema-5 metadata, so a schema-5 log never holds a record
        // that schema-5 rules reject.
        let convert = limits.retention.compacts()
            && recovered_schema == Some(ROUTING_STATE_SCHEMA_VERSION)
            && !data.segments.is_empty();
        if !convert {
            write_metadata_value(
                &root,
                &metadata_for(limits, &data.segments, data.snapshot, &salt),
                false,
            )?;
        }
        let store = Self {
            root,
            limits,
            data: Mutex::new(data),
            salt,
            _writer_lock: writer_lock,
        };
        if convert {
            store.convert_schema_four()?;
        }
        Ok(store)
    }

    /// The per-install salt generated at store creation. Never persisted anywhere but the
    /// store's own private, 0600 `salt` file, and never sent anywhere. Callers use it to derive a
    /// task reference through `bowline_core::routing::task_reference` rather than loading it
    /// themselves.
    pub fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    pub fn decide(
        &self,
        task_id: &str,
        step_id: u64,
        route_digest: &str,
        profile: &StageRoutingProfile,
        signals: Vec<RoutingSignal>,
    ) -> Result<RoutingStoredDecision, RoutingStateError> {
        self.decide_with_source(
            task_id,
            step_id,
            route_digest,
            profile,
            signals,
            RoutingDecisionSourceV3::TrustedImmediatePeer,
        )
    }

    pub fn decide_with_source(
        &self,
        task_id: &str,
        step_id: u64,
        route_digest: &str,
        profile: &StageRoutingProfile,
        signals: Vec<RoutingSignal>,
        source: RoutingDecisionSourceV3,
    ) -> Result<RoutingStoredDecision, RoutingStateError> {
        self.decide_with_context(
            task_id,
            step_id,
            route_digest,
            profile,
            signals,
            source,
            None,
            None,
        )
    }

    /// Commit trusted context and epoch together with the selected step.
    #[allow(clippy::too_many_arguments)]
    pub fn decide_with_context(
        &self,
        task_id: &str,
        step_id: u64,
        route_digest: &str,
        profile: &StageRoutingProfile,
        signals: Vec<RoutingSignal>,
        source: RoutingDecisionSourceV3,
        context_tokens: Option<u64>,
        epoch: impl Into<StepEpoch>,
    ) -> Result<RoutingStoredDecision, RoutingStateError> {
        let epoch = epoch.into();
        let prefix_epoch = match epoch {
            StepEpoch::Legacy => None,
            StepEpoch::V2(value) => value,
        };
        let context_tokens = if prefix_epoch.is_some() {
            context_tokens
        } else {
            profile
                .cache_guard
                .and_then(|guard| guard.max_switch_context_tokens)
                .and(context_tokens)
        };
        if step_id == 0 || signals.len() > MAX_REQUEST_SIGNALS || route_digest.is_empty() {
            return Err(RoutingStateError::Invalid);
        }
        let task_ref =
            task_reference(&self.salt, task_id).map_err(|_| RoutingStateError::Invalid)?;
        let current = RoutingStep { signals };
        current.validate().map_err(|_| RoutingStateError::Invalid)?;
        let profile_digest = profile.digest();
        let mut data = self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if data.failed {
            return Err(RoutingStateError::WriterFailure);
        }
        let compacts = self.limits.retention.compacts();
        let mut compacted = false;
        if !data.tasks.contains_key(&task_ref) && self.compaction_due(&data, &task_ref) {
            self.compact_or_fail(&mut data, &task_ref)?;
            compacted = true;
        }
        let now = now_unix_ms();
        let mut resumed = false;
        match data.tasks.get(&task_ref) {
            None if data.tasks.len() >= self.limits.max_active_tasks => {
                data.capacity_exhausted = true;
                return Err(RoutingStateError::Capacity);
            }
            Some(task) if step_id <= task.last_step() => {
                // A step that retention removed can no longer be compared, so it conflicts.
                let Some(prior) = task.record(step_id) else {
                    return Err(RoutingStateError::StepConflict);
                };
                // The source is part of the step identity: the local decision API and the
                // inference path never silently reuse each other's commitment.
                if prior.route_digest == route_digest
                    && prior.profile_digest == profile_digest
                    && prior.signals == current.signals
                    && prior.prefix_epoch == prefix_epoch
                    && prior.context_tokens == context_tokens
                    && prior.source == source
                {
                    let decision = RoutingStoredDecision {
                        task_ref: task_ref.clone(),
                        step_id,
                        profile_digest: prior.profile_digest.clone(),
                        target: prior.target,
                        reason: prior.reason,
                        source: prior.source,
                        state_digest: prior.state_digest.clone(),
                        decision_digest: prior.decision_digest.clone(),
                        replayed: true,
                        recent_window: None,
                        lifetime_id: task.lifetime_id,
                    };
                    touch(&mut data, &task_ref, now);
                    return Ok(decision);
                }
                return Err(RoutingStateError::StepConflict);
            }
            Some(task) if task.next_step() != Some(step_id) => {
                return Err(RoutingStateError::StepConflict);
            }
            Some(_) => {}
            None if step_id == 1 => {}
            // Under retention an unknown task past step 1 is a task that was evicted, or a stale
            // retry of one.
            None if compacts => resumed = true,
            None => return Err(RoutingStateError::StepConflict),
        }
        // Under retention an absent task may be an evicted one that returns at any step, step 1
        // included. It starts fresh with no prior progress and never selects efficient.
        let epoch_advanced = match (data.tasks.get(&task_ref), prefix_epoch) {
            (Some(task), Some(epoch)) if epoch != task.last_committed_prefix_epoch => {
                if task.last_committed_prefix_epoch.checked_add(1) != Some(epoch) {
                    return Err(RoutingStateError::StepConflict);
                }
                true
            }
            _ => false,
        };
        if !compacted && self.compaction_due(&data, &task_ref) {
            self.compact_or_fail(&mut data, &task_ref)?;
            compacted = true;
        }
        let fresh_start = (compacts
            || matches!(epoch, StepEpoch::V2(_))
            || profile
                .cache_guard
                .is_some_and(|g| g.compaction_epoch_guard.is_some()))
            && !data.tasks.contains_key(&task_ref);
        let task = data.tasks.get(&task_ref);
        let records = task.map(|task| task.records.as_slice()).unwrap_or_default();
        let pruned = task.map(|task| task.pruned).unwrap_or_default();
        let prior_steps = records
            .iter()
            .map(|record| RoutingStep {
                signals: record.signals.clone(),
            })
            .collect::<Vec<_>>();
        let prior_targets = records
            .iter()
            .map(|record| record.target)
            .collect::<Vec<_>>();
        let prior_candidate_dispatched = records
            .last()
            .is_some_and(|last| data.candidate_dispatched.get(&task_ref) == Some(&last.step_id));
        let selection = select_stage_with_epoch(
            profile,
            pruned,
            &prior_steps,
            &prior_targets,
            &current,
            context_tokens,
            prior_candidate_dispatched,
            epoch_advanced,
        )
        .map_err(|_| RoutingStateError::Invalid)?;
        let recent_window = RecentWindowSummary::from_steps(
            recent_window_steps(profile, &prior_steps, &current)
                .map(|step| step.signals.as_slice()),
        );
        let RoutingSelection { target, reason } = if fresh_start
            && (selection.target == RoutingTarget::Efficient
                || selection.reason.is_cache_guard_block())
        {
            RoutingSelection {
                target: RoutingTarget::Capable,
                reason: RoutingReason::DefaultCapable,
            }
        } else {
            selection
        };
        let prior_state = match task {
            Some(task) => task.last_state(),
            None if resumed => RESUMED_STATE,
            None => EMPTY_STATE,
        };
        let state_digest = state_digest(StateDigestInput {
            prior_state,
            task_ref: &task_ref,
            step_id,
            route_digest,
            profile_digest: &profile_digest,
            signals: &current.signals,
            target,
            reason,
            source,
            context_tokens,
            prefix_epoch,
        });
        let decision_digest = digest(
            b"bowline.routing.decision.v1",
            &(
                &task_ref,
                step_id,
                route_digest,
                &profile_digest,
                target,
                reason,
                source,
                &state_digest,
            ),
        );
        let record = StoredRecord {
            task_ref: task_ref.clone(),
            step_id,
            route_digest: route_digest.into(),
            profile_digest: profile_digest.clone(),
            signals: current.signals,
            target,
            reason,
            source,
            state_digest: state_digest.clone(),
            decision_digest: decision_digest.clone(),
            context_tokens,
            prefix_epoch,
        };
        // The rollback journal is the first durable mutation. It names both the old committed
        // prefix and the exact next prefix, so a failed call can never become a later decision.
        let mut planned = planned_segments(&record, self.limits, &data.segments, data.snapshot);
        // Compaction keeps this task and its selection inputs, so the record stays valid.
        if planned == Err(RoutingStateError::Capacity)
            && compacts
            && !compacted
            && !data.segments.is_empty()
        {
            self.compact_or_fail(&mut data, &task_ref)?;
            planned = planned_segments(&record, self.limits, &data.segments, data.snapshot);
        }
        let segments = match planned {
            Ok(segments) => segments,
            Err(RoutingStateError::Capacity) => {
                data.capacity_exhausted = true;
                return Err(RoutingStateError::Capacity);
            }
            Err(_) => {
                data.failed = true;
                return Err(RoutingStateError::WriterFailure);
            }
        };
        let mut journal = MetadataCommitJournal {
            schema_version: METADATA_COMMIT_JOURNAL_SCHEMA_VERSION,
            phase: MetadataCommitPhase::Rollback,
            committed: metadata_for(self.limits, &data.segments, data.snapshot, &self.salt),
            pending: metadata_for(self.limits, &segments, data.snapshot, &self.salt),
        };
        if write_metadata_commit_journal(&self.root, &journal)
            .and_then(|_| fail_metadata_at(MetadataFailurePoint::BeforeSegmentMutation))
            .is_err()
        {
            data.failed = true;
            return Err(RoutingStateError::WriterFailure);
        }
        if append_record(
            &self.root,
            &record,
            self.limits,
            &data.segments,
            data.snapshot,
        )
        .and_then(|actual| {
            if actual == segments {
                Ok(())
            } else {
                Err(RoutingStateError::Corrupt)
            }
        })
        .and_then(|_| fail_metadata_at(MetadataFailurePoint::AfterFrameSync))
        .and_then(|_| write_metadata_value(&self.root, &journal.pending, false))
        .and_then(|_| fail_metadata_at(MetadataFailurePoint::AfterMetadataPublish))
        .is_err()
        {
            data.failed = true;
            return Err(RoutingStateError::WriterFailure);
        }
        // From this marker onward the decision is durable and must be returned. Cleanup errors
        // are deliberately non-fatal: recovery accepts the committed marker and repeats cleanup.
        journal.phase = MetadataCommitPhase::Committed;
        if write_metadata_commit_journal_value(&self.root, &journal).is_err() {
            data.failed = true;
            return Err(RoutingStateError::WriterFailure);
        }
        let _ = fail_metadata_at(MetadataFailurePoint::AfterCommittedMarker);
        let _ = fs::remove_file(self.root.join(METADATA_COMMIT_JOURNAL));
        let _ = fail_metadata_at(MetadataFailurePoint::AfterJournalUnlink);
        let _ = sync_directory(&self.root);
        data.segments = segments;
        if !data.tasks.contains_key(&task_ref) {
            let base_state = if resumed { RESUMED_STATE } else { EMPTY_STATE };
            data.insert_task(task_ref.clone(), TaskState::new(step_id - 1, base_state));
        }
        let task = data
            .tasks
            .get_mut(&task_ref)
            .expect("the task was inserted");
        if let Some(epoch) = prefix_epoch {
            task.last_committed_prefix_epoch = epoch;
        }
        task.records.push(record);
        // Retention bounds the window at every commit, so replay and conflicts do not depend on
        // when the last compaction ran.
        if compacts {
            task.retain_recent_window();
        }
        let lifetime_id = task.lifetime_id;
        touch(&mut data, &task_ref, now);
        data.capacity_exhausted = false;
        Ok(RoutingStoredDecision {
            task_ref,
            step_id,
            profile_digest,
            target,
            reason,
            source,
            state_digest,
            decision_digest,
            replayed: false,
            recent_window: Some(recent_window),
            lifetime_id,
        })
    }

    fn compaction_due(&self, data: &StateData, task_ref: &str) -> bool {
        let RoutingRetention::CompactLruTtl {
            compact_at_segment_ratio_ppm,
            ..
        } = self.limits.retention
        else {
            return false;
        };
        if !data.tasks.contains_key(task_ref) && data.tasks.len() >= self.limits.max_active_tasks {
            return true;
        }
        let used = data
            .segments
            .iter()
            .map(|segment| u128::from(segment.bytes))
            .sum::<u128>();
        let capacity = u128::from(self.limits.segment_bytes) * u128::from(self.limits.max_segments);
        used * 1_000_000 >= capacity * u128::from(compact_at_segment_ratio_ppm)
    }

    /// Any compaction error fails the writer closed. The prior snapshot and log stay committed
    /// until the commit marker, and recovery finishes or rolls back the transition.
    fn compact_or_fail(
        &self,
        data: &mut StateData,
        protect: &str,
    ) -> Result<(), RoutingStateError> {
        match self.compact(data, Compaction::Retain { protect }) {
            Ok(()) => {
                data.compactions_completed_total += 1;
                Ok(())
            }
            Err(_) => {
                data.compactions_failed_total += 1;
                data.failed = true;
                Err(RoutingStateError::WriterFailure)
            }
        }
    }

    /// Replaces the log with a snapshot. A `Retain` compaction first evicts idle tasks, then
    /// least-recently-used tasks down to 75% of `max_active_tasks`; `protect` is the task of the
    /// current request and is never evicted. Every surviving task keeps its recent window.
    fn compact(&self, data: &mut StateData, kind: Compaction<'_>) -> Result<(), RoutingStateError> {
        let RoutingRetention::CompactLruTtl {
            idle_task_ttl_ms, ..
        } = self.limits.retention
        else {
            return Err(RoutingStateError::Invalid);
        };
        let mut by_recency = data.tasks.iter().collect::<Vec<_>>();
        by_recency.sort_by_key(|(_, task)| task.last_seen_seq);
        let mut evicted = BTreeSet::new();
        let committed_schema = match kind {
            Compaction::Retain { protect } => {
                let now = now_unix_ms();
                let target = self.limits.max_active_tasks.saturating_mul(3) / 4;
                evicted = by_recency
                    .iter()
                    .filter(|(task_ref, task)| {
                        task_ref.as_str() != protect
                            && now.saturating_sub(task.last_seen_unix_ms) > idle_task_ttl_ms
                    })
                    .map(|(task_ref, _)| task_ref.as_str())
                    .collect::<BTreeSet<_>>();
                let mut remaining = data.tasks.len() - evicted.len();
                for (task_ref, _) in &by_recency {
                    if remaining <= target {
                        break;
                    }
                    if task_ref.as_str() != protect && evicted.insert(task_ref.as_str()) {
                        remaining -= 1;
                    }
                }
                self.limits.retention.schema_version()
            }
            Compaction::ConvertSchemaFour => ROUTING_STATE_SCHEMA_VERSION,
        };
        let survivors = by_recency
            .iter()
            .filter(|(task_ref, _)| !evicted.contains(task_ref.as_str()))
            .map(|(task_ref, task)| {
                let mut task = (*task).clone();
                task.retain_recent_window();
                ((*task_ref).clone(), task)
            })
            .collect::<Vec<_>>();
        let evicted_count = evicted.len() as u64;
        let generation = match data.snapshot {
            Some(snapshot) => snapshot
                .generation
                .checked_add(1)
                .ok_or(RoutingStateError::Capacity)?,
            None => 1,
        };
        let next_segment = next_segment_index(data.segments.last().map(|s| s.index), data.snapshot)
            .ok_or(RoutingStateError::Capacity)?;
        let bytes = encode_snapshot(generation, &self.salt, &survivors)?;
        let mut crc = Hasher::new();
        crc.update(&bytes);
        let snapshot = SnapshotRef {
            generation,
            bytes: bytes.len() as u64,
            crc32: crc.finalize(),
            next_segment,
        };
        let mut journal = MetadataCommitJournal {
            schema_version: METADATA_COMMIT_JOURNAL_SCHEMA_VERSION,
            phase: MetadataCommitPhase::Rollback,
            committed: StateMetadata {
                schema_version: committed_schema,
                ..metadata_for(self.limits, &data.segments, data.snapshot, &self.salt)
            },
            pending: metadata_for(self.limits, &[], Some(snapshot), &self.salt),
        };
        write_metadata_commit_journal(&self.root, &journal)?;
        write_snapshot(&self.root, generation, &bytes)?;
        write_metadata_value(&self.root, &journal.pending, false)?;
        fail_metadata_at(MetadataFailurePoint::BeforeCompactionJournalCommit)?;
        journal.phase = MetadataCommitPhase::Committed;
        write_metadata_commit_journal_value(&self.root, &journal)?;
        // The snapshot is the committed state from here. A later cleanup error still fails the
        // writer closed, and recovery repeats the cleanup from the committed marker.
        let obsolete_segments = std::mem::take(&mut data.segments);
        let obsolete_snapshot = data.snapshot.replace(snapshot);
        data.tasks = survivors.into_iter().collect();
        let tasks = &data.tasks;
        data.candidate_dispatched
            .retain(|task_ref, _| tasks.contains_key(task_ref));
        data.evicted_tasks_total += evicted_count;
        fail_metadata_at(MetadataFailurePoint::AfterCompactionJournalCommit)?;
        for segment in obsolete_segments {
            remove_obsolete(&segment_path(&self.root, segment.index))?;
        }
        if let Some(old) = obsolete_snapshot {
            remove_obsolete(&snapshot_path(&self.root, old.generation))?;
        }
        sync_directory(&self.root)?;
        fs::remove_file(self.root.join(METADATA_COMMIT_JOURNAL))
            .map_err(|_| RoutingStateError::Io)?;
        sync_directory(&self.root)
    }

    /// Records that the request for an accepted `efficient` step reached the candidate. Only a
    /// confirmed candidate dispatch on an authority-granting route may call this. The fact lives
    /// in memory for this activation only, so recovery never assumes a warm candidate cache.
    /// An unknown task, an unaccepted step, or a `capable` step is ignored. So is a decision from
    /// an earlier lifetime of the task or one whose decision digest differs from the accepted
    /// step: a delayed confirmation never marks a task that replaced an evicted one.
    pub fn record_candidate_dispatch(&self, decision: &RoutingStoredDecision) {
        let mut data = self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let accepted_efficient = decision.target == RoutingTarget::Efficient
            && data.tasks.get(&decision.task_ref).is_some_and(|task| {
                task.lifetime_id == decision.lifetime_id
                    && task.record(decision.step_id).is_some_and(|record| {
                        record.target == RoutingTarget::Efficient
                            && record.decision_digest == decision.decision_digest
                    })
            });
        if !accepted_efficient {
            return;
        }
        let latest = data
            .candidate_dispatched
            .entry(decision.task_ref.clone())
            .or_insert(decision.step_id);
        *latest = (*latest).max(decision.step_id);
    }

    #[cfg(test)]
    pub(crate) fn candidate_dispatched_step(&self, task_ref: &str) -> Option<u64> {
        self.data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .candidate_dispatched
            .get(task_ref)
            .copied()
    }

    /// Moves a validated schema-4 log into a schema-5 snapshot and evicts nothing. Every log
    /// record of a schema-5 store is then written under retention rules.
    fn convert_schema_four(&self) -> Result<(), RoutingStateError> {
        let mut data = self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.compact(&mut data, Compaction::ConvertSchemaFour)
    }

    /// Compacts now, as the decision path does when retention is due. No task is protected.
    #[cfg(test)]
    fn compact_for_test(&self) -> Result<(), RoutingStateError> {
        let mut data = self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if data.failed {
            return Err(RoutingStateError::WriterFailure);
        }
        self.compact_or_fail(&mut data, "")
    }

    #[cfg(test)]
    fn next_segment_for_test(&self) -> u32 {
        let data = self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        next_segment_index(data.segments.last().map(|s| s.index), data.snapshot)
            .expect("segment index in range")
    }

    pub fn active_tasks(&self) -> usize {
        self.data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .tasks
            .len()
    }

    pub fn health(&self) -> RoutingStateHealth {
        let data = self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        RoutingStateHealth {
            ready: !data.failed && !data.capacity_exhausted,
            capacity_exhausted: data.capacity_exhausted,
            active_tasks: data.tasks.len(),
            active_task_capacity: self.limits.max_active_tasks,
            segments: data.segments.len(),
            segment_capacity: self.limits.max_segments,
            evicted_tasks_total: data.evicted_tasks_total,
            compactions_completed_total: data.compactions_completed_total,
            compactions_failed_total: data.compactions_failed_total,
        }
    }
}

impl StateData {
    /// Inserts a task entry under a new lifetime. Returns false if the task already exists.
    fn insert_task(&mut self, task_ref: String, mut task: TaskState) -> bool {
        self.last_lifetime_id += 1;
        task.lifetime_id = self.last_lifetime_id;
        self.tasks.insert(task_ref, task).is_none()
    }
}

#[derive(Debug, Clone, Copy)]
enum Compaction<'a> {
    /// Retention compaction. `protect` is never evicted.
    Retain { protect: &'a str },
    /// The one-time move of a schema-4 log into the first schema-5 snapshot.
    ConvertSchemaFour,
}

fn touch(data: &mut StateData, task_ref: &str, now: u64) {
    let seq = data.next_seq;
    data.next_seq += 1;
    if let Some(task) = data.tasks.get_mut(task_ref) {
        task.last_seen_unix_ms = now;
        task.last_seen_seq = seq;
    }
}

#[cfg(test)]
thread_local! {
    static TEST_NOW_UNIX_MS: Cell<Option<u64>> = const { Cell::new(None) };
}

#[cfg(test)]
fn set_test_now_unix_ms(now: u64) {
    TEST_NOW_UNIX_MS.with(|clock| clock.set(Some(now)));
}

fn now_unix_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = TEST_NOW_UNIX_MS.with(Cell::get) {
        return now;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The index of the next log segment: after the last segment, else the one the snapshot names.
fn next_segment_index(last: Option<u32>, snapshot: Option<SnapshotRef>) -> Option<u32> {
    match last {
        Some(index) => index.checked_add(1),
        None => Some(snapshot.map_or(0, |snapshot| snapshot.next_segment)),
    }
}

struct StateDigestInput<'a> {
    prior_state: &'a str,
    task_ref: &'a str,
    step_id: u64,
    route_digest: &'a str,
    profile_digest: &'a str,
    signals: &'a [RoutingSignal],
    target: RoutingTarget,
    reason: RoutingReason,
    source: RoutingDecisionSourceV3,
    context_tokens: Option<u64>,
    prefix_epoch: Option<u64>,
}

/// One derivation for both the writer and recovery. A record without context tokens keeps the
/// v1 domain and tuple; a record with them uses a separate domain, so the two never collide.
fn state_digest(input: StateDigestInput<'_>) -> String {
    let StateDigestInput {
        prior_state,
        task_ref,
        step_id,
        route_digest,
        profile_digest,
        signals,
        target,
        reason,
        source,
        context_tokens,
        prefix_epoch,
    } = input;
    let base = match context_tokens {
        None => digest(
            b"bowline.routing.state.v1",
            &(
                prior_state,
                task_ref,
                step_id,
                route_digest,
                profile_digest,
                signals,
                target,
                reason,
                source,
            ),
        ),
        Some(tokens) => digest(
            b"bowline.routing.state.v2",
            &(
                prior_state,
                task_ref,
                step_id,
                route_digest,
                profile_digest,
                signals,
                target,
                reason,
                source,
                tokens,
            ),
        ),
    };
    match prefix_epoch {
        Some(epoch) => digest(b"bowline.routing.state.prefix_epoch.v1", &(base, epoch)),
        None => base,
    }
}

fn digest<T: Serialize>(domain: &[u8], value: &T) -> String {
    let bytes = serde_json::to_vec(value).expect("routing digest value is serializable");
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update([0]);
    hash.update(bytes);
    format!("sha256:{:x}", hash.finalize())
}

fn ensure_private_dir(path: &Path) -> Result<(), RoutingStateError> {
    if path.exists() {
        let meta = fs::symlink_metadata(path).map_err(|_| RoutingStateError::Io)?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || meta.permissions().mode() & 0o777 != 0o700
            || meta.uid() != effective_uid()
        {
            return Err(RoutingStateError::UnsafePath);
        }
    } else {
        fs::create_dir_all(path).map_err(|_| RoutingStateError::Io)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| RoutingStateError::Io)?;
    }
    let meta = fs::symlink_metadata(path).map_err(|_| RoutingStateError::Io)?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.permissions().mode() & 0o777 != 0o700
        || meta.uid() != effective_uid()
    {
        return Err(RoutingStateError::UnsafePath);
    }
    Ok(())
}

fn acquire_writer_lock(root: &Path) -> Result<File, RoutingStateError> {
    let path = root.join("writer.lock");
    let file = open_private_file(&path, true, false)?;
    file.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => RoutingStateError::Locked,
        std::fs::TryLockError::Error(_) => RoutingStateError::Io,
    })?;
    Ok(file)
}

fn append_record(
    root: &Path,
    record: &StoredRecord,
    limits: RoutingStateLimits,
    existing: &[SegmentState],
    snapshot: Option<SnapshotRef>,
) -> Result<Vec<SegmentState>, RoutingStateError> {
    let payload = serde_json::to_vec(record).map_err(|_| RoutingStateError::Invalid)?;
    let length = u32::try_from(payload.len()).map_err(|_| RoutingStateError::Invalid)?;
    let mut segments = planned_segments(record, limits, existing, snapshot)?;
    if segments.len() > existing.len() {
        let index = segments.last().expect("planned rotation has segment").index;
        let path = segment_path(root, index);
        let _ = open_private_file(&path, true, true)?;
    }
    let active = segments.last_mut().expect("a segment was allocated");
    let path = segment_path(root, active.index);
    let mut file = open_private_file(&path, true, false)?;
    let mut crc = Hasher::new();
    crc.update(&payload);
    file.seek(SeekFrom::End(0))
        .and_then(|_| file.write_all(&length.to_be_bytes()))
        .and_then(|_| file.write_all(&crc.finalize().to_be_bytes()))
        .and_then(|_| file.write_all(&payload))
        .and_then(|_| file.sync_data())
        .map_err(|_| RoutingStateError::Io)?;
    Ok(segments)
}

fn planned_segments(
    record: &StoredRecord,
    limits: RoutingStateLimits,
    existing: &[SegmentState],
    snapshot: Option<SnapshotRef>,
) -> Result<Vec<SegmentState>, RoutingStateError> {
    let payload = serde_json::to_vec(record).map_err(|_| RoutingStateError::Invalid)?;
    let frame_bytes = u64::try_from(payload.len())
        .map_err(|_| RoutingStateError::Invalid)?
        .checked_add(8)
        .ok_or(RoutingStateError::Invalid)?;
    if frame_bytes > limits.segment_bytes {
        return Err(RoutingStateError::Capacity);
    }
    let mut segments = existing.to_vec();
    let needs_rotation = segments
        .last()
        .is_none_or(|segment| segment.bytes.saturating_add(frame_bytes) > limits.segment_bytes);
    if needs_rotation {
        if segments.len() >= limits.max_segments as usize {
            return Err(RoutingStateError::Capacity);
        }
        let index = next_segment_index(segments.last().map(|segment| segment.index), snapshot)
            .ok_or(RoutingStateError::Capacity)?;
        segments.push(SegmentState { index, bytes: 0 });
    }
    let active = segments.last_mut().expect("a segment was allocated");
    active.bytes = active
        .bytes
        .checked_add(frame_bytes)
        .ok_or(RoutingStateError::Capacity)?;
    Ok(segments)
}

/// Returns the recovered state and the schema of the metadata it was recovered from.
fn recover(
    root: &Path,
    limits: RoutingStateLimits,
    salt: &[u8; 32],
) -> Result<(StateData, Option<u32>), RoutingStateError> {
    cleanup_orphan_temps(root)?;
    if let Some(journal) = load_metadata_commit_journal(root, limits, salt)? {
        recover_metadata_journal(root, limits, &journal, salt)?;
    }
    let metadata = load_metadata(root, limits, salt)?;
    if metadata.as_ref().is_some_and(|metadata| {
        metadata.schema_version == ROUTING_STATE_RETENTION_SCHEMA_VERSION
            && !limits.retention.compacts()
    }) {
        return Err(RoutingStateError::RetentionModeDowngrade);
    }
    let schema = metadata.as_ref().map(|metadata| metadata.schema_version);
    // Each log is replayed under the rules of the schema that wrote it. Only schema 5 accepts a
    // task that starts past step 1, and it rejects a first step that selects efficient.
    let retention_rules = schema == Some(ROUTING_STATE_RETENTION_SCHEMA_VERSION);
    let snapshot = metadata.as_ref().and_then(|metadata| metadata.snapshot);
    // Exactly the committed snapshot may exist. Any other one was never committed, or its
    // transition left no journal behind to finish it.
    let snapshots = snapshot_paths(root)?;
    if snapshots.len() > 1
        || snapshots.first().map(|(generation, _)| *generation)
            != snapshot.map(|snapshot| snapshot.generation)
    {
        return Err(RoutingStateError::Corrupt);
    }
    let mut paths = segment_paths(root)?;
    if paths.len() > limits.max_segments as usize {
        return Err(RoutingStateError::Capacity);
    }
    paths.sort_by_key(|(index, _)| *index);
    let first_index = metadata
        .as_ref()
        .and_then(|metadata| metadata.segments.first().map(|segment| segment.index))
        .unwrap_or_else(|| snapshot.map_or(0, |snapshot| snapshot.next_segment));
    if paths
        .iter()
        .enumerate()
        .any(|(position, (index, _))| u64::from(*index) != u64::from(first_index) + position as u64)
    {
        return Err(RoutingStateError::Corrupt);
    }
    let mut data = StateData::default();
    if let Some(snapshot) = snapshot {
        load_snapshot(root, limits, snapshot, salt, &mut data)?;
    }
    let committed = metadata
        .as_ref()
        .map(|metadata| metadata.segments.as_slice())
        .unwrap_or(&[]);
    if metadata.is_some() && paths.len() > committed.len() {
        // A failed rotation may have created a new uncommitted segment. Keeping the gateway
        // unavailable is safer than ever replaying a decision which the caller did not receive.
        return Err(RoutingStateError::Corrupt);
    }
    let now = now_unix_ms();
    // Metadata is the sole durable commit point. Frames beyond the recorded byte boundary were
    // never returned to a caller, including the case where the metadata rename failed after a
    // segment sync. They must not become decisions after restart.
    for (position, segment) in committed.iter().enumerate() {
        let Some((index, path)) = paths.get(position) else {
            return Err(RoutingStateError::Corrupt);
        };
        if *index != segment.index {
            return Err(RoutingStateError::Corrupt);
        }
        // Check the descriptor-reported length before allocation or read. A hostile regular file
        // with a huge logical size must fail closed without asking the allocator to materialize it.
        let descriptor_len = fs::metadata(path).map_err(|_| RoutingStateError::Io)?.len();
        if descriptor_len > limits.segment_bytes {
            return Err(RoutingStateError::Corrupt);
        }
        let capacity = usize::try_from(descriptor_len).map_err(|_| RoutingStateError::Corrupt)?;
        let mut bytes = Vec::with_capacity(capacity);
        open_private_file(path, false, false)?
            .read_to_end(&mut bytes)
            .map_err(|_| RoutingStateError::Io)?;
        if segment.bytes > limits.segment_bytes || (bytes.len() as u64) < segment.bytes {
            return Err(RoutingStateError::Corrupt);
        }
        if bytes.len() as u64 > segment.bytes {
            if position + 1 != committed.len() {
                return Err(RoutingStateError::Corrupt);
            }
            repair_torn_tail(path, segment.bytes)?;
        }
        bytes.truncate(segment.bytes as usize);
        let (records, committed_bytes, torn) = decode_segment(&bytes)?;
        if torn {
            return Err(RoutingStateError::Corrupt);
        }
        for record in records {
            let task_ref = record.task_ref.clone();
            if !data.tasks.contains_key(&task_ref) {
                let task = match record.step_id {
                    1 => TaskState::new(0, EMPTY_STATE),
                    // Only retention accepts a task that resumes past step 1.
                    step if retention_rules && step > 1 => TaskState::new(step - 1, RESUMED_STATE),
                    _ => return Err(RoutingStateError::Corrupt),
                };
                // Retention writes the first step of an absent task as capable.
                if retention_rules && record.target != RoutingTarget::Capable {
                    return Err(RoutingStateError::Corrupt);
                }
                data.insert_task(task_ref.clone(), task);
            }
            let task = data
                .tasks
                .get_mut(&task_ref)
                .expect("the task was inserted");
            accept_recovered_record(task, record)?;
            if limits.retention.compacts() {
                task.retain_recent_window();
            }
            touch(&mut data, &task_ref, now);
        }
        data.segments.push(SegmentState {
            index: *index,
            bytes: committed_bytes as u64,
        });
    }
    // A missing metadata file occurs only before the first initialization. A lone final torn
    // tail in that state is the one allowed repair policy.
    if metadata.is_none() {
        if paths.len() > 1 {
            return Err(RoutingStateError::Corrupt);
        }
        if let Some((index, path)) = paths.first() {
            let descriptor_len = fs::metadata(path).map_err(|_| RoutingStateError::Io)?.len();
            if descriptor_len > limits.segment_bytes {
                return Err(RoutingStateError::Corrupt);
            }
            let capacity =
                usize::try_from(descriptor_len).map_err(|_| RoutingStateError::Corrupt)?;
            let mut bytes = Vec::with_capacity(capacity);
            open_private_file(path, false, false)?
                .read_to_end(&mut bytes)
                .map_err(|_| RoutingStateError::Io)?;
            let (records, committed_bytes, torn) = decode_segment(&bytes)?;
            if !torn {
                return Err(RoutingStateError::Corrupt);
            }
            repair_torn_tail(path, committed_bytes as u64)?;
            data.segments.push(SegmentState {
                index: *index,
                bytes: committed_bytes as u64,
            });
            if !records.is_empty() {
                return Err(RoutingStateError::Corrupt);
            }
        }
    }
    if data.tasks.len() > limits.max_active_tasks {
        return Err(RoutingStateError::Capacity);
    }
    if metadata.is_some_and(|metadata| !validate_metadata(&metadata, &data.segments)) {
        return Err(RoutingStateError::Corrupt);
    }
    Ok((data, schema))
}

/// A journal whose snapshot changes records a compaction rather than one appended frame.
fn is_compaction_journal(journal: &MetadataCommitJournal) -> bool {
    journal.pending.snapshot != journal.committed.snapshot
}

fn recover_compaction_journal(
    root: &Path,
    limits: RoutingStateLimits,
    journal: &MetadataCommitJournal,
    current: Option<&StateMetadata>,
    salt: &[u8; 32],
) -> Result<(), RoutingStateError> {
    let Some(pending_snapshot) = journal.pending.snapshot else {
        return Err(RoutingStateError::Corrupt);
    };
    if journal.phase == MetadataCommitPhase::Committed {
        // The snapshot is committed. Finish the unlink of every obsolete file.
        if current != Some(&journal.pending) {
            return Err(RoutingStateError::Corrupt);
        }
        // The prior generation is the only other copy of this history. Keep it until the
        // replacement snapshot is fully valid.
        load_snapshot(
            root,
            limits,
            pending_snapshot,
            salt,
            &mut StateData::default(),
        )?;
        for segment in &journal.committed.segments {
            remove_obsolete(&segment_path(root, segment.index))?;
        }
        if let Some(old) = journal.committed.snapshot {
            remove_obsolete(&snapshot_path(root, old.generation))?;
        }
    } else {
        // Not committed: the prior snapshot and log are intact, so drop the new snapshot.
        if current != Some(&journal.committed) && current != Some(&journal.pending) {
            return Err(RoutingStateError::Corrupt);
        }
        remove_obsolete(&snapshot_path(root, pending_snapshot.generation))?;
        sync_directory(root)?;
        if current != Some(&journal.committed) {
            write_metadata_value(root, &journal.committed, false)?;
        }
    }
    sync_directory(root)?;
    fs::remove_file(root.join(METADATA_COMMIT_JOURNAL)).map_err(|_| RoutingStateError::Io)?;
    sync_directory(root)
}

fn recover_metadata_journal(
    root: &Path,
    limits: RoutingStateLimits,
    journal: &MetadataCommitJournal,
    salt: &[u8; 32],
) -> Result<(), RoutingStateError> {
    let current = load_metadata(root, limits, salt)?;
    if is_compaction_journal(journal) {
        return recover_compaction_journal(root, limits, journal, current.as_ref(), salt);
    }
    if journal.phase == MetadataCommitPhase::Committed {
        if current.as_ref() != Some(&journal.pending) {
            return Err(RoutingStateError::Corrupt);
        }
        fs::remove_file(root.join(METADATA_COMMIT_JOURNAL)).map_err(|_| RoutingStateError::Io)?;
        return sync_directory(root);
    }
    if current.as_ref() != Some(&journal.committed) && current.as_ref() != Some(&journal.pending) {
        return Err(RoutingStateError::Corrupt);
    }

    let mut paths = segment_paths(root)?;
    if paths.len() > limits.max_segments as usize {
        return Err(RoutingStateError::Capacity);
    }
    paths.sort_by_key(|(index, _)| *index);
    let committed = &journal.committed.segments;
    if paths.len() < committed.len()
        || paths
            .iter()
            .zip(committed)
            .any(|((index, _), metadata)| *index != metadata.index)
    {
        return Err(RoutingStateError::Corrupt);
    }
    match paths.get(committed.len()) {
        None if paths.len() == committed.len() => {}
        Some((index, path)) if paths.len() == committed.len() + 1 => {
            let expected = next_segment_index(
                committed.last().map(|segment| segment.index),
                journal.committed.snapshot,
            )
            .ok_or(RoutingStateError::Corrupt)?;
            if *index != expected {
                return Err(RoutingStateError::Corrupt);
            }
            validate_private_regular_file(path)?;
            fs::remove_file(path).map_err(|_| RoutingStateError::Io)?;
            sync_directory(root)?;
        }
        _ => return Err(RoutingStateError::Corrupt),
    }

    if current.as_ref() != Some(&journal.committed) {
        write_metadata_value(root, &journal.committed, false)?;
    }
    fs::remove_file(root.join(METADATA_COMMIT_JOURNAL)).map_err(|_| RoutingStateError::Io)?;
    sync_directory(root)
}

fn validate_record(record: &StoredRecord, prior_state: &str) -> Result<(), RoutingStateError> {
    if record.step_id == 0
        || record.task_ref.len() != "hmac-sha256:".len() + 64
        || !record.task_ref.starts_with("hmac-sha256:")
        || !valid_digest(&record.route_digest)
        || !valid_digest(&record.profile_digest)
        || (RoutingStep {
            signals: record.signals.clone(),
        })
        .validate()
        .is_err()
        || !bowline_core::routing::target_reason_coherent(record.reason, record.target)
    {
        return Err(RoutingStateError::Corrupt);
    }
    let expected_state = state_digest(StateDigestInput {
        prior_state,
        task_ref: &record.task_ref,
        step_id: record.step_id,
        route_digest: &record.route_digest,
        profile_digest: &record.profile_digest,
        signals: &record.signals,
        target: record.target,
        reason: record.reason,
        source: record.source,
        context_tokens: record.context_tokens,
        prefix_epoch: record.prefix_epoch,
    });
    let expected_decision = digest(
        b"bowline.routing.decision.v1",
        &(
            &record.task_ref,
            record.step_id,
            &record.route_digest,
            &record.profile_digest,
            record.target,
            record.reason,
            record.source,
            &record.state_digest,
        ),
    );
    if record.state_digest != expected_state || record.decision_digest != expected_decision {
        return Err(RoutingStateError::Corrupt);
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    // Route/profile digests are produced by the validated enforcement bundle. The state store
    // keeps the representation opaque, but never permits an empty or non-domain value.
    value.starts_with("sha256:") && value.len() > "sha256:".len()
}

fn decode_segment(bytes: &[u8]) -> Result<(Vec<StoredRecord>, usize, bool), RoutingStateError> {
    let (frames, committed, torn) = split_frames(bytes)?;
    let records = frames
        .into_iter()
        .map(|payload| serde_json::from_slice(payload).map_err(|_| RoutingStateError::Corrupt))
        .collect::<Result<Vec<StoredRecord>, _>>()?;
    Ok((records, committed, torn))
}

/// Splits CRC-checked frames. Returns the payloads, the committed byte length, and whether a
/// final frame is torn.
fn split_frames(bytes: &[u8]) -> Result<(Vec<&[u8]>, usize, bool), RoutingStateError> {
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 8 {
            return Ok((records, offset, true));
        }
        let len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("slice length"))
            as usize;
        let expected = u32::from_be_bytes(
            bytes[offset + 4..offset + 8]
                .try_into()
                .expect("slice length"),
        );
        offset += 8;
        let end = offset.checked_add(len).ok_or(RoutingStateError::Corrupt)?;
        if end > bytes.len() {
            return Ok((records, offset - 8, true));
        }
        let payload = &bytes[offset..end];
        offset = end;
        let mut crc = Hasher::new();
        crc.update(payload);
        if crc.finalize() != expected {
            return Err(RoutingStateError::Corrupt);
        }
        records.push(payload);
    }
    Ok((records, offset, false))
}

fn repair_torn_tail(path: &Path, committed_bytes: u64) -> Result<(), RoutingStateError> {
    let file = open_private_file(path, false, false)?;
    file.set_len(committed_bytes)
        .and_then(|_| file.sync_data())
        .map_err(|_| RoutingStateError::Io)
}

fn segment_paths(root: &Path) -> Result<Vec<(u32, PathBuf)>, RoutingStateError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(root).map_err(|_| RoutingStateError::Io)? {
        let entry = entry.map_err(|_| RoutingStateError::Io)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(RoutingStateError::UnsafePath)?;
        if let Some(index) = parse_segment_name(name) {
            let path = entry.path();
            validate_private_regular_file(&path)?;
            paths.push((index, path));
        } else if name == "writer.lock"
            || name == "metadata.json"
            || name == METADATA_COMMIT_JOURNAL
            || name == "salt"
            || parse_snapshot_name(name).is_some()
            || is_snapshot_temp(name)
            || is_metadata_temp(name)
            || is_journal_temp(name)
            || is_salt_temp(name)
        {
            validate_private_regular_file(&entry.path())?;
        } else {
            return Err(RoutingStateError::UnsafePath);
        }
    }
    Ok(paths)
}

fn snapshot_paths(root: &Path) -> Result<Vec<(u64, PathBuf)>, RoutingStateError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(root).map_err(|_| RoutingStateError::Io)? {
        let entry = entry.map_err(|_| RoutingStateError::Io)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(RoutingStateError::UnsafePath)?;
        if let Some(generation) = parse_snapshot_name(name) {
            let path = entry.path();
            validate_private_regular_file(&path)?;
            paths.push((generation, path));
        }
    }
    Ok(paths)
}

fn segment_path(root: &Path, index: u32) -> PathBuf {
    root.join(format!("segment-{index:020}.log"))
}

fn parse_segment_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("segment-")?.strip_suffix(".log")?;
    (digits.len() == 20 && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| digits.parse().ok())?
}

fn open_private_file(
    path: &Path,
    create: bool,
    exclusive: bool,
) -> Result<File, RoutingStateError> {
    match fs::symlink_metadata(path) {
        Ok(_) => validate_private_regular_file(path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(RoutingStateError::Io),
    }
    let open = |create_new| {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(create_new)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        options.open(path)
    };
    let (file, created) = if exclusive {
        (open(true).map_err(|_| RoutingStateError::Io)?, true)
    } else {
        match open(false) {
            Ok(file) => (file, false),
            Err(error) if create && error.kind() == std::io::ErrorKind::NotFound => {
                (open(true).map_err(|_| RoutingStateError::Io)?, true)
            }
            Err(_) => return Err(RoutingStateError::Io),
        }
    };
    if created {
        let result = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        if result != 0 {
            return Err(RoutingStateError::Io);
        }
    }
    validate_private_regular_file(path)?;
    Ok(file)
}

fn validate_private_regular_file(path: &Path) -> Result<(), RoutingStateError> {
    let meta = fs::symlink_metadata(path).map_err(|_| RoutingStateError::Io)?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || meta.permissions().mode() & 0o777 != 0o600
        || meta.uid() != effective_uid()
        || meta.nlink() != 1
    {
        return Err(RoutingStateError::UnsafePath);
    }
    Ok(())
}

// Both `StateMetadata` and `MetadataCommitJournal` carry `deny_unknown_fields`, so a strict parse
// of a directory written by a genuinely newer build (one that added a field along with its schema
// bump) fails on the unknown field before the version is ever compared, and the resulting
// `Corrupt` reads as "safe to reset" rather than "must not be deleted". These probes read only the
// version fields, ignoring anything else present, so the direction check always runs first.
#[derive(Deserialize)]
struct MetadataSchemaProbe {
    schema_version: u32,
}

#[derive(Deserialize)]
struct JournalSchemaProbe {
    schema_version: u32,
}

/// Reads the `StateMetadata` schema version embedded in a commit journal's `committed` and
/// `pending` snapshots, once the envelope's own `schema_version` is already confirmed equal to
/// `METADATA_COMMIT_JOURNAL_SCHEMA_VERSION`. Kept separate from `JournalSchemaProbe` so a future
/// envelope revision that renames `committed` or `pending` fails only after the direction check
/// on the envelope version has already run, not before.
#[derive(Deserialize)]
struct JournalMetadataSchemaProbe {
    committed: MetadataSchemaProbe,
    pending: MetadataSchemaProbe,
}

fn load_metadata(
    root: &Path,
    limits: RoutingStateLimits,
    salt: &[u8; 32],
) -> Result<Option<StateMetadata>, RoutingStateError> {
    let path = root.join("metadata.json");
    if !path.exists() {
        return Ok(None);
    }
    let bytes = read_private_bounded(&path, max_metadata_bytes(limits))?;
    let probe: MetadataSchemaProbe =
        serde_json::from_slice(&bytes).map_err(|_| RoutingStateError::Corrupt)?;
    check_schema_direction(probe.schema_version)?;
    let metadata: StateMetadata =
        serde_json::from_slice(&bytes).map_err(|_| RoutingStateError::Corrupt)?;
    if !metadata_shape_is_valid(&metadata) {
        return Err(RoutingStateError::Corrupt);
    }
    if metadata.salt_digest != salt_fingerprint(salt) {
        return Err(RoutingStateError::SaltFingerprintMismatch);
    }
    Ok(Some(metadata))
}

fn load_metadata_commit_journal(
    root: &Path,
    limits: RoutingStateLimits,
    salt: &[u8; 32],
) -> Result<Option<MetadataCommitJournal>, RoutingStateError> {
    let path = root.join(METADATA_COMMIT_JOURNAL);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = read_private_bounded(&path, max_journal_bytes(limits))?;
    let envelope: JournalSchemaProbe =
        serde_json::from_slice(&bytes).map_err(|_| RoutingStateError::Corrupt)?;
    check_journal_schema_direction(envelope.schema_version)?;
    let probe: JournalMetadataSchemaProbe =
        serde_json::from_slice(&bytes).map_err(|_| RoutingStateError::Corrupt)?;
    check_schema_direction(probe.committed.schema_version)?;
    check_schema_direction(probe.pending.schema_version)?;
    let journal: MetadataCommitJournal =
        serde_json::from_slice(&bytes).map_err(|_| RoutingStateError::Corrupt)?;
    if !metadata_shape_is_valid(&journal.committed)
        || !metadata_shape_is_valid(&journal.pending)
        || !metadata_commit_is_coherent(&journal.committed, &journal.pending)
    {
        return Err(RoutingStateError::Corrupt);
    }
    let expected = salt_fingerprint(salt);
    if journal.committed.salt_digest != expected || journal.pending.salt_digest != expected {
        return Err(RoutingStateError::SaltFingerprintMismatch);
    }
    Ok(Some(journal))
}

/// A store written under an older schema used an unkeyed task reference; its history is unreadable
/// under a salted derivation, and the one-time fix (delete the directory) is safe. A store written
/// under a *newer* schema is not something an older build may ever delete: a canary rollback to
/// this build must fail closed and say so distinctly, rather than repeat the older message and
/// invite an operator to destroy durable history the newer build could still read.
fn check_schema_direction(schema_version: u32) -> Result<(), RoutingStateError> {
    if schema_version == ROUTING_STATE_RETENTION_SCHEMA_VERSION {
        return Ok(());
    }
    check_schema_direction_against(schema_version, ROUTING_STATE_SCHEMA_VERSION)
}

/// Schema 5 is readable only under `compact-lru-ttl`. The judgment runs before the salt is
/// loaded, like the direction check.
fn check_retention_mode(
    schema_version: u32,
    limits: RoutingStateLimits,
) -> Result<(), RoutingStateError> {
    if schema_version == ROUTING_STATE_RETENTION_SCHEMA_VERSION && !limits.retention.compacts() {
        return Err(RoutingStateError::RetentionModeDowngrade);
    }
    Ok(())
}

/// Classifies the on-disk schema before the salt is ever loaded or minted, so that judgment does
/// not depend on the accident of whether this directory's `salt` file also happens to be present.
/// Reads `metadata.json` permissively if it exists; a directory with history but no `metadata.json`
/// exists only mid-way through the very first successful `open`, which never itself needs this
/// check, so falling back to the commit journal covers the one remaining case: a crash after the
/// journal was written but before `metadata.json` was restored. The journal branch mirrors
/// `load_metadata_commit_journal` exactly — envelope direction first, then `committed` and
/// `pending` both — so a future envelope revision that renames either field is classified by the
/// envelope check alone, never flattened into `Corrupt` by a strict shape it hasn't earned yet.
/// Finds no version at all only for a genuinely empty directory, which falls through unchanged.
fn check_schema_direction_before_salt(
    root: &Path,
    limits: RoutingStateLimits,
) -> Result<(), RoutingStateError> {
    let metadata_path = root.join("metadata.json");
    if metadata_path.exists() {
        let bytes = read_private_bounded(&metadata_path, max_metadata_bytes(limits))?;
        let probe: MetadataSchemaProbe =
            serde_json::from_slice(&bytes).map_err(|_| RoutingStateError::Corrupt)?;
        check_schema_direction(probe.schema_version)?;
        return check_retention_mode(probe.schema_version, limits);
    }
    let journal_path = root.join(METADATA_COMMIT_JOURNAL);
    if journal_path.exists() {
        let bytes = read_private_bounded(&journal_path, max_journal_bytes(limits))?;
        let envelope: JournalSchemaProbe =
            serde_json::from_slice(&bytes).map_err(|_| RoutingStateError::Corrupt)?;
        check_journal_schema_direction(envelope.schema_version)?;
        let probe: JournalMetadataSchemaProbe =
            serde_json::from_slice(&bytes).map_err(|_| RoutingStateError::Corrupt)?;
        check_schema_direction(probe.committed.schema_version)?;
        check_schema_direction(probe.pending.schema_version)?;
        check_retention_mode(probe.committed.schema_version, limits)?;
        return check_retention_mode(probe.pending.schema_version, limits);
    }
    Ok(())
}

/// The commit-journal envelope carries its own schema version, independent of the `StateMetadata`
/// version it wraps. It has never needed a second revision, but a directory written by a build
/// that adds one must not be flattened into ordinary `Corrupt` any more than `StateMetadata` is.
const METADATA_COMMIT_JOURNAL_SCHEMA_VERSION: u32 = 1;

/// Unlike `StateMetadata`, the journal envelope has no legacy predecessor: no build has ever
/// written a value other than `METADATA_COMMIT_JOURNAL_SCHEMA_VERSION`, so a value *below* it can
/// only be corruption or tampering (for example a single bit flip turning `"schema_version":1`
/// into `:0`), never a directory predating salted task references. Only a value *above* it means
/// a newer build wrote this journal.
fn check_journal_schema_direction(schema_version: u32) -> Result<(), RoutingStateError> {
    if schema_version > METADATA_COMMIT_JOURNAL_SCHEMA_VERSION {
        return Err(RoutingStateError::NewerRoutingStateSchema);
    }
    if schema_version < METADATA_COMMIT_JOURNAL_SCHEMA_VERSION {
        return Err(RoutingStateError::Corrupt);
    }
    Ok(())
}

fn check_schema_direction_against(
    schema_version: u32,
    expected: u32,
) -> Result<(), RoutingStateError> {
    if schema_version < expected {
        return Err(RoutingStateError::LegacyTaskReferenceSchema);
    }
    if schema_version > expected {
        return Err(RoutingStateError::NewerRoutingStateSchema);
    }
    Ok(())
}

fn max_metadata_bytes(limits: RoutingStateLimits) -> u64 {
    // Every segment entry has a fixed JSON schema and bounded decimal u32/u64 fields. The
    // generous constant leaves room for field names and whitespace without scaling with input.
    // The optional snapshot reference adds one more fixed-shape object.
    512 + u64::from(limits.max_segments) * 96
}

fn max_journal_bytes(limits: RoutingStateLimits) -> u64 {
    192 + max_metadata_bytes(limits).saturating_mul(2)
}

fn read_private_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, RoutingStateError> {
    let mut file = open_private_file(path, false, false)?;
    let metadata = file.metadata().map_err(|_| RoutingStateError::Io)?;
    let length = metadata.len();
    // Use descriptor metadata after O_NOFOLLOW open. A sparse regular file is never a valid
    // metadata object: accepting it would let a tiny allocation claim a huge logical payload.
    // Filesystems that inline small files (btrfs below max_inline, ext4 with inline_data) report
    // zero blocks for a valid metadata object, so only apply the sparse test above one block.
    if length > maximum || (length > 4096 && metadata.blocks().saturating_mul(512) < length) {
        return Err(RoutingStateError::Corrupt);
    }
    let capacity = usize::try_from(length).map_err(|_| RoutingStateError::Corrupt)?;
    let mut bytes = Vec::with_capacity(capacity);
    file.read_to_end(&mut bytes)
        .map_err(|_| RoutingStateError::Io)?;
    if bytes.len() as u64 != length || bytes.len() as u64 > maximum {
        return Err(RoutingStateError::Corrupt);
    }
    Ok(bytes)
}

fn metadata_shape_is_valid(metadata: &StateMetadata) -> bool {
    let snapshot_is_valid = match metadata.snapshot {
        None => true,
        Some(snapshot) => {
            metadata.schema_version == ROUTING_STATE_RETENTION_SCHEMA_VERSION
                && snapshot.generation > 0
                && snapshot.bytes > 0
                && metadata
                    .segments
                    .first()
                    .is_none_or(|segment| segment.index == snapshot.next_segment)
        }
    };
    snapshot_is_valid
        && !metadata
            .segments
            .windows(2)
            .any(|window| window[0].index >= window[1].index)
        && metadata.active_segment == metadata.segments.last().map(|segment| segment.index)
}

fn metadata_commit_is_coherent(committed: &StateMetadata, pending: &StateMetadata) -> bool {
    if committed.salt_digest != pending.salt_digest {
        return false;
    }
    if committed.snapshot != pending.snapshot {
        // A compaction keeps the schema. The conversion of a schema-4 log is the one exception.
        let converts = committed.schema_version == ROUTING_STATE_SCHEMA_VERSION
            && committed.snapshot.is_none();
        return (committed.schema_version == pending.schema_version || converts)
            && compaction_is_coherent(committed, pending);
    }
    if committed.schema_version != pending.schema_version {
        return false;
    }
    let committed_segments = &committed.segments;
    let pending_segments = &pending.segments;
    if pending_segments.len() == committed_segments.len() {
        let Some((pending_last, committed_last)) =
            pending_segments.last().zip(committed_segments.last())
        else {
            return false;
        };
        return pending_segments[..pending_segments.len() - 1]
            == committed_segments[..committed_segments.len() - 1]
            && pending_last.index == committed_last.index
            && pending_last.bytes > committed_last.bytes;
    }
    if pending_segments.len() != committed_segments.len() + 1
        || pending_segments[..committed_segments.len()] != committed_segments[..]
    {
        return false;
    }
    let Some(expected_index) = next_segment_index(
        committed_segments.last().map(|segment| segment.index),
        committed.snapshot,
    ) else {
        return false;
    };
    pending_segments
        .last()
        .is_some_and(|segment| segment.index == expected_index && segment.bytes > 0)
}

/// A compaction replaces the whole log with the next snapshot generation.
fn compaction_is_coherent(committed: &StateMetadata, pending: &StateMetadata) -> bool {
    let Some(snapshot) = pending.snapshot else {
        return false;
    };
    let expected_generation = match committed.snapshot {
        Some(prior) => prior.generation.checked_add(1),
        None => Some(1),
    };
    pending.schema_version == ROUTING_STATE_RETENTION_SCHEMA_VERSION
        && pending.segments.is_empty()
        && Some(snapshot.generation) == expected_generation
        && Some(snapshot.next_segment)
            == next_segment_index(
                committed.segments.last().map(|segment| segment.index),
                committed.snapshot,
            )
}

fn validate_metadata(metadata: &StateMetadata, segments: &[SegmentState]) -> bool {
    metadata.segments.len() == segments.len()
        && metadata
            .segments
            .iter()
            .zip(segments)
            .all(|(metadata, segment)| {
                metadata.index == segment.index && metadata.bytes == segment.bytes
            })
}

fn metadata_for(
    limits: RoutingStateLimits,
    segments: &[SegmentState],
    snapshot: Option<SnapshotRef>,
    salt: &[u8; 32],
) -> StateMetadata {
    StateMetadata {
        schema_version: limits.retention.schema_version(),
        segments: segments
            .iter()
            .map(|segment| MetadataSegment {
                index: segment.index,
                bytes: segment.bytes,
            })
            .collect(),
        active_segment: segments.last().map(|segment| segment.index),
        salt_digest: salt_fingerprint(salt),
        snapshot,
    }
}

fn snapshot_path(root: &Path, generation: u64) -> PathBuf {
    root.join(format!("snapshot-{generation:020}.bwl"))
}

fn snapshot_temp_path(root: &Path, generation: u64) -> PathBuf {
    root.join(format!("snapshot-{generation:020}.bwl.tmp"))
}

fn parse_snapshot_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("snapshot-")?.strip_suffix(".bwl")?;
    (digits.len() == 20 && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| digits.parse().ok())?
}

fn is_snapshot_temp(name: &str) -> bool {
    name.strip_suffix(".tmp")
        .and_then(parse_snapshot_name)
        .is_some()
}

fn encode_frame(bytes: &mut Vec<u8>, payload: &[u8]) -> Result<(), RoutingStateError> {
    let length = u32::try_from(payload.len()).map_err(|_| RoutingStateError::Invalid)?;
    let mut crc = Hasher::new();
    crc.update(payload);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&crc.finalize().to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(())
}

/// A header frame, then one frame per task in least-recently-used order.
fn encode_snapshot(
    generation: u64,
    salt: &[u8; 32],
    tasks: &[(String, TaskState)],
) -> Result<Vec<u8>, RoutingStateError> {
    let header = SnapshotHeader {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        generation,
        salt_digest: salt_fingerprint(salt),
        tasks: tasks.len() as u64,
    };
    let mut bytes = Vec::new();
    encode_frame(
        &mut bytes,
        &serde_json::to_vec(&header).map_err(|_| RoutingStateError::Invalid)?,
    )?;
    for (task_ref, task) in tasks {
        let entry = SnapshotTask {
            base_epoch: (task.base_epoch != 0).then_some(task.base_epoch),
            task_ref: task_ref.clone(),
            base_step: task.base_step,
            base_state: task.base_state.clone(),
            pruned: task.pruned,
            last_seen_unix_ms: task.last_seen_unix_ms,
            records: task.records.clone(),
        };
        encode_frame(
            &mut bytes,
            &serde_json::to_vec(&entry).map_err(|_| RoutingStateError::Invalid)?,
        )?;
    }
    Ok(bytes)
}

/// `snapshot-<gen>.bwl.tmp`, then `fsync`, then an atomic rename and a directory `fsync`.
fn write_snapshot(root: &Path, generation: u64, bytes: &[u8]) -> Result<(), RoutingStateError> {
    let temporary = snapshot_temp_path(root, generation);
    let destination = snapshot_path(root, generation);
    if fs::symlink_metadata(&destination).is_ok() {
        return Err(RoutingStateError::Corrupt);
    }
    let mut file = open_private_file(&temporary, true, true)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| RoutingStateError::Io)?;
    fail_metadata_at(MetadataFailurePoint::BeforeSnapshotRename)?;
    fs::rename(&temporary, &destination).map_err(|_| RoutingStateError::Io)?;
    sync_directory(root)
}

/// Unlinks a file that a committed transition made obsolete. An absent file was already removed
/// by an earlier attempt.
fn remove_obsolete(path: &Path) -> Result<(), RoutingStateError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            validate_private_regular_file(path)?;
            fs::remove_file(path).map_err(|_| RoutingStateError::Io)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(RoutingStateError::Io),
    }
}

fn max_snapshot_bytes(limits: RoutingStateLimits) -> u64 {
    // Every task frame holds at most `MAX_RECENT_WINDOW` records, and every record frame fits
    // one segment. The bound is loose; it only stops a hostile size before allocation.
    (limits.max_active_tasks as u64)
        .saturating_mul(MAX_RECENT_WINDOW as u64 + 1)
        .saturating_mul(limits.segment_bytes)
        .saturating_add(4096)
}

fn load_snapshot(
    root: &Path,
    limits: RoutingStateLimits,
    snapshot: SnapshotRef,
    salt: &[u8; 32],
    data: &mut StateData,
) -> Result<(), RoutingStateError> {
    if snapshot.bytes == 0 || snapshot.bytes > max_snapshot_bytes(limits) {
        return Err(RoutingStateError::Corrupt);
    }
    let bytes = read_private_bounded(&snapshot_path(root, snapshot.generation), snapshot.bytes)?;
    let mut crc = Hasher::new();
    crc.update(&bytes);
    if bytes.len() as u64 != snapshot.bytes || crc.finalize() != snapshot.crc32 {
        return Err(RoutingStateError::Corrupt);
    }
    let (frames, _, torn) = split_frames(&bytes)?;
    let Some((header, entries)) = frames.split_first() else {
        return Err(RoutingStateError::Corrupt);
    };
    if torn {
        return Err(RoutingStateError::Corrupt);
    }
    let header: SnapshotHeader =
        serde_json::from_slice(header).map_err(|_| RoutingStateError::Corrupt)?;
    if header.schema_version != SNAPSHOT_SCHEMA_VERSION
        || header.generation != snapshot.generation
        || header.tasks != entries.len() as u64
        || entries.len() > limits.max_active_tasks
    {
        return Err(RoutingStateError::Corrupt);
    }
    if header.salt_digest != salt_fingerprint(salt) {
        return Err(RoutingStateError::SaltFingerprintMismatch);
    }
    for entry in entries {
        let entry: SnapshotTask =
            serde_json::from_slice(entry).map_err(|_| RoutingStateError::Corrupt)?;
        let task = validate_snapshot_task(entry.clone())?;
        let seq = data.next_seq;
        data.next_seq += 1;
        let task = TaskState {
            last_seen_unix_ms: entry.last_seen_unix_ms,
            last_seen_seq: seq,
            ..task
        };
        if !data.insert_task(entry.task_ref, task) {
            return Err(RoutingStateError::Corrupt);
        }
    }
    data.snapshot = Some(snapshot);
    Ok(())
}

fn validate_snapshot_task(entry: SnapshotTask) -> Result<TaskState, RoutingStateError> {
    let fresh = entry.pruned == PrunedRoutingHistory::default();
    let base_is_coherent = match entry.base_state.as_str() {
        EMPTY_STATE => entry.base_step == 0 && fresh,
        RESUMED_STATE => entry.base_step > 0 && fresh,
        digest => {
            valid_digest(digest)
                && entry.base_step > 0
                && entry.pruned.validate()
                && entry.pruned.last_target.is_some()
                && entry.pruned.switches <= entry.base_step
                && entry
                    .pruned
                    .steps_since_efficient
                    .is_none_or(|steps| steps < entry.base_step)
        }
    };
    if (fresh && entry.base_epoch.is_some())
        || !base_is_coherent
        || entry.records.is_empty()
        || entry.records.len() > MAX_RECENT_WINDOW
        || entry.records[0].task_ref != entry.task_ref
    {
        return Err(RoutingStateError::Corrupt);
    }
    let mut task = TaskState {
        base_epoch: entry.base_epoch.unwrap_or_default(),
        last_committed_prefix_epoch: entry.base_epoch.unwrap_or_default(),
        pruned: entry.pruned,
        ..TaskState::new(entry.base_step, &entry.base_state)
    };
    for record in entry.records {
        accept_recovered_record(&mut task, record)?;
    }
    Ok(task)
}

/// Appends a recovered record after checking its step, its state chain, and its target.
fn accept_recovered_record(
    task: &mut TaskState,
    record: StoredRecord,
) -> Result<(), RoutingStateError> {
    if task.next_step() != Some(record.step_id)
        || task
            .records
            .first()
            .is_some_and(|first| first.task_ref != record.task_ref)
    {
        return Err(RoutingStateError::Corrupt);
    }
    // A resumed step starts without history and never selects efficient.
    if task.records.is_empty()
        && task.base_state == RESUMED_STATE
        && record.target != RoutingTarget::Capable
    {
        return Err(RoutingStateError::Corrupt);
    }
    validate_record(&record, task.last_state())?;
    if let Some(epoch) = record.prefix_epoch {
        let first = task.records.is_empty() && task.pruned.last_target.is_none();
        if !first
            && epoch != task.last_committed_prefix_epoch
            && task.last_committed_prefix_epoch.checked_add(1) != Some(epoch)
        {
            return Err(RoutingStateError::Corrupt);
        }
        task.last_committed_prefix_epoch = epoch;
    }
    task.records.push(record);
    Ok(())
}

fn write_metadata_commit_journal(
    root: &Path,
    journal: &MetadataCommitJournal,
) -> Result<(), RoutingStateError> {
    let destination = root.join(METADATA_COMMIT_JOURNAL);
    if destination.exists() {
        return Err(RoutingStateError::Corrupt);
    }
    let bytes = serde_json::to_vec(journal).map_err(|_| RoutingStateError::Io)?;
    let temporary = root.join(format!(".routing-state-journal-{}.tmp", Uuid::new_v4()));
    let mut file = open_private_file(&temporary, true, true)?;
    fail_metadata_at(MetadataFailurePoint::BeforeJournalTempWrite)?;
    let split = bytes.len() / 2;
    file.write_all(&bytes[..split])
        .map_err(|_| RoutingStateError::Io)?;
    fail_metadata_at(MetadataFailurePoint::DuringJournalTempWrite)?;
    file.write_all(&bytes[split..])
        .and_then(|_| file.write_all(b"\n"))
        .map_err(|_| RoutingStateError::Io)?;
    fail_metadata_at(MetadataFailurePoint::AfterJournalTempWrite)?;
    file.sync_all().map_err(|_| RoutingStateError::Io)?;
    fail_metadata_at(MetadataFailurePoint::AfterJournalTempSync)?;
    fs::rename(&temporary, &destination).map_err(|_| RoutingStateError::Io)?;
    fail_metadata_at(MetadataFailurePoint::AfterJournalRename)?;
    sync_directory(root)?;
    fail_metadata_at(MetadataFailurePoint::AfterJournalDirectorySync)
}

fn write_metadata_commit_journal_value(
    root: &Path,
    journal: &MetadataCommitJournal,
) -> Result<(), RoutingStateError> {
    let bytes = serde_json::to_vec(journal).map_err(|_| RoutingStateError::Io)?;
    let destination = root.join(METADATA_COMMIT_JOURNAL);
    validate_private_regular_file(&destination)?;
    let temporary = root.join(format!(".routing-state-journal-{}.tmp", Uuid::new_v4()));
    let mut file = open_private_file(&temporary, true, true)?;
    file.write_all(&bytes)
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .map_err(|_| RoutingStateError::Io)?;
    fs::rename(&temporary, &destination).map_err(|_| RoutingStateError::Io)?;
    sync_directory(root)
}

fn write_metadata_value(
    root: &Path,
    metadata: &StateMetadata,
    _inject_failure: bool,
) -> Result<(), RoutingStateError> {
    let bytes = serde_json::to_vec(&metadata).map_err(|_| RoutingStateError::Io)?;
    let destination = root.join("metadata.json");
    if destination.exists() {
        validate_private_regular_file(&destination)?;
    }
    let temporary = root.join(format!(".routing-state-metadata-{}.tmp", Uuid::new_v4()));
    let mut file = open_private_file(&temporary, true, true)?;
    file.write_all(&bytes)
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .map_err(|_| RoutingStateError::Io)?;
    fs::rename(&temporary, &destination).map_err(|_| RoutingStateError::Io)?;
    sync_directory(root)?;
    Ok(())
}

fn load_or_create_salt(root: &Path) -> Result<[u8; 32], RoutingStateError> {
    let existing = read_salt_file(root)?;
    // A directory with real history (a pending commit journal or a segment file) has something
    // bound to whatever key wrote it, so the salt is judged against that history first, before
    // any early return. A store holding real history and an absent or all-zero salt was written
    // by *this* build — the salt file itself was simply lost, never landed, or was zeroed by a
    // crash mid-rename — so the fix there is to restore it, not to delete history a restored
    // file could have recovered.
    if state_history_exists(root)? {
        return match existing {
            Some(salt) if salt != [0u8; 32] => Ok(salt),
            Some(_) => Err(RoutingStateError::AllZeroRoutingStateSalt),
            None => Err(RoutingStateError::MissingRoutingStateSalt),
        };
    }
    // Nothing here is bound to the old key, under any of the three arms: absent, all-zero, or a
    // valid salt that simply does not match a stale `metadata.json`'s fingerprint (the shape an
    // operator produces restoring a `salt` file backed up from a different install). A stale
    // `metadata.json` (zero segments, but still carrying a prior salt's fingerprint) must be gone
    // before the salt is judged — `recover` runs on the very next line and would otherwise refuse
    // a kept or fresh salt with `SaltFingerprintMismatch`. Unlinking first keeps every crash point
    // safe: after the unlink but before a salt is written, nothing survives to mint over, so a
    // retry repeats the same decision; after `write_salt`, the new salt and the absent metadata
    // agree, so `recover` starts fresh.
    let metadata_path = root.join("metadata.json");
    if metadata_path.exists() {
        fs::remove_file(&metadata_path).map_err(|_| RoutingStateError::Io)?;
        sync_directory(root)?;
    }
    fail_metadata_at(MetadataFailurePoint::AfterStaleMetadataUnlink)?;
    // A valid, non-zero salt is kept rather than replaced: nothing here was bound to it, but it
    // is still a real key, and re-minting for no reason would only make the absent- and all-zero-
    // salt arms special cases instead of the common one.
    if let Some(salt) = existing {
        if salt != [0u8; 32] {
            return Ok(salt);
        }
    }
    let salt = generate_salt()?;
    write_salt(root, &salt)?;
    Ok(salt)
}

/// Real history: a segment file on disk, or a pending commit journal (which, mid-write, may not
/// yet have an on-disk segment). `metadata.json` is deliberately not consulted: records only ever
/// reach disk inside a segment file, `append_record` creates that file eagerly before the frame
/// write, segment files are never removed outside a journalled rollback, and any rollback in
/// flight leaves the journal behind, which the check above already catches. A `metadata.json`
/// listing segments while no segment file exists and no journal is present describes history that
/// does not exist — treating that directory as empty is correct, not a special case, and it also
/// means a `metadata.json` shape this function does not understand (an unknown field, or segments
/// out of order) can never brick this judgment: the file is simply never read here.
fn state_history_exists(root: &Path) -> Result<bool, RoutingStateError> {
    if root.join(METADATA_COMMIT_JOURNAL).exists() {
        return Ok(true);
    }
    for entry in fs::read_dir(root).map_err(|_| RoutingStateError::Io)? {
        let entry = entry.map_err(|_| RoutingStateError::Io)?;
        let name = entry.file_name();
        // A compacted store can hold its whole history in a snapshot and no segment file.
        if name.to_str().is_some_and(|name| {
            parse_segment_name(name).is_some() || parse_snapshot_name(name).is_some()
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A raw, permissive read of the `salt` file: absent, all-zero, or a genuine key. The all-zero
/// judgment is left to the caller, which also needs to know whether real history exists before it
/// can decide whether an all-zero salt is a brick (`AllZeroRoutingStateSalt`) or safe to replace.
fn read_salt_file(root: &Path) -> Result<Option<[u8; 32]>, RoutingStateError> {
    let path = root.join("salt");
    if !path.exists() {
        return Ok(None);
    }
    let bytes = read_private_bounded(&path, 32)?;
    let salt: [u8; 32] = bytes.try_into().map_err(|_| RoutingStateError::Corrupt)?;
    Ok(Some(salt))
}

fn generate_salt() -> Result<[u8; 32], RoutingStateError> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| RoutingStateError::Io)?;
    // A defence against a silently broken source: `getrandom` never returns success without
    // filling `salt`, so 32 zero bytes here means the backend is not actually producing randomness.
    if salt == [0u8; 32] {
        return Err(RoutingStateError::Io);
    }
    Ok(salt)
}

fn write_salt(root: &Path, salt: &[u8; 32]) -> Result<(), RoutingStateError> {
    let destination = root.join("salt");
    let temporary = root.join(format!(".routing-state-salt-{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<(), RoutingStateError> {
        let mut file = open_private_file(&temporary, true, true)?;
        file.write_all(salt)
            .and_then(|_| file.sync_all())
            .map_err(|_| RoutingStateError::Io)?;
        fs::rename(&temporary, &destination).map_err(|_| RoutingStateError::Io)?;
        sync_directory(root)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Detects a replaced or lost `salt` file by binding `metadata.json` to the salt that wrote it.
/// Keyed by the salt itself so recovering the digest requires already holding the salt; it never
/// appears in a log, an error, or a response, and the salt cannot be recovered from it. Prefixed
/// `hmac-sha256:` rather than `sha256:` because it is keyed, matching `task_reference`'s wire
/// naming — an operator diagnosing a mismatch who runs `sha256sum salt` would otherwise find no
/// relation and conclude corruption rather than a replaced salt.
fn salt_fingerprint(salt: &[u8; 32]) -> String {
    let mac = bowline_core::routing::hmac_sha256(salt, b"bowline.routing.salt.v1");
    let mut fingerprint = String::with_capacity("hmac-sha256:".len() + mac.len() * 2);
    fingerprint.push_str("hmac-sha256:");
    for byte in mac {
        fingerprint.push_str(&format!("{byte:02x}"));
    }
    fingerprint
}

#[cfg(test)]
thread_local! {
    static SYNC_DIRECTORY_CALLS: Cell<u32> = const { Cell::new(0) };
}

/// Pins that `sync_directory` was actually invoked, not merely claimed by a nearby comment. A
/// per-thread count rather than a bool: `cargo test` runs each test on its own thread, and a
/// caller comparing a before/after pair only needs monotonic advancement, not an absolute value.
#[cfg(test)]
fn sync_directory_call_count() -> u32 {
    SYNC_DIRECTORY_CALLS.with(Cell::get)
}

fn sync_directory(root: &Path) -> Result<(), RoutingStateError> {
    #[cfg(test)]
    SYNC_DIRECTORY_CALLS.with(|calls| calls.set(calls.get() + 1));
    File::open(root)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| RoutingStateError::Io)
}

// Every temp predicate requires a valid UUID body, not just the prefix and suffix, so a name a
// writer never produced (`.routing-state-metadata-not-a-uuid.tmp`) is neither silently swept nor
// silently accepted as a recognized file — it falls through to `UnsafePath`, the same as the
// journal counterpart this mirrors.
fn is_metadata_temp(name: &str) -> bool {
    metadata_temp_id(name).is_some()
}

fn metadata_temp_id(name: &str) -> Option<Uuid> {
    let id = name
        .strip_prefix(".routing-state-metadata-")?
        .strip_suffix(".tmp")?;
    Uuid::parse_str(id).ok()
}

fn is_salt_temp(name: &str) -> bool {
    salt_temp_id(name).is_some()
}

fn salt_temp_id(name: &str) -> Option<Uuid> {
    let id = name
        .strip_prefix(".routing-state-salt-")?
        .strip_suffix(".tmp")?;
    Uuid::parse_str(id).ok()
}

fn is_journal_temp(name: &str) -> bool {
    journal_temp_id(name).is_some()
}

fn journal_temp_id(name: &str) -> Option<Uuid> {
    let id = name
        .strip_prefix(".routing-state-journal-")?
        .strip_suffix(".tmp")?;
    Uuid::parse_str(id).ok()
}

/// Sweeps every kind of private temp file this store creates: a crash between `create` and
/// `rename` in the journal, metadata, or salt writers otherwise leaves that temp forever, one per
/// crash, and a salt temp is a 32-byte key-shaped file.
fn cleanup_orphan_temps(root: &Path) -> Result<(), RoutingStateError> {
    let mut removed = false;
    for entry in fs::read_dir(root).map_err(|_| RoutingStateError::Io)? {
        let entry = entry.map_err(|_| RoutingStateError::Io)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(RoutingStateError::UnsafePath)?;
        if journal_temp_id(name).is_some()
            || is_salt_temp(name)
            || is_metadata_temp(name)
            || is_snapshot_temp(name)
        {
            let path = entry.path();
            validate_private_regular_file(&path)?;
            fs::remove_file(path).map_err(|_| RoutingStateError::Io)?;
            removed = true;
        }
    }
    if removed {
        sync_directory(root)?;
    }
    Ok(())
}

fn effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bowline_core::routing::{RoutingTarget, StageProfileKind};
    fn profile() -> StageRoutingProfile {
        StageRoutingProfile {
            profile_id: "stage".into(),
            kind: StageProfileKind::Stage,
            recent_window: 4,
            error_threshold: 2,
            exploration_threshold: 2,
            progress_threshold: 2,
            default_target: RoutingTarget::Capable,
            cache_guard: None,
        }
    }

    fn guarded_profile(max_switches: u32, min_dwell: u32, cap: Option<u64>) -> StageRoutingProfile {
        StageRoutingProfile {
            recent_window: 1,
            error_threshold: 1,
            exploration_threshold: 1,
            progress_threshold: 1,
            cache_guard: Some(bowline_core::routing::StageCacheGuard {
                max_switches_per_task: max_switches,
                min_dwell_steps: min_dwell,
                max_switch_context_tokens: cap,
                compaction_epoch_guard: None,
                min_break_even_steps: None,
            }),
            ..profile()
        }
    }

    fn decide_context(
        store: &RoutingStateStore,
        task: &str,
        step: u64,
        profile: &StageRoutingProfile,
        signals: &[RoutingSignal],
        context_tokens: Option<u64>,
    ) -> Result<RoutingStoredDecision, RoutingStateError> {
        store.decide_with_context(
            task,
            step,
            "sha256:route",
            profile,
            signals.to_vec(),
            RoutingDecisionSourceV3::TrustedImmediatePeer,
            context_tokens,
            None,
        )
    }

    fn segment_bytes(root: &Path) -> Vec<u8> {
        let mut bytes = Vec::new();
        for entry in fs::read_dir(root.join("routing-state")).unwrap() {
            let path = entry.unwrap().path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("segment"))
            {
                bytes.extend(fs::read(path).unwrap());
            }
        }
        bytes
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[test]
    fn a_fresh_decision_reports_the_selection_window_and_a_replay_reports_none() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let profile = profile();
        let steps: [&[RoutingSignal]; 5] = [
            &[RoutingSignal::ToolError],
            &[RoutingSignal::Write],
            &[RoutingSignal::Exploration, RoutingSignal::Write],
            &[RoutingSignal::TestPassed],
            &[RoutingSignal::NoProgress],
        ];
        let mut windows = Vec::new();
        for (index, signals) in steps.iter().enumerate() {
            let decision =
                decide_context(&store, "task", index as u64 + 1, &profile, signals, None).unwrap();
            windows.push(decision.recent_window.unwrap());
        }
        let window = |count, progress, error, exploration, no_progress| RecentWindowSummary {
            window_steps: count,
            progress_steps: progress,
            error_steps: error,
            exploration_steps: exploration,
            no_progress_steps: no_progress,
        };
        // `recent_window` is 4, so step 5 no longer counts the tool error of step 1.
        assert_eq!(
            windows,
            [
                window(1, 0, 1, 0, 0),
                window(2, 1, 1, 0, 0),
                window(3, 2, 1, 1, 0),
                window(4, 3, 1, 1, 0),
                window(4, 3, 0, 1, 1),
            ]
        );
        let replay = decide_context(&store, "task", 5, &profile, steps[4], None).unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.recent_window, None);
    }

    #[test]
    fn an_unguarded_decision_keeps_the_v1_state_digest_and_record_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        // Context tokens without a cap play no part, so this is the v0.1 decision exactly.
        let decision = decide_context(
            &store,
            "task",
            1,
            &profile(),
            &[RoutingSignal::Write],
            Some(12_345),
        )
        .unwrap();
        let expected = digest(
            b"bowline.routing.state.v1",
            &(
                "empty",
                &decision.task_ref,
                1_u64,
                "sha256:route",
                &profile().digest(),
                &vec![RoutingSignal::Write],
                decision.target,
                decision.reason,
                RoutingDecisionSourceV3::TrustedImmediatePeer,
            ),
        );
        assert_eq!(decision.state_digest, expected);
        assert!(!contains(&segment_bytes(dir.path()), b"context_tokens"));
        // An unguarded replay ignores the context size.
        assert!(
            decide_context(&store, "task", 1, &profile(), &[RoutingSignal::Write], None)
                .unwrap()
                .replayed
        );
    }

    fn epoch_step(
        store: &RoutingStateStore,
        id: u64,
        epoch: Option<u64>,
        signal: RoutingSignal,
    ) -> Result<RoutingStoredDecision, RoutingStateError> {
        let mut profile = guarded_profile(1, 1, Some(100));
        profile.cache_guard.as_mut().unwrap().compaction_epoch_guard =
            Some(bowline_core::routing::CompactionEpochGuard {
                max_compacted_switch_context_tokens: 200,
            });
        store.decide_with_context(
            "epoch",
            id,
            "sha256:route",
            &profile,
            vec![signal],
            RoutingDecisionSourceV3::TrustedImmediatePeer,
            Some(150),
            epoch,
        )
    }

    #[test]
    fn epoch_commit_is_single_use_even_after_review_and_recovery() {
        use RoutingSignal::{ReviewRequested, Write};
        let dir = tempfile::tempdir().unwrap();
        let open = || RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let store = open();
        assert_eq!(
            epoch_step(&store, 1, Some(40), Write).unwrap().reason,
            RoutingReason::DefaultCapable
        );
        assert_eq!(
            epoch_step(&store, 2, Some(41), ReviewRequested)
                .unwrap()
                .reason,
            RoutingReason::CurrentReviewRequested
        );
        let bytes = segment_bytes(dir.path());
        for (id, epoch, signal) in [(2, 40, ReviewRequested), (3, 40, Write), (3, 43, Write)] {
            assert_eq!(
                epoch_step(&store, id, Some(epoch), signal),
                Err(RoutingStateError::StepConflict)
            );
        }
        assert_eq!(segment_bytes(dir.path()), bytes);
        assert_eq!(
            epoch_step(&store, 3, None, Write).unwrap().reason,
            RoutingReason::SwitchContextTooLarge
        );
        drop(store);
        let store = open();
        assert!(
            epoch_step(&store, 2, Some(41), ReviewRequested)
                .unwrap()
                .replayed
        );
        assert_eq!(
            epoch_step(&store, 4, Some(41), Write).unwrap().reason,
            RoutingReason::SwitchContextTooLarge
        );
        assert_eq!(
            epoch_step(&store, 5, Some(42), Write).unwrap().reason,
            RoutingReason::CompactionEpochProgress
        );
        assert_eq!(
            epoch_step(&store, 6, Some(43), Write).unwrap().reason,
            RoutingReason::SwitchContextTooLarge
        );
        assert_eq!(
            epoch_step(&store, 7, Some(44), Write).unwrap().reason,
            RoutingReason::SwitchBudgetExhausted
        );
    }

    #[test]
    fn epoch_baseline_resets_after_lru_or_ttl_eviction() {
        for ttl in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let limits = compact_limits(4, 64 * 1024, 4);
            set_test_now_unix_ms(1);
            let store = RoutingStateStore::open(dir.path(), limits).unwrap();
            epoch_step(&store, 1, Some(u64::MAX), RoutingSignal::Write).unwrap();
            assert_eq!(
                epoch_step(&store, 2, Some(0), RoutingSignal::Write),
                Err(RoutingStateError::StepConflict)
            );
            if ttl {
                set_test_now_unix_ms(100_000_000);
                store.compact_for_test().unwrap();
            } else {
                for name in ["b", "c", "d", "e"] {
                    decide_write(&store, name, 1).unwrap();
                }
            }
            assert_eq!(
                epoch_step(&store, 2, Some(5), RoutingSignal::Write)
                    .unwrap()
                    .reason,
                RoutingReason::DefaultCapable
            );
            assert_eq!(
                epoch_step(&store, 3, Some(6), RoutingSignal::Write)
                    .unwrap()
                    .reason,
                RoutingReason::CompactionEpochProgress
            );
        }
    }

    #[test]
    fn snapshot_preserves_epoch_before_the_retained_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 256 * 1024, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        epoch_step(&store, 1, Some(9), RoutingSignal::Write).unwrap();
        for id in 2..=129 {
            epoch_step(&store, id, None, RoutingSignal::Write).unwrap();
        }
        store.compact_for_test().unwrap();
        drop(store);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert_eq!(
            epoch_step(&store, 130, Some(10), RoutingSignal::Write)
                .unwrap()
                .reason,
            RoutingReason::CompactionEpochProgress
        );
    }

    #[test]
    fn cache_guard_hysteresis_survives_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let profile = guarded_profile(1, 1, None);
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let first =
            decide_context(&store, "task", 1, &profile, &[RoutingSignal::Write], None).unwrap();
        assert_eq!(
            (first.target, first.reason),
            (RoutingTarget::Efficient, RoutingReason::RecentProgress)
        );
        let second = decide_context(
            &store,
            "task",
            2,
            &profile,
            &[RoutingSignal::ToolError],
            None,
        )
        .unwrap();
        assert_eq!(second.reason, RoutingReason::RecentErrors);
        drop(store);

        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let third = decide_context(
            &reopened,
            "task",
            3,
            &profile,
            &[RoutingSignal::Write],
            None,
        )
        .unwrap();
        assert_eq!(
            (third.target, third.reason),
            (RoutingTarget::Capable, RoutingReason::SwitchBudgetExhausted)
        );
        // A different task has its own budget.
        let other = decide_context(
            &reopened,
            "other",
            1,
            &profile,
            &[RoutingSignal::Write],
            None,
        )
        .unwrap();
        assert_eq!(other.target, RoutingTarget::Efficient);
        // The dwell guard reads the same recovered history.
        let dwell = guarded_profile(4, 3, None);
        decide_context(&reopened, "dwell", 1, &dwell, &[RoutingSignal::Write], None).unwrap();
        decide_context(
            &reopened,
            "dwell",
            2,
            &dwell,
            &[RoutingSignal::ToolError],
            None,
        )
        .unwrap();
        drop(reopened);
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let blocked =
            decide_context(&reopened, "dwell", 3, &dwell, &[RoutingSignal::Write], None).unwrap();
        assert_eq!(
            (blocked.target, blocked.reason),
            (RoutingTarget::Capable, RoutingReason::SwitchDwellActive)
        );
    }

    #[test]
    fn a_context_cap_binds_context_tokens_into_replay_and_the_state_digest() {
        let dir = tempfile::tempdir().unwrap();
        let profile = guarded_profile(8, 1, Some(1_000));
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        for (task, tokens) in [("missing", None), ("oversized", Some(1_001))] {
            let decision =
                decide_context(&store, task, 1, &profile, &[RoutingSignal::Write], tokens).unwrap();
            assert_eq!(
                (decision.target, decision.reason),
                (RoutingTarget::Capable, RoutingReason::SwitchContextTooLarge),
                "{task}"
            );
        }
        let within = decide_context(
            &store,
            "within",
            1,
            &profile,
            &[RoutingSignal::Write],
            Some(1_000),
        )
        .unwrap();
        assert_eq!(within.target, RoutingTarget::Efficient);
        let expected = digest(
            b"bowline.routing.state.v2",
            &(
                "empty",
                &within.task_ref,
                1_u64,
                "sha256:route",
                &profile.digest(),
                &vec![RoutingSignal::Write],
                RoutingTarget::Efficient,
                RoutingReason::RecentProgress,
                RoutingDecisionSourceV3::TrustedImmediatePeer,
                1_000_u64,
            ),
        );
        assert_eq!(within.state_digest, expected);
        assert!(contains(
            &segment_bytes(dir.path()),
            b"\"context_tokens\":1000"
        ));
        assert!(
            decide_context(
                &store,
                "within",
                1,
                &profile,
                &[RoutingSignal::Write],
                Some(1_000)
            )
            .unwrap()
            .replayed
        );
        for changed in [None, Some(999), Some(1_001)] {
            assert_eq!(
                decide_context(
                    &store,
                    "within",
                    1,
                    &profile,
                    &[RoutingSignal::Write],
                    changed
                ),
                Err(RoutingStateError::StepConflict),
                "{changed:?}"
            );
        }
        drop(store);

        // Recovery verifies the v2 digests and keeps the bound replay identity.
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let replayed = decide_context(
            &reopened,
            "within",
            1,
            &profile,
            &[RoutingSignal::Write],
            Some(1_000),
        )
        .unwrap();
        assert!(replayed.replayed);
        assert_eq!(replayed.state_digest, within.state_digest);
        // Staying on a candidate that served step 1 in this activation is not a switch, so it
        // needs no context size.
        reopened.record_candidate_dispatch(&replayed);
        let stay = decide_context(
            &reopened,
            "within",
            2,
            &profile,
            &[RoutingSignal::Write],
            None,
        )
        .unwrap();
        assert_eq!(
            (stay.target, stay.reason),
            (RoutingTarget::Efficient, RoutingReason::RecentProgress)
        );
    }

    #[test]
    fn a_tampered_context_token_is_detected_on_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let profile = guarded_profile(8, 1, Some(1_000));
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        decide_context(
            &store,
            "task",
            1,
            &profile,
            &[RoutingSignal::Write],
            Some(1_000),
        )
        .unwrap();
        drop(store);
        let record = StoredRecord {
            task_ref: "hmac-sha256:".to_owned() + &"a".repeat(64),
            step_id: 1,
            route_digest: format!("sha256:{}", "b".repeat(64)),
            profile_digest: format!("sha256:{}", "c".repeat(64)),
            signals: vec![RoutingSignal::Write],
            target: RoutingTarget::Efficient,
            reason: RoutingReason::RecentProgress,
            source: RoutingDecisionSourceV3::TrustedImmediatePeer,
            state_digest: String::new(),
            decision_digest: String::new(),
            context_tokens: Some(1_000),
            prefix_epoch: None,
        };
        let input = |tokens| StateDigestInput {
            prior_state: "empty",
            task_ref: &record.task_ref,
            step_id: 1,
            route_digest: &record.route_digest,
            profile_digest: &record.profile_digest,
            signals: &record.signals,
            target: record.target,
            reason: record.reason,
            source: record.source,
            context_tokens: tokens,
            prefix_epoch: None,
        };
        let sealed = StoredRecord {
            state_digest: state_digest(input(Some(1_000))),
            ..record.clone()
        };
        let sealed = StoredRecord {
            decision_digest: digest(
                b"bowline.routing.decision.v1",
                &(
                    &sealed.task_ref,
                    sealed.step_id,
                    &sealed.route_digest,
                    &sealed.profile_digest,
                    sealed.target,
                    sealed.reason,
                    sealed.source,
                    &sealed.state_digest,
                ),
            ),
            ..sealed
        };
        assert_eq!(validate_record(&sealed, EMPTY_STATE), Ok(()));
        for tampered in [None, Some(999), Some(1_001)] {
            let changed = StoredRecord {
                context_tokens: tampered,
                ..sealed.clone()
            };
            assert_eq!(
                validate_record(&changed, EMPTY_STATE),
                Err(RoutingStateError::Corrupt),
                "{tampered:?}"
            );
        }
        assert_ne!(state_digest(input(None)), state_digest(input(Some(1_000))));
        assert!(serde_json::from_str::<StoredRecord>(
            &serde_json::to_string(&sealed)
                .unwrap()
                .replace("\"context_tokens\":1000", "\"context_tokens\":\"1000\"")
        )
        .is_err());
    }

    /// Rewrites the first frame of segment 0 with a same-length payload and a valid CRC, so only
    /// the record digests can detect the change.
    fn rewrite_first_frame(root: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        let segment = segment_path(&root.join("routing-state"), 0);
        let mut frame = fs::read(&segment).unwrap();
        let payload_len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        let mut record: serde_json::Value =
            serde_json::from_slice(&frame[8..8 + payload_len]).unwrap();
        edit(&mut record);
        let payload = serde_json::to_vec(&record).unwrap();
        assert_eq!(
            payload.len(),
            payload_len,
            "the tampered frame keeps its length"
        );
        let mut crc = Hasher::new();
        crc.update(&payload);
        frame[4..8].copy_from_slice(&crc.finalize().to_be_bytes());
        frame[8..8 + payload_len].copy_from_slice(&payload);
        fs::write(segment, frame).unwrap();
    }

    #[test]
    fn an_on_disk_tampered_context_size_is_rejected_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let profile = guarded_profile(8, 1, Some(1_000));
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let committed = decide_context(
            &store,
            "task",
            1,
            &profile,
            &[RoutingSignal::Write],
            Some(1_000),
        )
        .unwrap();
        assert_eq!(committed.target, RoutingTarget::Efficient);
        drop(store);
        let segment = segment_path(&dir.path().join("routing-state"), 0);
        let original = fs::read(&segment).unwrap();
        // The untouched bytes recover and replay the bound decision.
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert!(
            decide_context(
                &reopened,
                "task",
                1,
                &profile,
                &[RoutingSignal::Write],
                Some(1_000)
            )
            .unwrap()
            .replayed
        );
        drop(reopened);
        // An oversized or changed context size with a valid frame CRC is still corrupt.
        for tampered in [1_001_u64, 9_999] {
            rewrite_first_frame(dir.path(), |record| {
                record["context_tokens"] = serde_json::json!(tampered);
            });
            assert!(
                matches!(
                    RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
                    Err(RoutingStateError::Corrupt)
                ),
                "{tampered}"
            );
            fs::write(&segment, &original).unwrap();
        }
        RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
    }

    #[test]
    fn an_undispatched_efficient_step_cannot_bypass_the_context_cap() {
        let dir = tempfile::tempdir().unwrap();
        let profile = guarded_profile(8, 1, Some(1_000));
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let blocked = (RoutingTarget::Capable, RoutingReason::SwitchContextTooLarge);
        let stay = (RoutingTarget::Efficient, RoutingReason::RecentProgress);
        let write = [RoutingSignal::Write];
        let pair = |decision: RoutingStoredDecision| (decision.target, decision.reason);

        // Step 1 selected efficient but never reached the candidate.
        let cold = decide_context(&store, "cold", 1, &profile, &write, Some(1_000)).unwrap();
        assert_eq!(pair(cold.clone()), stay);
        for (step, tokens) in [(2, None), (3, Some(1_001))] {
            assert_eq!(
                pair(decide_context(&store, "cold", step, &profile, &write, tokens).unwrap()),
                blocked,
                "{tokens:?}"
            );
        }
        // A capable step, an unknown task, and an unaccepted step record nothing.
        let capable = decide_context(&store, "cold", 2, &profile, &write, None).unwrap();
        assert!(capable.replayed);
        store.record_candidate_dispatch(&capable);
        for (step_id, task_ref) in [
            (0, cold.task_ref.clone()),
            (99, cold.task_ref.clone()),
            (1, "hmac-sha256:unknown".to_string()),
        ] {
            store.record_candidate_dispatch(&RoutingStoredDecision {
                step_id,
                task_ref,
                ..cold.clone()
            });
        }
        // A digest that differs from the accepted step records nothing either.
        store.record_candidate_dispatch(&RoutingStoredDecision {
            decision_digest: capable.decision_digest.clone(),
            ..cold.clone()
        });
        assert!(store.data.lock().unwrap().candidate_dispatched.is_empty());

        // A confirmed dispatch of the last step lets the task stay without a context size.
        let warm = decide_context(&store, "warm", 1, &profile, &write, Some(10)).unwrap();
        store.record_candidate_dispatch(&warm);
        assert_eq!(
            pair(decide_context(&store, "warm", 2, &profile, &write, None).unwrap()),
            stay
        );
        // Only the last step counts: step 2 was not dispatched.
        assert_eq!(
            pair(decide_context(&store, "warm", 3, &profile, &write, None).unwrap()),
            blocked
        );

        // A restart never assumes a warm candidate cache.
        let restart = decide_context(&store, "restart", 1, &profile, &write, Some(10)).unwrap();
        store.record_candidate_dispatch(&restart);
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert_eq!(
            pair(decide_context(&reopened, "restart", 2, &profile, &write, None).unwrap()),
            blocked
        );
    }

    #[test]
    fn a_step_committed_by_one_source_conflicts_for_the_other() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let decide = |task: &str, source| {
            store.decide_with_source(
                task,
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
                source,
            )
        };
        for (first, second) in [
            (
                RoutingDecisionSourceV3::LocalDecisionApi,
                RoutingDecisionSourceV3::TrustedImmediatePeer,
            ),
            (
                RoutingDecisionSourceV3::TrustedImmediatePeer,
                RoutingDecisionSourceV3::LocalDecisionApi,
            ),
        ] {
            let task = format!("{first:?}");
            assert!(!decide(&task, first).unwrap().replayed);
            assert_eq!(decide(&task, second), Err(RoutingStateError::StepConflict));
            let replay = decide(&task, first).unwrap();
            assert!(replay.replayed);
            assert_eq!(replay.source, first);
        }
    }

    #[test]
    fn metadata_publish_failure_never_replays_an_unreturned_same_segment_decision() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();

        inject_metadata_failure(MetadataFailurePoint::AfterMetadataPublish);
        assert!(matches!(
            store.decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            ),
            Err(RoutingStateError::WriterFailure)
        ));
        drop(store);

        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let decision = reopened
            .decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        assert_eq!(decision.target, RoutingTarget::Efficient);
        assert!(!decision.replayed);
    }

    #[test]
    fn metadata_sync_failure_removes_only_an_uncommitted_rotated_segment() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            max_active_tasks: 8,
            segment_bytes: 640,
            // This makes the schema-derived bound larger than one filesystem block, so
            // set_len creates a detectable sparse hole while still staying within the bound.
            max_segments: 128,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();

        inject_metadata_failure(MetadataFailurePoint::AfterMetadataPublish);
        assert!(matches!(
            store.decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            ),
            Err(RoutingStateError::WriterFailure)
        ));
        drop(store);

        let root = dir.path().join("routing-state");
        assert!(segment_path(&root, 1).exists());
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert_eq!(reopened.active_tasks(), 1);
        assert!(!segment_path(&root, 1).exists());
        let decision = reopened
            .decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        assert_eq!(decision.target, RoutingTarget::Efficient);
        assert!(!decision.replayed);
    }

    #[test]
    fn unexpected_extra_segment_is_corrupt_without_an_uncommitted_metadata_marker() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            max_active_tasks: 8,
            segment_bytes: 640,
            max_segments: 3,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        open_private_file(&segment_path(&root, 1), true, true).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::Corrupt)
        ));
    }

    #[test]
    fn oversized_segment_is_rejected_before_recovery_reads_it() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            max_active_tasks: 8,
            segment_bytes: 640,
            max_segments: 1,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);

        let segment = segment_path(&dir.path().join("routing-state"), 0);
        OpenOptions::new()
            .write(true)
            .open(&segment)
            .unwrap()
            .set_len(limits.segment_bytes + 1)
            .unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::Corrupt)
        ));
    }

    #[test]
    fn oversized_and_sparse_metadata_files_are_rejected_before_reading() {
        let limits = RoutingStateLimits {
            max_active_tasks: 8,
            segment_bytes: 640,
            // This makes the schema-derived bound larger than one filesystem block, so
            // set_len creates a detectable sparse hole while still staying within the bound.
            max_segments: 128,
            ..RoutingStateLimits::default()
        };
        for (name, maximum) in [
            ("metadata.json", max_metadata_bytes(limits)),
            (METADATA_COMMIT_JOURNAL, max_journal_bytes(limits)),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = RoutingStateStore::open(dir.path(), limits).unwrap();
            drop(store);
            let path = dir.path().join("routing-state").join(name);
            if !path.exists() {
                open_private_file(&path, true, true).unwrap();
            }
            OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(maximum + 1)
                .unwrap();
            assert!(matches!(
                RoutingStateStore::open(dir.path(), limits),
                Err(RoutingStateError::Corrupt)
            ));

            let dir = tempfile::tempdir().unwrap();
            let store = RoutingStateStore::open(dir.path(), limits).unwrap();
            drop(store);
            let path = dir.path().join("routing-state").join(name);
            if !path.exists() {
                open_private_file(&path, true, true).unwrap();
            }
            OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(maximum)
                .unwrap();
            assert!(matches!(
                RoutingStateStore::open(dir.path(), limits),
                Err(RoutingStateError::Corrupt)
            ));
        }
    }

    #[test]
    fn a_small_sparse_file_is_not_rejected_as_corrupt() {
        // Filesystems that inline small files (btrfs below max_inline, ext4 with inline_data)
        // report zero blocks for a valid, well under one page, object. A held-open, unwritten
        // hole below that same threshold must reproduce identically: st_blocks * 512 < length,
        // yet the object is not corrupt merely for being small.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("small-sparse");
        open_private_file(&path, true, true).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(100)
            .unwrap();

        assert_eq!(read_private_bounded(&path, 4096).unwrap().len(), 100);
    }

    #[test]
    fn a_large_sparse_file_is_still_rejected_as_corrupt() {
        // Above the one-page threshold, a sparse hole remains a defence: a tiny allocation
        // claiming a huge logical payload is exactly what H5's guard exists to catch.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large-sparse");
        open_private_file(&path, true, true).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(8192)
            .unwrap();

        assert!(matches!(
            read_private_bounded(&path, 1 << 20),
            Err(RoutingStateError::Corrupt)
        ));
    }

    fn assert_rollback_fault_never_replays_unreturned(
        limits: RoutingStateLimits,
        point: MetadataFailurePoint,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        inject_metadata_failure(point);
        assert!(matches!(
            store.decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            ),
            Err(RoutingStateError::WriterFailure)
        ));
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert!(
            !reopened
                .decide(
                    "task",
                    2,
                    "sha256:route",
                    &profile(),
                    vec![RoutingSignal::Write],
                )
                .unwrap()
                .replayed
        );
    }

    #[test]
    fn rollback_faults_never_replay_unreturned_same_segment_or_rotation_decisions() {
        for point in [
            MetadataFailurePoint::BeforeSegmentMutation,
            MetadataFailurePoint::AfterFrameSync,
            MetadataFailurePoint::AfterMetadataPublish,
        ] {
            assert_rollback_fault_never_replays_unreturned(RoutingStateLimits::default(), point);
            assert_rollback_fault_never_replays_unreturned(
                RoutingStateLimits {
                    max_active_tasks: 8,
                    segment_bytes: 640,
                    max_segments: 3,
                    ..RoutingStateLimits::default()
                },
                point,
            );
        }
    }

    #[test]
    fn atomic_initial_journal_faults_recover_prior_prefix_for_same_segment_and_rotation() {
        for point in [
            MetadataFailurePoint::BeforeJournalTempWrite,
            MetadataFailurePoint::DuringJournalTempWrite,
            MetadataFailurePoint::AfterJournalTempWrite,
            MetadataFailurePoint::AfterJournalTempSync,
            MetadataFailurePoint::AfterJournalRename,
            MetadataFailurePoint::AfterJournalDirectorySync,
            MetadataFailurePoint::BeforeSegmentMutation,
        ] {
            assert_rollback_fault_never_replays_unreturned(RoutingStateLimits::default(), point);
            assert_rollback_fault_never_replays_unreturned(
                RoutingStateLimits {
                    max_active_tasks: 8,
                    segment_bytes: 640,
                    max_segments: 3,
                    ..RoutingStateLimits::default()
                },
                point,
            );
        }
    }

    #[test]
    fn only_an_exact_private_journal_temp_is_removed_during_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);
        let root = dir.path().join("routing-state");
        let temporary = root.join(format!(".routing-state-journal-{}.tmp", Uuid::new_v4()));
        open_private_file(&temporary, true, true).unwrap();
        RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert!(!temporary.exists());

        let invalid = root.join(".routing-state-journal-not-a-uuid.tmp");
        open_private_file(&invalid, true, true).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::UnsafePath)
        ));
    }

    fn assert_committed_cleanup_fault_preserves_returned_decision(
        limits: RoutingStateLimits,
        point: MetadataFailurePoint,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        inject_metadata_failure(point);
        let accepted = store
            .decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        let replay = reopened
            .decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(accepted.decision_digest, replay.decision_digest);
    }

    #[test]
    fn committed_marker_and_cleanup_faults_preserve_returned_decisions() {
        for point in [
            MetadataFailurePoint::AfterCommittedMarker,
            MetadataFailurePoint::AfterJournalUnlink,
        ] {
            assert_committed_cleanup_fault_preserves_returned_decision(
                RoutingStateLimits::default(),
                point,
            );
            assert_committed_cleanup_fault_preserves_returned_decision(
                RoutingStateLimits {
                    max_active_tasks: 8,
                    segment_bytes: 640,
                    max_segments: 3,
                    ..RoutingStateLimits::default()
                },
                point,
            );
        }
    }

    #[test]
    fn unavailable_error_causes_are_stable() {
        assert_eq!(
            RoutingStateError::StepConflict.unavailable_cause(),
            Some(RoutingUnavailableCauseV3::StepConflict)
        );
        assert_eq!(
            RoutingStateError::Capacity.unavailable_cause(),
            Some(RoutingUnavailableCauseV3::CapacityExhausted)
        );
        assert_eq!(
            RoutingStateError::Corrupt.startup_unavailable_cause(),
            RoutingUnavailableCauseV3::StateCorrupt
        );
        assert_eq!(
            RoutingStateError::WriterFailure.unavailable_cause(),
            Some(RoutingUnavailableCauseV3::WriterFailure)
        );
        assert_eq!(
            RoutingStateError::Io.startup_unavailable_cause(),
            RoutingUnavailableCauseV3::StartupUnavailable
        );
    }
    #[test]
    fn exact_replay_is_idempotent_and_conflicts_do_not_mutate() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let first = store
            .decide(
                "task-1",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        assert!(!first.replayed);
        assert!(store
            .decide(
                "task-1",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::TestFailed]
            )
            .is_err());
        let replay = store
            .decide(
                "task-1",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(first.decision_digest, replay.decision_digest);
        assert!(store
            .decide("task-1", 3, "sha256:route", &profile(), vec![])
            .is_err());
    }
    #[test]
    fn state_recovers_without_raw_task_id() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "private-task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);
        for entry in fs::read_dir(dir.path().join("routing-state")).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes
                .windows(b"private-task".len())
                .any(|window| window == b"private-task"));
        }
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert_eq!(reopened.active_tasks(), 1);
    }

    #[test]
    fn a_pre_salt_schema_prefix_refuses_to_open_instead_of_mixing_derivations() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);
        let root = dir.path().join("routing-state");
        let path = root.join("metadata.json");
        // The real shape a build on public `main` still produces today: schema-2 metadata over a
        // genuine segment history, and no `salt` file at all, since salted task references did
        // not exist yet. Recovery must not treat this as ordinary corruption, and it must not
        // treat it as a missing salt either: mistaking it for either invites an operator to either
        // "recover" a directory whose `task_ref` values were derived under a different, unkeyed
        // algorithm, or restore a salt file that never existed.
        let mut older: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        older["schema_version"] = serde_json::Value::from(2u32);
        fs::write(&path, serde_json::to_vec(&older).unwrap()).unwrap();
        fs::remove_file(root.join("salt")).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::LegacyTaskReferenceSchema)
        ));
    }

    #[test]
    fn a_below_range_journal_envelope_is_corrupt_rather_than_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        inject_metadata_failure(MetadataFailurePoint::BeforeSegmentMutation);
        assert!(matches!(
            store.decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            ),
            Err(RoutingStateError::WriterFailure)
        ));
        drop(store);

        let root = dir.path().join("routing-state");
        let path = root.join(METADATA_COMMIT_JOURNAL);
        // No build has ever written an envelope schema_version other than 1, so a value below it
        // can only be corruption or tampering (for example a single bit flip turning
        // `"schema_version":1` into `:0`) — never a legacy predecessor to name, and never safe to
        // resolve by deleting an otherwise-intact schema-4 history.
        let mut journal: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        journal["schema_version"] = serde_json::Value::from(0u32);
        fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::Corrupt)
        ));
    }

    #[test]
    fn a_journal_envelope_direction_check_runs_before_committed_and_pending_shape_is_required() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        inject_metadata_failure(MetadataFailurePoint::BeforeSegmentMutation);
        assert!(matches!(
            store.decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            ),
            Err(RoutingStateError::WriterFailure)
        ));
        drop(store);

        let root = dir.path().join("routing-state");
        let path = root.join(METADATA_COMMIT_JOURNAL);
        let mut journal: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // A future envelope revision that renames `committed` rather than adding a field must not
        // be flattened into `Corrupt` before the envelope's own direction check ever runs — that
        // would tell an operator rolling back that the directory is safe to reset when it is not.
        journal["schema_version"] =
            serde_json::Value::from(METADATA_COMMIT_JOURNAL_SCHEMA_VERSION + 1);
        let committed = journal
            .as_object_mut()
            .unwrap()
            .remove("committed")
            .unwrap();
        journal["committed_metadata"] = committed;
        fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();

        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::NewerRoutingStateSchema)
        ));
    }

    #[test]
    fn the_pre_salt_journal_probe_checks_the_envelope_before_the_metadata_shape() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        inject_metadata_failure(MetadataFailurePoint::BeforeSegmentMutation);
        assert!(matches!(
            store.decide(
                "task",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            ),
            Err(RoutingStateError::WriterFailure)
        ));
        drop(store);

        let root = dir.path().join("routing-state");
        // Delete metadata.json so `check_schema_direction_before_salt` falls through to its
        // journal branch instead of returning at the metadata.json arm first — the branch under
        // repair here is unreachable from the sibling test above for exactly that reason.
        fs::remove_file(root.join("metadata.json")).unwrap();

        let path = root.join(METADATA_COMMIT_JOURNAL);
        let mut journal: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // A future envelope revision that renames `committed` must be classified by the envelope
        // direction check alone, before a strict `committed`/`pending` shape is ever required —
        // the same guarantee `load_metadata_commit_journal` already provides.
        journal["schema_version"] =
            serde_json::Value::from(METADATA_COMMIT_JOURNAL_SCHEMA_VERSION + 1);
        let committed = journal
            .as_object_mut()
            .unwrap()
            .remove("committed")
            .unwrap();
        journal["committed_metadata"] = committed;
        fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();

        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::NewerRoutingStateSchema)
        ));
    }

    #[test]
    fn a_stale_empty_metadata_is_unlinked_before_the_new_salt_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        // Zero the salt without ever recording a decision: `metadata.json` exists but its
        // `segments` list is empty, so there is no real history bound to the salt that wrote it.
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(root.join("salt"))
            .unwrap()
            .write_all(&[0u8; 32])
            .unwrap();

        // A crash between the two steps must never leave stale metadata carrying the old salt's
        // fingerprint next to a brand new salt — that bricks the very next open with
        // `SaltFingerprintMismatch`. Injecting the failure right after the unlink, before
        // `write_salt` ever runs, isolates the unlink's own directory sync: the call-count
        // assertion below can only advance from that sync, not from `write_salt`'s.
        let sync_calls_before_unlink = sync_directory_call_count();
        inject_metadata_failure(MetadataFailurePoint::AfterStaleMetadataUnlink);
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::Io)
        ));
        assert!(!root.join("metadata.json").exists());
        assert_eq!(fs::read(root.join("salt")).unwrap(), vec![0u8; 32]);
        // Pins the sync as actually executed rather than merely claimed by comment: deleting the
        // `sync_directory` call in the unlink branch leaves this assertion false. Exact rather
        // than `>`: only one sync is reachable in this window today, and `==` catches a sync
        // added anywhere earlier in `open` that would otherwise satisfy a looser bound vacuously.
        assert_eq!(sync_directory_call_count(), sync_calls_before_unlink + 1);

        // Retrying after the crash must mint cleanly rather than trip on stale metadata pointing
        // at a salt fingerprint the new salt cannot reproduce.
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert_ne!(*reopened.salt(), [0u8; 32]);
        assert_eq!(reopened.active_tasks(), 0);
    }

    #[test]
    fn a_zero_segment_metadata_with_an_unknown_field_self_heals_rather_than_bricking() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        let path = root.join("metadata.json");
        let mut metadata: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // A field a future build added must not brick this directory: `state_history_exists` no
        // longer parses `metadata.json` at all, so an unrecognized field here can never turn an
        // empty directory into `Corrupt` before the unlink that would otherwise heal it.
        metadata["reserved_for_a_later_release"] = serde_json::Value::from("placeholder");
        fs::write(&path, serde_json::to_vec(&metadata).unwrap()).unwrap();

        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert_eq!(reopened.active_tasks(), 0);
    }

    #[test]
    fn out_of_order_metadata_segments_with_no_salt_self_heal_instead_of_naming_a_missing_salt() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        fs::remove_file(root.join("salt")).unwrap();
        let bogus = serde_json::json!({
            "schema_version": ROUTING_STATE_SCHEMA_VERSION,
            "segments": [{"index": 5, "bytes": 64}, {"index": 2, "bytes": 32}],
            "active_segment": 2,
            "salt_digest": format!("hmac-sha256:{}", "0".repeat(64)),
        });
        fs::write(
            root.join("metadata.json"),
            serde_json::to_vec(&bogus).unwrap(),
        )
        .unwrap();

        // No segment file backs either listed entry and no journal is present, so ground truth
        // says there is no real history: the absent salt must be minted fresh rather than refused
        // as `MissingRoutingStateSalt`, an error naming a remedy — restoring a backup — the
        // operator cannot perform for a directory that never held real history.
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert_eq!(reopened.active_tasks(), 0);
        assert_ne!(*reopened.salt(), [0u8; 32]);
    }

    #[test]
    fn metadata_listing_a_segment_with_no_file_on_disk_self_heals() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let salt = *store.salt();
        drop(store);

        let root = dir.path().join("routing-state");
        let bogus = serde_json::json!({
            "schema_version": ROUTING_STATE_SCHEMA_VERSION,
            "segments": [{"index": 0, "bytes": 64}],
            "active_segment": 0,
            "salt_digest": salt_fingerprint(&salt),
        });
        fs::write(
            root.join("metadata.json"),
            serde_json::to_vec(&bogus).unwrap(),
        )
        .unwrap();

        // The salt on disk is untouched and its fingerprint matches, isolating this case to the
        // segment-file judgment alone: metadata.json claims a segment, but no `segment-*.log`
        // exists and no journal is present, so ground truth says there is no real history to
        // recover.
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert_eq!(reopened.active_tasks(), 0);
        assert_eq!(*reopened.salt(), salt);
    }

    #[test]
    fn deleting_the_salt_after_history_exists_names_the_salt_as_missing_rather_than_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        fs::remove_file(root.join("salt")).unwrap();
        // A fresh mint here would derive new, unrelated references over the surviving history
        // rather than refuse outright. The directory was written by this build, not an older
        // schema, so the error must name the missing file rather than recommend a reset that
        // would destroy history a restored salt file could have recovered.
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::MissingRoutingStateSalt)
        ));
    }

    #[test]
    fn an_all_zero_salt_over_real_history_refuses_to_open() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(root.join("salt"))
            .unwrap()
            .write_all(&[0u8; 32])
            .unwrap();
        // A crash between renaming a zeroed salt into place and publishing metadata must not let
        // the store silently adopt a globally known key and stamp its fingerprint as if it were
        // legitimate — and history exists here, so re-minting would derive new, unrelated task
        // references over it rather than refuse outright.
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::AllZeroRoutingStateSalt)
        ));
    }

    #[test]
    fn an_all_zero_salt_over_an_empty_store_remints_and_opens() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(root.join("salt"))
            .unwrap()
            .write_all(&[0u8; 32])
            .unwrap();
        // Nothing is bound to the zeroed salt yet: the store holds zero segments and zero
        // decisions, so re-minting is strictly safe and saves the operator a step.
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert_ne!(*reopened.salt(), [0u8; 32]);
        assert_eq!(reopened.active_tasks(), 0);
    }

    #[test]
    fn a_newer_schema_with_an_added_field_yields_the_newer_schema_error_not_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);
        let path = dir.path().join("routing-state").join("metadata.json");
        let mut newer: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        newer["schema_version"] =
            serde_json::Value::from(ROUTING_STATE_RETENTION_SCHEMA_VERSION + 1);
        // A future release bumping the version *because* it added a field is exactly the case
        // where `deny_unknown_fields` must not turn this into `Corrupt` before the direction
        // check ever runs — that would tell an operator rolling back that the directory is safe
        // to reset when it is not.
        newer["reserved_for_a_later_release"] = serde_json::Value::from("placeholder");
        fs::write(&path, serde_json::to_vec(&newer).unwrap()).unwrap();

        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::NewerRoutingStateSchema)
        ));
    }

    #[test]
    fn the_salt_fingerprint_matches_a_known_hmac_sha256_vector() {
        let salt = generate_salt().unwrap();
        let other = generate_salt().unwrap();
        let mac = bowline_core::routing::hmac_sha256(&salt, b"bowline.routing.salt.v1");
        let expected = format!(
            "hmac-sha256:{}",
            mac.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        assert_eq!(salt_fingerprint(&salt), expected);
        assert_ne!(salt_fingerprint(&salt), salt_fingerprint(&other));
    }

    #[test]
    fn a_replaced_salt_refuses_to_open_via_the_fingerprint_guard() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        // The salt file itself is intact and well-formed, so `load_salt` succeeds; only the
        // fingerprint recorded in metadata.json can catch the swap.
        let replacement = [9u8; 32];
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(root.join("salt"))
            .unwrap()
            .write_all(&replacement)
            .unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::SaltFingerprintMismatch)
        ));
    }

    #[test]
    fn a_replaced_salt_over_no_history_is_reset_rather_than_bricked() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        // A valid, non-zero salt that does not match the fingerprint stale `metadata.json`
        // carries — the shape an operator produces restoring a `salt` file backed up from a
        // different install onto a directory with no real history of its own (shape #7 in the
        // review matrix). No history is bound to either key, so this must not brick.
        let replacement = [9u8; 32];
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(root.join("salt"))
            .unwrap()
            .write_all(&replacement)
            .unwrap();

        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        // The restored salt is kept, not re-minted: history is what binds a key, and there is
        // none here, but a real restored key is still worth keeping over minting a fresh one.
        assert_eq!(*reopened.salt(), replacement);
        assert_eq!(reopened.active_tasks(), 0);
    }

    #[test]
    fn a_malformed_metadata_shape_over_real_history_still_names_the_missing_salt() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        let path = root.join("metadata.json");
        let mut metadata: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // `state_history_exists` no longer parses `metadata.json` at all, so a malformed segment
        // element here cannot steer its judgment: the real `segment-*.log` file this `decide`
        // call left on disk is what marks this directory as holding real history, independent of
        // metadata.json's shape. The absent salt is judged against that real history and named
        // directly, rather than masked behind a `Corrupt` this function no longer has a way to
        // detect early — `recover`'s own strict parse still catches the malformed segment once a
        // salt is available to reach it.
        metadata["segments"][0]["unexpected_field"] = serde_json::Value::from("junk");
        fs::write(&path, serde_json::to_vec(&metadata).unwrap()).unwrap();
        fs::remove_file(root.join("salt")).unwrap();

        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::MissingRoutingStateSalt)
        ));
    }

    #[test]
    fn a_newer_schema_is_distinguished_from_an_older_one_and_neither_shares_a_message() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);
        let path = dir.path().join("routing-state").join("metadata.json");
        let base: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();

        let mut newer = base.clone();
        newer["schema_version"] =
            serde_json::Value::from(ROUTING_STATE_RETENTION_SCHEMA_VERSION + 1);
        fs::write(&path, serde_json::to_vec(&newer).unwrap()).unwrap();
        let newer_result = RoutingStateStore::open(dir.path(), RoutingStateLimits::default());

        let mut older = base;
        older["schema_version"] = serde_json::Value::from(ROUTING_STATE_SCHEMA_VERSION - 1);
        fs::write(&path, serde_json::to_vec(&older).unwrap()).unwrap();
        let older_result = RoutingStateStore::open(dir.path(), RoutingStateLimits::default());

        let newer_error = match newer_result {
            Err(error) => error,
            Ok(_) => panic!("expected the newer-schema guard to refuse"),
        };
        let older_error = match older_result {
            Err(error) => error,
            Ok(_) => panic!("expected the legacy-schema guard to refuse"),
        };
        assert_eq!(newer_error, RoutingStateError::NewerRoutingStateSchema);
        assert_eq!(older_error, RoutingStateError::LegacyTaskReferenceSchema);
        assert_ne!(newer_error, older_error);
        assert_ne!(newer_error.to_string(), older_error.to_string());
        assert!(
            newer_error.to_string().contains("must not"),
            "a newer directory's message must not read as safe to delete"
        );
    }

    #[test]
    fn a_stray_salt_temp_is_swept_at_recovery_and_open_still_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);
        let root = dir.path().join("routing-state");
        let stray = root.join(format!(".routing-state-salt-{}.tmp", Uuid::new_v4()));
        open_private_file(&stray, true, true).unwrap();
        assert!(stray.exists());

        RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert!(!stray.exists());
    }

    #[test]
    fn a_stray_metadata_temp_is_swept_at_recovery_and_open_still_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);
        let root = dir.path().join("routing-state");
        let stray = root.join(format!(".routing-state-metadata-{}.tmp", Uuid::new_v4()));
        open_private_file(&stray, true, true).unwrap();
        assert!(stray.exists());

        RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert!(!stray.exists());
    }

    #[test]
    fn a_malformed_metadata_temp_name_is_not_silently_swept() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        drop(store);
        let root = dir.path().join("routing-state");
        // Bare prefix-plus-suffix matching would silently delete this at every open; the journal
        // predicate has always required a valid UUID body, and the metadata predicate must too.
        let invalid = root.join(".routing-state-metadata-not-a-uuid.tmp");
        open_private_file(&invalid, true, true).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::UnsafePath)
        ));
    }

    #[test]
    fn recovery_preserves_decision_source_and_rejects_semantic_record_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide_with_source(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![],
                RoutingDecisionSourceV3::LocalDecisionApi,
            )
            .unwrap();
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        let replayed = reopened
            .decide_with_source(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![],
                RoutingDecisionSourceV3::LocalDecisionApi,
            )
            .unwrap();
        assert!(replayed.replayed);
        assert_eq!(replayed.source, RoutingDecisionSourceV3::LocalDecisionApi);
        drop(reopened);

        let root = dir.path().join("routing-state");
        let segment = segment_path(&root, 0);
        let mut frame = fs::read(&segment).unwrap();
        let payload_len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        let mut record: serde_json::Value =
            serde_json::from_slice(&frame[8..8 + payload_len]).unwrap();
        record["reason"] = serde_json::Value::String("recent-progress".into());
        let payload = serde_json::to_vec(&record).unwrap();
        assert_eq!(payload.len(), payload_len);
        let mut crc = Hasher::new();
        crc.update(&payload);
        frame[4..8].copy_from_slice(&crc.finalize().to_be_bytes());
        frame[8..8 + payload_len].copy_from_slice(&payload);
        fs::write(segment, frame).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::Corrupt)
        ));
    }

    #[test]
    fn segment_exhaustion_refuses_new_history_without_deleting_live_state() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            max_active_tasks: 8,
            segment_bytes: 640,
            max_segments: 1,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task-1",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        assert!(matches!(
            store.decide(
                "task-2",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write]
            ),
            Err(RoutingStateError::Capacity)
        ));
        assert_eq!(store.active_tasks(), 1);
    }

    #[test]
    fn task_cap_exhaustion_refuses_new_history_without_deleting_live_state() {
        // Isolated from segment exhaustion: a generous segment budget, so the only limit a
        // third distinct task can hit is max_active_tasks.
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            max_active_tasks: 2,
            segment_bytes: 1 << 20,
            max_segments: 16,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task-1",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        store
            .decide(
                "task-2",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        assert!(matches!(
            store.decide(
                "task-3",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write]
            ),
            Err(RoutingStateError::Capacity)
        ));
        assert_eq!(store.active_tasks(), 2);

        // The two tasks admitted before the cap was hit keep appending.
        store
            .decide(
                "task-1",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        store
            .decide(
                "task-2",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        assert_eq!(store.active_tasks(), 2);
    }

    #[test]
    fn a_saturated_store_reports_not_ready_rather_than_healthy() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            max_active_tasks: 8,
            segment_bytes: 640,
            max_segments: 1,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert!(store.health().ready, "a fresh store is ready");

        // This release does not reclaim, so the store stops at its budget. Readiness has to say so:
        // a gateway that silently pins every routed request to the capable supply is not healthy.
        let mut refusal = None;
        for index in 0..64u64 {
            let task_id = format!("task-{index}");
            if let Err(error) = store.decide(
                &task_id,
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            ) {
                refusal = Some(error);
                break;
            }
        }
        assert!(
            matches!(refusal, Some(RoutingStateError::Capacity)),
            "the store must refuse for capacity"
        );

        let health = store.health();
        assert!(!health.ready, "a store refusing new history is not ready");
        assert!(health.capacity_exhausted);
    }

    #[test]
    fn a_capacity_refusal_clears_once_the_store_commits_again() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            max_active_tasks: 1,
            segment_bytes: 1 << 20,
            max_segments: 16,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task-one",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();

        // A second task exceeds the task cap and is refused.
        assert!(matches!(
            store.decide(
                "task-two",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write]
            ),
            Err(RoutingStateError::Capacity)
        ));
        assert!(!store.health().ready);

        // The established task can still continue, so the store is working again and must say so.
        store
            .decide(
                "task-one",
                2,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        let health = store.health();
        assert!(health.ready, "a store that just committed is ready");
        assert!(!health.capacity_exhausted);
    }

    #[test]
    fn rotates_segments_and_recovers_all_valid_history_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            max_active_tasks: 8,
            // Two framed routing records do not fit in one 640-byte segment, so each accepted
            // decision forces a new segment rather than sharing one with the record before it.
            segment_bytes: 640,
            max_segments: 3,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        store
            .decide(
                "task-one",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        store
            .decide(
                "task-two",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);

        let root = dir.path().join("routing-state");
        let segment_count = fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("segment-"))
            .count();
        assert_eq!(segment_count, 2);
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert_eq!(reopened.active_tasks(), 2);
        assert!(
            reopened
                .decide(
                    "task-one",
                    1,
                    "sha256:route",
                    &profile(),
                    vec![RoutingSignal::Write]
                )
                .unwrap()
                .replayed
        );
    }

    #[test]
    fn only_a_final_torn_tail_is_repaired_and_crc_damage_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        store
            .decide(
                "task",
                1,
                "sha256:route",
                &profile(),
                vec![RoutingSignal::Write],
            )
            .unwrap();
        drop(store);
        let root = dir.path().join("routing-state");
        let segment = fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("segment-")
            })
            .unwrap();
        let original_len = fs::metadata(&segment).unwrap().len();
        OpenOptions::new()
            .append(true)
            .open(&segment)
            .unwrap()
            .write_all(&[0, 0, 0])
            .unwrap();
        let reopened = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert_eq!(reopened.active_tasks(), 1);
        assert_eq!(fs::metadata(&segment).unwrap().len(), original_len);
        drop(reopened);

        let mut bytes = fs::read(&segment).unwrap();
        bytes[4] ^= 1;
        fs::write(&segment, bytes).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::Corrupt)
        ));
    }

    #[test]
    fn private_paths_and_exclusive_writer_ownership_are_required() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::Locked)
        ));
        drop(store);

        let root = dir.path().join("routing-state");
        fs::set_permissions(root.join("writer.lock"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::UnsafePath)
        ));
        fs::set_permissions(root.join("writer.lock"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::UnsafePath)
        ));

        let symlink_root = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        symlink(target.path(), symlink_root.path().join("routing-state")).unwrap();
        assert!(matches!(
            RoutingStateStore::open(symlink_root.path(), RoutingStateLimits::default()),
            Err(RoutingStateError::UnsafePath)
        ));
    }

    fn compact_limits(
        max_active_tasks: usize,
        segment_bytes: u64,
        max_segments: u32,
    ) -> RoutingStateLimits {
        RoutingStateLimits {
            max_active_tasks,
            segment_bytes,
            max_segments,
            retention: RoutingRetention::CompactLruTtl {
                idle_task_ttl_ms: 86_400_000,
                compact_at_segment_ratio_ppm: 750_000,
            },
        }
    }

    /// A write step selects efficient at once, so a spurious promotion is visible.
    fn eager_profile() -> StageRoutingProfile {
        StageRoutingProfile {
            recent_window: 1,
            error_threshold: 1,
            exploration_threshold: 1,
            progress_threshold: 1,
            ..profile()
        }
    }

    fn decide_write(
        store: &RoutingStateStore,
        task: &str,
        step: u64,
    ) -> Result<RoutingStoredDecision, RoutingStateError> {
        store.decide(
            task,
            step,
            "sha256:route",
            &eager_profile(),
            vec![RoutingSignal::Write],
        )
    }

    fn alternating_signals(step: u64) -> Vec<RoutingSignal> {
        if step.is_multiple_of(2) {
            vec![RoutingSignal::ToolError]
        } else {
            vec![RoutingSignal::Write]
        }
    }

    fn state_files(root: &Path) -> Vec<String> {
        let mut names = fs::read_dir(root.join("routing-state"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    fn state_bytes(root: &Path) -> u64 {
        fs::read_dir(root.join("routing-state"))
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap().len())
            .sum()
    }

    fn read_metadata(root: &Path) -> StateMetadata {
        serde_json::from_slice(&fs::read(root.join("routing-state").join("metadata.json")).unwrap())
            .unwrap()
    }

    #[test]
    fn refuse_at_capacity_keeps_the_schema_four_metadata_shape() {
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), RoutingStateLimits::default()).unwrap();
        decide_write(&store, "task", 1).unwrap();
        let bytes = fs::read(dir.path().join("routing-state").join("metadata.json")).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["schema_version"], 4);
        assert!(value.get("snapshot").is_none());
        // Without retention an unknown task past step 1 still conflicts.
        assert_eq!(
            decide_write(&store, "unknown", 2),
            Err(RoutingStateError::StepConflict)
        );
        let health = store.health();
        assert_eq!(
            (
                health.evicted_tasks_total,
                health.compactions_completed_total,
                health.compactions_failed_total
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn sustained_load_past_ten_times_the_task_cap_and_five_times_the_segment_cap_stays_ready() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(8, 4096, 3);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        let total_tasks = 10 * limits.max_active_tasks + 1;
        let steps_per_task = 4u64;
        let mut in_flight = std::collections::VecDeque::new();
        let mut started = 0usize;
        let mut decisions = BTreeMap::new();
        let mut max_bytes = 0u64;
        while started < total_tasks || !in_flight.is_empty() {
            while in_flight.len() < 4 && started < total_tasks {
                in_flight.push_back((format!("task-{started}"), 1u64));
                started += 1;
            }
            let (task, step) = in_flight.pop_front().unwrap();
            let decision = store
                .decide(
                    &task,
                    step,
                    "sha256:route",
                    &profile(),
                    alternating_signals(step),
                )
                .unwrap_or_else(|error| panic!("{task} step {step} lost: {error}"));
            assert!(!decision.replayed);
            // No in-flight task ever loses an accepted decision.
            for prior in 1..=step {
                let replay = store
                    .decide(
                        &task,
                        prior,
                        "sha256:route",
                        &profile(),
                        alternating_signals(prior),
                    )
                    .unwrap();
                assert!(replay.replayed, "{task} step {prior}");
            }
            decisions.insert((task.clone(), step), decision.decision_digest);
            let health = store.health();
            assert!(health.ready, "{health:?}");
            assert!(health.segments <= limits.max_segments as usize);
            assert!(health.active_tasks <= limits.max_active_tasks);
            max_bytes = max_bytes.max(state_bytes(dir.path()));
            if step < steps_per_task {
                in_flight.push_back((task, step + 1));
            }
        }
        let health = store.health();
        assert!(
            store.next_segment_for_test() >= 5 * limits.max_segments,
            "the load must cycle through at least five times the segment budget"
        );
        assert!(health.evicted_tasks_total >= (total_tasks - limits.max_active_tasks) as u64);
        assert!(health.compactions_completed_total > 0);
        assert_eq!(health.compactions_failed_total, 0);
        // Disk use stays bounded by the log budget plus one bounded snapshot.
        assert!(max_bytes < 4 * 4096 + 16 * 1024, "disk use {max_bytes}");
        drop(store);

        // A surviving task recovers its accepted decisions exactly.
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert!(reopened.health().ready);
        let survivor = format!("task-{}", total_tasks - 1);
        for step in 1..=steps_per_task {
            let replay = reopened
                .decide(
                    &survivor,
                    step,
                    "sha256:route",
                    &profile(),
                    alternating_signals(step),
                )
                .unwrap();
            assert!(replay.replayed);
            assert_eq!(
                Some(&replay.decision_digest),
                decisions.get(&(survivor.clone(), step))
            );
        }
    }

    #[test]
    fn an_evicted_task_returning_later_starts_fresh_and_never_selects_efficient() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        // Under retention an absent task starts capable, step 1 included.
        let first = decide_write(&store, "evicted", 1).unwrap();
        assert_eq!(
            (first.target, first.reason),
            (RoutingTarget::Capable, RoutingReason::DefaultCapable)
        );
        let second = decide_write(&store, "evicted", 2).unwrap();
        assert_eq!(second.target, RoutingTarget::Efficient);
        for task in ["b", "c", "d", "e"] {
            decide_write(&store, task, 1).unwrap();
        }
        // The fifth task compacted the store to three tasks and then joined it.
        let health = store.health();
        assert_eq!(health.evicted_tasks_total, 1);
        assert_eq!(health.compactions_completed_total, 1);
        assert_eq!(health.active_tasks, 4);
        assert!(health.ready);

        // The stale retry of an evicted step starts fresh and keeps capable.
        let resumed = decide_write(&store, "evicted", 2).unwrap();
        assert!(!resumed.replayed);
        assert_ne!(resumed.decision_digest, second.decision_digest);
        assert_eq!(
            (resumed.target, resumed.reason),
            (RoutingTarget::Capable, RoutingReason::DefaultCapable)
        );
        // After the fresh start the task progresses normally.
        assert_eq!(
            decide_write(&store, "evicted", 3).unwrap().target,
            RoutingTarget::Efficient
        );
        drop(store);

        // The resumed step survives recovery from the log.
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        let replay = decide_write(&reopened, "evicted", 2).unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.reason, RoutingReason::DefaultCapable);
        assert_eq!(
            decide_write(&reopened, "evicted", 1),
            Err(RoutingStateError::StepConflict)
        );
        // An unknown task that resumes under any signal never selects efficient.
        for (task, signals) in [
            ("fresh-write", vec![RoutingSignal::Write]),
            (
                "fresh-pass",
                vec![RoutingSignal::TestPassed, RoutingSignal::Write],
            ),
            ("fresh-critical", vec![RoutingSignal::CriticalError]),
        ] {
            let decision = reopened
                .decide(task, 7, "sha256:route", &eager_profile(), signals)
                .unwrap();
            assert_eq!(decision.target, RoutingTarget::Capable, "{task}");
        }
    }

    #[test]
    fn a_resealed_efficient_resumed_record_is_corrupt_on_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        decide_write(&store, "resumed", 5).unwrap();
        drop(store);
        // Re-seal the frame with an efficient target, matching digests, CRC, and metadata.
        let root = dir.path().join("routing-state");
        let segment = segment_path(&root, 0);
        let mut stored = decode_segment(&fs::read(&segment).unwrap())
            .unwrap()
            .0
            .remove(0);
        {
            stored.target = RoutingTarget::Efficient;
            stored.reason = RoutingReason::RecentProgress;
            stored.state_digest = state_digest(StateDigestInput {
                prior_state: RESUMED_STATE,
                task_ref: &stored.task_ref,
                step_id: stored.step_id,
                route_digest: &stored.route_digest,
                profile_digest: &stored.profile_digest,
                signals: &stored.signals,
                target: stored.target,
                reason: stored.reason,
                source: stored.source,
                context_tokens: stored.context_tokens,
                prefix_epoch: stored.prefix_epoch,
            });
            stored.decision_digest = digest(
                b"bowline.routing.decision.v1",
                &(
                    &stored.task_ref,
                    stored.step_id,
                    &stored.route_digest,
                    &stored.profile_digest,
                    stored.target,
                    stored.reason,
                    stored.source,
                    &stored.state_digest,
                ),
            );
        }
        let mut frame = Vec::new();
        encode_frame(&mut frame, &serde_json::to_vec(&stored).unwrap()).unwrap();
        fs::write(&segment, &frame).unwrap();
        let mut metadata = read_metadata(dir.path());
        metadata.segments[0].bytes = frame.len() as u64;
        fs::write(
            root.join("metadata.json"),
            serde_json::to_vec(&metadata).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::Corrupt)
        ));
    }

    #[test]
    fn idle_tasks_past_the_ttl_are_evicted_before_recent_ones() {
        let dir = tempfile::tempdir().unwrap();
        let limits = RoutingStateLimits {
            retention: RoutingRetention::CompactLruTtl {
                idle_task_ttl_ms: 1_000,
                compact_at_segment_ratio_ppm: 750_000,
            },
            ..compact_limits(4, 64 * 1024, 4)
        };
        set_test_now_unix_ms(10_000);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        decide_write(&store, "idle-a", 1).unwrap();
        decide_write(&store, "idle-b", 1).unwrap();
        set_test_now_unix_ms(20_000);
        decide_write(&store, "recent-c", 1).unwrap();
        decide_write(&store, "recent-d", 1).unwrap();
        // The fifth task triggers compaction. LRU alone removes one task; the TTL removes both
        // idle tasks.
        decide_write(&store, "new-e", 1).unwrap();
        assert_eq!(store.health().evicted_tasks_total, 2);
        assert_eq!(store.active_tasks(), 3);
        assert!(decide_write(&store, "recent-c", 1).unwrap().replayed);
        assert_eq!(
            decide_write(&store, "idle-a", 2).unwrap().reason,
            RoutingReason::DefaultCapable
        );
        drop(store);
        // The snapshot keeps the last-seen time of `recent-c` and `recent-d`, so the TTL still
        // applies after a restart. Tasks recovered from the log count as seen at recovery.
        set_test_now_unix_ms(21_500);
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert_eq!(reopened.active_tasks(), 4);
        reopened.compact_for_test().unwrap();
        assert_eq!(reopened.health().evicted_tasks_total, 2);
        assert_eq!(
            decide_write(&reopened, "recent-d", 2).unwrap().reason,
            RoutingReason::DefaultCapable
        );
        assert!(decide_write(&reopened, "new-e", 1).unwrap().replayed);
        assert!(decide_write(&reopened, "idle-a", 2).unwrap().replayed);
    }

    #[test]
    fn compaction_keeps_the_recent_window_and_the_switch_budget() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 1_048_576, 4);
        let guarded = guarded_profile(1, 1, None);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        let first =
            decide_context(&store, "task", 1, &guarded, &[RoutingSignal::Write], None).unwrap();
        assert_eq!(first.target, RoutingTarget::Capable);
        let switch =
            decide_context(&store, "task", 2, &guarded, &[RoutingSignal::Write], None).unwrap();
        assert_eq!(switch.target, RoutingTarget::Efficient);
        let total = MAX_RECENT_WINDOW as u64 + 20;
        for step in 3..=total {
            decide_context(
                &store,
                "task",
                step,
                &guarded,
                &[RoutingSignal::ToolError],
                None,
            )
            .unwrap();
        }
        store.compact_for_test().unwrap();
        {
            let data = store.data.lock().unwrap();
            let task = data.tasks.values().next().unwrap();
            assert_eq!(task.records.len(), MAX_RECENT_WINDOW);
            assert_eq!(task.base_step, total - MAX_RECENT_WINDOW as u64);
            assert_eq!(task.pruned.switches, 1);
            assert!(data.segments.is_empty());
        }
        // The step that retention removed conflicts; a retained step replays.
        assert_eq!(
            decide_context(&store, "task", 1, &guarded, &[RoutingSignal::Write], None),
            Err(RoutingStateError::StepConflict)
        );
        assert!(
            decide_context(
                &store,
                "task",
                total,
                &guarded,
                &[RoutingSignal::ToolError],
                None
            )
            .unwrap()
            .replayed
        );
        // The switch spent in a removed step still blocks a new switch, before and after restart.
        let blocked = decide_context(
            &store,
            "task",
            total + 1,
            &guarded,
            &[RoutingSignal::Write],
            None,
        )
        .unwrap();
        assert_eq!(blocked.reason, RoutingReason::SwitchBudgetExhausted);
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        let blocked = decide_context(
            &reopened,
            "task",
            total + 2,
            &guarded,
            &[RoutingSignal::Write],
            None,
        )
        .unwrap();
        assert_eq!(blocked.reason, RoutingReason::SwitchBudgetExhausted);
        assert_eq!(read_metadata(dir.path()).schema_version, 5);
    }

    /// Four tasks with two steps each. The least recently used one is `task-0`.
    fn seeded_compact_store(
        dir: &Path,
        limits: RoutingStateLimits,
    ) -> (RoutingStateStore, BTreeMap<String, String>) {
        let store = RoutingStateStore::open(dir, limits).unwrap();
        let mut digests = BTreeMap::new();
        for step in 1..=2 {
            for task in 0..4 {
                let decision = decide_write(&store, &format!("task-{task}"), step).unwrap();
                digests.insert(format!("task-{task}/{step}"), decision.decision_digest);
            }
        }
        (store, digests)
    }

    fn assert_replays(
        store: &RoutingStateStore,
        digests: &BTreeMap<String, String>,
        tasks: std::ops::Range<usize>,
    ) {
        for task in tasks {
            for step in 1..=2 {
                let replay = decide_write(store, &format!("task-{task}"), step).unwrap();
                assert!(replay.replayed, "task-{task} step {step}");
                assert_eq!(
                    Some(&replay.decision_digest),
                    digests.get(&format!("task-{task}/{step}"))
                );
            }
        }
    }

    #[test]
    fn crashes_before_the_compaction_commit_roll_back_to_the_prior_log() {
        for point in [
            MetadataFailurePoint::AfterJournalRename,
            MetadataFailurePoint::BeforeSnapshotRename,
            MetadataFailurePoint::BeforeCompactionJournalCommit,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let limits = compact_limits(4, 64 * 1024, 4);
            let (store, digests) = seeded_compact_store(dir.path(), limits);
            let salt = fs::read(dir.path().join("routing-state").join("salt")).unwrap();
            inject_metadata_failure(point);
            assert_eq!(
                store.compact_for_test(),
                Err(RoutingStateError::WriterFailure),
                "{point:?}"
            );
            let health = store.health();
            assert!(!health.ready);
            assert_eq!(
                (
                    health.compactions_failed_total,
                    health.compactions_completed_total,
                    health.evicted_tasks_total
                ),
                (1, 0, 0)
            );
            // A failed compaction fails closed, so every routed request keeps capable.
            assert_eq!(
                decide_write(&store, "task-3", 3),
                Err(RoutingStateError::WriterFailure)
            );
            drop(store);

            let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
            assert_eq!(
                fs::read(dir.path().join("routing-state").join("salt")).unwrap(),
                salt
            );
            let metadata = read_metadata(dir.path());
            assert_eq!(metadata.snapshot, None, "{point:?}");
            assert_eq!(metadata.segments.len(), 1);
            let files = state_files(dir.path());
            assert!(
                files.iter().all(|name| !name.starts_with("snapshot-")
                    && !name.ends_with(".tmp")
                    && name != METADATA_COMMIT_JOURNAL),
                "{point:?}: {files:?}"
            );
            assert_eq!(reopened.active_tasks(), 4);
            assert_replays(&reopened, &digests, 0..4);
            // The next compaction completes.
            reopened.compact_for_test().unwrap();
            assert_eq!(reopened.active_tasks(), 3);
            drop(reopened);
            RoutingStateStore::open(dir.path(), limits).unwrap();
        }
    }

    #[test]
    fn a_crash_after_the_compaction_commit_finishes_the_unlink_on_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let (store, digests) = seeded_compact_store(dir.path(), limits);
        let salt = fs::read(dir.path().join("routing-state").join("salt")).unwrap();
        inject_metadata_failure(MetadataFailurePoint::AfterCompactionJournalCommit);
        assert_eq!(
            store.compact_for_test(),
            Err(RoutingStateError::WriterFailure)
        );
        assert!(!store.health().ready);
        drop(store);
        // The crash left the obsolete segment and the committed journal behind.
        let files = state_files(dir.path());
        assert!(files.contains(&METADATA_COMMIT_JOURNAL.to_string()));
        assert!(files.iter().any(|name| name.starts_with("segment-")));

        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert_eq!(
            fs::read(dir.path().join("routing-state").join("salt")).unwrap(),
            salt
        );
        assert_eq!(
            state_files(dir.path()),
            vec![
                "metadata.json".to_string(),
                "salt".into(),
                format!("snapshot-{:020}.bwl", 1),
                "writer.lock".into(),
            ]
        );
        let metadata = read_metadata(dir.path());
        assert_eq!(metadata.schema_version, 5);
        assert_eq!(metadata.snapshot.map(|s| s.generation), Some(1));
        assert!(metadata.segments.is_empty());
        assert!(reopened.health().ready);
        assert_eq!(reopened.active_tasks(), 3);
        assert_replays(&reopened, &digests, 1..4);
        let resumed = decide_write(&reopened, "task-0", 3).unwrap();
        assert_eq!(
            (resumed.target, resumed.reason),
            (RoutingTarget::Capable, RoutingReason::DefaultCapable)
        );
        // New history goes to the next segment index, never a reused one.
        assert_eq!(read_metadata(dir.path()).segments[0].index, 1);
        reopened.compact_for_test().unwrap();
        drop(reopened);
        let again = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert!(decide_write(&again, "task-0", 3).unwrap().replayed);
        assert_eq!(
            read_metadata(dir.path()).snapshot.map(|s| s.generation),
            Some(2)
        );
    }

    #[test]
    fn a_compacted_store_with_no_segment_keeps_its_salt() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let (store, digests) = seeded_compact_store(dir.path(), limits);
        store.compact_for_test().unwrap();
        drop(store);
        assert!(state_files(dir.path())
            .iter()
            .all(|name| !name.starts_with("segment-")));
        // The snapshot is history: a missing salt is named, never re-minted over it.
        let salt_path = dir.path().join("routing-state").join("salt");
        let salt = fs::read(&salt_path).unwrap();
        fs::remove_file(&salt_path).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::MissingRoutingStateSalt)
        ));
        fs::write(&salt_path, &salt).unwrap();
        fs::set_permissions(&salt_path, fs::Permissions::from_mode(0o600)).unwrap();
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert_replays(&reopened, &digests, 1..4);
    }

    #[test]
    fn snapshot_damage_or_a_stray_snapshot_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let (store, _) = seeded_compact_store(dir.path(), limits);
        store.compact_for_test().unwrap();
        drop(store);
        let root = dir.path().join("routing-state");
        let path = snapshot_path(&root, 1);
        let original = fs::read(&path).unwrap();
        let mut damaged = original.clone();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 0x01;
        fs::write(&path, &damaged).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::Corrupt)
        ));
        fs::write(&path, &original).unwrap();
        let stray = snapshot_path(&root, 7);
        fs::write(&stray, &original).unwrap();
        fs::set_permissions(&stray, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::Corrupt)
        ));
        fs::remove_file(&stray).unwrap();
        RoutingStateStore::open(dir.path(), limits).unwrap();
    }

    #[test]
    fn retention_upgrades_a_schema_four_store_and_refuses_a_silent_downgrade() {
        let dir = tempfile::tempdir().unwrap();
        let refuse = RoutingStateLimits {
            max_active_tasks: 4,
            segment_bytes: 64 * 1024,
            max_segments: 4,
            ..RoutingStateLimits::default()
        };
        let store = RoutingStateStore::open(dir.path(), refuse).unwrap();
        let first = decide_write(&store, "task", 1).unwrap();
        drop(store);
        assert_eq!(read_metadata(dir.path()).schema_version, 4);

        let compact = compact_limits(4, 64 * 1024, 4);
        let store = RoutingStateStore::open(dir.path(), compact).unwrap();
        let replay = decide_write(&store, "task", 1).unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.decision_digest, first.decision_digest);
        drop(store);
        assert_eq!(read_metadata(dir.path()).schema_version, 5);

        let metadata_before = fs::read(dir.path().join("routing-state").join("metadata.json"));
        let error = match RoutingStateStore::open(dir.path(), refuse) {
            Err(error) => error,
            Ok(_) => panic!("a schema-5 store must not open without retention"),
        };
        assert_eq!(error, RoutingStateError::RetentionModeDowngrade);
        assert_eq!(
            error.startup_unavailable_cause(),
            RoutingUnavailableCauseV3::StartupUnavailable
        );
        // The refusal mutates nothing.
        assert_eq!(
            fs::read(dir.path().join("routing-state").join("metadata.json")).unwrap(),
            metadata_before.unwrap()
        );
        RoutingStateStore::open(dir.path(), compact).unwrap();
    }

    #[test]
    fn invalid_retention_limits_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for retention in [
            RoutingRetention::CompactLruTtl {
                idle_task_ttl_ms: 0,
                compact_at_segment_ratio_ppm: 750_000,
            },
            RoutingRetention::CompactLruTtl {
                idle_task_ttl_ms: 1,
                compact_at_segment_ratio_ppm: 0,
            },
            RoutingRetention::CompactLruTtl {
                idle_task_ttl_ms: 1,
                compact_at_segment_ratio_ppm: 1_000_001,
            },
        ] {
            assert!(matches!(
                RoutingStateStore::open(
                    dir.path(),
                    RoutingStateLimits {
                        retention,
                        ..RoutingStateLimits::default()
                    }
                ),
                Err(RoutingStateError::Invalid)
            ));
        }
        assert_eq!(
            RoutingRetention::from_config(None),
            RoutingRetention::RefuseAtCapacity
        );
        assert_eq!(
            RoutingRetention::from_config(Some(&RoutingRetentionConfig::default())),
            RoutingRetention::RefuseAtCapacity
        );
    }

    #[test]
    fn a_task_that_resumes_at_the_last_step_id_never_overflows() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        let last = decide_write(&store, "edge", u64::MAX).unwrap();
        assert_eq!(last.target, RoutingTarget::Capable);
        assert!(decide_write(&store, "edge", u64::MAX).unwrap().replayed);
        assert_eq!(
            decide_write(&store, "edge", u64::MAX - 1),
            Err(RoutingStateError::StepConflict)
        );
        store.compact_for_test().unwrap();
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert!(decide_write(&reopened, "edge", u64::MAX).unwrap().replayed);
    }

    /// Rewrites the first record of segment 0 with `edit`, then reseals its digests over
    /// `prior_state`, its frame CRC, and the committed segment length.
    fn reseal_first_record(dir: &Path, prior_state: &str, edit: impl FnOnce(&mut StoredRecord)) {
        let root = dir.join("routing-state");
        let segment = segment_path(&root, 0);
        let mut stored = decode_segment(&fs::read(&segment).unwrap())
            .unwrap()
            .0
            .remove(0);
        edit(&mut stored);
        stored.state_digest = state_digest(StateDigestInput {
            prior_state,
            task_ref: &stored.task_ref,
            step_id: stored.step_id,
            route_digest: &stored.route_digest,
            profile_digest: &stored.profile_digest,
            signals: &stored.signals,
            target: stored.target,
            reason: stored.reason,
            source: stored.source,
            context_tokens: stored.context_tokens,
            prefix_epoch: stored.prefix_epoch,
        });
        stored.decision_digest = digest(
            b"bowline.routing.decision.v1",
            &(
                &stored.task_ref,
                stored.step_id,
                &stored.route_digest,
                &stored.profile_digest,
                stored.target,
                stored.reason,
                stored.source,
                &stored.state_digest,
            ),
        );
        let mut frame = Vec::new();
        encode_frame(&mut frame, &serde_json::to_vec(&stored).unwrap()).unwrap();
        fs::write(&segment, &frame).unwrap();
        let mut metadata = read_metadata(dir);
        metadata.segments[0].bytes = frame.len() as u64;
        fs::write(
            root.join("metadata.json"),
            serde_json::to_vec(&metadata).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn an_evicted_task_returning_at_step_one_starts_capable_even_with_an_eager_write() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        decide_write(&store, "evicted", 1).unwrap();
        assert_eq!(
            decide_write(&store, "evicted", 2).unwrap().target,
            RoutingTarget::Efficient
        );
        for task in ["b", "c", "d", "e"] {
            decide_write(&store, task, 1).unwrap();
        }
        assert_eq!(store.health().evicted_tasks_total, 1);
        // The eager profile selects efficient for a write at once, yet the returning task starts
        // fresh and capable.
        let returned = decide_write(&store, "evicted", 1).unwrap();
        assert!(!returned.replayed);
        assert_eq!(
            (returned.target, returned.reason),
            (RoutingTarget::Capable, RoutingReason::DefaultCapable)
        );
        // A safety override keeps its own reason.
        let critical = store
            .decide(
                "critical",
                1,
                "sha256:route",
                &eager_profile(),
                vec![RoutingSignal::CriticalError],
            )
            .unwrap();
        assert_eq!(critical.target, RoutingTarget::Capable);
        assert_ne!(critical.reason, RoutingReason::DefaultCapable);
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        let replay = decide_write(&reopened, "evicted", 1).unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.decision_digest, returned.decision_digest);
    }

    #[test]
    fn a_resealed_efficient_first_step_of_an_absent_task_is_corrupt_under_retention() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        decide_write(&store, "fresh", 1).unwrap();
        drop(store);
        reseal_first_record(dir.path(), EMPTY_STATE, |stored| {
            stored.target = RoutingTarget::Efficient;
            stored.reason = RoutingReason::RecentProgress;
        });
        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::Corrupt)
        ));
    }

    #[test]
    fn a_delayed_dispatch_from_an_evicted_lifetime_never_marks_its_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        decide_write(&store, "task", 1).unwrap();
        let stale = decide_write(&store, "task", 2).unwrap();
        assert_eq!(stale.target, RoutingTarget::Efficient);
        for task in ["b", "c", "d", "e"] {
            decide_write(&store, task, 1).unwrap();
        }
        assert_eq!(store.health().evicted_tasks_total, 1);
        // The replacement repeats the same signals, so its step 2 has the same identity.
        assert!(!decide_write(&store, "task", 1).unwrap().replayed);
        let fresh = decide_write(&store, "task", 2).unwrap();
        assert!(!fresh.replayed);
        assert_eq!(
            (
                &fresh.task_ref,
                fresh.step_id,
                fresh.target,
                &fresh.decision_digest
            ),
            (
                &stale.task_ref,
                stale.step_id,
                stale.target,
                &stale.decision_digest
            )
        );
        store.record_candidate_dispatch(&stale);
        assert_eq!(store.candidate_dispatched_step(&fresh.task_ref), None);
        store.record_candidate_dispatch(&fresh);
        assert_eq!(store.candidate_dispatched_step(&fresh.task_ref), Some(2));
        // A replay of the step belongs to the same lifetime.
        let replay = decide_write(&store, "task", 2).unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.lifetime_id, fresh.lifetime_id);
        assert_ne!(replay.lifetime_id, stale.lifetime_id);
    }

    #[test]
    fn a_corrupt_committed_snapshot_keeps_the_prior_generation_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 64 * 1024, 4);
        let (store, _) = seeded_compact_store(dir.path(), limits);
        store.compact_for_test().unwrap();
        decide_write(&store, "task-1", 3).unwrap();
        inject_metadata_failure(MetadataFailurePoint::AfterCompactionJournalCommit);
        assert_eq!(
            store.compact_for_test(),
            Err(RoutingStateError::WriterFailure)
        );
        drop(store);
        let root = dir.path().join("routing-state");
        let prior = snapshot_path(&root, 1);
        let replacement = snapshot_path(&root, 2);
        let prior_bytes = fs::read(&prior).unwrap();
        let original = fs::read(&replacement).unwrap();
        let mut damaged = original.clone();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 0x01;
        fs::write(&replacement, &damaged).unwrap();
        let files = state_files(dir.path());
        assert!(files.contains(&METADATA_COMMIT_JOURNAL.to_string()));
        assert!(files.iter().any(|name| name.starts_with("segment-")));

        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::Corrupt)
        ));
        // Nothing was unlinked: the prior snapshot, its log, and the journal remain.
        assert_eq!(state_files(dir.path()), files);
        assert_eq!(fs::read(&prior).unwrap(), prior_bytes);

        // With the replacement intact, recovery finishes the unlink.
        fs::write(&replacement, &original).unwrap();
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert!(decide_write(&reopened, "task-1", 3).unwrap().replayed);
        let files = state_files(dir.path());
        assert!(!files.contains(&METADATA_COMMIT_JOURNAL.to_string()));
        assert!(!files.iter().any(|name| name.starts_with("segment-")));
        assert!(!prior.exists());
    }

    #[test]
    fn the_recent_window_is_bounded_at_every_commit_and_on_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 1_048_576, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        let window = MAX_RECENT_WINDOW as u64;
        for step in 1..=window {
            decide_write(&store, "task", step).unwrap();
        }
        assert!(decide_write(&store, "task", 1).unwrap().replayed);
        decide_write(&store, "task", window + 1).unwrap();
        // The commit of step `window + 1` removed step 1 at once, with no compaction.
        assert_eq!(
            decide_write(&store, "task", 1),
            Err(RoutingStateError::StepConflict)
        );
        assert!(decide_write(&store, "task", 2).unwrap().replayed);
        assert_eq!(store.health().compactions_completed_total, 0);
        let task_window = |store: &RoutingStateStore| {
            let data = store.data.lock().unwrap();
            let task = data.tasks.values().next().unwrap();
            (task.base_step, task.records.len(), task.pruned)
        };
        let live = task_window(&store);
        assert_eq!((live.0, live.1), (1, MAX_RECENT_WINDOW));
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), limits).unwrap();
        assert_eq!(task_window(&reopened), live);
        assert_eq!(
            decide_write(&reopened, "task", 1),
            Err(RoutingStateError::StepConflict)
        );
        assert!(decide_write(&reopened, "task", 2).unwrap().replayed);
    }

    #[test]
    fn an_incoherent_pruned_history_in_a_snapshot_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let limits = compact_limits(4, 1_048_576, 4);
        let store = RoutingStateStore::open(dir.path(), limits).unwrap();
        for step in 1..=MAX_RECENT_WINDOW as u64 + 5 {
            decide_write(&store, "task", step).unwrap();
        }
        store.compact_for_test().unwrap();
        drop(store);
        let root = dir.path().join("routing-state");
        let path = snapshot_path(&root, 1);
        let original = fs::read(&path).unwrap();
        let reseal = |pruned: Option<PrunedRoutingHistory>| {
            let (frames, _, torn) = split_frames(&original).unwrap();
            assert!(!torn);
            let mut entry: SnapshotTask = serde_json::from_slice(frames[1]).unwrap();
            assert_ne!(entry.pruned, PrunedRoutingHistory::default());
            if let Some(pruned) = pruned {
                entry.pruned = pruned;
            }
            let mut bytes = Vec::new();
            encode_frame(&mut bytes, frames[0]).unwrap();
            encode_frame(&mut bytes, &serde_json::to_vec(&entry).unwrap()).unwrap();
            fs::write(&path, &bytes).unwrap();
            let mut crc = Hasher::new();
            crc.update(&bytes);
            let mut metadata = read_metadata(dir.path());
            let snapshot = metadata.snapshot.as_mut().unwrap();
            snapshot.bytes = bytes.len() as u64;
            snapshot.crc32 = crc.finalize();
            fs::write(
                root.join("metadata.json"),
                serde_json::to_vec(&metadata).unwrap(),
            )
            .unwrap();
        };
        // A faithful reseal opens, so only the summary itself can fail the next one.
        reseal(None);
        drop(RoutingStateStore::open(dir.path(), limits).unwrap());
        // An efficient last step with no switch passes every bound against `base_step`.
        reseal(Some(PrunedRoutingHistory {
            switches: 0,
            last_target: Some(RoutingTarget::Efficient),
            steps_since_efficient: None,
        }));
        assert!(matches!(
            RoutingStateStore::open(dir.path(), limits),
            Err(RoutingStateError::Corrupt)
        ));
    }

    #[test]
    fn a_schema_four_log_is_validated_under_schema_four_rules_before_conversion() {
        let refuse = RoutingStateLimits {
            max_active_tasks: 4,
            segment_bytes: 64 * 1024,
            max_segments: 4,
            ..RoutingStateLimits::default()
        };
        let compact = compact_limits(4, 64 * 1024, 4);

        // A schema-4 log never holds a task that starts past step 1.
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), refuse).unwrap();
        decide_write(&store, "task", 1).unwrap();
        drop(store);
        reseal_first_record(dir.path(), RESUMED_STATE, |stored| {
            stored.step_id = 5;
            stored.target = RoutingTarget::Capable;
            stored.reason = RoutingReason::DefaultCapable;
        });
        let metadata_before = fs::read(dir.path().join("routing-state").join("metadata.json"));
        assert!(matches!(
            RoutingStateStore::open(dir.path(), compact),
            Err(RoutingStateError::Corrupt)
        ));
        assert_eq!(read_metadata(dir.path()).schema_version, 4);
        assert_eq!(
            fs::read(dir.path().join("routing-state").join("metadata.json")).unwrap(),
            metadata_before.unwrap()
        );
        assert!(state_files(dir.path())
            .iter()
            .all(|name| !name.starts_with("snapshot-")));

        // A valid schema-4 log with an efficient first step converts to a snapshot, and a crash
        // inside the conversion rolls back to the schema-4 log.
        let dir = tempfile::tempdir().unwrap();
        let store = RoutingStateStore::open(dir.path(), refuse).unwrap();
        let first = decide_write(&store, "task", 1).unwrap();
        assert_eq!(first.target, RoutingTarget::Efficient);
        drop(store);
        inject_metadata_failure(MetadataFailurePoint::BeforeCompactionJournalCommit);
        assert!(RoutingStateStore::open(dir.path(), compact).is_err());
        let store = RoutingStateStore::open(dir.path(), compact).unwrap();
        let metadata = read_metadata(dir.path());
        assert_eq!(metadata.schema_version, 5);
        assert_eq!(metadata.snapshot.map(|s| s.generation), Some(1));
        assert!(metadata.segments.is_empty());
        assert_eq!(store.health().evicted_tasks_total, 0);
        drop(store);
        let reopened = RoutingStateStore::open(dir.path(), compact).unwrap();
        let replay = decide_write(&reopened, "task", 1).unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.decision_digest, first.decision_digest);
    }

    #[test]
    fn an_idle_task_ttl_above_the_config_ceiling_is_invalid() {
        let retention = |idle_task_ttl_ms| RoutingStateLimits {
            retention: RoutingRetention::CompactLruTtl {
                idle_task_ttl_ms,
                compact_at_segment_ratio_ppm: 750_000,
            },
            ..RoutingStateLimits::default()
        };
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            RoutingStateStore::open(dir.path(), retention(MAX_ROUTING_IDLE_TASK_TTL_MS + 1)),
            Err(RoutingStateError::Invalid)
        ));
        assert!(matches!(
            RoutingStateStore::open(dir.path(), retention(u64::MAX)),
            Err(RoutingStateError::Invalid)
        ));
        RoutingStateStore::open(dir.path(), retention(MAX_ROUTING_IDLE_TASK_TTL_MS)).unwrap();
    }
}
