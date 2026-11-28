//! Private, append-only state for content-free routing decisions.
//!
//! The store is intentionally independent from circuit and admission state.  A bad store never
//! produces an efficient decision: callers receive an error and keep the configured capable
//! upstream.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::Mutex,
};

#[cfg(test)]
use std::cell::Cell;

use bowline_core::ledger::{RoutingDecisionSourceV3, RoutingUnavailableCauseV3};
use bowline_core::routing::{
    select_stage_cache_aware, task_reference, RoutingReason, RoutingSelection, RoutingSignal,
    RoutingStep, RoutingTarget, StageRoutingProfile,
};
use crc32fast::Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingStateLimits {
    pub max_active_tasks: usize,
    pub segment_bytes: u64,
    pub max_segments: u32,
}

impl Default for RoutingStateLimits {
    fn default() -> Self {
        Self {
            max_active_tasks: DEFAULT_MAX_ACTIVE_TASKS,
            segment_bytes: DEFAULT_ROUTING_SEGMENT_BYTES,
            max_segments: DEFAULT_ROUTING_MAX_SEGMENTS,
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
    /// The trusted context size the selection used. Present only when the profile has a context
    /// cap, so a record without one keeps its earlier bytes and digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    context_tokens: Option<u64>,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RoutingStateHealth {
    pub ready: bool,
    /// Set when the store refused new history because its task or segment budget is spent. This
    /// release does not reclaim: an operator resets the routing state directory. Distinct from
    /// `failed`, which means the writer itself broke.
    pub capacity_exhausted: bool,
    pub active_tasks: usize,
    pub active_task_capacity: usize,
    pub segments: usize,
    pub segment_capacity: u32,
}

#[derive(Default)]
struct StateData {
    tasks: BTreeMap<String, Vec<StoredRecord>>,
    segments: Vec<SegmentState>,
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
        {
            return Err(RoutingStateError::Invalid);
        }
        let root = ledger_dir.as_ref().join("routing-state");
        ensure_private_dir(&root)?;
        let writer_lock = acquire_writer_lock(&root)?;
        check_schema_direction_before_salt(&root, limits)?;
        let salt = load_or_create_salt(&root)?;
        let data = recover(&root, limits, &salt)?;
        write_metadata(&root, &data.segments, &salt)?;
        Ok(Self {
            root,
            limits,
            data: Mutex::new(data),
            salt,
            _writer_lock: writer_lock,
        })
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
        )
    }

    /// `context_tokens` is the trusted, content-free context size of this step. It takes part in
    /// selection, replay identity, and the state digest only when the profile has a context cap.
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
    ) -> Result<RoutingStoredDecision, RoutingStateError> {
        let context_tokens = profile
            .cache_guard
            .and_then(|guard| guard.max_switch_context_tokens)
            .and(context_tokens);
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
        let history = data.tasks.get(&task_ref);
        if history.is_none() && data.tasks.len() >= self.limits.max_active_tasks {
            data.capacity_exhausted = true;
            return Err(RoutingStateError::Capacity);
        }
        if let Some(history) = history {
            let expected = history.len() as u64 + 1;
            if step_id <= history.len() as u64 {
                let prior = &history[(step_id - 1) as usize];
                // The source is part of the step identity: the local decision API and the
                // inference path never silently reuse each other's commitment.
                if prior.route_digest == route_digest
                    && prior.profile_digest == profile_digest
                    && prior.signals == current.signals
                    && prior.context_tokens == context_tokens
                    && prior.source == source
                {
                    return Ok(RoutingStoredDecision {
                        task_ref,
                        step_id,
                        profile_digest: prior.profile_digest.clone(),
                        target: prior.target,
                        reason: prior.reason,
                        source: prior.source,
                        state_digest: prior.state_digest.clone(),
                        decision_digest: prior.decision_digest.clone(),
                        replayed: true,
                    });
                }
                return Err(RoutingStateError::StepConflict);
            }
            if step_id != expected {
                return Err(RoutingStateError::StepConflict);
            }
        } else if step_id != 1 {
            return Err(RoutingStateError::StepConflict);
        }
        let records = history.map(Vec::as_slice).unwrap_or_default();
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
        let RoutingSelection { target, reason } = select_stage_cache_aware(
            profile,
            &prior_steps,
            &prior_targets,
            &current,
            context_tokens,
            prior_candidate_dispatched,
        )
        .map_err(|_| RoutingStateError::Invalid)?;
        let prior_state = records
            .last()
            .map(|record| record.state_digest.as_str())
            .unwrap_or("empty");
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
        };
        // The rollback journal is the first durable mutation. It names both the old committed
        // prefix and the exact next prefix, so a failed call can never become a later decision.
        let segments = match planned_segments(&record, self.limits, &data.segments) {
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
            committed: metadata_from_segments(&data.segments, &self.salt),
            pending: metadata_from_segments(&segments, &self.salt),
        };
        if write_metadata_commit_journal(&self.root, &journal)
            .and_then(|_| fail_metadata_at(MetadataFailurePoint::BeforeSegmentMutation))
            .is_err()
        {
            data.failed = true;
            return Err(RoutingStateError::WriterFailure);
        }
        if append_record(&self.root, &record, self.limits, &data.segments)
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
        data.tasks.entry(task_ref.clone()).or_default().push(record);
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
        })
    }

    /// Records that the request for an accepted `efficient` step reached the candidate. Only a
    /// confirmed candidate dispatch on an authority-granting route may call this. The fact lives
    /// in memory for this activation only, so recovery never assumes a warm candidate cache.
    /// An unknown task, an unaccepted step, or a `capable` step is ignored.
    pub fn record_candidate_dispatch(&self, task_ref: &str, step_id: u64) {
        let mut data = self
            .data
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let accepted_efficient = data.tasks.get(task_ref).is_some_and(|records| {
            step_id
                .checked_sub(1)
                .and_then(|index| records.get(usize::try_from(index).ok()?))
                .is_some_and(|record| record.target == RoutingTarget::Efficient)
        });
        if !accepted_efficient {
            return;
        }
        let latest = data
            .candidate_dispatched
            .entry(task_ref.to_owned())
            .or_insert(step_id);
        *latest = (*latest).max(step_id);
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
        }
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
    } = input;
    match context_tokens {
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
) -> Result<Vec<SegmentState>, RoutingStateError> {
    let payload = serde_json::to_vec(record).map_err(|_| RoutingStateError::Invalid)?;
    let length = u32::try_from(payload.len()).map_err(|_| RoutingStateError::Invalid)?;
    let mut segments = planned_segments(record, limits, existing)?;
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
        let index = segments
            .last()
            .map(|segment| {
                segment
                    .index
                    .checked_add(1)
                    .ok_or(RoutingStateError::Capacity)
            })
            .transpose()?
            .unwrap_or(0);
        segments.push(SegmentState { index, bytes: 0 });
    }
    let active = segments.last_mut().expect("a segment was allocated");
    active.bytes = active
        .bytes
        .checked_add(frame_bytes)
        .ok_or(RoutingStateError::Capacity)?;
    Ok(segments)
}

fn recover(
    root: &Path,
    limits: RoutingStateLimits,
    salt: &[u8; 32],
) -> Result<StateData, RoutingStateError> {
    cleanup_orphan_temps(root)?;
    if let Some(journal) = load_metadata_commit_journal(root, limits, salt)? {
        recover_metadata_journal(root, limits, &journal, salt)?;
    }
    let metadata = load_metadata(root, limits, salt)?;
    let mut paths = segment_paths(root)?;
    if paths.len() > limits.max_segments as usize {
        return Err(RoutingStateError::Capacity);
    }
    paths.sort_by_key(|(index, _)| *index);
    if paths
        .iter()
        .enumerate()
        .any(|(position, (index, _))| *index != position as u32)
    {
        return Err(RoutingStateError::Corrupt);
    }
    let mut data = StateData::default();
    let committed = metadata
        .as_ref()
        .map(|metadata| metadata.segments.as_slice())
        .unwrap_or(&[]);
    if metadata.is_some() && paths.len() > committed.len() {
        // A failed rotation may have created a new uncommitted segment. Keeping the gateway
        // unavailable is safer than ever replaying a decision which the caller did not receive.
        return Err(RoutingStateError::Corrupt);
    }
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
            let history = data.tasks.entry(record.task_ref.clone()).or_default();
            if record.step_id != history.len() as u64 + 1 {
                return Err(RoutingStateError::Corrupt);
            }
            validate_record(
                &record,
                history.last().map(|prior| prior.state_digest.as_str()),
            )?;
            history.push(record);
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
    Ok(data)
}

fn recover_metadata_journal(
    root: &Path,
    limits: RoutingStateLimits,
    journal: &MetadataCommitJournal,
    salt: &[u8; 32],
) -> Result<(), RoutingStateError> {
    let current = load_metadata(root, limits, salt)?;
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
            let expected = match committed.last() {
                Some(segment) => segment
                    .index
                    .checked_add(1)
                    .ok_or(RoutingStateError::Corrupt)?,
                None => 0,
            };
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

fn validate_record(
    record: &StoredRecord,
    prior_state: Option<&str>,
) -> Result<(), RoutingStateError> {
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
        prior_state: prior_state.unwrap_or("empty"),
        task_ref: &record.task_ref,
        step_id: record.step_id,
        route_digest: &record.route_digest,
        profile_digest: &record.profile_digest,
        signals: &record.signals,
        target: record.target,
        reason: record.reason,
        source: record.source,
        context_tokens: record.context_tokens,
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
        let record: StoredRecord =
            serde_json::from_slice(payload).map_err(|_| RoutingStateError::Corrupt)?;
        records.push(record);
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
    check_schema_direction_against(schema_version, ROUTING_STATE_SCHEMA_VERSION)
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
        return check_schema_direction(probe.schema_version);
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
        return check_schema_direction(probe.pending.schema_version);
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
    256 + u64::from(limits.max_segments) * 96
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
    !metadata
        .segments
        .windows(2)
        .any(|window| window[0].index >= window[1].index)
        && metadata.active_segment == metadata.segments.last().map(|segment| segment.index)
}

fn metadata_commit_is_coherent(committed: &StateMetadata, pending: &StateMetadata) -> bool {
    if committed.salt_digest != pending.salt_digest {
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
    let expected_index = match committed_segments.last() {
        Some(segment) => match segment.index.checked_add(1) {
            Some(index) => index,
            None => return false,
        },
        None => 0,
    };
    pending_segments
        .last()
        .is_some_and(|segment| segment.index == expected_index && segment.bytes > 0)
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

fn write_metadata(
    root: &Path,
    segments: &[SegmentState],
    salt: &[u8; 32],
) -> Result<(), RoutingStateError> {
    write_metadata_value(root, &metadata_from_segments(segments, salt), false)
}

fn metadata_from_segments(segments: &[SegmentState], salt: &[u8; 32]) -> StateMetadata {
    StateMetadata {
        schema_version: ROUTING_STATE_SCHEMA_VERSION,
        segments: segments
            .iter()
            .map(|segment| MetadataSegment {
                index: segment.index,
                bytes: segment.bytes,
            })
            .collect(),
        active_segment: segments.last().map(|segment| segment.index),
        salt_digest: salt_fingerprint(salt),
    }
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
        if name
            .to_str()
            .is_some_and(|name| parse_segment_name(name).is_some())
        {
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
        if journal_temp_id(name).is_some() || is_salt_temp(name) || is_metadata_temp(name) {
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
        reopened.record_candidate_dispatch(&within.task_ref, 1);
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
        assert_eq!(validate_record(&sealed, None), Ok(()));
        for tampered in [None, Some(999), Some(1_001)] {
            let changed = StoredRecord {
                context_tokens: tampered,
                ..sealed.clone()
            };
            assert_eq!(
                validate_record(&changed, None),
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
        store.record_candidate_dispatch(&cold.task_ref, 2);
        store.record_candidate_dispatch(&cold.task_ref, 0);
        store.record_candidate_dispatch(&cold.task_ref, 99);
        store.record_candidate_dispatch("hmac-sha256:unknown", 1);
        assert!(store.data.lock().unwrap().candidate_dispatched.is_empty());

        // A confirmed dispatch of the last step lets the task stay without a context size.
        let warm = decide_context(&store, "warm", 1, &profile, &write, Some(10)).unwrap();
        store.record_candidate_dispatch(&warm.task_ref, 1);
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
        store.record_candidate_dispatch(&restart.task_ref, 1);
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
        newer["schema_version"] = serde_json::Value::from(ROUTING_STATE_SCHEMA_VERSION + 1);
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
        // Verified independently against a reference HMAC-SHA256 implementation. Pins the
        // composed `salt_fingerprint` output (domain string and `hmac-sha256:` prefix included),
        // independent of whether the underlying HMAC is this crate's own or shared with
        // `bowline_core::routing`.
        assert_eq!(
            salt_fingerprint(&[7u8; 32]),
            "hmac-sha256:bbaa95d62ccdec816a5050577395feb0f716862f1bead5b3904bf7be9821fae2"
        );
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
        newer["schema_version"] = serde_json::Value::from(ROUTING_STATE_SCHEMA_VERSION + 1);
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
}
