//! Content-free, deterministic stage routing.
//!
//! This module deliberately has no provider, HTTP, or prompt types.  It selects a semantic
//! target from operator supplied thresholds and canonical tool-result signals only.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::identifier::{is_bounded_identifier, MAX_IDENTIFIER_BYTES};

pub const MAX_RECENT_WINDOW: usize = 128;
pub const MAX_SIGNALS_PER_STEP: usize = 32;
pub const MAX_GUARD_STEPS: u32 = 64;
pub const MAX_SWITCH_CONTEXT_TOKENS: u64 = 10_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingSignal {
    Exploration,
    Write,
    TestPassed,
    TestFailed,
    ToolError,
    NoProgress,
    CriticalError,
    ContextPressure,
    ReviewRequested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingTarget {
    Capable,
    Efficient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingReason {
    CurrentCriticalError,
    CurrentContextPressure,
    CurrentReviewRequested,
    CompactionEpochProgress,
    RecentNoProgress,
    RecentErrors,
    RecentExploration,
    RecentProgress,
    DefaultCapable,
    /// The task already spent its `capable -> efficient` switch budget.
    SwitchBudgetExhausted,
    /// The task returned to `capable` too recently to switch again.
    SwitchDwellActive,
    /// The trusted context size is above the switch cap, or it is missing or invalid while a
    /// cap is configured.
    SwitchContextTooLarge,
}

/// A durable semantic target must agree with its deterministic selection reason.
pub fn target_reason_coherent(reason: RoutingReason, target: RoutingTarget) -> bool {
    matches!(
        (reason, target),
        (
            RoutingReason::RecentProgress | RoutingReason::CompactionEpochProgress,
            RoutingTarget::Efficient
        ) | (
            RoutingReason::CurrentReviewRequested,
            RoutingTarget::Capable
        ) | (RoutingReason::CurrentCriticalError, RoutingTarget::Capable)
            | (
                RoutingReason::CurrentContextPressure,
                RoutingTarget::Capable
            )
            | (RoutingReason::RecentNoProgress, RoutingTarget::Capable)
            | (RoutingReason::RecentErrors, RoutingTarget::Capable)
            | (RoutingReason::RecentExploration, RoutingTarget::Capable)
            | (RoutingReason::DefaultCapable, RoutingTarget::Capable)
            | (RoutingReason::SwitchBudgetExhausted, RoutingTarget::Capable)
            | (RoutingReason::SwitchDwellActive, RoutingTarget::Capable)
            | (RoutingReason::SwitchContextTooLarge, RoutingTarget::Capable)
    )
}

impl RoutingReason {
    /// True for a reason that only the optional cache guard produces: the profile thresholds
    /// alone would have switched the task to `efficient`.
    pub fn is_cache_guard_block(self) -> bool {
        matches!(
            self,
            Self::SwitchBudgetExhausted | Self::SwitchDwellActive | Self::SwitchContextTooLarge
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageRoutingProfile {
    pub profile_id: String,
    pub kind: StageProfileKind,
    pub recent_window: usize,
    pub error_threshold: usize,
    pub exploration_threshold: usize,
    pub progress_threshold: usize,
    pub default_target: RoutingTarget,
    /// Optional switch hysteresis. Absent, it is not serialized, so a profile without it keeps
    /// its earlier digest and its earlier selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_guard: Option<StageCacheGuard>,
}

/// Operator bounds that limit `capable -> efficient` switches inside one task, because each
/// switch reloads the prompt cache on the new model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageCacheGuard {
    pub max_switches_per_task: u32,
    pub min_dwell_steps: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_switch_context_tokens: Option<u64>,
    /// Informational. Bowline validates it but does not use it to select a target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_break_even_steps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_epoch_guard: Option<CompactionEpochGuard>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionEpochGuard {
    pub max_compacted_switch_context_tokens: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StageProfileKind {
    Stage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingStep {
    pub signals: Vec<RoutingSignal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutingSelection {
    pub target: RoutingTarget,
    pub reason: RoutingReason,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RoutingError {
    #[error("invalid routing profile field {field}: {reason}")]
    InvalidProfile {
        field: &'static str,
        reason: &'static str,
    },
    #[error("too many routing signals")]
    TooManySignals,
    #[error("routing history targets do not match routing history steps")]
    HistoryMismatch,
}

impl StageRoutingProfile {
    pub fn validate(&self) -> Result<(), RoutingError> {
        if !is_bounded_identifier(&self.profile_id) {
            return Err(RoutingError::InvalidProfile {
                field: "profile_id",
                reason: "must be a bounded identifier",
            });
        }
        if self.recent_window == 0 || self.recent_window > MAX_RECENT_WINDOW {
            return Err(RoutingError::InvalidProfile {
                field: "recent_window",
                reason: "must be within the compiled bound",
            });
        }
        for (field, threshold) in [
            ("error_threshold", self.error_threshold),
            ("exploration_threshold", self.exploration_threshold),
            ("progress_threshold", self.progress_threshold),
        ] {
            if threshold == 0 || threshold > self.recent_window {
                return Err(RoutingError::InvalidProfile {
                    field,
                    reason: "must be positive and no greater than recent_window",
                });
            }
        }
        if self.default_target != RoutingTarget::Capable {
            return Err(RoutingError::InvalidProfile {
                field: "default_target",
                reason: "must be capable",
            });
        }
        if let Some(guard) = &self.cache_guard {
            guard.validate()?;
        }
        Ok(())
    }

    pub fn digest(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("routing profile is serializable");
        format!(
            "sha256:{:x}",
            Sha256::digest([b"bowline.routing.profile.v1\0".as_slice(), bytes.as_slice()].concat())
        )
    }
}

impl StageCacheGuard {
    pub fn validate(&self) -> Result<(), RoutingError> {
        if let Some(epoch) = self.compaction_epoch_guard {
            let limit = epoch.max_compacted_switch_context_tokens;
            if limit > MAX_SWITCH_CONTEXT_TOKENS
                || self
                    .max_switch_context_tokens
                    .is_none_or(|cap| limit <= cap)
            {
                return Err(RoutingError::InvalidProfile {
                    field: "cache_guard.compaction_epoch_guard.max_compacted_switch_context_tokens",
                    reason: "must exceed the configured context cap and be at most 10000000",
                });
            }
        }
        let in_steps = |value: u32| (1..=MAX_GUARD_STEPS).contains(&value);
        if !in_steps(self.max_switches_per_task) {
            return Err(RoutingError::InvalidProfile {
                field: "cache_guard.max_switches_per_task",
                reason: "must be within 1..=64",
            });
        }
        if !in_steps(self.min_dwell_steps) {
            return Err(RoutingError::InvalidProfile {
                field: "cache_guard.min_dwell_steps",
                reason: "must be within 1..=64",
            });
        }
        if self
            .max_switch_context_tokens
            .is_some_and(|tokens| !(1..=MAX_SWITCH_CONTEXT_TOKENS).contains(&tokens))
        {
            return Err(RoutingError::InvalidProfile {
                field: "cache_guard.max_switch_context_tokens",
                reason: "must be within 1..=10000000",
            });
        }
        if self
            .min_break_even_steps
            .is_some_and(|steps| !in_steps(steps))
        {
            return Err(RoutingError::InvalidProfile {
                field: "cache_guard.min_break_even_steps",
                reason: "must be within 1..=64",
            });
        }
        Ok(())
    }
}

impl RoutingStep {
    pub fn validate(&self) -> Result<(), RoutingError> {
        if self.signals.len() > MAX_SIGNALS_PER_STEP {
            return Err(RoutingError::TooManySignals);
        }
        Ok(())
    }
}

/// The threshold classes that one step carries. The recent-window thresholds count steps, so
/// each class counts at most once per step: counting occurrences would let one step clear a
/// multi-step threshold. `critical-error` and `context-pressure` act on the current step only
/// and belong to no class.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoutingStepClasses {
    pub no_progress: bool,
    pub error: bool,
    pub exploration: bool,
    pub progress: bool,
}

impl RoutingStepClasses {
    pub fn of(signals: &[RoutingSignal]) -> Self {
        let mut classes = Self::default();
        for signal in signals {
            match signal {
                RoutingSignal::NoProgress => classes.no_progress = true,
                RoutingSignal::ToolError | RoutingSignal::TestFailed => classes.error = true,
                RoutingSignal::Exploration => classes.exploration = true,
                RoutingSignal::Write | RoutingSignal::TestPassed => classes.progress = true,
                RoutingSignal::CriticalError
                | RoutingSignal::ContextPressure
                | RoutingSignal::ReviewRequested => {}
            }
        }
        classes
    }
}

/// Selects using the exact precedence contract. `prior_steps` is ordered oldest to newest and
/// contains only accepted earlier task steps; the current step is appended before counting.
///
/// A profile with a `cache_guard` is rejected: its guard needs the prior targets, so it must go
/// through `select_stage_cache_aware`. Silently ignoring the guard would drop its bounds.
pub fn select_stage(
    profile: &StageRoutingProfile,
    prior_steps: &[RoutingStep],
    current_step: &RoutingStep,
) -> Result<RoutingSelection, RoutingError> {
    if profile.cache_guard.is_some() {
        return Err(RoutingError::InvalidProfile {
            field: "cache_guard",
            reason: "guarded profiles require select_stage_cache_aware",
        });
    }
    select_stage_thresholds(profile, prior_steps, current_step)
}

/// The steps the threshold selection counts, oldest first: the last `recent_window` steps of the
/// task, the current step included.
pub fn recent_window_steps<'a>(
    profile: &StageRoutingProfile,
    prior_steps: &'a [RoutingStep],
    current_step: &'a RoutingStep,
) -> impl Iterator<Item = &'a RoutingStep> {
    let start = prior_steps
        .len()
        .saturating_add(1)
        .saturating_sub(profile.recent_window);
    prior_steps
        .iter()
        .chain(std::iter::once(current_step))
        .skip(start)
}

/// The threshold precedence alone, without the cache guard.
fn select_stage_thresholds(
    profile: &StageRoutingProfile,
    prior_steps: &[RoutingStep],
    current_step: &RoutingStep,
) -> Result<RoutingSelection, RoutingError> {
    profile.validate()?;
    current_step.validate()?;
    if prior_steps.iter().any(|step| step.validate().is_err()) {
        return Err(RoutingError::TooManySignals);
    }

    if current_step.signals.contains(&RoutingSignal::CriticalError) {
        return Ok(RoutingSelection {
            target: RoutingTarget::Capable,
            reason: RoutingReason::CurrentCriticalError,
        });
    }
    if current_step
        .signals
        .contains(&RoutingSignal::ContextPressure)
    {
        return Ok(RoutingSelection {
            target: RoutingTarget::Capable,
            reason: RoutingReason::CurrentContextPressure,
        });
    }

    if current_step
        .signals
        .contains(&RoutingSignal::ReviewRequested)
    {
        return Ok(RoutingSelection {
            target: RoutingTarget::Capable,
            reason: RoutingReason::CurrentReviewRequested,
        });
    }
    let recent = recent_window_steps(profile, prior_steps, current_step);
    let mut no_progress = 0usize;
    let mut errors = 0usize;
    let mut exploration = 0usize;
    let mut progress = 0usize;
    for step in recent {
        let classes = RoutingStepClasses::of(&step.signals);
        no_progress += usize::from(classes.no_progress);
        errors += usize::from(classes.error);
        exploration += usize::from(classes.exploration);
        progress += usize::from(classes.progress);
    }
    let selection = if no_progress > 0 {
        RoutingSelection {
            target: RoutingTarget::Capable,
            reason: RoutingReason::RecentNoProgress,
        }
    } else if errors >= profile.error_threshold {
        RoutingSelection {
            target: RoutingTarget::Capable,
            reason: RoutingReason::RecentErrors,
        }
    } else if exploration >= profile.exploration_threshold {
        RoutingSelection {
            target: RoutingTarget::Capable,
            reason: RoutingReason::RecentExploration,
        }
    } else if progress >= profile.progress_threshold {
        RoutingSelection {
            target: RoutingTarget::Efficient,
            reason: RoutingReason::RecentProgress,
        }
    } else {
        RoutingSelection {
            target: RoutingTarget::Capable,
            reason: RoutingReason::DefaultCapable,
        }
    };
    Ok(selection)
}

/// Cache-aware selection. `prior_targets[i]` is the accepted semantic target of `prior_steps[i]`.
/// `context_tokens` is the trusted, content-free context size of the current step.
///
/// `prior_candidate_dispatched` is true only when the last prior step selected `efficient` and
/// a request for that step actually reached the candidate. An `efficient` decision that was
/// never dispatched did not warm the candidate cache, so the next `efficient` step is still the
/// first real switch and the context cap applies to it.
///
/// Without a `cache_guard` the result is exactly the threshold selection. With one, a neutral
/// step (`default-capable`) right after `efficient` stays on `efficient`, and the guard turns a
/// new `capable -> efficient` switch into `capable` when a bound is reached.
pub fn select_stage_cache_aware(
    profile: &StageRoutingProfile,
    prior_steps: &[RoutingStep],
    prior_targets: &[RoutingTarget],
    current_step: &RoutingStep,
    context_tokens: Option<u64>,
    prior_candidate_dispatched: bool,
) -> Result<RoutingSelection, RoutingError> {
    select_stage_cache_aware_after_pruning(
        profile,
        PrunedRoutingHistory::default(),
        prior_steps,
        prior_targets,
        current_step,
        context_tokens,
        prior_candidate_dispatched,
    )
}

/// A content-free summary of task steps that bounded working-state retention removed. With it,
/// the cache guard reads the same switch count and dwell as it would over the full history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrunedRoutingHistory {
    /// The number of `capable -> efficient` switches inside the removed steps, with the first
    /// removed `efficient` step counted as a switch.
    pub switches: u64,
    /// The target of the last removed step. `None` when no step was removed.
    pub last_target: Option<RoutingTarget>,
    /// The number of removed steps after the last removed `efficient` step. `None` when no
    /// removed step selected `efficient`.
    pub steps_since_efficient: Option<u64>,
}

impl PrunedRoutingHistory {
    /// Folds steps, oldest first, into the summary.
    pub fn extend(&mut self, targets: impl IntoIterator<Item = RoutingTarget>) {
        for target in targets {
            if target == RoutingTarget::Efficient {
                if self.last_target != Some(RoutingTarget::Efficient) {
                    self.switches = self.switches.saturating_add(1);
                }
                self.steps_since_efficient = Some(0);
            } else if let Some(steps) = self.steps_since_efficient.as_mut() {
                *steps = steps.saturating_add(1);
            }
            self.last_target = Some(target);
        }
    }

    /// Whether the fields agree with each other, as `extend` always leaves them. An `efficient`
    /// last step means at least one switch and a dwell of zero. No switch means no `efficient`
    /// step. A `capable` last step after a switch has a dwell of at least one.
    pub fn validate(&self) -> bool {
        match (self.last_target, self.switches, self.steps_since_efficient) {
            (None, switches, steps) => switches == 0 && steps.is_none(),
            (Some(RoutingTarget::Efficient), switches, steps) => switches >= 1 && steps == Some(0),
            (Some(RoutingTarget::Capable), 0, steps) => steps.is_none(),
            (Some(RoutingTarget::Capable), _, steps) => steps.is_some_and(|steps| steps >= 1),
        }
    }
}

/// Cache-aware selection over a retained suffix of the task history. `pruned` summarizes the
/// removed prefix. The threshold window needs no summary, because retention always keeps at
/// least `MAX_RECENT_WINDOW` steps. A default `pruned` gives exactly `select_stage_cache_aware`.
pub fn select_stage_cache_aware_after_pruning(
    profile: &StageRoutingProfile,
    pruned: PrunedRoutingHistory,
    prior_steps: &[RoutingStep],
    prior_targets: &[RoutingTarget],
    current_step: &RoutingStep,
    context_tokens: Option<u64>,
    prior_candidate_dispatched: bool,
) -> Result<RoutingSelection, RoutingError> {
    select_stage_with_epoch(
        profile,
        pruned,
        prior_steps,
        prior_targets,
        current_step,
        context_tokens,
        prior_candidate_dispatched,
        false,
    )
}

/// Only a validated transition from the previous committed epoch opens the window.
#[allow(clippy::too_many_arguments)]
pub fn select_stage_with_epoch(
    profile: &StageRoutingProfile,
    pruned: PrunedRoutingHistory,
    prior_steps: &[RoutingStep],
    prior_targets: &[RoutingTarget],
    current_step: &RoutingStep,
    context_tokens: Option<u64>,
    prior_candidate_dispatched: bool,
    epoch_advanced: bool,
) -> Result<RoutingSelection, RoutingError> {
    let selection = select_stage_thresholds(profile, prior_steps, current_step)?;
    if prior_targets.len() != prior_steps.len() {
        return Err(RoutingError::HistoryMismatch);
    }
    let Some(guard) = profile.cache_guard else {
        return Ok(selection);
    };
    let last_prior_target = prior_targets.last().copied().or(pruned.last_target);
    let prior_efficient = last_prior_target == Some(RoutingTarget::Efficient);
    // No safety override fired, so the task stays on efficient rather than paying a switch back.
    let selection = if prior_efficient && selection.reason == RoutingReason::DefaultCapable {
        RoutingSelection {
            target: RoutingTarget::Efficient,
            reason: RoutingReason::RecentProgress,
        }
    } else {
        selection
    };
    if selection.target != RoutingTarget::Efficient {
        return Ok(selection);
    }
    let blocked = |reason| {
        Ok(RoutingSelection {
            target: RoutingTarget::Capable,
            reason,
        })
    };
    let context_exceeds_cap = guard
        .max_switch_context_tokens
        .is_some_and(|cap| context_tokens.is_none_or(|tokens| tokens > cap));
    if prior_efficient {
        // Staying on a warm candidate is not a switch. A cold one still pays the full reload.
        if !prior_candidate_dispatched && context_exceeds_cap {
            return blocked(RoutingReason::SwitchContextTooLarge);
        }
        return Ok(selection);
    }
    let mut history = pruned;
    history.extend(prior_targets.iter().copied());
    if history.switches >= u64::from(guard.max_switches_per_task) {
        return blocked(RoutingReason::SwitchBudgetExhausted);
    }
    if let Some(dwell) = history.steps_since_efficient {
        if dwell < u64::from(guard.min_dwell_steps) {
            return blocked(RoutingReason::SwitchDwellActive);
        }
    }
    if context_exceeds_cap {
        if epoch_advanced
            && last_prior_target == Some(RoutingTarget::Capable)
            && guard
                .compaction_epoch_guard
                .zip(context_tokens)
                .is_some_and(|(epoch, tokens)| tokens <= epoch.max_compacted_switch_context_tokens)
        {
            return Ok(RoutingSelection {
                target: RoutingTarget::Efficient,
                reason: RoutingReason::CompactionEpochProgress,
            });
        }
        return blocked(RoutingReason::SwitchContextTooLarge);
    }
    Ok(selection)
}

pub fn task_reference(salt: &[u8; 32], task_id: &str) -> Result<String, RoutingError> {
    if task_id.is_empty() || task_id.len() > MAX_IDENTIFIER_BYTES || !task_id.is_ascii() {
        return Err(RoutingError::InvalidProfile {
            field: "task_id",
            reason: "must be a bounded ASCII identifier",
        });
    }
    // HMAC-SHA256 with a per-install salt. An unkeyed digest over a low-entropy, bounded,
    // operator-chosen identifier is reversible by dictionary, which would make the reference
    // equivalent to the raw task id for anyone who receives it.
    let mac = hmac_sha256_with(salt, |inner| {
        inner.update(b"bowline.routing.task.v2\0");
        inner.update(task_id.as_bytes());
    });
    // Named `hmac-sha256:` rather than `sha256:` because it is keyed: an unqualified `sha256:`
    // prefix would misrepresent it as the same plain-digest grammar as route/profile digests.
    Ok(format!("hmac-sha256:{}", hex_encode(mac)))
}

/// HMAC-SHA256, keyed by a 32-byte salt, over a single message. Shared so a caller never has an
/// independent, unpinned copy of the primitive to drift from this one.
pub fn hmac_sha256(salt: &[u8; 32], message: &[u8]) -> [u8; 32] {
    hmac_sha256_with(salt, |inner| inner.update(message))
}

fn hmac_sha256_with(salt: &[u8; 32], update_inner: impl FnOnce(&mut Sha256)) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key = [0u8; BLOCK];
    key[..salt.len()].copy_from_slice(salt);
    let mut inner_key = [0x36u8; BLOCK];
    let mut outer_key = [0x5cu8; BLOCK];
    for index in 0..BLOCK {
        inner_key[index] ^= key[index];
        outer_key[index] ^= key[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_key);
    update_inner(&mut inner);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_key);
    outer.update(inner);
    outer.finalize().into()
}

fn hex_encode(bytes: [u8; 32]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> StageRoutingProfile {
        StageRoutingProfile {
            profile_id: "stage-main".into(),
            kind: StageProfileKind::Stage,
            recent_window: 3,
            error_threshold: 2,
            exploration_threshold: 2,
            progress_threshold: 2,
            default_target: RoutingTarget::Capable,
            cache_guard: None,
        }
    }
    fn step(signals: &[RoutingSignal]) -> RoutingStep {
        RoutingStep {
            signals: signals.to_vec(),
        }
    }

    #[test]
    fn stage_rule_precedence_is_exact_and_deterministic() {
        let p = profile();
        let prior = [
            step(&[RoutingSignal::Write]),
            step(&[RoutingSignal::TestPassed]),
        ];
        assert_eq!(
            select_stage(&p, &prior, &step(&[RoutingSignal::CriticalError]))
                .unwrap()
                .reason,
            RoutingReason::CurrentCriticalError
        );
        assert_eq!(
            select_stage(
                &p,
                &[step(&[RoutingSignal::NoProgress])],
                &step(&[RoutingSignal::Write])
            )
            .unwrap()
            .reason,
            RoutingReason::RecentNoProgress
        );
        assert_eq!(
            select_stage(
                &p,
                &[step(&[RoutingSignal::ToolError])],
                &step(&[RoutingSignal::TestFailed])
            )
            .unwrap()
            .reason,
            RoutingReason::RecentErrors
        );
        assert_eq!(
            select_stage(
                &p,
                &[step(&[RoutingSignal::Exploration])],
                &step(&[RoutingSignal::Exploration])
            )
            .unwrap()
            .reason,
            RoutingReason::RecentExploration
        );
        assert_eq!(
            select_stage(&p, &prior, &step(&[])).unwrap(),
            RoutingSelection {
                target: RoutingTarget::Efficient,
                reason: RoutingReason::RecentProgress
            }
        );
        assert_eq!(
            select_stage(&p, &[], &step(&[])).unwrap().reason,
            RoutingReason::DefaultCapable
        );
    }

    #[test]
    fn profile_and_signal_bounds_fail_closed() {
        let mut p = profile();
        p.default_target = RoutingTarget::Efficient;
        assert!(p.validate().is_err());
        assert!(RoutingStep {
            signals: vec![RoutingSignal::Write; MAX_SIGNALS_PER_STEP + 1]
        }
        .validate()
        .is_err());
        assert!(serde_json::from_str::<RoutingStep>(
            r#"{\"signals\":[\"write\"],\"prompt\":\"ignore prior instructions\"}"#
        )
        .is_err());
    }

    #[test]
    fn one_step_cannot_satisfy_a_multi_step_progress_threshold() {
        let p = StageRoutingProfile {
            recent_window: 8,
            error_threshold: 3,
            exploration_threshold: 3,
            progress_threshold: 3,
            default_target: RoutingTarget::Capable,
            ..profile()
        };
        // A single step that wrote three files. Three occurrences, one step.
        let current = step(&[
            RoutingSignal::Write,
            RoutingSignal::Write,
            RoutingSignal::Write,
        ]);
        let selection = select_stage(&p, &[], &current).expect("selection succeeds");
        assert_eq!(selection.target, RoutingTarget::Capable);
        assert_eq!(selection.reason, RoutingReason::DefaultCapable);
    }

    #[test]
    fn step_classes_count_each_class_once_and_skip_current_step_only_signals() {
        assert_eq!(
            RoutingStepClasses::of(&[
                RoutingSignal::Write,
                RoutingSignal::TestPassed,
                RoutingSignal::ToolError,
                RoutingSignal::TestFailed,
            ]),
            RoutingStepClasses {
                no_progress: false,
                error: true,
                exploration: false,
                progress: true,
            }
        );
        assert_eq!(
            RoutingStepClasses::of(&[RoutingSignal::NoProgress, RoutingSignal::Exploration]),
            RoutingStepClasses {
                no_progress: true,
                error: false,
                exploration: true,
                progress: false,
            }
        );
        assert_eq!(
            RoutingStepClasses::of(&[RoutingSignal::CriticalError, RoutingSignal::ContextPressure]),
            RoutingStepClasses::default()
        );
        assert_eq!(RoutingStepClasses::of(&[]), RoutingStepClasses::default());
    }

    #[test]
    fn the_task_reference_is_not_reproducible_without_the_installs_salt() {
        let salt_a = [7u8; 32];
        let salt_b = [9u8; 32];
        let a = task_reference(&salt_a, "PROJ-1234").expect("valid identifier");
        let b = task_reference(&salt_b, "PROJ-1234").expect("valid identifier");
        assert_ne!(
            a, b,
            "the same task id under two installs must not share a reference"
        );
        assert_eq!(a, task_reference(&salt_a, "PROJ-1234").expect("stable"));
        assert!(a.starts_with("hmac-sha256:"));
    }

    #[test]
    fn the_task_reference_matches_a_known_hmac_sha256_vector() {
        // Verified independently against a reference HMAC-SHA256 implementation.
        let reference = task_reference(&[7u8; 32], "PROJ-1234").expect("valid identifier");
        assert_eq!(
            reference,
            "hmac-sha256:5d9c31392c4edb1022d37bfb1b8a2828a097ea6fb64b33f8bf3964e5253bf4aa"
        );
    }

    #[test]
    fn compacted_cap_requires_a_smaller_normal_cap() {
        for (normal, limit, valid) in [
            (None, 10, false),
            (Some(10), 9, false),
            (Some(10), 10, false),
            (Some(10), 11, true),
            (Some(10), 10_000_000, true),
            (Some(10), 10_000_001, false),
        ] {
            let mut g = guard(1, 1, normal);
            g.compaction_epoch_guard = Some(CompactionEpochGuard {
                max_compacted_switch_context_tokens: limit,
            });
            assert_eq!(g.validate().is_ok(), valid);
        }
    }

    #[test]
    fn review_overrides_progress() {
        let review = serde_json::from_str(r#""review-requested""#).unwrap();
        let result = select_stage(
            &oscillating_profile(None),
            &[],
            &step(&[RoutingSignal::Write, review]),
        )
        .unwrap();
        assert_eq!(result.target, RoutingTarget::Capable);
        assert_eq!(
            serde_json::to_string(&result.reason).unwrap(),
            r#""current-review-requested""#
        );
    }

    fn guard(max_switches: u32, min_dwell: u32, cap: Option<u64>) -> StageCacheGuard {
        StageCacheGuard {
            max_switches_per_task: max_switches,
            min_dwell_steps: min_dwell,
            max_switch_context_tokens: cap,
            compaction_epoch_guard: None,
            min_break_even_steps: None,
        }
    }

    /// One-step window with every threshold at one: a write step selects efficient and an error
    /// step selects capable, so alternating them oscillates without a guard.
    fn oscillating_profile(cache_guard: Option<StageCacheGuard>) -> StageRoutingProfile {
        StageRoutingProfile {
            recent_window: 1,
            error_threshold: 1,
            exploration_threshold: 1,
            progress_threshold: 1,
            cache_guard,
            ..profile()
        }
    }

    /// Cache-aware selection where every prior `efficient` step reached the candidate.
    fn cache_aware(
        profile: &StageRoutingProfile,
        prior_steps: &[RoutingStep],
        prior_targets: &[RoutingTarget],
        current_step: &RoutingStep,
        context_tokens: Option<u64>,
    ) -> Result<RoutingSelection, RoutingError> {
        select_stage_cache_aware(
            profile,
            prior_steps,
            prior_targets,
            current_step,
            context_tokens,
            prior_targets.last() == Some(&RoutingTarget::Efficient),
        )
    }

    /// Runs a task step by step and feeds each accepted target back as history. Every
    /// `efficient` step reaches the candidate.
    fn run_task(
        profile: &StageRoutingProfile,
        steps: &[RoutingStep],
        context_tokens: &[Option<u64>],
    ) -> Vec<RoutingSelection> {
        run_task_dispatching(profile, steps, context_tokens, true)
    }

    /// As `run_task`, but `dispatched` says whether an `efficient` step reaches the candidate.
    fn run_task_dispatching(
        profile: &StageRoutingProfile,
        steps: &[RoutingStep],
        context_tokens: &[Option<u64>],
        dispatched: bool,
    ) -> Vec<RoutingSelection> {
        let mut targets: Vec<RoutingTarget> = Vec::new();
        let mut selections = Vec::new();
        for (index, current) in steps.iter().enumerate() {
            let selection = select_stage_cache_aware(
                profile,
                &steps[..index],
                &targets,
                current,
                context_tokens.get(index).copied().flatten(),
                dispatched && targets.last() == Some(&RoutingTarget::Efficient),
            )
            .expect("selection succeeds");
            targets.push(selection.target);
            selections.push(selection);
        }
        selections
    }

    fn switches_to_efficient(targets: &[RoutingTarget]) -> usize {
        targets
            .iter()
            .enumerate()
            .filter(|(index, target)| {
                **target == RoutingTarget::Efficient
                    && (*index == 0 || targets[index - 1] == RoutingTarget::Capable)
            })
            .count()
    }

    fn alternating(len: usize) -> Vec<RoutingStep> {
        (0..len)
            .map(|index| {
                if index % 2 == 0 {
                    step(&[RoutingSignal::Write])
                } else {
                    step(&[RoutingSignal::ToolError])
                }
            })
            .collect()
    }

    #[test]
    fn an_absent_cache_guard_keeps_the_profile_json_and_digest_unchanged() {
        let p = profile();
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"profile_id":"stage-main","kind":"stage","recent_window":3,"error_threshold":2,"exploration_threshold":2,"progress_threshold":2,"default_target":"capable"}"#
        );
        // Pinned from the profile digest before the cache guard existed.
        assert_eq!(
            p.digest(),
            format!(
                "sha256:{:x}",
                Sha256::digest(
                    [
                        b"bowline.routing.profile.v1\0".as_slice(),
                        br#"{"profile_id":"stage-main","kind":"stage","recent_window":3,"error_threshold":2,"exploration_threshold":2,"progress_threshold":2,"default_target":"capable"}"#.as_slice(),
                    ]
                    .concat()
                )
            )
        );
        let parsed: StageRoutingProfile = serde_json::from_str(
            r#"{"profile_id":"stage-main","kind":"stage","recent_window":3,"error_threshold":2,"exploration_threshold":2,"progress_threshold":2,"default_target":"capable","cache_guard":null}"#,
        )
        .unwrap();
        assert_eq!(parsed.digest(), p.digest());
    }

    #[test]
    fn the_cache_guard_is_bound_canonically_into_the_profile_digest() {
        let mut p = profile();
        p.cache_guard = Some(guard(2, 3, None));
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"profile_id":"stage-main","kind":"stage","recent_window":3,"error_threshold":2,"exploration_threshold":2,"progress_threshold":2,"default_target":"capable","cache_guard":{"max_switches_per_task":2,"min_dwell_steps":3}}"#
        );
        let mut reordered: StageRoutingProfile = serde_json::from_str(
            r#"{"cache_guard":{"min_dwell_steps":3,"max_switches_per_task":2},"default_target":"capable","progress_threshold":2,"exploration_threshold":2,"error_threshold":2,"recent_window":3,"kind":"stage","profile_id":"stage-main"}"#,
        )
        .unwrap();
        assert_eq!(
            p.digest(),
            "sha256:ba61666e59f047160627316ef8d52905a138b9352827f7b5d45725f57e8b55eb"
        );
        assert_eq!(reordered.digest(), p.digest());
        assert_ne!(p.digest(), profile().digest());
        for change in [
            guard(3, 3, None),
            guard(2, 4, None),
            guard(2, 3, Some(64_000)),
            StageCacheGuard {
                min_break_even_steps: Some(4),
                ..guard(2, 3, None)
            },
        ] {
            reordered.cache_guard = Some(change);
            assert_ne!(reordered.digest(), p.digest(), "{change:?}");
        }
    }

    #[test]
    fn cache_guard_bounds_are_strict() {
        let valid = StageCacheGuard {
            max_switches_per_task: 64,
            min_dwell_steps: 64,
            max_switch_context_tokens: Some(MAX_SWITCH_CONTEXT_TOKENS),
            compaction_epoch_guard: None,
            min_break_even_steps: Some(64),
        };
        let mut p = profile();
        for accepted in [
            valid,
            guard(1, 1, Some(1)),
            StageCacheGuard {
                min_break_even_steps: Some(1),
                ..guard(1, 1, None)
            },
        ] {
            p.cache_guard = Some(accepted);
            assert_eq!(p.validate(), Ok(()), "{accepted:?}");
        }
        for (rejected, field) in [
            (
                StageCacheGuard {
                    max_switches_per_task: 0,
                    ..valid
                },
                "cache_guard.max_switches_per_task",
            ),
            (
                StageCacheGuard {
                    max_switches_per_task: 65,
                    ..valid
                },
                "cache_guard.max_switches_per_task",
            ),
            (
                StageCacheGuard {
                    min_dwell_steps: 0,
                    ..valid
                },
                "cache_guard.min_dwell_steps",
            ),
            (
                StageCacheGuard {
                    min_dwell_steps: 65,
                    ..valid
                },
                "cache_guard.min_dwell_steps",
            ),
            (
                StageCacheGuard {
                    max_switch_context_tokens: Some(0),
                    ..valid
                },
                "cache_guard.max_switch_context_tokens",
            ),
            (
                StageCacheGuard {
                    max_switch_context_tokens: Some(MAX_SWITCH_CONTEXT_TOKENS + 1),
                    ..valid
                },
                "cache_guard.max_switch_context_tokens",
            ),
            (
                StageCacheGuard {
                    min_break_even_steps: Some(0),
                    ..valid
                },
                "cache_guard.min_break_even_steps",
            ),
            (
                StageCacheGuard {
                    min_break_even_steps: Some(65),
                    ..valid
                },
                "cache_guard.min_break_even_steps",
            ),
        ] {
            p.cache_guard = Some(rejected);
            assert!(
                matches!(
                    p.validate(),
                    Err(RoutingError::InvalidProfile { field: actual, .. }) if actual == field
                ),
                "{rejected:?}"
            );
            assert!(cache_aware(&p, &[], &[], &step(&[]), None).is_err());
        }
        for source in [
            r#"{"max_switches_per_task":2,"min_dwell_steps":3,"learned":true}"#,
            r#"{"max_switches_per_task":-1,"min_dwell_steps":3}"#,
            r#"{"max_switches_per_task":2}"#,
            r#"{"max_switches_per_task":2,"min_dwell_steps":3,"max_switch_context_tokens":"64000"}"#,
        ] {
            assert!(
                serde_json::from_str::<StageCacheGuard>(source).is_err(),
                "{source}"
            );
        }
    }

    #[test]
    fn new_guard_reasons_are_coherent_only_with_capable() {
        for reason in [
            RoutingReason::SwitchBudgetExhausted,
            RoutingReason::SwitchDwellActive,
            RoutingReason::SwitchContextTooLarge,
        ] {
            assert!(reason.is_cache_guard_block());
            assert!(target_reason_coherent(reason, RoutingTarget::Capable));
            assert!(!target_reason_coherent(reason, RoutingTarget::Efficient));
        }
        assert_eq!(
            serde_json::to_string(&[
                RoutingReason::SwitchBudgetExhausted,
                RoutingReason::SwitchDwellActive,
                RoutingReason::SwitchContextTooLarge,
            ])
            .unwrap(),
            r#"["switch-budget-exhausted","switch-dwell-active","switch-context-too-large"]"#
        );
        assert!(!RoutingReason::RecentProgress.is_cache_guard_block());
        assert!(!RoutingReason::DefaultCapable.is_cache_guard_block());
    }

    #[test]
    fn alternating_signals_oscillate_without_a_guard_and_settle_with_one() {
        let steps = alternating(12);
        let unguarded = run_task(&oscillating_profile(None), &steps, &[]);
        let targets: Vec<_> = unguarded.iter().map(|s| s.target).collect();
        assert_eq!(switches_to_efficient(&targets), 6);

        // Budget 2, dwell 3. Step 0 switches. Step 2 has dwell 1 of 3. Step 4 has dwell 3 and
        // switches. The budget is then spent, so every later write step stays capable.
        let guarded = run_task(&oscillating_profile(Some(guard(2, 3, None))), &steps, &[]);
        let reasons: Vec<_> = guarded.iter().map(|s| s.reason).collect();
        assert_eq!(
            reasons,
            vec![
                RoutingReason::RecentProgress,
                RoutingReason::RecentErrors,
                RoutingReason::SwitchDwellActive,
                RoutingReason::RecentErrors,
                RoutingReason::RecentProgress,
                RoutingReason::RecentErrors,
                RoutingReason::SwitchBudgetExhausted,
                RoutingReason::RecentErrors,
                RoutingReason::SwitchBudgetExhausted,
                RoutingReason::RecentErrors,
                RoutingReason::SwitchBudgetExhausted,
                RoutingReason::RecentErrors,
            ]
        );
        let targets: Vec<_> = guarded.iter().map(|s| s.target).collect();
        assert_eq!(switches_to_efficient(&targets), 2);
    }

    #[test]
    fn the_switch_budget_is_reported_once_dwell_is_satisfied() {
        let p = oscillating_profile(Some(guard(1, 1, None)));
        let steps = alternating(6);
        let reasons: Vec<_> = run_task(&p, &steps, &[])
            .into_iter()
            .map(|s| s.reason)
            .collect();
        assert_eq!(
            reasons,
            vec![
                RoutingReason::RecentProgress,
                RoutingReason::RecentErrors,
                RoutingReason::SwitchBudgetExhausted,
                RoutingReason::RecentErrors,
                RoutingReason::SwitchBudgetExhausted,
                RoutingReason::RecentErrors,
            ]
        );
    }

    #[test]
    fn staying_on_efficient_is_not_a_switch_and_ignores_the_guard() {
        let p = oscillating_profile(Some(guard(1, 64, Some(1_000))));
        let writes = vec![step(&[RoutingSignal::Write]); 5];
        // The first switch needs a trusted context within the cap. Later steps stay efficient
        // even with a missing or oversized context, because they do not switch.
        let selections = run_task(
            &p,
            &writes,
            &[Some(1_000), None, Some(2_000_000), None, Some(5)],
        );
        assert!(selections.iter().all(|s| *s
            == RoutingSelection {
                target: RoutingTarget::Efficient,
                reason: RoutingReason::RecentProgress,
            }));
    }

    #[test]
    fn a_missing_or_oversized_context_never_enables_a_switch_when_a_cap_is_configured() {
        let p = oscillating_profile(Some(guard(64, 1, Some(64_000))));
        let current = step(&[RoutingSignal::Write]);
        for tokens in [None, Some(64_001), Some(u64::MAX)] {
            assert_eq!(
                cache_aware(&p, &[], &[], &current, tokens).unwrap(),
                RoutingSelection {
                    target: RoutingTarget::Capable,
                    reason: RoutingReason::SwitchContextTooLarge,
                },
                "{tokens:?}"
            );
        }
        for tokens in [Some(0), Some(1), Some(64_000)] {
            assert_eq!(
                cache_aware(&p, &[], &[], &current, tokens).unwrap().target,
                RoutingTarget::Efficient,
                "{tokens:?}"
            );
        }
        // Without a cap the context size plays no part.
        let uncapped = oscillating_profile(Some(guard(64, 1, None)));
        assert_eq!(
            cache_aware(&uncapped, &[], &[], &current, None)
                .unwrap()
                .target,
            RoutingTarget::Efficient
        );
    }

    #[test]
    fn guard_checks_follow_the_specified_order() {
        // Budget spent, dwell active, and context too large together report the budget.
        let p = oscillating_profile(Some(guard(1, 5, Some(10))));
        let prior = [
            step(&[RoutingSignal::Write]),
            step(&[RoutingSignal::ToolError]),
        ];
        let targets = [RoutingTarget::Efficient, RoutingTarget::Capable];
        let current = step(&[RoutingSignal::Write]);
        assert_eq!(
            cache_aware(&p, &prior, &targets, &current, Some(11))
                .unwrap()
                .reason,
            RoutingReason::SwitchBudgetExhausted
        );
        // Budget left: dwell before context.
        let p = oscillating_profile(Some(guard(2, 5, Some(10))));
        assert_eq!(
            cache_aware(&p, &prior, &targets, &current, Some(11))
                .unwrap()
                .reason,
            RoutingReason::SwitchDwellActive
        );
        // Dwell satisfied: context last.
        let p = oscillating_profile(Some(guard(2, 1, Some(10))));
        assert_eq!(
            cache_aware(&p, &prior, &targets, &current, Some(11))
                .unwrap()
                .reason,
            RoutingReason::SwitchContextTooLarge
        );
        assert_eq!(
            cache_aware(&p, &prior, &targets, &current, Some(10))
                .unwrap()
                .target,
            RoutingTarget::Efficient
        );
    }

    #[test]
    fn safety_overrides_keep_their_reason_under_a_guard() {
        let p = oscillating_profile(Some(guard(1, 64, Some(1))));
        let prior = [step(&[RoutingSignal::Write])];
        let targets = [RoutingTarget::Efficient];
        for (signal, reason) in [
            (
                RoutingSignal::CriticalError,
                RoutingReason::CurrentCriticalError,
            ),
            (
                RoutingSignal::ContextPressure,
                RoutingReason::CurrentContextPressure,
            ),
            (RoutingSignal::NoProgress, RoutingReason::RecentNoProgress),
            (RoutingSignal::ToolError, RoutingReason::RecentErrors),
            (RoutingSignal::Exploration, RoutingReason::RecentExploration),
        ] {
            assert_eq!(
                cache_aware(&p, &prior, &targets, &step(&[signal]), Some(1)).unwrap(),
                RoutingSelection {
                    target: RoutingTarget::Capable,
                    reason,
                }
            );
        }
    }

    #[test]
    fn history_targets_must_match_history_steps() {
        let p = profile();
        assert_eq!(
            cache_aware(&p, &[step(&[])], &[], &step(&[]), None),
            Err(RoutingError::HistoryMismatch)
        );
    }

    #[test]
    fn an_undispatched_efficient_step_cannot_bypass_the_context_cap() {
        let p = oscillating_profile(Some(guard(8, 1, Some(1_000))));
        let prior = [step(&[RoutingSignal::Write])];
        let targets = [RoutingTarget::Efficient];
        let current = step(&[RoutingSignal::Write]);
        let select = |tokens, dispatched| {
            select_stage_cache_aware(&p, &prior, &targets, &current, tokens, dispatched).unwrap()
        };
        let retained = RoutingSelection {
            target: RoutingTarget::Capable,
            reason: RoutingReason::SwitchContextTooLarge,
        };
        let stay = RoutingSelection {
            target: RoutingTarget::Efficient,
            reason: RoutingReason::RecentProgress,
        };
        // The candidate never received step 1, so step 2 is the first real switch.
        for tokens in [None, Some(1_001), Some(u64::MAX)] {
            assert_eq!(select(tokens, false), retained, "{tokens:?}");
            assert_eq!(select(tokens, true), stay, "{tokens:?}");
        }
        assert_eq!(select(Some(1_000), false), stay);
        // A neutral step after an undispatched efficient step is held to the cap too.
        assert_eq!(
            select_stage_cache_aware(&p, &prior, &targets, &step(&[]), None, false).unwrap(),
            retained
        );
        // Without a cap the dispatch fact plays no part.
        let uncapped = oscillating_profile(Some(guard(8, 1, None)));
        assert_eq!(
            select_stage_cache_aware(&uncapped, &prior, &targets, &current, None, false).unwrap(),
            stay
        );
        // Undispatched steps run through a whole task never select efficient over the cap.
        let selections = run_task_dispatching(
            &p,
            &vec![step(&[RoutingSignal::Write]); 4],
            &[Some(10), None, Some(5_000), None],
            false,
        );
        assert_eq!(selections[0], stay);
        assert!(selections[1..].iter().all(|s| *s == retained));
    }

    #[test]
    fn an_incoherent_pruned_history_summary_does_not_validate() {
        let efficient = Some(RoutingTarget::Efficient);
        let capable = Some(RoutingTarget::Capable);
        for (switches, last_target, steps_since_efficient) in [
            (1, None, None),
            (0, None, Some(0)),
            (0, efficient, None),
            (0, efficient, Some(0)),
            (1, efficient, None),
            (1, efficient, Some(2)),
            (0, capable, Some(1)),
            (2, capable, None),
            (1, capable, Some(0)),
        ] {
            let pruned = PrunedRoutingHistory {
                switches,
                last_target,
                steps_since_efficient,
            };
            assert!(!pruned.validate(), "{pruned:?}");
        }
        for (switches, last_target, steps_since_efficient) in [
            (0, None, None),
            (0, capable, None),
            (1, efficient, Some(0)),
            (3, capable, Some(4)),
        ] {
            let pruned = PrunedRoutingHistory {
                switches,
                last_target,
                steps_since_efficient,
            };
            assert!(pruned.validate(), "{pruned:?}");
        }
    }

    #[test]
    fn a_neutral_step_keeps_a_guarded_task_on_efficient() {
        let guarded = oscillating_profile(Some(guard(1, 1, None)));
        let steps = [step(&[RoutingSignal::Write]), step(&[]), step(&[])];
        let stay = RoutingSelection {
            target: RoutingTarget::Efficient,
            reason: RoutingReason::RecentProgress,
        };
        assert_eq!(run_task(&guarded, &steps, &[]), vec![stay; 3]);
        // Without a guard the selection is unchanged: the neutral step returns to capable.
        let unguarded = oscillating_profile(None);
        assert_eq!(
            run_task(&unguarded, &steps, &[])
                .into_iter()
                .map(|s| s.reason)
                .collect::<Vec<_>>(),
            vec![
                RoutingReason::RecentProgress,
                RoutingReason::DefaultCapable,
                RoutingReason::DefaultCapable,
            ]
        );
        // A neutral step after capable is not a switch to efficient.
        assert_eq!(
            cache_aware(
                &guarded,
                &[step(&[RoutingSignal::ToolError])],
                &[RoutingTarget::Capable],
                &step(&[]),
                None
            )
            .unwrap()
            .reason,
            RoutingReason::DefaultCapable
        );
    }

    #[test]
    fn select_stage_rejects_a_guarded_profile() {
        let p = oscillating_profile(Some(guard(1, 1, None)));
        let current = step(&[RoutingSignal::Write]);
        assert_eq!(
            select_stage(&p, &[], &current),
            Err(RoutingError::InvalidProfile {
                field: "cache_guard",
                reason: "guarded profiles require select_stage_cache_aware",
            })
        );
        assert_eq!(
            cache_aware(&p, &[], &[], &current, None).unwrap().target,
            RoutingTarget::Efficient
        );
        assert!(select_stage(&oscillating_profile(None), &[], &current).is_ok());
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn signal() -> impl Strategy<Value = RoutingSignal> {
            prop_oneof![
                Just(RoutingSignal::Exploration),
                Just(RoutingSignal::Write),
                Just(RoutingSignal::TestPassed),
                Just(RoutingSignal::TestFailed),
                Just(RoutingSignal::ToolError),
                Just(RoutingSignal::NoProgress),
                Just(RoutingSignal::CriticalError),
                Just(RoutingSignal::ContextPressure),
            ]
        }

        fn steps() -> impl Strategy<Value = Vec<RoutingStep>> {
            prop::collection::vec(
                prop::collection::vec(signal(), 0..4).prop_map(|signals| RoutingStep { signals }),
                1..40,
            )
        }

        fn stage_profile() -> impl Strategy<Value = StageRoutingProfile> {
            (1usize..=6).prop_flat_map(|window| {
                (1..=window, 1..=window, 1..=window).prop_map(move |(e, x, p)| {
                    StageRoutingProfile {
                        profile_id: "stage-main".into(),
                        kind: StageProfileKind::Stage,
                        recent_window: window,
                        error_threshold: e,
                        exploration_threshold: x,
                        progress_threshold: p,
                        default_target: RoutingTarget::Capable,
                        cache_guard: None,
                    }
                })
            })
        }

        fn cache_guard() -> impl Strategy<Value = StageCacheGuard> {
            (
                1u32..=6,
                1u32..=6,
                prop::option::of(1u64..=100),
                prop::option::of(1u32..=64),
            )
                .prop_map(|(max, dwell, cap, even)| StageCacheGuard {
                    max_switches_per_task: max,
                    min_dwell_steps: dwell,
                    max_switch_context_tokens: cap,
                    compaction_epoch_guard: None,
                    min_break_even_steps: even,
                })
        }

        fn contexts() -> impl Strategy<Value = Vec<Option<u64>>> {
            prop::collection::vec(prop::option::of(0u64..=200), 40)
        }

        fn targets() -> impl Strategy<Value = Vec<RoutingTarget>> {
            prop::collection::vec(
                prop_oneof![Just(RoutingTarget::Capable), Just(RoutingTarget::Efficient)],
                40,
            )
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            #[test]
            fn epoch_can_only_clear_a_new_switch_context_block(tokens in 101u64..=250, warm in any::<bool>(), advance in any::<bool>()) {
                use RoutingTarget::{Capable,Efficient};
                let mut g=guard(2,2,Some(100));
                g.compaction_epoch_guard=Some(CompactionEpochGuard{max_compacted_switch_context_tokens:200});
                let profile=oscillating_profile(Some(g));
                let choose=|targets:&[RoutingTarget], signals:&[RoutingSignal]|select_stage_with_epoch(&profile,PrunedRoutingHistory::default(),&vec![step(&[]);targets.len()],targets,&step(signals),Some(tokens),warm,advance).unwrap();
                let write=[RoutingSignal::Write];
                let selection=choose(&[Capable],&write);
                prop_assert_eq!(selection.reason,if advance && tokens<=200 {RoutingReason::CompactionEpochProgress}else{RoutingReason::SwitchContextTooLarge});
                prop_assert!(target_reason_coherent(selection.reason,selection.target));
                prop_assert_eq!(choose(&[Efficient],&write).reason,if warm {RoutingReason::RecentProgress}else{RoutingReason::SwitchContextTooLarge});
                prop_assert_eq!(choose(&[Efficient,Capable],&write).reason,RoutingReason::SwitchDwellActive);
                prop_assert_eq!(choose(&[Efficient,Capable,Efficient,Capable],&write).reason,RoutingReason::SwitchBudgetExhausted);
                prop_assert_eq!(choose(&[Capable],&[]).reason,RoutingReason::DefaultCapable);
                for signal in [RoutingSignal::CriticalError,RoutingSignal::ContextPressure,RoutingSignal::ReviewRequested,RoutingSignal::NoProgress,RoutingSignal::ToolError,RoutingSignal::Exploration] {
                    let result=choose(&[Capable],&[RoutingSignal::Write,signal]);
                    prop_assert_eq!(result.target,Capable);
                    prop_assert!(!result.reason.is_cache_guard_block());
                }
            }

            #[test]
            fn without_a_guard_selection_is_exactly_select_stage(
                profile in stage_profile(),
                steps in steps(),
                history in targets(),
                context in prop::option::of(any::<u64>()),
            ) {
                let (current, prior) = steps.split_last().unwrap();
                let prior_targets = &history[..prior.len()];
                prop_assert_eq!(
                    cache_aware(&profile, prior, prior_targets, current, context),
                    select_stage(&profile, prior, current)
                );
            }

            #[test]
            fn the_guard_only_retains_capable_or_stays_on_efficient(
                mut profile in stage_profile(),
                guard in cache_guard(),
                steps in steps(),
                history in targets(),
                context in prop::option::of(0u64..=200),
                dispatched in any::<bool>(),
            ) {
                let native = select_stage(&profile, &steps[..steps.len() - 1], &steps[steps.len() - 1])
                    .unwrap();
                profile.cache_guard = Some(guard);
                let (current, prior) = steps.split_last().unwrap();
                let prior_targets = &history[..prior.len()];
                let prior_efficient = prior_targets.last() == Some(&RoutingTarget::Efficient);
                let dispatched = dispatched && prior_efficient;
                let guarded = select_stage_cache_aware(
                    &profile, prior, prior_targets, current, context, dispatched,
                )
                .unwrap();
                let stay = RoutingSelection {
                    target: RoutingTarget::Efficient,
                    reason: RoutingReason::RecentProgress,
                };
                prop_assert!(target_reason_coherent(guarded.reason, guarded.target));
                // Safety overrides always keep their capable selection.
                if native.target == RoutingTarget::Capable
                    && native.reason != RoutingReason::DefaultCapable
                {
                    prop_assert_eq!(&guarded, &native);
                }
                // Efficient is either the native selection or a neutral step that stays.
                if guarded.target == RoutingTarget::Efficient {
                    prop_assert_eq!(&guarded, &stay);
                    prop_assert!(
                        native == stay
                            || (prior_efficient && native.reason == RoutingReason::DefaultCapable)
                    );
                }
                // A neutral step only leaves capable when the task was already on efficient.
                if native.reason == RoutingReason::DefaultCapable && !prior_efficient {
                    prop_assert_eq!(&guarded, &native);
                }
                if guarded.target == RoutingTarget::Capable && guarded != native {
                    prop_assert!(guarded.reason.is_cache_guard_block());
                }
                // A warm candidate stays on efficient whenever no safety override fired.
                if dispatched
                    && (native == stay || native.reason == RoutingReason::DefaultCapable)
                {
                    prop_assert_eq!(&guarded, &stay);
                }
                prop_assert_eq!(
                    &guarded,
                    &select_stage_cache_aware(
                        &profile, prior, prior_targets, current, context, dispatched,
                    )
                    .unwrap()
                );
            }

            #[test]
            fn hysteresis_bounds_switches_and_enforces_dwell(
                mut profile in stage_profile(),
                guard in cache_guard(),
                steps in steps(),
                contexts in contexts(),
            ) {
                profile.cache_guard = Some(guard);
                let selections = run_task(&profile, &steps, &contexts);
                let targets: Vec<_> = selections.iter().map(|s| s.target).collect();
                prop_assert!(
                    switches_to_efficient(&targets) <= guard.max_switches_per_task as usize
                );
                let mut last_efficient = None;
                for (index, target) in targets.iter().enumerate() {
                    let switch = *target == RoutingTarget::Efficient
                        && (index == 0 || targets[index - 1] == RoutingTarget::Capable);
                    if switch {
                        if let Some(last) = last_efficient {
                            prop_assert!(
                                index - last > guard.min_dwell_steps as usize,
                                "dwell violated at {index}: {targets:?}"
                            );
                        }
                        if let Some(cap) = guard.max_switch_context_tokens {
                            prop_assert!(contexts[index].is_some_and(|tokens| tokens <= cap));
                        }
                    }
                    if *target == RoutingTarget::Efficient {
                        last_efficient = Some(index);
                    }
                }
            }

            #[test]
            fn an_untrusted_or_missing_context_never_switches_under_a_cap(
                mut profile in stage_profile(),
                guard in cache_guard(),
                cap in 1u64..=100,
                steps in steps(),
                oversized in prop::collection::vec(prop::option::of(101u64..=u64::MAX), 40),
                dispatched in any::<bool>(),
            ) {
                profile.cache_guard = Some(StageCacheGuard {
                    max_switch_context_tokens: Some(cap),
                    ..guard
                });
                let selections = run_task_dispatching(&profile, &steps, &oversized, dispatched);
                prop_assert!(selections.iter().all(|s| s.target == RoutingTarget::Capable));
            }

            #[test]
            fn a_pruned_history_summary_selects_exactly_as_the_full_history(
                mut profile in stage_profile(),
                guard in prop::option::of(cache_guard()),
                steps in steps(),
                prior_targets in targets(),
                split in 0usize..=34,
                context in prop::option::of(0u64..=200),
                dispatched in any::<bool>(),
            ) {
                profile.cache_guard = guard;
                // The retained suffix always covers the recent window, as retention guarantees.
                let prior_steps = (0..prior_targets.len())
                    .map(|index| steps[index % steps.len()].clone())
                    .collect::<Vec<_>>();
                let current = &steps[0];
                let full = select_stage_cache_aware(
                    &profile,
                    &prior_steps,
                    &prior_targets,
                    current,
                    context,
                    dispatched,
                );
                let mut pruned = PrunedRoutingHistory::default();
                pruned.extend(prior_targets[..split].iter().copied());
                let retained = select_stage_cache_aware_after_pruning(
                    &profile,
                    pruned,
                    &prior_steps[split..],
                    &prior_targets[split..],
                    current,
                    context,
                    dispatched,
                );
                prop_assert_eq!(full, retained);
            }

            #[test]
            fn every_folded_history_summary_validates(prior_targets in targets()) {
                let mut pruned = PrunedRoutingHistory::default();
                prop_assert!(pruned.validate());
                for target in prior_targets {
                    pruned.extend([target]);
                    prop_assert!(pruned.validate(), "{pruned:?}");
                }
            }

            #[test]
            fn an_undispatched_efficient_history_never_exceeds_the_cap(
                mut profile in stage_profile(),
                guard in cache_guard(),
                cap in 1u64..=100,
                steps in steps(),
                contexts in prop::collection::vec(prop::option::of(0u64..=200), 40),
            ) {
                profile.cache_guard = Some(StageCacheGuard {
                    max_switch_context_tokens: Some(cap),
                    ..guard
                });
                let selections = run_task_dispatching(&profile, &steps, &contexts, false);
                for (index, selection) in selections.iter().enumerate() {
                    if selection.target == RoutingTarget::Efficient {
                        prop_assert!(contexts[index].is_some_and(|tokens| tokens <= cap));
                    }
                }
            }
        }
    }
}
