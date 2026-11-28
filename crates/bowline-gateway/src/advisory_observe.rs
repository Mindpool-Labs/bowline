//! Isolated, non-authoritative advisory adapter for the `switchyard-v1` and `tack-v1` wire
//! contracts.
//!
//! This module accepts only already-digested task metadata and enumerated routing signals. Its
//! result is telemetry, never a Bowline plan, target, fallback, kill-state, readiness, or
//! dispatch input.

use std::{
    collections::BTreeMap,
    env,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use bowline_core::{
    advisory_observe::{
        AdvisoryConfidenceThresholds, AdvisoryObserveConfig, AdvisoryObserveProtocol,
    },
    routing::{RoutingSignal, RoutingStepClasses, RoutingTarget},
};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
pub const ADAPTER_VERSION: u32 = 1;
/// The Tack stage question ID. Inline and pack replies must both decide it.
pub const TACK_STAGE_QUESTION_ID: &str = "stage";
/// The required prefix of a keyed task reference.
pub const HASHED_TASK_REF_PREFIX: &str = "hmac-sha256:";
/// Tack's bearer token grammar: exactly 64 ASCII hex characters.
const TACK_TOKEN_HEX_LEN: usize = 64;
const TACK_STAGE_INSTRUCTIONS: &str =
    "Choose the execution tier for the next agent step from the enumerated stage signals.";
const TACK_CAPABLE_DESCRIPTION: &str = "Keep the stronger capable tier for this step.";
const TACK_EFFICIENT_DESCRIPTION: &str = "Use the lower-cost efficient tier for this step.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisoryObservationErrorClass {
    Timeout,
    AuthenticationFailed,
    MalformedResponse,
    Unavailable,
    ResponseOverflow,
    RedirectRejected,
    InvalidProposal,
    QueueSaturated,
    /// The caller passed a reference that is not a keyed digest. Nothing is transmitted.
    InvalidTaskDigest,
}

/// A keyed `hmac-sha256:` task reference followed by exactly 64 lowercase hex digits.
/// A raw task ID never parses, so it can never reach the advisory wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashedTaskRef(String);

impl HashedTaskRef {
    pub fn parse(value: &str) -> Result<Self, AdvisoryObservationErrorClass> {
        let valid = value
            .strip_prefix(HASHED_TASK_REF_PREFIX)
            .is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            });
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(AdvisoryObservationErrorClass::InvalidTaskDigest)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Content-free counts over the recent routing window. It holds no task ID or content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RecentWindowSummary {
    pub window_steps: u32,
    pub progress_steps: u32,
    pub error_steps: u32,
    pub exploration_steps: u32,
    pub no_progress_steps: u32,
}

impl RecentWindowSummary {
    /// Counts steps per routing threshold class, oldest first. Each class counts at most once
    /// per step, exactly as the deterministic selection counts it.
    pub fn from_steps<'a>(steps: impl IntoIterator<Item = &'a [RoutingSignal]>) -> Self {
        let mut summary = Self::default();
        for signals in steps {
            let classes = RoutingStepClasses::of(signals);
            summary.window_steps = summary.window_steps.saturating_add(1);
            summary.progress_steps = summary
                .progress_steps
                .saturating_add(u32::from(classes.progress));
            summary.error_steps = summary.error_steps.saturating_add(u32::from(classes.error));
            summary.exploration_steps = summary
                .exploration_steps
                .saturating_add(u32::from(classes.exploration));
            summary.no_progress_steps = summary
                .no_progress_steps
                .saturating_add(u32::from(classes.no_progress));
        }
        summary
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdvisoryObserveHealth {
    pub adapter_version: u32,
    pub protocol_kind: &'static str,
    pub profile_version: u32,
    pub config_digest: String,
    pub queued: u64,
    pub observed: u64,
    pub dropped: u64,
    pub completed: u64,
    /// Proposals equal to the native target. An uncertain proposal counts as `capable` here.
    pub agreed: u64,
    pub native_capable: u64,
    pub native_efficient: u64,
    pub proposed_capable: u64,
    pub proposed_efficient: u64,
    /// Explicit advisory abstentions. These are not included in `proposed_capable`.
    pub proposed_uncertain: u64,
    /// `tack-v1` replies whose confidence fit declares `quality_accepted: true`.
    pub quality_accepted: u64,
    /// `tack-v1` replies with no fit, or with a fit that declares `quality_accepted: false`.
    pub quality_unaccepted: u64,
    pub timed_out: u64,
    pub invalid_proposal: u64,
    pub malformed_response: u64,
    pub authentication_failed: u64,
    pub unavailable: u64,
    pub response_overflow: u64,
    pub redirect_rejected: u64,
    pub queue_saturated: u64,
    pub invalid_task_digest: u64,
    pub latency_ms_total: u64,
}

/// Clones share one worker. The worker stops when the last clone drops.
#[derive(Clone)]
pub struct AdvisoryObserveAdapter {
    inner: Arc<AdapterInner>,
}

struct AdapterInner {
    sender: tokio::sync::mpsc::Sender<Observation>,
    health: Arc<Metrics>,
    protocol: AdvisoryObserveProtocol,
    profile_id_digest: String,
    config_digest: String,
    profile_version: u32,
    shutdown: Arc<AtomicBool>,
    worker: tokio::task::AbortHandle,
}

impl Drop for AdapterInner {
    /// Queued observations hold no value once the adapter is gone. The flag stops the worker
    /// before its next exchange, and the abort cancels an exchange that is in flight.
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.worker.abort();
    }
}

#[derive(Default)]
struct Metrics {
    queued: AtomicU64,
    observed: AtomicU64,
    dropped: AtomicU64,
    completed: AtomicU64,
    agreed: AtomicU64,
    native_capable: AtomicU64,
    native_efficient: AtomicU64,
    proposed_capable: AtomicU64,
    proposed_efficient: AtomicU64,
    proposed_uncertain: AtomicU64,
    quality_accepted: AtomicU64,
    quality_unaccepted: AtomicU64,
    timed_out: AtomicU64,
    invalid_proposal: AtomicU64,
    malformed_response: AtomicU64,
    authentication_failed: AtomicU64,
    unavailable: AtomicU64,
    response_overflow: AtomicU64,
    redirect_rejected: AtomicU64,
    queue_saturated: AtomicU64,
    invalid_task_digest: AtomicU64,
    latency_ms_total: AtomicU64,
}

impl Metrics {
    fn snapshot(
        &self,
        protocol: AdvisoryObserveProtocol,
        profile_version: u32,
        config_digest: &str,
    ) -> AdvisoryObserveHealth {
        let load = |counter: &AtomicU64| counter.load(Ordering::Acquire);
        // Load `completed` first. Its Acquire pairs with the Release in `complete`, so every
        // outcome counter loaded after it includes the outcomes that it counts.
        let completed = load(&self.completed);
        AdvisoryObserveHealth {
            adapter_version: ADAPTER_VERSION,
            protocol_kind: protocol.as_str(),
            profile_version,
            config_digest: config_digest.into(),
            queued: load(&self.queued),
            observed: load(&self.observed),
            dropped: load(&self.dropped),
            completed,
            agreed: load(&self.agreed),
            native_capable: load(&self.native_capable),
            native_efficient: load(&self.native_efficient),
            proposed_capable: load(&self.proposed_capable),
            proposed_efficient: load(&self.proposed_efficient),
            proposed_uncertain: load(&self.proposed_uncertain),
            quality_accepted: load(&self.quality_accepted),
            quality_unaccepted: load(&self.quality_unaccepted),
            timed_out: load(&self.timed_out),
            invalid_proposal: load(&self.invalid_proposal),
            malformed_response: load(&self.malformed_response),
            authentication_failed: load(&self.authentication_failed),
            unavailable: load(&self.unavailable),
            response_overflow: load(&self.response_overflow),
            redirect_rejected: load(&self.redirect_rejected),
            queue_saturated: load(&self.queue_saturated),
            invalid_task_digest: load(&self.invalid_task_digest),
            latency_ms_total: load(&self.latency_ms_total),
        }
    }

    /// Publishes one finished observation. Call it only after every outcome or error counter
    /// for that observation is updated.
    fn complete(&self) {
        self.completed.fetch_add(1, Ordering::Release);
    }

    fn record_error(&self, error: AdvisoryObservationErrorClass) {
        let counter = match error {
            AdvisoryObservationErrorClass::Timeout => &self.timed_out,
            AdvisoryObservationErrorClass::AuthenticationFailed => &self.authentication_failed,
            AdvisoryObservationErrorClass::MalformedResponse => &self.malformed_response,
            AdvisoryObservationErrorClass::Unavailable => &self.unavailable,
            AdvisoryObservationErrorClass::ResponseOverflow => &self.response_overflow,
            AdvisoryObservationErrorClass::RedirectRejected => &self.redirect_rejected,
            AdvisoryObservationErrorClass::InvalidProposal => &self.invalid_proposal,
            AdvisoryObservationErrorClass::QueueSaturated => &self.queue_saturated,
            AdvisoryObservationErrorClass::InvalidTaskDigest => &self.invalid_task_digest,
        };
        counter.fetch_add(1, Ordering::AcqRel);
    }

    fn record_outcome(&self, outcome: &AdvisoryOutcome, native: RoutingTarget) {
        let (counter, agreement_target) = match outcome.proposal {
            Proposal::Capable => (&self.proposed_capable, RoutingTarget::Capable),
            Proposal::Efficient => (&self.proposed_efficient, RoutingTarget::Efficient),
            // An abstention is conservatively scored as `capable` for agreement only.
            Proposal::Uncertain => (&self.proposed_uncertain, RoutingTarget::Capable),
        };
        counter.fetch_add(1, Ordering::AcqRel);
        if agreement_target == native {
            self.agreed.fetch_add(1, Ordering::AcqRel);
        }
        match outcome.quality_accepted {
            Some(true) => self.quality_accepted.fetch_add(1, Ordering::AcqRel),
            Some(false) => self.quality_unaccepted.fetch_add(1, Ordering::AcqRel),
            None => 0,
        };
    }
}

struct Observation {
    /// Present only for `switchyard-v1`. A `tack-v1` observation never holds the task reference.
    task_ref: Option<HashedTaskRef>,
    protocol: &'static str,
    step_id: u64,
    signals: Vec<RoutingSignal>,
    recent_window_summary: RecentWindowSummary,
    native_target: RoutingTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proposal {
    Capable,
    Efficient,
    Uncertain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdvisoryOutcome {
    proposal: Proposal,
    /// `None` for `switchyard-v1`, which has no quality claim.
    quality_accepted: Option<bool>,
}

/// The per-protocol request shape and reply interpretation. It holds no credential.
enum Wire {
    Switchyard {
        capable: String,
        efficient: String,
    },
    TackInline {
        capable: String,
        efficient: String,
        controls: AdvisoryConfidenceThresholds,
    },
    /// The pack ID travels only in the validated `/v1/pack/<id>` URL path.
    TackPack {
        capable: String,
        efficient: String,
    },
}

#[derive(Serialize)]
struct SwitchyardBody<'a> {
    schema_version: u32,
    task_ref: &'a str,
    protocol: &'static str,
    step_id: u64,
    signals: &'a [RoutingSignal],
}

#[derive(Serialize)]
struct TackState<'a> {
    protocol: &'static str,
    step_id: u64,
    signals: &'a [RoutingSignal],
    recent_window_summary: RecentWindowSummary,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchyardReply {
    backend_id: String,
}

/// Only the Tack reply fields that Bowline reads. Other reply fields are ignored.
#[derive(Deserialize)]
struct TackReply {
    decisions: BTreeMap<String, TackDecision>,
    #[serde(default)]
    quality_accepted: Option<bool>,
    #[serde(default)]
    confidence: Option<TackConfidence>,
}

impl TackReply {
    /// Accepted only when a source claims it and no source denies it. Absence is never
    /// acceptance.
    fn quality_accepted(&self) -> bool {
        let claims = [
            self.quality_accepted,
            self.confidence
                .as_ref()
                .map(|confidence| confidence.fit.quality_accepted),
        ];
        claims.contains(&Some(true)) && !claims.contains(&Some(false))
    }
}

#[derive(Deserialize)]
struct TackDecision {
    status: TackStatus,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum TackStatus {
    Selected {
        label: String,
    },
    Uncertain {
        #[allow(dead_code)]
        reason: String,
    },
}

#[derive(Deserialize)]
struct TackConfidence {
    fit: TackFit,
}

#[derive(Deserialize)]
struct TackFit {
    quality_accepted: bool,
}

impl Wire {
    fn from_config(config: &AdvisoryObserveConfig) -> anyhow::Result<Self> {
        let capable = config.capable_id.clone();
        let efficient = config.efficient_id.clone();
        Ok(match config.protocol {
            AdvisoryObserveProtocol::SwitchyardV1 => Self::Switchyard { capable, efficient },
            AdvisoryObserveProtocol::TackV1 => match (&config.tack_pack_id, config.confidence) {
                (Some(_), None) => Self::TackPack { capable, efficient },
                (None, Some(controls)) => Self::TackInline {
                    capable,
                    efficient,
                    controls,
                },
                _ => anyhow::bail!("advisory observe tack-v1 configuration is not validated"),
            },
        })
    }

    fn body(&self, observation: &Observation) -> serde_json::Value {
        let state = || {
            serde_json::to_value(TackState {
                protocol: observation.protocol,
                step_id: observation.step_id,
                signals: &observation.signals,
                recent_window_summary: observation.recent_window_summary,
            })
            .expect("tack state serializes")
        };
        match self {
            Self::Switchyard { .. } => serde_json::to_value(SwitchyardBody {
                schema_version: 1,
                task_ref: observation
                    .task_ref
                    .as_ref()
                    .map(HashedTaskRef::as_str)
                    .unwrap_or_default(),
                protocol: observation.protocol,
                step_id: observation.step_id,
                signals: &observation.signals,
            })
            .expect("switchyard observation serializes"),
            Self::TackInline {
                capable,
                efficient,
                controls,
            } => serde_json::json!({
                // `tackd` `DecideBody`: top-level `state`, `questions`, and `controls` only.
                "state": state(),
                "questions": {
                    TACK_STAGE_QUESTION_ID: {
                        "type": "choice",
                        "instructions": TACK_STAGE_INSTRUCTIONS,
                        "options": [
                            {"id": capable, "description": TACK_CAPABLE_DESCRIPTION},
                            {"id": efficient, "description": TACK_EFFICIENT_DESCRIPTION},
                        ],
                    },
                },
                "controls": {
                    TACK_STAGE_QUESTION_ID: {
                        "minimum_top_probability": controls.minimum_top_probability,
                        "minimum_margin": controls.minimum_margin,
                    },
                },
            }),
            // `tackd` `PackBody` denies unknown fields. The pack applies its own controls.
            Self::TackPack { .. } => serde_json::json!({ "state": state() }),
        }
    }

    fn parse(&self, bytes: &[u8]) -> Result<AdvisoryOutcome, AdvisoryObservationErrorClass> {
        let label = |value: &str, capable: &str, efficient: &str| {
            if value == capable {
                Ok(Proposal::Capable)
            } else if value == efficient {
                Ok(Proposal::Efficient)
            } else {
                Err(AdvisoryObservationErrorClass::InvalidProposal)
            }
        };
        match self {
            Self::Switchyard { capable, efficient } => {
                let reply = serde_json::from_slice::<SwitchyardReply>(bytes)
                    .map_err(|_| AdvisoryObservationErrorClass::MalformedResponse)?;
                Ok(AdvisoryOutcome {
                    proposal: label(&reply.backend_id, capable, efficient)?,
                    quality_accepted: None,
                })
            }
            Self::TackInline {
                capable, efficient, ..
            }
            | Self::TackPack {
                capable, efficient, ..
            } => {
                let mut reply = serde_json::from_slice::<TackReply>(bytes)
                    .map_err(|_| AdvisoryObservationErrorClass::MalformedResponse)?;
                // An unrelated question must never stand in for the stage decision.
                let Some(decision) = reply.decisions.remove(TACK_STAGE_QUESTION_ID) else {
                    return Err(AdvisoryObservationErrorClass::MalformedResponse);
                };
                // The inline request asks exactly one question. A pack may decide others.
                if matches!(self, Self::TackInline { .. }) && !reply.decisions.is_empty() {
                    return Err(AdvisoryObservationErrorClass::MalformedResponse);
                }
                let proposal = match decision.status {
                    TackStatus::Selected { label: value } => label(&value, capable, efficient)?,
                    TackStatus::Uncertain { .. } => Proposal::Uncertain,
                };
                Ok(AdvisoryOutcome {
                    proposal,
                    quality_accepted: Some(reply.quality_accepted()),
                })
            }
        }
    }
}

impl AdvisoryObserveAdapter {
    pub fn new(config: &AdvisoryObserveConfig) -> anyhow::Result<Self> {
        config
            .validate()
            .map_err(|error| anyhow::anyhow!("advisory observe configuration: {error}"))?;
        let secret = env::var(&config.authorization_env).map_err(|_| {
            anyhow::anyhow!("advisory observe authorization environment reference is unavailable")
        })?;
        if secret.is_empty() {
            anyhow::bail!("advisory observe authorization environment reference is empty");
        }
        Self::with_secret(config, &secret)
    }

    fn with_secret(config: &AdvisoryObserveConfig, secret: &str) -> anyhow::Result<Self> {
        let authorization = authorization_header(config.protocol, secret)?;
        let wire = Wire::from_config(config)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms))
            // The acknowledged endpoint is the entire transport boundary. Following a redirect
            // could move an observation and its bearer to a host validation never saw.
            .redirect(reqwest::redirect::Policy::none())
            // Ambient proxy variables are a weaker boundary than the validated configuration.
            .no_proxy()
            .build()?;
        let (sender, mut receiver) =
            tokio::sync::mpsc::channel::<Observation>(config.observation_queue_capacity);
        let health = Arc::new(Metrics::default());
        let worker_health = Arc::clone(&health);
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);
        let url = config.decision_api_url.clone();
        let worker = tokio::spawn(async move {
            while let Some(observation) = receiver.recv().await {
                // A dropped adapter never sends a stale queued observation or its bearer.
                if worker_shutdown.load(Ordering::Acquire) {
                    break;
                }
                worker_health.queued.fetch_sub(1, Ordering::AcqRel);
                let started = Instant::now();
                let outcome = exchange(&client, &url, &authorization, &wire, &observation).await;
                let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                worker_health
                    .latency_ms_total
                    .fetch_add(latency_ms, Ordering::AcqRel);
                match outcome {
                    Err(error) => worker_health.record_error(error),
                    Ok(outcome) => {
                        worker_health.record_outcome(&outcome, observation.native_target)
                    }
                }
                worker_health.complete();
            }
        })
        .abort_handle();
        Ok(Self {
            inner: Arc::new(AdapterInner {
                sender,
                health,
                protocol: config.protocol,
                profile_id_digest: profile_id_digest(&config.profile_id),
                config_digest: Self::config_digest(config),
                profile_version: config.version,
                shutdown,
                worker,
            }),
        })
    }

    /// Queues one content-free observation. It returns nothing, so no advisory outcome can reach
    /// the caller's plan, target, authority, fallback, or dispatch. A `task_ref` that is not a
    /// keyed `hmac-sha256:` digest is dropped before it is queued, so it is never transmitted.
    pub fn observe(
        &self,
        task_ref: String,
        protocol: &'static str,
        step_id: u64,
        signals: Vec<RoutingSignal>,
        recent_window_summary: RecentWindowSummary,
        native_target: RoutingTarget,
    ) {
        let inner = &*self.inner;
        let health = &*inner.health;
        health.observed.fetch_add(1, Ordering::AcqRel);
        match native_target {
            RoutingTarget::Capable => health.native_capable.fetch_add(1, Ordering::AcqRel),
            RoutingTarget::Efficient => health.native_efficient.fetch_add(1, Ordering::AcqRel),
        };
        let task_ref = match HashedTaskRef::parse(&task_ref) {
            Ok(task_ref) => task_ref,
            Err(error) => {
                health.dropped.fetch_add(1, Ordering::AcqRel);
                health.record_error(error);
                health.complete();
                return;
            }
        };
        let observation = Observation {
            task_ref: match inner.protocol {
                AdvisoryObserveProtocol::SwitchyardV1 => Some(task_ref),
                AdvisoryObserveProtocol::TackV1 => None,
            },
            protocol,
            step_id,
            signals,
            recent_window_summary,
            native_target,
        };
        match inner.sender.try_reserve() {
            Ok(permit) => {
                // Increment before publishing the item, so the worker cannot decrement below zero.
                health.queued.fetch_add(1, Ordering::AcqRel);
                permit.send(observation);
            }
            Err(_) => {
                health.dropped.fetch_add(1, Ordering::AcqRel);
                // A saturated queue is a complete observation outcome with zero elapsed work.
                health.record_error(AdvisoryObservationErrorClass::QueueSaturated);
                health.complete();
            }
        }
    }

    pub fn health(&self) -> AdvisoryObserveHealth {
        let inner = &*self.inner;
        inner
            .health
            .snapshot(inner.protocol, inner.profile_version, &inner.config_digest)
    }

    pub fn protocol(&self) -> AdvisoryObserveProtocol {
        self.inner.protocol
    }

    pub fn matches_profile(&self, profile_id: &str) -> bool {
        self.inner.profile_id_digest == profile_id_digest(profile_id)
    }

    pub fn config_digest(config: &AdvisoryObserveConfig) -> String {
        let bytes = serde_json::to_vec(config).expect("advisory observe configuration serializes");
        format!(
            "sha256:{:x}",
            Sha256::digest(
                [
                    b"bowline.advisory.observe.v1\0".as_slice(),
                    bytes.as_slice()
                ]
                .concat()
            )
        )
    }
}

async fn exchange(
    client: &reqwest::Client,
    url: &str,
    authorization: &HeaderValue,
    wire: &Wire,
    observation: &Observation,
) -> Result<AdvisoryOutcome, AdvisoryObservationErrorClass> {
    let response = client
        .post(url)
        .header(reqwest::header::AUTHORIZATION, authorization.clone())
        .json(&wire.body(observation))
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                AdvisoryObservationErrorClass::Timeout
            } else {
                AdvisoryObservationErrorClass::Unavailable
            }
        })?;
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(AdvisoryObservationErrorClass::AuthenticationFailed);
    }
    if status.is_redirection() {
        return Err(AdvisoryObservationErrorClass::RedirectRejected);
    }
    if !status.is_success() {
        return Err(AdvisoryObservationErrorClass::Unavailable);
    }
    let bytes = bounded_response(response).await?;
    wire.parse(&bytes)
}

/// Builds the sensitive authorization header. A bad credential fails here, at construction,
/// and is never transmitted.
fn authorization_header(
    protocol: AdvisoryObserveProtocol,
    secret: &str,
) -> anyhow::Result<HeaderValue> {
    let mut authorization = match protocol {
        // Parity with the Switchyard pilot: the reference holds the complete header value.
        AdvisoryObserveProtocol::SwitchyardV1 => HeaderValue::from_str(secret),
        AdvisoryObserveProtocol::TackV1 => {
            // Matches the `tackd` server token grammar.
            if secret.len() != TACK_TOKEN_HEX_LEN
                || !secret.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                anyhow::bail!(
                    "advisory observe tack-v1 authorization reference must be exactly 64 hex characters"
                );
            }
            HeaderValue::from_str(&format!("Bearer {secret}"))
        }
    }
    .map_err(|_| anyhow::anyhow!("advisory observe authorization is not a header value"))?;
    authorization.set_sensitive(true);
    Ok(authorization)
}

fn profile_id_digest(profile_id: &str) -> String {
    format!(
        "sha256:{:x}",
        Sha256::digest(
            [
                b"bowline.advisory.profile.v1\0".as_slice(),
                profile_id.as_bytes()
            ]
            .concat()
        )
    )
}

async fn bounded_response(
    response: reqwest::Response,
) -> Result<Vec<u8>, AdvisoryObservationErrorClass> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(AdvisoryObservationErrorClass::ResponseOverflow);
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
        let chunk = chunk.map_err(|error| {
            if error.is_timeout() {
                AdvisoryObservationErrorClass::Timeout
            } else {
                AdvisoryObservationErrorClass::MalformedResponse
            }
        })?;
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(AdvisoryObservationErrorClass::ResponseOverflow);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASK_REF: &str =
        "hmac-sha256:00000000000000000000000000000000000000000000000000000000000000aa";

    fn summary() -> RecentWindowSummary {
        RecentWindowSummary {
            window_steps: 4,
            progress_steps: 2,
            error_steps: 1,
            exploration_steps: 1,
            no_progress_steps: 0,
        }
    }

    fn summary_json() -> serde_json::Value {
        serde_json::json!({
            "window_steps": 4,
            "progress_steps": 2,
            "error_steps": 1,
            "exploration_steps": 1,
            "no_progress_steps": 0,
        })
    }

    fn controls() -> AdvisoryConfidenceThresholds {
        AdvisoryConfidenceThresholds {
            minimum_top_probability: 0.9,
            minimum_margin: 0.25,
        }
    }

    fn inline() -> Wire {
        Wire::TackInline {
            capable: "capable".into(),
            efficient: "efficient".into(),
            controls: controls(),
        }
    }

    fn pack() -> Wire {
        Wire::TackPack {
            capable: "capable".into(),
            efficient: "efficient".into(),
        }
    }

    fn switchyard() -> Wire {
        Wire::Switchyard {
            capable: "capable-backend".into(),
            efficient: "efficient-backend".into(),
        }
    }

    fn observation(task_ref: Option<&str>) -> Observation {
        Observation {
            task_ref: task_ref.map(|value| HashedTaskRef::parse(value).unwrap()),
            protocol: "responses",
            step_id: 7,
            signals: vec![RoutingSignal::Write, RoutingSignal::TestPassed],
            recent_window_summary: summary(),
            native_target: RoutingTarget::Capable,
        }
    }

    fn state_json() -> serde_json::Value {
        serde_json::json!({
            "protocol": "responses",
            "step_id": 7,
            "signals": ["write", "test-passed"],
            "recent_window_summary": summary_json(),
        })
    }

    fn tack_reply(status: serde_json::Value, quality: Option<bool>) -> Vec<u8> {
        let mut reply = serde_json::json!({
            "format": "tack-offline-decision-v1",
            "calibrated": true,
            "weights_sha256": "abc",
            "decisions": {
                "stage": {
                    "status": status,
                    "probabilities": {"capable": 0.95, "efficient": 0.05},
                    "top_probability": 0.95,
                    "margin": 0.9,
                    "expected_score": null,
                },
            },
        });
        if let Some(quality) = quality {
            reply["confidence"] = serde_json::json!({
                "fit_sha256": "def",
                "fit": {"format": "tack-confidence-fit-v1", "quality_accepted": quality},
            });
        }
        serde_json::to_vec(&reply).unwrap()
    }

    fn selected(label: &str) -> serde_json::Value {
        serde_json::json!({"status": "selected", "label": label})
    }

    fn uncertain() -> serde_json::Value {
        serde_json::json!({"status": "uncertain", "reason": "below_margin"})
    }

    /// Golden vector for the `tackd` `DecideBody`: exactly `state`, `questions`, `controls`.
    #[test]
    fn tack_inline_body_matches_the_tackd_decide_body() {
        let body = inline().body(&observation(None));
        assert_eq!(
            body,
            serde_json::json!({
                "state": state_json(),
                "questions": {
                    "stage": {
                        "type": "choice",
                        "instructions": TACK_STAGE_INSTRUCTIONS,
                        "options": [
                            {"id": "capable", "description": TACK_CAPABLE_DESCRIPTION},
                            {"id": "efficient", "description": TACK_EFFICIENT_DESCRIPTION},
                        ],
                    },
                },
                "controls": {
                    "stage": {"minimum_top_probability": 0.9, "minimum_margin": 0.25},
                },
            })
        );
    }

    #[test]
    fn recent_window_summary_counts_steps_per_class() {
        let steps: [&[RoutingSignal]; 4] = [
            &[RoutingSignal::Write, RoutingSignal::Write],
            &[RoutingSignal::TestFailed, RoutingSignal::ToolError],
            &[RoutingSignal::Exploration, RoutingSignal::TestPassed],
            &[RoutingSignal::CriticalError],
        ];
        assert_eq!(
            RecentWindowSummary::from_steps(steps),
            RecentWindowSummary {
                window_steps: 4,
                progress_steps: 2,
                error_steps: 1,
                exploration_steps: 1,
                no_progress_steps: 0,
            }
        );
        assert_eq!(
            RecentWindowSummary::from_steps(std::iter::empty()),
            RecentWindowSummary::default()
        );
    }

    #[test]
    fn recent_window_summary_defaults_to_zero_counts() {
        let mut observation = observation(None);
        observation.recent_window_summary = RecentWindowSummary::default();
        for wire in [inline(), pack()] {
            assert_eq!(
                wire.body(&observation)["state"]["recent_window_summary"],
                serde_json::json!({
                    "window_steps": 0,
                    "progress_steps": 0,
                    "error_steps": 0,
                    "exploration_steps": 0,
                    "no_progress_steps": 0,
                })
            );
        }
    }

    #[test]
    fn tack_bodies_never_carry_the_task_reference() {
        // The adapter drops the reference before queueing; the wire builder also ignores it.
        for wire in [inline(), pack()] {
            let serialized = wire.body(&observation(Some(TASK_REF))).to_string();
            assert!(!serialized.contains(TASK_REF));
            assert!(!serialized.contains("task_ref"));
            assert!(!serialized.contains("task_id"));
        }
    }

    /// Golden vector for the `tackd` `PackBody`, which denies unknown fields such as `pack_id`.
    #[test]
    fn tack_pack_body_carries_the_state_only() {
        assert_eq!(
            pack().body(&observation(None)),
            serde_json::json!({ "state": state_json() })
        );
    }

    #[test]
    fn switchyard_body_matches_the_pilot_contract() {
        assert_eq!(
            switchyard().body(&observation(Some(TASK_REF))),
            serde_json::json!({
                "schema_version": 1,
                "task_ref": TASK_REF,
                "protocol": "responses",
                "step_id": 7,
                "signals": ["write", "test-passed"],
            })
        );
    }

    #[test]
    fn tack_selected_and_uncertain_map_to_proposals() {
        for wire in [inline(), pack()] {
            assert_eq!(
                wire.parse(&tack_reply(selected("capable"), None)),
                Ok(AdvisoryOutcome {
                    proposal: Proposal::Capable,
                    quality_accepted: Some(false),
                })
            );
            assert_eq!(
                wire.parse(&tack_reply(selected("efficient"), Some(true))),
                Ok(AdvisoryOutcome {
                    proposal: Proposal::Efficient,
                    quality_accepted: Some(true),
                })
            );
            assert_eq!(
                wire.parse(&tack_reply(uncertain(), Some(false))),
                Ok(AdvisoryOutcome {
                    proposal: Proposal::Uncertain,
                    quality_accepted: Some(false),
                })
            );
            assert_eq!(
                wire.parse(&tack_reply(selected("other"), None)),
                Err(AdvisoryObservationErrorClass::InvalidProposal)
            );
        }
    }

    #[test]
    fn tack_reply_shape_is_checked() {
        let malformed = Err(AdvisoryObservationErrorClass::MalformedResponse);
        for bytes in [
            b"not-json".to_vec(),
            br#"{"decisions":{}}"#.to_vec(),
            br#"{"decisions":{"stage":{"status":{"status":"maybe"}}}}"#.to_vec(),
            br#"{"decisions":{"stage":{"status":{"status":"selected"}}}}"#.to_vec(),
            br#"{"decisions":{"stage":{"status":{"status":"selected","label":"capable"}},"other":{"status":{"status":"uncertain","reason":"tied_top_labels"}}}}"#.to_vec(),
            br#"{"decisions":{"stage":{"status":{"status":"selected","label":"capable"}}},"confidence":{"fit":{}}}"#.to_vec(),
            br#"{"decisions":{"stage":{"status":{"status":"selected","label":"capable"}}},"confidence":{"fit":{"quality_accepted":"yes"}}}"#.to_vec(),
        ] {
            assert_eq!(inline().parse(&bytes), malformed, "{}", String::from_utf8_lossy(&bytes));
        }
        // An unrelated single question never stands in for `stage`, inline or pack.
        let renamed = br#"{"decisions":{"pack-question":{"status":{"status":"selected","label":"capable"}}}}"#;
        assert_eq!(inline().parse(renamed), malformed);
        assert_eq!(pack().parse(renamed), malformed);
        // A pack may decide other questions beside `stage`. Only `stage` is read.
        let extra = br#"{"decisions":{"other":{"status":{"status":"selected","label":"capable"}},"stage":{"status":{"status":"selected","label":"efficient"}}}}"#;
        assert_eq!(
            pack().parse(extra).map(|outcome| outcome.proposal),
            Ok(Proposal::Efficient)
        );
        assert_eq!(inline().parse(extra), malformed);
    }

    #[test]
    fn switchyard_reply_parity() {
        assert_eq!(
            switchyard().parse(br#"{"backend_id":"efficient-backend"}"#),
            Ok(AdvisoryOutcome {
                proposal: Proposal::Efficient,
                quality_accepted: None,
            })
        );
        assert_eq!(
            switchyard().parse(br#"{"backend_id":"not-mapped"}"#),
            Err(AdvisoryObservationErrorClass::InvalidProposal)
        );
        assert_eq!(
            switchyard().parse(br#"{"backend_id":"capable-backend","extra":1}"#),
            Err(AdvisoryObservationErrorClass::MalformedResponse)
        );
    }

    #[test]
    fn uncertain_agrees_only_with_a_capable_native_target_and_stays_separate() {
        let metrics = Metrics::default();
        let uncertain = AdvisoryOutcome {
            proposal: Proposal::Uncertain,
            quality_accepted: Some(false),
        };
        metrics.record_outcome(&uncertain, RoutingTarget::Capable);
        metrics.record_outcome(&uncertain, RoutingTarget::Efficient);
        let health = metrics.snapshot(AdvisoryObserveProtocol::TackV1, 1, "sha256:x");
        assert_eq!(health.proposed_uncertain, 2);
        assert_eq!(health.proposed_capable, 0);
        assert_eq!(health.proposed_efficient, 0);
        assert_eq!(health.agreed, 1);
        assert_eq!(health.quality_unaccepted, 2);
        assert_eq!(health.quality_accepted, 0);
        assert_eq!(health.protocol_kind, "tack-v1");
    }

    #[test]
    fn switchyard_outcomes_carry_no_quality_claim() {
        let metrics = Metrics::default();
        metrics.record_outcome(
            &AdvisoryOutcome {
                proposal: Proposal::Efficient,
                quality_accepted: None,
            },
            RoutingTarget::Efficient,
        );
        let health = metrics.snapshot(AdvisoryObserveProtocol::SwitchyardV1, 1, "sha256:x");
        assert_eq!(health.agreed, 1);
        assert_eq!(health.quality_accepted + health.quality_unaccepted, 0);
        assert_eq!(health.protocol_kind, "switchyard-v1");
    }

    #[test]
    fn every_error_class_has_one_counter() {
        let metrics = Metrics::default();
        for error in [
            AdvisoryObservationErrorClass::Timeout,
            AdvisoryObservationErrorClass::AuthenticationFailed,
            AdvisoryObservationErrorClass::MalformedResponse,
            AdvisoryObservationErrorClass::Unavailable,
            AdvisoryObservationErrorClass::ResponseOverflow,
            AdvisoryObservationErrorClass::RedirectRejected,
            AdvisoryObservationErrorClass::InvalidProposal,
            AdvisoryObservationErrorClass::QueueSaturated,
            AdvisoryObservationErrorClass::InvalidTaskDigest,
        ] {
            metrics.record_error(error);
        }
        let health = metrics.snapshot(AdvisoryObserveProtocol::TackV1, 1, "sha256:x");
        for (name, value) in [
            ("timed_out", health.timed_out),
            ("authentication_failed", health.authentication_failed),
            ("malformed_response", health.malformed_response),
            ("unavailable", health.unavailable),
            ("response_overflow", health.response_overflow),
            ("redirect_rejected", health.redirect_rejected),
            ("invalid_proposal", health.invalid_proposal),
            ("queue_saturated", health.queue_saturated),
            ("invalid_task_digest", health.invalid_task_digest),
        ] {
            assert_eq!(value, 1, "{name}");
        }
        assert_eq!(health.agreed + health.completed, 0);
    }

    #[test]
    fn health_serialization_exposes_no_secret_or_profile_name() {
        let metrics = Metrics::default();
        let value = serde_json::to_value(metrics.snapshot(
            AdvisoryObserveProtocol::TackV1,
            1,
            "sha256:digest",
        ))
        .unwrap();
        assert_eq!(value["protocol_kind"], "tack-v1");
        assert_eq!(value["proposed_uncertain"], 0);
        let serialized = value.to_string();
        for forbidden in ["stage-main", "Bearer", "authorization", "task_ref"] {
            assert!(!serialized.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn quality_is_accepted_only_when_claimed_and_never_denied() {
        let stage = r#""decisions":{"stage":{"status":{"status":"selected","label":"capable"}}}"#;
        let fit =
            |value: bool| format!(r#","confidence":{{"fit":{{"quality_accepted":{value}}}}}"#);
        for (extra, accepted) in [
            (String::new(), false),
            (r#","quality_accepted":true"#.to_owned(), true),
            (r#","quality_accepted":false"#.to_owned(), false),
            (fit(true), true),
            (fit(false), false),
            (format!(r#","quality_accepted":true{}"#, fit(true)), true),
            (format!(r#","quality_accepted":true{}"#, fit(false)), false),
            (format!(r#","quality_accepted":false{}"#, fit(true)), false),
        ] {
            let bytes = format!("{{{stage}{extra}}}");
            for wire in [inline(), pack()] {
                assert_eq!(
                    wire.parse(bytes.as_bytes())
                        .map(|outcome| outcome.quality_accepted),
                    Ok(Some(accepted)),
                    "{bytes}"
                );
            }
        }
        let bytes = format!(r#"{{{stage},"quality_accepted":"yes"}}"#);
        assert_eq!(
            inline().parse(bytes.as_bytes()),
            Err(AdvisoryObservationErrorClass::MalformedResponse)
        );
    }

    #[test]
    fn hashed_task_ref_grammar_is_keyed_lowercase_hex() {
        let hex = "a".repeat(64);
        HashedTaskRef::parse(&format!("hmac-sha256:{hex}")).unwrap();
        for value in [
            "task-42".to_owned(),
            String::new(),
            hex.clone(),
            format!("sha256:{hex}"),
            format!("HMAC-SHA256:{hex}"),
            format!("hmac-sha256:{}", hex.to_uppercase()),
            format!("hmac-sha256:{}", &hex[1..]),
            format!("hmac-sha256:{hex}0"),
            format!("hmac-sha256:{hex}\n"),
            format!(" hmac-sha256:{hex}"),
            format!("hmac-sha256:{}g", &hex[1..]),
        ] {
            assert_eq!(
                HashedTaskRef::parse(&value),
                Err(AdvisoryObservationErrorClass::InvalidTaskDigest),
                "{value:?}"
            );
        }
    }

    #[test]
    fn tack_token_grammar_is_exactly_64_hex_characters() {
        let token = "a".repeat(64);
        let header = authorization_header(AdvisoryObserveProtocol::TackV1, &token).unwrap();
        assert!(header.is_sensitive());
        assert_eq!(header, format!("Bearer {token}").as_str());
        authorization_header(AdvisoryObserveProtocol::TackV1, &token.to_uppercase()).unwrap();
        for bad in [
            String::new(),
            token[1..].to_owned(),
            format!("{token}0"),
            format!("Bearer {token}"),
            format!("{}g", &token[1..]),
            format!("{} ", &token[1..]),
            "switchyard-fixture-secret".to_owned(),
        ] {
            assert!(
                authorization_header(AdvisoryObserveProtocol::TackV1, &bad).is_err(),
                "{bad:?}"
            );
        }
        // Switchyard keeps pilot parity: the reference is the complete header value.
        authorization_header(AdvisoryObserveProtocol::SwitchyardV1, "Bearer pilot-secret").unwrap();
    }

    fn adapter_config(protocol: AdvisoryObserveProtocol) -> AdvisoryObserveConfig {
        // Port 9 is never contacted: these tests stop before the worker runs.
        let tack = AdvisoryObserveConfig {
            version: 1,
            protocol: AdvisoryObserveProtocol::TackV1,
            decision_api_url: "http://127.0.0.1:9/v1/decide".into(),
            profile_id: "stage-main".into(),
            authorization_env: "TACK_SERVER_TOKEN".into(),
            timeout_ms: 25,
            capable_id: "capable".into(),
            efficient_id: "efficient".into(),
            observation_queue_capacity: 8,
            remote_acknowledged: false,
            tack_pack_id: None,
            confidence: Some(controls()),
        };
        match protocol {
            AdvisoryObserveProtocol::TackV1 => tack,
            AdvisoryObserveProtocol::SwitchyardV1 => AdvisoryObserveConfig {
                protocol,
                decision_api_url: "http://127.0.0.1:9/decision".into(),
                authorization_env: "BOWLINE_SWITCHYARD_AUTH".into(),
                capable_id: "capable-backend".into(),
                efficient_id: "efficient-backend".into(),
                confidence: None,
                ..tack
            },
        }
    }

    fn adapter(protocol: AdvisoryObserveProtocol) -> AdvisoryObserveAdapter {
        let secret = match protocol {
            AdvisoryObserveProtocol::TackV1 => "a".repeat(64),
            AdvisoryObserveProtocol::SwitchyardV1 => "Bearer pilot-secret".to_owned(),
        };
        AdvisoryObserveAdapter::with_secret(&adapter_config(protocol), &secret).unwrap()
    }

    fn observe(adapter: &AdvisoryObserveAdapter, task_ref: &str) {
        adapter.observe(
            task_ref.into(),
            "responses",
            7,
            vec![RoutingSignal::TestFailed],
            RecentWindowSummary::default(),
            RoutingTarget::Capable,
        );
    }

    #[tokio::test]
    async fn a_raw_task_id_is_dropped_before_the_queue_and_never_transmitted() {
        for protocol in [
            AdvisoryObserveProtocol::TackV1,
            AdvisoryObserveProtocol::SwitchyardV1,
        ] {
            let adapter = adapter(protocol);
            let sender = adapter.inner.sender.clone();
            for raw in ["task-42", "sha256:00", ""] {
                observe(&adapter, raw);
            }
            let health = adapter.health();
            assert_eq!(health.observed, 3, "{protocol:?}");
            assert_eq!(health.invalid_task_digest, 3, "{protocol:?}");
            assert_eq!(health.dropped, 3, "{protocol:?}");
            assert_eq!(health.completed, 3, "{protocol:?}");
            assert_eq!(health.queued, 0, "{protocol:?}");
            assert_eq!(health.queue_saturated, 0, "{protocol:?}");
            // No observation reached the queue, so the worker has nothing to transmit.
            assert_eq!(sender.capacity(), sender.max_capacity(), "{protocol:?}");

            observe(&adapter, TASK_REF);
            assert_eq!(adapter.health().queued, 1, "{protocol:?}");
            assert_eq!(sender.capacity() + 1, sender.max_capacity(), "{protocol:?}");
        }
    }

    #[tokio::test]
    async fn dropping_the_last_clone_stops_the_worker_without_draining_the_queue() {
        let adapter = adapter(AdvisoryObserveProtocol::TackV1);
        let clone = adapter.clone();
        let health = Arc::clone(&adapter.inner.health);
        let shutdown = Arc::clone(&adapter.inner.shutdown);
        // This sender keeps the channel open, so only the shutdown signal can end the worker.
        let sender = adapter.inner.sender.clone();
        for _ in 0..4 {
            observe(&adapter, TASK_REF);
        }
        // The current-thread test runtime has not polled the worker yet: all four are queued.
        assert_eq!(adapter.health().queued, 4);

        drop(clone);
        assert!(
            !shutdown.load(Ordering::Acquire),
            "a live clone keeps the worker"
        );
        drop(adapter);
        assert!(shutdown.load(Ordering::Acquire));

        tokio::time::timeout(Duration::from_secs(3), sender.closed())
            .await
            .expect("the worker exits and drops its receiver");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let health = health.snapshot(AdvisoryObserveProtocol::TackV1, 1, "sha256:x");
        assert_eq!(health.completed, 0, "{health:?}");
        assert_eq!(health.queued, 4, "{health:?}");
        assert_eq!(health.unavailable + health.timed_out, 0, "{health:?}");
    }

    #[tokio::test]
    async fn queue_saturation_publishes_completed_after_its_error() {
        let mut config = adapter_config(AdvisoryObserveProtocol::TackV1);
        config.observation_queue_capacity = 1;
        let adapter = AdvisoryObserveAdapter::with_secret(&config, &"a".repeat(64)).unwrap();
        observe(&adapter, TASK_REF);
        observe(&adapter, TASK_REF);
        let health = adapter.health();
        assert_eq!(health.queued, 1);
        assert_eq!(health.completed, 1);
        assert_eq!(health.queue_saturated, health.completed);
        assert_eq!(health.dropped, 1);
    }
}
