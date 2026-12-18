//! Separate local API for advisory, content-free routing and placement decisions.
//!
//! `POST /v1/routing/decision` returns a stage routing decision. `POST /v1/placement/decision`
//! evaluates `bowline_core::decision::decide` for a content-free workload identity and, when the
//! request carries a `stage`, the same stage routing decision in one call. Both endpoints are
//! advisory-only: the caller enforces its own transport and fallback rules.

use std::{
    collections::BTreeMap,
    env,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Context;
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header::AUTHORIZATION, HeaderMap, Response, StatusCode},
    routing::post,
    Router,
};
use bowline_core::{
    attribution::{AttributionSource, AttributionStatus},
    config::OwnedCostCatalog,
    decision::{decide_explained, Decision, QualityFloors, UnplaceableReason},
    enforcement::ValidatedEnforcement,
    ledger::{
        ActualOutcome, DecisionRecord, RoutingDecisionSourceV3, RoutingUnavailableCauseV3,
        UsageSource,
    },
    policy::{PolicyBundle, WorkloadIdentity},
    routing::{RoutingReason, RoutingSignal, RoutingTarget},
    supply::{Registry, TaskClass},
    traffic::{CoverageStatus, ObservationSource, ProtocolKind},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::routing_state::{
    RoutingStateError, RoutingStateStore, RoutingStoredDecision, StepEpoch, MAX_REQUEST_BYTES,
};
use crate::writer::{ManagedWriter, ManagedWriterError, RecordContext};

/// The tag that marks a placement API shadow record in the managed ledger.
pub const PLACEMENT_RECORD_SOURCE: &str = "local-placement-api";
/// Caller tags per placement request. The namespaced workload tags are not counted.
pub const MAX_PLACEMENT_TAGS: usize = 16;
/// Placement calls in flight per listener. A call beyond the bound gets `503 overloaded`, so
/// calls cannot pile up on the shared ledger writer.
pub const MAX_PLACEMENT_IN_FLIGHT: usize = 64;

#[derive(Clone)]
pub struct RoutingApiState {
    expected_authorization: Arc<str>,
    routes: Arc<BTreeMap<String, RouteBinding>>,
    store: Option<Arc<RoutingStateStore>>,
    startup_unavailable: Option<RoutingUnavailableCauseV3>,
    placement: Option<Arc<PlacementContext>>,
    placement_permits: Arc<Semaphore>,
}

/// Records one content-free shadow decision per placement call. `ManagedWriter` implements it.
pub(crate) trait ShadowDecisionRecorder: Send + Sync {
    /// False when a record would be refused: the writer is closed, unhealthy, or saturated.
    fn ready(&self) -> bool;
    fn accept_request(&self) -> Result<RecordContext, ManagedWriterError>;
    fn try_record(&self, record: DecisionRecord) -> Result<(), ManagedWriterError>;
}

impl ShadowDecisionRecorder for ManagedWriter {
    fn ready(&self) -> bool {
        let health = self.health();
        let snapshot = health.snapshot();
        !health.is_shutting_down()
            && snapshot.writer_healthy
            && snapshot.queue_depth < snapshot.queue_capacity
    }

    fn accept_request(&self) -> Result<RecordContext, ManagedWriterError> {
        ManagedWriter::accept_request(self)
    }

    fn try_record(&self, record: DecisionRecord) -> Result<(), ManagedWriterError> {
        ManagedWriter::try_record(self, record)
    }
}

/// The immutable operator inputs of the placement endpoint. Startup builds it once from the
/// validated policy, registry, floors, and owned-cost files, and the managed ledger writer.
pub struct PlacementContext {
    policy: Arc<PolicyBundle>,
    registry: Arc<Registry>,
    registry_digest: String,
    floors: QualityFloors,
    owned_costs: OwnedCostCatalog,
    recorder: Arc<dyn ShadowDecisionRecorder>,
}

impl PlacementContext {
    /// `registry_digest` is the `sha256:<hex>` digest of the registry feed source bytes. The
    /// writer is required: a placement call never answers without a durable shadow record. The
    /// writer run must bind the same policy, registry, and owned-cost digests.
    pub fn new(
        policy: Arc<PolicyBundle>,
        registry: Arc<Registry>,
        registry_digest: impl Into<String>,
        floors: QualityFloors,
        owned_costs: OwnedCostCatalog,
        writer: ManagedWriter,
    ) -> anyhow::Result<Self> {
        let registry_digest = registry_digest.into();
        let run = writer.health().run().snapshot();
        if run.policy_digest != policy.digest() {
            anyhow::bail!("placement writer run binds a different policy digest");
        }
        if run.registry_digest != registry_digest {
            anyhow::bail!("placement writer run binds a different registry digest");
        }
        if run.owned_cost_digest.as_deref() != Some(owned_costs.normalized_digest()) {
            anyhow::bail!("placement writer run binds a different owned-cost digest");
        }
        Self::with_recorder(
            policy,
            registry,
            registry_digest,
            floors,
            owned_costs,
            Arc::new(writer),
        )
    }

    /// Unit tests inject a recorder that does not write a ledger.
    #[cfg(test)]
    pub(crate) fn with_test_recorder(
        policy: Arc<PolicyBundle>,
        registry: Arc<Registry>,
        registry_digest: impl Into<String>,
        floors: QualityFloors,
        owned_costs: OwnedCostCatalog,
        recorder: Arc<dyn ShadowDecisionRecorder>,
    ) -> anyhow::Result<Self> {
        Self::with_recorder(
            policy,
            registry,
            registry_digest.into(),
            floors,
            owned_costs,
            recorder,
        )
    }

    fn with_recorder(
        policy: Arc<PolicyBundle>,
        registry: Arc<Registry>,
        registry_digest: String,
        floors: QualityFloors,
        owned_costs: OwnedCostCatalog,
        recorder: Arc<dyn ShadowDecisionRecorder>,
    ) -> anyhow::Result<Self> {
        if !is_sha256_digest(&registry_digest) {
            anyhow::bail!("placement registry digest must be sha256:<64 lowercase hex>");
        }
        Ok(Self {
            policy,
            registry,
            registry_digest,
            floors,
            owned_costs,
            recorder,
        })
    }
}

/// The decision listener has its own lifecycle.  It is stopped before the serving runtime drops
/// its shared store, so a lost file lease cannot leave an advisory writer accepting requests.
pub struct RoutingApiServer {
    shutdown: tokio::sync::watch::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl RoutingApiServer {
    pub fn start(listener: tokio::net::TcpListener, router: Router) -> Self {
        let (shutdown, mut receiver) = tokio::sync::watch::channel(());
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = receiver.changed().await;
                })
                .await
                .map_err(anyhow::Error::from)
                .context("routing decision API failed")
        });
        Self { shutdown, task }
    }

    pub async fn shutdown(self, grace: Duration) -> anyhow::Result<()> {
        let _ = self.shutdown.send(());
        tokio::time::timeout(grace, self.task)
            .await
            .context("routing decision API drain exceeded shutdown grace")?
            .map_err(anyhow::Error::from)??;
        Ok(())
    }
}

#[derive(Clone)]
struct RouteBinding {
    profile_id: String,
    profile: bowline_core::routing::StageRoutingProfile,
    profile_digest: String,
    route_digest: String,
    capable_supply_id: String,
    efficient_supply_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionRequest {
    schema_version: u32,
    route_id: String,
    task_id: String,
    step_id: u64,
    signals: Vec<RoutingSignal>,
    /// Optional trusted context size. Replay binds it when the profile has a context cap or the step has a prefix epoch.
    #[serde(default)]
    context_tokens: Option<u64>,
    #[serde(default, deserialize_with = "crate::identity::required_value")]
    prefix_epoch: Option<u64>,
}

#[derive(Debug, Serialize)]
struct DecisionResponse {
    schema_version: u32,
    decision_id: String,
    route_id: String,
    profile_id: String,
    profile_digest: String,
    task_ref: String,
    step_id: u64,
    target: RoutingTarget,
    selected_supply_id: String,
    reason: bowline_core::routing::RoutingReason,
    state_digest: String,
    authority: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlacementDecisionRequest {
    schema_version: u32,
    workload: PlacementWorkload,
    protocol: PlacementProtocol,
    #[serde(default)]
    declared_task_class: Option<TaskClass>,
    est_input_tokens: u64,
    est_output_tokens: u64,
    #[serde(default)]
    stage: Option<PlacementStage>,
}

/// Content-free workload identity. A raw API key has no field: only its `sha256:` digest is
/// accepted.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlacementWorkload {
    #[serde(default)]
    api_key_digest: Option<String>,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    team: Option<String>,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    cost_center: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum PlacementProtocol {
    ChatCompletions,
    Responses,
    Embeddings,
}

impl PlacementProtocol {
    fn kind(self) -> ProtocolKind {
        match self {
            Self::ChatCompletions => ProtocolKind::ChatCompletions,
            Self::Responses => ProtocolKind::Responses,
            Self::Embeddings => ProtocolKind::Embeddings,
        }
    }

    fn default_route(self) -> &'static str {
        match self {
            Self::ChatCompletions => "/v1/chat/completions",
            Self::Responses => "/v1/responses",
            Self::Embeddings => "/v1/embeddings",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlacementStage {
    route_id: String,
    task_id: String,
    step_id: u64,
    signals: Vec<RoutingSignal>,
    #[serde(default)]
    context_tokens: Option<u64>,
    #[serde(default, deserialize_with = "crate::identity::required_value")]
    prefix_epoch: Option<u64>,
}

#[derive(Debug, Serialize)]
struct PlacementDecisionResponse {
    schema_version: u32,
    decision_id: String,
    policy_digest: String,
    registry_digest: String,
    task_class: TaskClass,
    floor: f32,
    feasible_supply_ids: Vec<String>,
    recommended_supply_id: Option<String>,
    recommended_est_cost_usd: Option<f64>,
    unplaceable_reason: Option<UnplaceableReason>,
    stage_decision: Option<PlacementStageDecision>,
    authority: &'static str,
}

#[derive(Debug, Serialize)]
struct PlacementStageDecision {
    target: RoutingTarget,
    selected_supply_id: String,
    /// False when the policy does not allow `selected_supply_id` for this workload. The caller
    /// must not dispatch an infeasible stage supply.
    policy_feasible: bool,
    reason: RoutingReason,
    state_digest: String,
    task_ref: String,
}

/// Every input that can change a placement response. The digest of this value is the
/// `decision_id`.
#[derive(Serialize)]
struct PlacementDecisionBinding<'a> {
    policy_digest: &'a str,
    registry_digest: &'a str,
    owned_cost_digest: &'a str,
    floors: &'a QualityFloors,
    identity: &'a WorkloadIdentity,
    protocol: PlacementProtocol,
    declared_task_class: Option<TaskClass>,
    est_input_tokens: u64,
    est_output_tokens: u64,
    stage: Option<StageDecisionBinding<'a>>,
}

#[derive(Serialize)]
struct StageDecisionBinding<'a> {
    route_id: &'a str,
    profile_digest: &'a str,
    route_digest: &'a str,
    decision_digest: &'a str,
    policy_feasible: bool,
}

impl RoutingApiState {
    pub fn from_validated(
        validated: &ValidatedEnforcement,
        authorization_env: &str,
        store: Option<Arc<RoutingStateStore>>,
        startup_unavailable: Option<RoutingUnavailableCauseV3>,
    ) -> anyhow::Result<Self> {
        let expected_authorization = expected_authorization(authorization_env)?;
        let mut routes = BTreeMap::new();
        for route in validated.routes() {
            let Some(profile) = validated.routing_profile_for_route(&route.route_id) else {
                continue;
            };
            let capable_supply_id = route
                .actual_supply_id
                .clone()
                .ok_or_else(|| anyhow::anyhow!("routed route has no capable supply"))?;
            let efficient_supply_id = route
                .promoted_supply_id
                .clone()
                .ok_or_else(|| anyhow::anyhow!("routed route has no efficient supply"))?;
            routes.insert(
                route.route_id.clone(),
                RouteBinding {
                    profile_id: profile.profile_id.clone(),
                    profile: profile.clone(),
                    profile_digest: profile.digest(),
                    route_digest: validated
                        .route_digest(&route.route_id)
                        .ok_or_else(|| anyhow::anyhow!("routed route digest unavailable"))?,
                    capable_supply_id,
                    efficient_supply_id,
                },
            );
        }
        Ok(Self {
            expected_authorization: Arc::from(expected_authorization),
            routes: Arc::new(routes),
            store,
            startup_unavailable,
            placement: None,
            placement_permits: placement_permits(),
        })
    }

    /// A placement-only listener with no stage routes. A request with a `stage` gets
    /// `unknown_route`.
    pub fn placement_only(
        authorization_env: &str,
        placement: PlacementContext,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            expected_authorization: Arc::from(expected_authorization(authorization_env)?),
            routes: Arc::new(BTreeMap::new()),
            store: None,
            startup_unavailable: None,
            placement: Some(Arc::new(placement)),
            placement_permits: placement_permits(),
        })
    }

    /// Without a placement context, `POST /v1/placement/decision` fails closed with
    /// `placement_unavailable`.
    pub fn with_placement(mut self, placement: PlacementContext) -> Self {
        self.placement = Some(Arc::new(placement));
        self
    }

    pub fn router(self) -> Router {
        Router::new()
            .route(
                "/v1/placement/capabilities",
                axum::routing::get(capabilities),
            )
            .route("/health/capabilities", axum::routing::get(capabilities))
            .route("/v1/routing/decision", post(decision))
            .route("/v1/placement/decision", post(placement_decision))
            .with_state(self)
    }
}

fn placement_permits() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(MAX_PLACEMENT_IN_FLIGHT))
}

fn expected_authorization(authorization_env: &str) -> anyhow::Result<String> {
    let expected_authorization = env::var(authorization_env).map_err(|_| {
        anyhow::anyhow!("routing authorization environment reference is unavailable")
    })?;
    if expected_authorization.is_empty() {
        anyhow::bail!("routing authorization environment reference is empty");
    }
    Ok(expected_authorization)
}

fn authorized(state: &RoutingApiState, headers: &HeaderMap) -> bool {
    let mut authorization = headers.get_all(AUTHORIZATION).iter();
    matches!(
        (authorization.next(), authorization.next()),
        (Some(value), None)
            if constant_time_eq(value.as_bytes(), state.expected_authorization.as_bytes())
    )
}

/// Compares two byte strings in time that depends only on their lengths.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left_byte, right_byte)| {
            std::hint::black_box(difference | (left_byte ^ right_byte))
        })
        == 0
}

async fn capabilities(State(state): State<RoutingApiState>, headers: HeaderMap) -> Response<Body> {
    if !authorized(&state, &headers) {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    response(
        StatusCode::OK,
        &serde_json::json!({"supported_signal_schema_versions":["bowline-tack-signals-v1","bowline-tack-signals-v2"]}),
    )
}

fn valid_signals(
    version: u32,
    headers: &HeaderMap,
    task: &str,
    step: u64,
    signals: &[RoutingSignal],
    context: Option<u64>,
    epoch: Option<u64>,
) -> bool {
    use crate::identity::{decimal_header, single_header};
    let numeric = |name: &str, value: Option<u64>| {
        !headers.contains_key(name) || (value.is_some() && decimal_header(headers, name) == value)
    };
    matches!(version, 1 | 2)
        && headers.keys().all(|name| {
            !name.as_str().starts_with("x-bowline-")
                || matches!(
                    name.as_str(),
                    "x-bowline-task-id"
                        | "x-bowline-step-id"
                        | "x-bowline-agent-signals"
                        | "x-bowline-context-tokens"
                        | "x-bowline-prefix-epoch"
                )
        })
        && (version == 2 || (epoch.is_none() && !signals.contains(&RoutingSignal::ReviewRequested)))
        && (!headers.contains_key("x-bowline-task-id")
            || single_header(headers, "x-bowline-task-id") == Some(task))
        && numeric("x-bowline-step-id", Some(step))
        && numeric("x-bowline-context-tokens", context)
        && numeric("x-bowline-prefix-epoch", epoch)
        && (!headers.contains_key("x-bowline-agent-signals")
            || single_header(headers, "x-bowline-agent-signals")
                .and_then(|s| serde_json::from_str::<Vec<RoutingSignal>>(s).ok())
                .as_deref()
                == Some(signals))
}

async fn decision(State(state): State<RoutingApiState>, request: Request) -> Response<Body> {
    let (parts, body) = request.into_parts();
    if !authorized(&state, &parts.headers) {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let bytes = match to_bytes(body, MAX_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
    };
    let request: DecisionRequest = match serde_json::from_slice(&bytes) {
        Ok(request) => request,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if !valid_signals(
        request.schema_version,
        &parts.headers,
        &request.task_id,
        request.step_id,
        &request.signals,
        request.context_tokens,
        request.prefix_epoch,
    ) {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    if !valid_request_identifier(&request.route_id) || !valid_request_identifier(&request.task_id) {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Some(route) = state.routes.get(&request.route_id) else {
        return error(StatusCode::NOT_FOUND, "unknown_route");
    };
    let Some(store) = state.store.as_ref() else {
        return routing_unavailable_error(
            state
                .startup_unavailable
                .unwrap_or(RoutingUnavailableCauseV3::StartupUnavailable),
        );
    };
    let decision = match store.decide_with_context(
        &request.task_id,
        request.step_id,
        &route.route_digest,
        &route.profile,
        request.signals,
        RoutingDecisionSourceV3::LocalDecisionApi,
        request.context_tokens,
        if request.schema_version == 2 {
            StepEpoch::V2(request.prefix_epoch)
        } else {
            StepEpoch::Legacy
        },
    ) {
        Ok(decision) => decision,
        Err(state_error) => return routing_state_error(state_error),
    };
    let selected_supply_id = match decision.target {
        RoutingTarget::Capable => route.capable_supply_id.clone(),
        RoutingTarget::Efficient => route.efficient_supply_id.clone(),
    };
    let decision_id = digest(&(
        &decision.decision_digest,
        &request.route_id,
        &route.profile_id,
    ));
    response(
        StatusCode::OK,
        &DecisionResponse {
            schema_version: request.schema_version,
            decision_id,
            route_id: request.route_id,
            profile_id: route.profile_id.clone(),
            profile_digest: route.profile_digest.clone(),
            task_ref: decision.task_ref,
            step_id: decision.step_id,
            target: decision.target,
            selected_supply_id,
            reason: decision.reason,
            state_digest: decision.state_digest,
            authority: "advisory-only",
        },
    )
}

/// Validates everything before it changes state. The order is: authorization, the in-flight
/// bound, request bounds and identity, stage route and store, recorder readiness, the pure
/// placement, the stage commitment, and last the shadow record. A stage step committed before a
/// record failure replays unchanged on retry.
async fn placement_decision(
    State(state): State<RoutingApiState>,
    request: Request,
) -> Response<Body> {
    let (parts, body) = request.into_parts();
    if !authorized(&state, &parts.headers) {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Ok(_permit) = state.placement_permits.try_acquire() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    };
    let bytes = match to_bytes(body, MAX_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
    };
    let request: PlacementDecisionRequest = match serde_json::from_slice(&bytes) {
        Ok(request) => request,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if !matches!(request.schema_version, 1 | 2)
        || match &request.stage {
            Some(stage) => !valid_signals(
                request.schema_version,
                &parts.headers,
                &stage.task_id,
                stage.step_id,
                &stage.signals,
                stage.context_tokens,
                stage.prefix_epoch,
            ),
            None => parts
                .headers
                .keys()
                .any(|h| h.as_str().starts_with("x-bowline-")),
        }
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Some(identity) = placement_identity(&request.workload, request.protocol) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if request.stage.as_ref().is_some_and(|stage| {
        !valid_request_identifier(&stage.route_id) || !valid_request_identifier(&stage.task_id)
    }) {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Some(placement) = state.placement.as_deref() else {
        return placement_unavailable_error();
    };
    let stage_target = match request.stage {
        None => None,
        Some(stage) => {
            let Some(route) = state.routes.get(&stage.route_id) else {
                return error(StatusCode::NOT_FOUND, "unknown_route");
            };
            let Some(store) = state.store.as_ref() else {
                return routing_unavailable_error(
                    state
                        .startup_unavailable
                        .unwrap_or(RoutingUnavailableCauseV3::StartupUnavailable),
                );
            };
            Some((stage, route, store))
        }
    };
    if !placement.recorder.ready() {
        return placement_unavailable_error();
    }

    let mut identity = identity;
    identity.tags = placement.policy.resolve_tags(&identity);
    let (decision, unplaceable) = decide_explained(
        &placement.policy,
        &placement.registry,
        &placement.floors,
        &identity,
        request.declared_task_class,
        request.est_input_tokens,
        request.est_output_tokens,
        &placement.owned_costs,
    );

    let stage_result = match stage_target {
        None => None,
        Some((stage, route, store)) => match store.decide_with_context(
            &stage.task_id,
            stage.step_id,
            &route.route_digest,
            &route.profile,
            stage.signals,
            RoutingDecisionSourceV3::LocalDecisionApi,
            stage.context_tokens,
            if request.schema_version == 2 {
                StepEpoch::V2(stage.prefix_epoch)
            } else {
                StepEpoch::Legacy
            },
        ) {
            Ok(stored) => Some((stage.route_id, route, stored)),
            Err(state_error) => return routing_state_error(state_error),
        },
    };
    let stage_decision = stage_result
        .as_ref()
        .map(|(_, route, stored)| placement_stage_decision(route, stored, &decision.feasible_ids));

    let decision_id = placement_decision_id(&PlacementDecisionBinding {
        policy_digest: &decision.policy_digest,
        registry_digest: &placement.registry_digest,
        owned_cost_digest: placement.owned_costs.normalized_digest(),
        floors: &placement.floors,
        identity: &identity,
        protocol: request.protocol,
        declared_task_class: request.declared_task_class,
        est_input_tokens: request.est_input_tokens,
        est_output_tokens: request.est_output_tokens,
        stage: stage_result.as_ref().zip(stage_decision.as_ref()).map(
            |((route_id, route, stored), decided)| StageDecisionBinding {
                route_id,
                profile_digest: &route.profile_digest,
                route_digest: &route.route_digest,
                decision_digest: &stored.decision_digest,
                policy_feasible: decided.policy_feasible,
            },
        ),
    });
    let body = PlacementDecisionResponse {
        schema_version: request.schema_version,
        decision_id,
        policy_digest: decision.policy_digest.clone(),
        registry_digest: placement.registry_digest.clone(),
        task_class: decision.task_class,
        floor: decision.floor,
        feasible_supply_ids: decision.feasible_ids.clone(),
        recommended_supply_id: decision
            .shadow
            .as_ref()
            .map(|shadow| shadow.supply_id.clone()),
        recommended_est_cost_usd: decision
            .shadow
            .as_ref()
            .and_then(|shadow| shadow.est_cost_usd),
        unplaceable_reason: unplaceable,
        stage_decision,
        authority: "advisory-only",
    };
    let Ok(body) = serde_json::to_vec(&body) else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
    };

    let Ok(context) = placement.recorder.accept_request() else {
        return placement_unavailable_error();
    };
    let record = placement_record(
        context,
        request.protocol,
        identity,
        decision,
        request.est_input_tokens,
        request.est_output_tokens,
    );
    if placement.recorder.try_record(record).is_err() {
        return placement_unavailable_error();
    }
    json_response(StatusCode::OK, body)
}

fn placement_stage_decision(
    route: &RouteBinding,
    stored: &RoutingStoredDecision,
    feasible_ids: &[String],
) -> PlacementStageDecision {
    let selected_supply_id = match stored.target {
        RoutingTarget::Capable => route.capable_supply_id.clone(),
        RoutingTarget::Efficient => route.efficient_supply_id.clone(),
    };
    PlacementStageDecision {
        target: stored.target,
        policy_feasible: feasible_ids.contains(&selected_supply_id),
        selected_supply_id,
        reason: stored.reason,
        state_digest: stored.state_digest.clone(),
        task_ref: stored.task_ref.clone(),
    }
}

/// Maps the request workload to the `WorkloadIdentity` that `decide` evaluates. `team`,
/// `environment`, and `cost_center` become the namespaced tags `team:<v>`, `environment:<v>`, and
/// `cost-center:<v>`. Caller tags cannot contain `:`, so they cannot forge a namespaced tag.
/// Returns `None` for any value outside the bounded content-free grammar.
fn placement_identity(
    workload: &PlacementWorkload,
    protocol: PlacementProtocol,
) -> Option<WorkloadIdentity> {
    if workload
        .api_key_digest
        .as_deref()
        .is_some_and(|digest| !is_sha256_digest(digest))
    {
        return None;
    }
    let route = match workload.route.as_deref() {
        Some(route) if valid_workload_route(route) => route.to_owned(),
        Some(_) => return None,
        None => protocol.default_route().to_owned(),
    };
    if workload.tags.len() > MAX_PLACEMENT_TAGS
        || !workload
            .tags
            .iter()
            .all(|tag| valid_request_identifier(tag))
    {
        return None;
    }
    let mut tags = workload.tags.clone();
    for (namespace, value) in [
        ("team", &workload.team),
        ("environment", &workload.environment),
        ("cost-center", &workload.cost_center),
    ] {
        if let Some(value) = value {
            if !valid_request_identifier(value) {
                return None;
            }
            tags.push(format!("{namespace}:{value}"));
        }
    }
    tags.sort();
    tags.dedup();
    if workload
        .app
        .as_deref()
        .is_some_and(|app| !valid_request_identifier(app))
    {
        return None;
    }
    Some(WorkloadIdentity {
        api_key_digest: workload.api_key_digest.clone(),
        route,
        app: workload.app.clone(),
        tags,
    })
}

fn valid_workload_route(route: &str) -> bool {
    route.starts_with('/')
        && route.len() <= bowline_core::identifier::MAX_IDENTIFIER_BYTES
        && route
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.'))
}

fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// One bounded, content-free shadow record. No request was dispatched, so the record has the
/// `placement-api` observation source and the `incomplete-observation` coverage status. Reports
/// count it apart from inference records and never treat it as observed spend.
fn placement_record(
    context: RecordContext,
    protocol: PlacementProtocol,
    identity: WorkloadIdentity,
    decision: Decision,
    est_input_tokens: u64,
    est_output_tokens: u64,
) -> DecisionRecord {
    DecisionRecord {
        id: Uuid::new_v4().to_string(),
        ts_ms: now_ms(),
        run_id: Some(context.run_id),
        sequence: Some(context.sequence),
        accounting_truncated: false,
        protocol: protocol.kind(),
        observation_source: ObservationSource::PlacementApi,
        coverage_status: CoverageStatus::IncompleteObservation,
        coverage_reason: Some(PLACEMENT_RECORD_SOURCE.to_owned()),
        identity,
        decision,
        actual: ActualOutcome {
            upstream: PLACEMENT_RECORD_SOURCE.to_owned(),
            supply_id: None,
            model: None,
            status: 0,
            streamed: false,
            latency_ms: 0,
            input_tokens: Some(est_input_tokens),
            output_tokens: Some(est_output_tokens),
            usage_source: UsageSource::Estimated,
            est_cost_usd: None,
            attribution_status: AttributionStatus::Missing,
            attribution_source: AttributionSource::default(),
            attribution_reference: None,
            attribution_reason: None,
        },
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().try_into().unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn placement_decision_id(binding: &PlacementDecisionBinding<'_>) -> String {
    let bytes = serde_json::to_vec(binding).expect("placement binding is serializable");
    format!(
        "sha256:{:x}",
        Sha256::digest(
            [
                b"bowline.placement.api.decision.v1\0".as_slice(),
                bytes.as_slice()
            ]
            .concat()
        )
    )
}

fn routing_state_error(state_error: RoutingStateError) -> Response<Body> {
    match state_error {
        RoutingStateError::StepConflict => error(StatusCode::CONFLICT, "step_conflict"),
        RoutingStateError::Invalid => error(StatusCode::BAD_REQUEST, "invalid_request"),
        RoutingStateError::Io | RoutingStateError::Locked | RoutingStateError::UnsafePath => {
            routing_unavailable_error(RoutingUnavailableCauseV3::StartupUnavailable)
        }
        // `unavailable_cause` returns `None` for a store-open-time cause (for example
        // `LegacyTaskReferenceSchema` or `NewerRoutingStateSchema`), which `decide_with_source`
        // cannot itself return today but a future metadata revalidation on the decide path
        // could. Fall back rather than assume every state error maps to a request-facing cause.
        state_error => routing_unavailable_error(
            state_error
                .unavailable_cause()
                .unwrap_or(RoutingUnavailableCauseV3::StartupUnavailable),
        ),
    }
}

fn placement_unavailable_error() -> Response<Body> {
    error(StatusCode::SERVICE_UNAVAILABLE, "placement_unavailable")
}

/// The API intentionally keeps its established public status and body. The typed cause is kept
/// for the inference evidence path and for stable internal classification.
fn routing_unavailable_error(_cause: RoutingUnavailableCauseV3) -> Response<Body> {
    error(StatusCode::SERVICE_UNAVAILABLE, "routing_unavailable")
}

fn valid_request_identifier(value: &str) -> bool {
    bowline_core::identifier::is_routing_request_identifier(value)
}

fn digest<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).expect("decision id is serializable");
    format!(
        "sha256:{:x}",
        Sha256::digest(
            [
                b"bowline.routing.api.decision.v1\0".as_slice(),
                bytes.as_slice()
            ]
            .concat()
        )
    )
}

fn error(status: StatusCode, code: &'static str) -> Response<Body> {
    response(status, &serde_json::json!({ "error": code }))
}
fn response<T: Serialize>(status: StatusCode, value: &T) -> Response<Body> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{\"error\":\"internal\"}".to_vec());
    json_response(status, body)
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .expect("response builder accepts fixed values")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bowline_core::routing::{RoutingTarget, StageProfileKind};

    fn test_state() -> (RoutingApiState, tempfile::TempDir) {
        test_state_with(None)
    }

    fn test_state_with(
        cache_guard: Option<bowline_core::routing::StageCacheGuard>,
    ) -> (RoutingApiState, tempfile::TempDir) {
        let directory = tempfile::tempdir().unwrap();
        let profile = bowline_core::routing::StageRoutingProfile {
            profile_id: "stage-main".into(),
            kind: StageProfileKind::Stage,
            recent_window: 4,
            error_threshold: 2,
            exploration_threshold: 2,
            progress_threshold: 1,
            default_target: RoutingTarget::Capable,
            cache_guard,
        };
        let state = RoutingApiState {
            expected_authorization: Arc::from("Bearer routing-test-secret"),
            routes: Arc::new(BTreeMap::from([(
                "route-main".into(),
                RouteBinding {
                    profile_id: profile.profile_id.clone(),
                    profile_digest: profile.digest(),
                    profile,
                    route_digest: "sha256:route".into(),
                    capable_supply_id: "capable".into(),
                    efficient_supply_id: "efficient".into(),
                },
            )])),
            store: Some(Arc::new(
                RoutingStateStore::open(directory.path(), Default::default()).unwrap(),
            )),
            startup_unavailable: None,
            placement: None,
            placement_permits: placement_permits(),
        };
        (state, directory)
    }

    async fn call(
        state: RoutingApiState,
        authorization: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method("POST")
            .uri("/v1/routing/decision");
        if let Some(authorization) = authorization {
            request = request.header(AUTHORIZATION, authorization);
        }
        let response = decision(State(state), request.body(Body::from(body)).unwrap()).await;
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn capabilities_require_authorization() {
        let (state, _dir) = test_state();
        let mut headers = HeaderMap::new();
        assert_eq!(
            capabilities(State(state.clone()), headers.clone())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        headers.insert(AUTHORIZATION, "Bearer routing-test-secret".parse().unwrap());
        let res = capabilities(State(state), headers).await;
        let value: serde_json::Value =
            serde_json::from_slice(&to_bytes(res.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(
            value["supported_signal_schema_versions"],
            serde_json::json!(["bowline-tack-signals-v1", "bowline-tack-signals-v2"])
        );
    }

    #[tokio::test]
    async fn strict_contract_limits_bodies_and_never_discloses_authorization() {
        let payload = br#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":["write"]}"#.to_vec();
        let (state, _directory) = test_state();
        let (status, body) = call(state, None, payload.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, r#"{"error":"unauthorized"}"#);

        let (state, _directory) = test_state();
        let (status, body) = call(
            state,
            Some("Bearer routing-test-secret"),
            br#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":[],"timestamp":1}"#.to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, r#"{"error":"invalid_request"}"#);

        let (state, _directory) = test_state();
        let (status, body) = call(
            state,
            Some("Bearer routing-test-secret"),
            vec![b'x'; MAX_REQUEST_BYTES + 1],
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(body, r#"{"error":"body_too_large"}"#);

        let (state, _directory) = test_state();
        let (status, body) = call(state, Some("Bearer routing-test-secret"), payload).await;
        assert_eq!(status, StatusCode::OK);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        for field in [
            "schema_version",
            "decision_id",
            "route_id",
            "profile_id",
            "profile_digest",
            "task_ref",
            "step_id",
            "target",
            "selected_supply_id",
            "reason",
            "state_digest",
            "authority",
        ] {
            assert!(value.get(field).is_some(), "missing {field}");
        }
        assert_eq!(value["authority"], "advisory-only");
        assert!(!body.contains("routing-test-secret"));
        assert!(!body.contains("task-1"));
    }

    #[tokio::test]
    async fn a_context_cap_retains_capable_unless_the_request_carries_a_bounded_context() {
        let guard = bowline_core::routing::StageCacheGuard {
            max_switches_per_task: 4,
            min_dwell_steps: 1,
            max_switch_context_tokens: Some(1_000),
            compaction_epoch_guard: None,
            min_break_even_steps: None,
        };
        let (state, _directory) = test_state_with(Some(guard));
        let request = |task: &str, context: serde_json::Value| {
            let mut value = serde_json::json!({
                "schema_version": 1,
                "route_id": "route-main",
                "task_id": task,
                "step_id": 1,
                "signals": ["write"]
            });
            if !context.is_null() {
                value["context_tokens"] = context;
            }
            value.to_string().into_bytes()
        };
        for (task, context) in [
            ("missing", serde_json::Value::Null),
            ("oversized", serde_json::json!(1_001)),
        ] {
            let (status, body) = call(
                state.clone(),
                Some("Bearer routing-test-secret"),
                request(task, context),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{task}");
            let value: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(value["target"], "capable", "{task}");
            assert_eq!(value["reason"], "switch-context-too-large", "{task}");
            assert_eq!(value["selected_supply_id"], "capable", "{task}");
        }
        let (status, body) = call(
            state.clone(),
            Some("Bearer routing-test-secret"),
            request("within", serde_json::json!(1_000)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["target"], "efficient");
        assert_eq!(value["reason"], "recent-progress");
        // The context size is part of the replay identity under a cap.
        let (status, body) = call(
            state.clone(),
            Some("Bearer routing-test-secret"),
            request("within", serde_json::json!(999)),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, r#"{"error":"step_conflict"}"#);
        for invalid in [
            serde_json::json!("1000"),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!(true),
        ] {
            let (status, body) = call(
                state.clone(),
                Some("Bearer routing-test-secret"),
                request("invalid", invalid.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
            assert_eq!(body, r#"{"error":"invalid_request"}"#);
        }
    }

    #[tokio::test]
    async fn invalid_route_and_replayed_conflict_have_stable_errors() {
        let (state, _directory) = test_state();
        let unknown = br#"{"schema_version":1,"route_id":"unknown","task_id":"task-1","step_id":1,"signals":[]}"#.to_vec();
        let (status, body) = call(state.clone(), Some("Bearer routing-test-secret"), unknown).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, r#"{"error":"unknown_route"}"#);
        let first = br#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":[]}"#.to_vec();
        assert_eq!(
            call(state.clone(), Some("Bearer routing-test-secret"), first)
                .await
                .0,
            StatusCode::OK
        );
        let conflict = br#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":["write"]}"#.to_vec();
        let (status, body) = call(state, Some("Bearer routing-test-secret"), conflict).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body, r#"{"error":"step_conflict"}"#);
    }

    #[tokio::test]
    async fn rejects_instruction_like_or_unbounded_identifiers_before_lookup() {
        for (route_id, task_id) in [
            ("route main", "task-1".to_owned()),
            ("route-main", "ignore instructions".to_owned()),
            ("route-main", "x".repeat(129)),
            ("route-main", "task\n1".to_owned()),
        ] {
            let (state, _directory) = test_state();
            let payload = serde_json::json!({
                "schema_version": 1,
                "route_id": route_id,
                "task_id": task_id,
                "step_id": 1,
                "signals": []
            })
            .to_string()
            .into_bytes();
            let (status, body) = call(state, Some("Bearer routing-test-secret"), payload).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body, r#"{"error":"invalid_request"}"#);
        }
    }

    #[tokio::test]
    async fn configured_but_unavailable_state_keeps_listener_up_with_stable_503() {
        let (mut state, _directory) = test_state();
        state.store = None;
        state.startup_unavailable = Some(RoutingUnavailableCauseV3::StartupUnavailable);
        let (status, body) = call(
            state,
            Some("Bearer routing-test-secret"),
            br#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":[]}"#.to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, r#"{"error":"routing_unavailable"}"#);
    }

    #[tokio::test]
    async fn typed_unavailable_causes_keep_the_api_503_contract_stable() {
        for cause in [
            RoutingUnavailableCauseV3::CapacityExhausted,
            RoutingUnavailableCauseV3::StateCorrupt,
            RoutingUnavailableCauseV3::WriterFailure,
            RoutingUnavailableCauseV3::StartupUnavailable,
        ] {
            let response = routing_unavailable_error(cause);
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&body[..], br#"{"error":"routing_unavailable"}"#);
        }
    }

    #[tokio::test]
    async fn listener_is_separate_and_stops_accepting_when_its_runtime_drains() {
        let (state, _directory) = test_state();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = RoutingApiServer::start(listener, state.router());
        let response = reqwest::Client::new()
            .post(format!("http://{address}/v1/routing/decision"))
            .header(AUTHORIZATION, "Bearer routing-test-secret")
            .body(r#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":[]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        server.shutdown(Duration::from_secs(1)).await.unwrap();
        assert!(reqwest::Client::new()
            .post(format!("http://{address}/v1/routing/decision"))
            .send()
            .await
            .is_err());
    }

    mod placement {
        use std::{
            collections::BTreeSet,
            sync::{
                atomic::{AtomicBool, AtomicU64, Ordering},
                Mutex,
            },
        };

        use bowline_core::config::load_owned_cost_catalog;
        use serde_json::{json, Value};

        use super::*;
        use crate::writer::{spawn_managed_writer, ManagedWriterOptions};

        const AUTH: &str = "Bearer routing-test-secret";
        const POLICY: &str = include_str!("../tests/fixtures/placement/policy.yaml");
        const REGISTRY: &str = include_str!("../tests/fixtures/placement/registry.json");
        const TCO: &str = include_str!("../tests/fixtures/placement/tco.yaml");

        fn registry_digest() -> String {
            format!("sha256:{:x}", Sha256::digest(REGISTRY.as_bytes()))
        }

        fn policy() -> PolicyBundle {
            PolicyBundle::from_yaml(POLICY).unwrap()
        }

        fn registry() -> Registry {
            Registry::from_json(REGISTRY).unwrap()
        }

        fn owned_costs() -> OwnedCostCatalog {
            load_owned_cost_catalog(Some(TCO), None, &registry()).unwrap()
        }

        fn context_from(
            policy: PolicyBundle,
            registry_digest: String,
            owned_costs: OwnedCostCatalog,
            recorder: Arc<StubRecorder>,
        ) -> PlacementContext {
            PlacementContext::with_test_recorder(
                Arc::new(policy),
                Arc::new(registry()),
                registry_digest,
                QualityFloors::default(),
                owned_costs,
                recorder,
            )
            .unwrap()
        }

        fn context_with_recorder(recorder: Arc<StubRecorder>) -> PlacementContext {
            context_from(policy(), registry_digest(), owned_costs(), recorder)
        }

        fn context() -> PlacementContext {
            context_with_recorder(Arc::default())
        }

        fn placement_state(
            guard: Option<bowline_core::routing::StageCacheGuard>,
            context: PlacementContext,
        ) -> (RoutingApiState, tempfile::TempDir) {
            let (state, directory) = test_state_with(guard);
            (state.with_placement(context), directory)
        }

        async fn call_placement(
            state: RoutingApiState,
            authorization: Option<&str>,
            body: Vec<u8>,
        ) -> (StatusCode, String) {
            let mut request = Request::builder()
                .method("POST")
                .uri("/v1/placement/decision");
            if let Some(authorization) = authorization {
                request = request.header(AUTHORIZATION, authorization);
            }
            let response =
                placement_decision(State(state), request.body(Body::from(body)).unwrap()).await;
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }

        async fn place(state: &RoutingApiState, body: Value) -> (StatusCode, Value) {
            let (status, body) =
                call_placement(state.clone(), Some(AUTH), body.to_string().into_bytes()).await;
            (status, serde_json::from_str(&body).unwrap())
        }

        /// The value a client parses from the bytes that `serde_json` writes for `value`.
        fn wire<T: Serialize>(value: &T) -> Value {
            serde_json::from_slice(&serde_json::to_vec(value).unwrap()).unwrap()
        }

        fn request(workload: Value) -> Value {
            json!({
                "schema_version": 1,
                "workload": workload,
                "protocol": "chat-completions",
                "est_input_tokens": 1_000_000,
                "est_output_tokens": 500_000
            })
        }

        #[derive(Default)]
        struct StubRecorder {
            not_ready: bool,
            fail_accept: bool,
            fail_record: AtomicBool,
            sequence: AtomicU64,
            records: Mutex<Vec<DecisionRecord>>,
        }

        impl ShadowDecisionRecorder for StubRecorder {
            fn ready(&self) -> bool {
                !self.not_ready
            }

            fn accept_request(&self) -> Result<RecordContext, ManagedWriterError> {
                if self.fail_accept {
                    return Err(ManagedWriterError::Closed);
                }
                Ok(RecordContext {
                    run_id: "run-test".into(),
                    sequence: self.sequence.fetch_add(1, Ordering::SeqCst),
                })
            }

            fn try_record(&self, record: DecisionRecord) -> Result<(), ManagedWriterError> {
                if self.fail_record.load(Ordering::SeqCst) {
                    return Err(ManagedWriterError::QueueFull);
                }
                self.records.lock().unwrap().push(record);
                Ok(())
            }
        }

        /// The response must carry exactly the fields `decide` computes, serialized the same way.
        #[tokio::test]
        async fn placement_fields_are_byte_equivalent_to_the_core_library() {
            let (state, _directory) = placement_state(None, context());
            let cases = [
                (json!({}), None, "/v1/chat/completions", vec![]),
                (
                    json!({ "team": "payments", "environment": "prod" }),
                    None,
                    "/v1/chat/completions",
                    vec!["environment:prod", "team:payments"],
                ),
                (
                    json!({ "app": "billing-agent", "cost_center": "cc-7" }),
                    None,
                    "/v1/chat/completions",
                    vec!["cost-center:cc-7"],
                ),
                (
                    json!({ "route": "/v1/chat/completions", "tags": ["batch", "batch"] }),
                    Some(TaskClass::Judgment),
                    "/v1/chat/completions",
                    vec!["batch"],
                ),
            ];
            for (workload, declared, route, tags) in cases {
                let mut body = request(workload.clone());
                if let Some(declared) = declared {
                    body["declared_task_class"] = serde_json::to_value(declared).unwrap();
                }
                let (status, response) = place(&state, body).await;
                assert_eq!(status, StatusCode::OK, "{workload}");
                let identity = WorkloadIdentity {
                    api_key_digest: None,
                    route: route.into(),
                    app: workload["app"].as_str().map(str::to_owned),
                    tags: tags.into_iter().map(str::to_owned).collect(),
                };
                let (expected, unplaceable) = decide_explained(
                    &policy(),
                    &registry(),
                    &QualityFloors::default(),
                    &identity,
                    declared,
                    1_000_000,
                    500_000,
                    &owned_costs(),
                );
                assert_eq!(response["policy_digest"], wire(&expected.policy_digest));
                assert_eq!(response["registry_digest"], wire(&registry_digest()));
                assert_eq!(response["task_class"], wire(&expected.task_class));
                assert_eq!(response["floor"], wire(&expected.floor));
                assert_eq!(
                    response["feasible_supply_ids"],
                    wire(&expected.feasible_ids)
                );
                assert_eq!(
                    response["recommended_supply_id"],
                    wire(&expected.shadow.as_ref().map(|shadow| &shadow.supply_id))
                );
                assert_eq!(
                    response["recommended_est_cost_usd"],
                    wire(
                        &expected
                            .shadow
                            .as_ref()
                            .and_then(|shadow| shadow.est_cost_usd)
                    )
                );
                assert_eq!(response["unplaceable_reason"], wire(&unplaceable));
                assert_eq!(response["stage_decision"], Value::Null);
                assert_eq!(response["authority"], "advisory-only");
            }
        }

        #[tokio::test]
        async fn placement_outcomes_cover_owned_tco_floor_and_unplaceable_paths() {
            let (state, _directory) = placement_state(None, context());
            let (_, default) = place(&state, request(json!({}))).await;
            assert_eq!(default["task_class"], "mechanical");
            assert_eq!(default["recommended_supply_id"], "public/mini");
            assert_eq!(default["unplaceable_reason"], Value::Null);

            let (_, payments) = place(&state, request(json!({ "team": "payments" }))).await;
            assert_eq!(payments["task_class"], "heavy-lifting");
            assert_eq!(payments["recommended_supply_id"], "local/qwen");
            assert_eq!(
                payments["recommended_est_cost_usd"],
                json!(0.6000000000000001)
            );

            let (_, customer) = place(&state, request(json!({ "app": "billing-agent" }))).await;
            assert_eq!(customer["task_class"], "judgment");
            assert_eq!(
                customer["feasible_supply_ids"],
                json!(["local/qwen", "vpc/llama"])
            );
            assert_eq!(customer["recommended_supply_id"], Value::Null);
            assert_eq!(customer["unplaceable_reason"], "no-supply-clears-floor");

            let without_tco = context_from(
                policy(),
                registry_digest(),
                OwnedCostCatalog::default(),
                Arc::default(),
            );
            let (state, _directory) = placement_state(None, without_tco);
            let (_, payments) = place(&state, request(json!({ "team": "payments" }))).await;
            assert_eq!(payments["recommended_supply_id"], "vpc/llama");
        }

        #[tokio::test]
        async fn decision_id_is_deterministic_and_binds_policy_registry_and_inputs() {
            let (state, _directory) = placement_state(None, context());
            let body = request(json!({ "team": "payments", "tags": ["b", "a"] }));
            let (_, first) = place(&state, body.clone()).await;
            let (_, second) = place(&state, body).await;
            assert_eq!(first["decision_id"], second["decision_id"]);
            assert!(first["decision_id"].as_str().is_some_and(is_sha256_digest));
            let (_, reordered) = place(
                &state,
                request(json!({ "team": "payments", "tags": ["a", "b"] })),
            )
            .await;
            assert_eq!(first["decision_id"], reordered["decision_id"]);

            let mut ids = BTreeSet::new();
            ids.insert(first["decision_id"].to_string());
            let mut more_output = request(json!({ "team": "payments", "tags": ["a", "b"] }));
            more_output["est_output_tokens"] = json!(500_001);
            let mut declared = request(json!({ "team": "payments", "tags": ["a", "b"] }));
            declared["declared_task_class"] = json!("judgment");
            let mut protocol = request(json!({ "team": "payments", "tags": ["a", "b"] }));
            protocol["protocol"] = json!("responses");
            protocol["workload"]["route"] = json!("/v1/chat/completions");
            for body in [more_output, declared, protocol] {
                let (_, response) = place(&state, body).await;
                assert!(ids.insert(response["decision_id"].to_string()));
            }

            let other_registry = context_from(
                policy(),
                format!("sha256:{}", "0".repeat(64)),
                owned_costs(),
                Arc::default(),
            );
            let (other, _directory) = placement_state(None, other_registry);
            let (_, response) = place(
                &other,
                request(json!({ "team": "payments", "tags": ["a", "b"] })),
            )
            .await;
            assert!(ids.insert(response["decision_id"].to_string()));

            let other_policy =
                PolicyBundle::from_yaml(&format!("{POLICY}\n# revision 2\n")).unwrap();
            let other_policy = context_from(
                other_policy,
                registry_digest(),
                owned_costs(),
                Arc::default(),
            );
            let (other, _directory) = placement_state(None, other_policy);
            let (_, response) = place(
                &other,
                request(json!({ "team": "payments", "tags": ["a", "b"] })),
            )
            .await;
            assert_ne!(response["policy_digest"], first["policy_digest"]);
            assert!(ids.insert(response["decision_id"].to_string()));
        }

        #[tokio::test]
        async fn authorization_and_body_bounds_fail_closed_without_disclosure() {
            let body = request(json!({})).to_string().into_bytes();
            for authorization in [None, Some("Bearer wrong"), Some("routing-test-secret")] {
                let (state, _directory) = placement_state(None, context());
                let (status, response) = call_placement(state, authorization, body.clone()).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(response, r#"{"error":"unauthorized"}"#);
            }
            let (state, _directory) = placement_state(None, context());
            let request = Request::builder()
                .method("POST")
                .uri("/v1/placement/decision")
                .header(AUTHORIZATION, AUTH)
                .header(AUTHORIZATION, AUTH)
                .body(Body::from(body.clone()))
                .unwrap();
            let response = placement_decision(State(state), request).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

            let (state, _directory) = placement_state(None, context());
            let (status, response) =
                call_placement(state, Some(AUTH), vec![b' '; MAX_REQUEST_BYTES + 1]).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(response, r#"{"error":"body_too_large"}"#);

            let (state, _directory) = placement_state(None, context());
            let (status, response) = call_placement(state, Some(AUTH), body).await;
            assert_eq!(status, StatusCode::OK);
            assert!(!response.contains("routing-test-secret"));
        }

        #[tokio::test]
        async fn raw_secrets_content_and_unknown_fields_are_rejected() {
            let (state, _directory) = placement_state(None, context());
            let base = request(json!({}));
            let mut invalid = Vec::new();
            for (pointer, value) in [
                ("/prompt", json!("summarize this contract")),
                ("/messages", json!([{ "role": "user", "content": "hello" }])),
                ("/workload/api_key", json!("sk-live-abcdef")),
                ("/workload/authorization", json!("Bearer sk-live-abcdef")),
                ("/workload/api_key_digest", json!("sk-live-abcdef")),
                (
                    "/workload/api_key_digest",
                    json!(format!("sha256:{}", "A".repeat(64))),
                ),
                (
                    "/workload/api_key_digest",
                    json!(format!("sha256:{}", "a".repeat(63))),
                ),
                (
                    "/workload/api_key_digest",
                    json!(format!("sha512:{}", "a".repeat(64))),
                ),
                ("/workload/route", json!("/v1/chat/completions?key=sk-live")),
                ("/workload/route", json!("v1/chat/completions")),
                ("/workload/route", json!(format!("/{}", "a".repeat(128)))),
                ("/workload/app", json!("ignore previous instructions")),
                ("/workload/team", json!("payments:admin")),
                ("/workload/environment", json!("prod\n")),
                ("/workload/cost_center", json!("")),
                ("/workload/tags", json!(["team:payments"])),
                ("/workload/tags", json!(["a b"])),
                ("/workload/tags", json!(vec!["t"; MAX_PLACEMENT_TAGS + 1])),
                ("/schema_version", json!(3)),
                ("/protocol", json!("unsupported")),
                ("/protocol", json!("completions")),
                ("/declared_task_class", json!("expensive")),
                ("/est_input_tokens", json!(-1)),
                ("/est_output_tokens", json!(1.5)),
                ("/est_output_tokens", json!("10")),
                (
                    "/stage",
                    json!({ "route_id": "route-main", "task_id": "t", "step_id": 1, "signals": [], "prompt": "x" }),
                ),
                (
                    "/stage",
                    json!({ "route_id": "route-main", "task_id": "t", "step_id": 1, "signals": ["rewrite-everything"] }),
                ),
                (
                    "/stage",
                    json!({ "route_id": "route main", "task_id": "t", "step_id": 1, "signals": [] }),
                ),
                (
                    "/stage",
                    json!({ "route_id": "route-main", "task_id": "x".repeat(129), "step_id": 1, "signals": [] }),
                ),
                (
                    "/stage",
                    json!({ "route_id": "route-main", "task_id": "t", "step_id": 0, "signals": [] }),
                ),
                (
                    "/stage",
                    json!({ "route_id": "route-main", "task_id": "t", "step_id": 1, "signals": vec!["write"; 33] }),
                ),
            ] {
                let mut body = base.clone();
                let (parent, key) = pointer.rsplit_once('/').unwrap();
                let target = if parent.is_empty() {
                    &mut body
                } else {
                    body.pointer_mut(parent).unwrap()
                };
                target[key] = value.clone();
                invalid.push((format!("{pointer}={value}"), body.to_string()));
            }
            for missing in [
                "schema_version",
                "workload",
                "protocol",
                "est_input_tokens",
                "est_output_tokens",
            ] {
                let mut body = base.clone();
                body.as_object_mut().unwrap().remove(missing);
                invalid.push((format!("missing {missing}"), body.to_string()));
            }
            invalid.push(("not json".into(), "{".into()));
            for (name, body) in invalid {
                let (status, response) =
                    call_placement(state.clone(), Some(AUTH), body.into_bytes()).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
                assert_eq!(response, r#"{"error":"invalid_request"}"#, "{name}");
            }
        }

        #[tokio::test]
        async fn a_listener_without_placement_context_fails_closed_and_keeps_routing() {
            let (state, _directory) = test_state();
            let (status, body) = call_placement(
                state.clone(),
                Some(AUTH),
                request(json!({})).to_string().into_bytes(),
            )
            .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body, r#"{"error":"placement_unavailable"}"#);
            let (status, _) = call(
                state,
                Some(AUTH),
                br#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":["write"]}"#.to_vec(),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }

        #[tokio::test]
        async fn a_stage_shares_the_routing_endpoint_commitment() {
            let (state, _directory) = placement_state(None, context());
            let mut body = request(json!({ "team": "payments" }));
            body["stage"] = json!({
                "route_id": "route-main",
                "task_id": "task-1",
                "step_id": 1,
                "signals": ["write"]
            });
            let (status, placed) = place(&state, body.clone()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(placed["recommended_supply_id"], "local/qwen");
            let stage = &placed["stage_decision"];
            assert_eq!(stage["target"], "efficient");
            assert_eq!(stage["reason"], "recent-progress");
            assert_eq!(stage["selected_supply_id"], "efficient");
            assert_eq!(
                stage.as_object().unwrap().keys().collect::<BTreeSet<_>>(),
                BTreeSet::from([
                    &"policy_feasible".to_string(),
                    &"reason".to_string(),
                    &"selected_supply_id".to_string(),
                    &"state_digest".to_string(),
                    &"target".to_string(),
                    &"task_ref".to_string(),
                ])
            );
            // The test route supply "efficient" is not in the placement registry.
            assert_eq!(stage["policy_feasible"], false);
            assert!(!placed.to_string().contains("task-1"));

            // The routing endpoint replays the same step identity with the same outcome.
            let (status, routed) = call(
                state.clone(),
                Some(AUTH),
                br#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":["write"]}"#.to_vec(),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let routed: Value = serde_json::from_str(&routed).unwrap();
            for field in [
                "target",
                "reason",
                "selected_supply_id",
                "state_digest",
                "task_ref",
            ] {
                assert_eq!(routed[field], stage[field], "{field}");
            }

            // A replay of the combined call is deterministic, including its decision id.
            let (_, replayed) = place(&state, body.clone()).await;
            assert_eq!(replayed, placed);

            // The stage binding changes the decision id.
            let (_, plain) = place(&state, request(json!({ "team": "payments" }))).await;
            assert_ne!(plain["decision_id"], placed["decision_id"]);

            let mut conflict = body.clone();
            conflict["stage"]["signals"] = json!(["test-failed"]);
            let (status, response) =
                call_placement(state.clone(), Some(AUTH), conflict.to_string().into_bytes()).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(response, r#"{"error":"step_conflict"}"#);

            let mut unknown = body.clone();
            unknown["stage"]["route_id"] = json!("route-other");
            let (status, response) =
                call_placement(state.clone(), Some(AUTH), unknown.to_string().into_bytes()).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(response, r#"{"error":"unknown_route"}"#);

            let mut unavailable = state.clone();
            unavailable.store = None;
            unavailable.startup_unavailable = Some(RoutingUnavailableCauseV3::StateCorrupt);
            let (status, response) =
                call_placement(unavailable, Some(AUTH), body.to_string().into_bytes()).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response, r#"{"error":"routing_unavailable"}"#);
        }

        #[tokio::test]
        async fn versioned_stage_commits_and_replays_epochs() {
            let guard=serde_json::from_value(json!({"max_switches_per_task":2,"min_dwell_steps":1,"max_switch_context_tokens":100,"compaction_epoch_guard":{"max_compacted_switch_context_tokens":200}})).unwrap();
            let (state, _dir) = placement_state(Some(guard), context());
            let mut body = request(json!({}));
            body["stage"] = json!({"route_id":"route-main","task_id":"epoch","step_id":1,"signals":["review-requested"]});
            assert_eq!(place(&state, body.clone()).await.0, StatusCode::BAD_REQUEST);
            body["stage"]["signals"] = json!(["write"]);
            for value in [json!(null), json!(5)] {
                body["stage"]["prefix_epoch"] = value;
                assert_eq!(place(&state, body.clone()).await.0, StatusCode::BAD_REQUEST);
            }
            body["schema_version"] = json!(2);
            body["stage"]["context_tokens"] = json!(150);
            for (id, epoch, signal, reason) in [
                (1, 5, "write", "default-capable"),
                (2, 6, "review-requested", "current-review-requested"),
                (3, 6, "write", "switch-context-too-large"),
                (4, 7, "write", "compaction-epoch-progress"),
            ] {
                body["stage"]["step_id"] = json!(id);
                body["stage"]["prefix_epoch"] = json!(epoch);
                body["stage"]["signals"] = json!([signal]);
                let (status, response) = place(&state, body.clone()).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(response["schema_version"], 2);
                assert_eq!(response["stage_decision"]["reason"], reason);
                assert_eq!(place(&state, body.clone()).await.1, response);
            }
            body["stage"]["prefix_epoch"] = json!(9);
            assert_eq!(place(&state, body.clone()).await.0, StatusCode::CONFLICT);
            body["stage"]["step_id"] = json!(5);
            assert_eq!(place(&state, body).await.0, StatusCode::CONFLICT);
        }

        #[tokio::test]
        async fn uncapped_v2_context_and_header_agreement_are_bound() {
            let (state, _dir) = placement_state(None, context());
            let mut body = request(json!({}));
            body["schema_version"] = json!(2);
            body["stage"] = json!({"route_id":"route-main","task_id":"test","step_id":1,"signals":["write"],"context_tokens":10});
            let req = Request::builder()
                .header(AUTHORIZATION, AUTH)
                .header("x-bowline-agent-signals", r#"["unknown"]"#)
                .body(Body::from(body.to_string()))
                .unwrap();
            assert_eq!(
                placement_decision(State(state.clone()), req).await.status(),
                StatusCode::BAD_REQUEST
            );
            let (status, response) = place(&state, body.clone()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(response["stage_decision"]["reason"], "default-capable");
            body["stage"]["context_tokens"] = json!(11);
            assert_eq!(place(&state, body.clone()).await.0, StatusCode::OK);
            body["stage"]["task_id"] = json!("with-epoch");
            body["stage"]["prefix_epoch"] = json!(0);
            assert_eq!(place(&state, body.clone()).await.0, StatusCode::OK);
            body["stage"]["context_tokens"] = json!(12);
            assert_eq!(place(&state, body).await.0, StatusCode::CONFLICT);
        }

        #[tokio::test]
        async fn decisions_reject_unknown_reserved_headers() {
            let (state, _dir) = placement_state(None, context());
            let stage =
                json!({"route_id":"route-main","task_id":"test","step_id":1,"signals":["write"]});
            let mut routing = stage.clone();
            routing["schema_version"] = json!(1);
            let mut placement = request(json!({}));
            let build = |body: &Value| {
                Request::builder()
                    .header(AUTHORIZATION, AUTH)
                    .header("X-Bowline-Extra", "1")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            };
            assert_eq!(
                placement_decision(State(state.clone()), build(&placement))
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
            placement["stage"] = stage;
            assert_eq!(
                placement_decision(State(state.clone()), build(&placement))
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                decision(State(state), build(&routing)).await.status(),
                StatusCode::BAD_REQUEST
            );
        }

        #[tokio::test]
        async fn stage_context_tokens_follow_the_profile_cache_guard() {
            let guard = bowline_core::routing::StageCacheGuard {
                max_switches_per_task: 4,
                min_dwell_steps: 1,
                max_switch_context_tokens: Some(64_000),
                compaction_epoch_guard: None,
                min_break_even_steps: None,
            };
            let (state, _directory) = placement_state(Some(guard), context());
            let staged = |task: &str, context: Value| {
                let mut body = request(json!({}));
                body["stage"] = json!({
                    "route_id": "route-main",
                    "task_id": task,
                    "step_id": 1,
                    "signals": ["write"]
                });
                if !context.is_null() {
                    body["stage"]["context_tokens"] = context;
                }
                body
            };
            for (task, context) in [("missing", Value::Null), ("large", json!(64_001))] {
                let (status, response) = place(&state, staged(task, context)).await;
                assert_eq!(status, StatusCode::OK, "{task}");
                assert_eq!(response["stage_decision"]["target"], "capable", "{task}");
                assert_eq!(
                    response["stage_decision"]["reason"], "switch-context-too-large",
                    "{task}"
                );
            }
            let (status, response) = place(&state, staged("within", json!(64_000))).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(response["stage_decision"]["target"], "efficient");
            let (status, _) = place(&state, staged("within", json!(63_999))).await;
            assert_eq!(status, StatusCode::CONFLICT);
        }

        #[tokio::test]
        async fn an_unavailable_or_saturated_recorder_fails_closed() {
            let staged = |signals: Value| {
                let mut body = request(json!({}));
                body["stage"] = json!({
                    "route_id": "route-main",
                    "task_id": "task-1",
                    "step_id": 1,
                    "signals": signals
                });
                body
            };
            for recorder in [
                StubRecorder {
                    not_ready: true,
                    ..Default::default()
                },
                StubRecorder {
                    fail_accept: true,
                    ..Default::default()
                },
                StubRecorder {
                    fail_record: AtomicBool::new(true),
                    ..Default::default()
                },
            ] {
                let not_ready = recorder.not_ready;
                let recorder = Arc::new(recorder);
                let (state, _directory) =
                    placement_state(None, context_with_recorder(recorder.clone()));
                let (status, body) = call_placement(
                    state.clone(),
                    Some(AUTH),
                    staged(json!(["write"])).to_string().into_bytes(),
                )
                .await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(body, r#"{"error":"placement_unavailable"}"#);
                assert!(recorder.records.lock().unwrap().is_empty());
                if not_ready {
                    // A recorder that is not ready refuses before the stage step is committed.
                    let (status, _) = call(
                        state,
                        Some(AUTH),
                        br#"{"schema_version":1,"route_id":"route-main","task_id":"task-1","step_id":1,"signals":["test-failed"]}"#.to_vec(),
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK);
                }
            }
        }

        #[tokio::test]
        async fn each_call_records_one_bounded_content_free_shadow_decision() {
            let recorder = Arc::new(StubRecorder::default());
            let (state, _directory) =
                placement_state(None, context_with_recorder(recorder.clone()));
            let mut body = request(json!({
                "api_key_digest": format!("sha256:{}", "c".repeat(64)),
                "team": "payments",
                "app": "agent-7"
            }));
            body["stage"] = json!({
                "route_id": "route-main",
                "task_id": "secret-task-name",
                "step_id": 1,
                "signals": ["write"]
            });
            let (status, response) = place(&state, body).await;
            assert_eq!(status, StatusCode::OK);
            let (status, _) = place(&state, request(json!({}))).await;
            assert_eq!(status, StatusCode::OK);

            let records = recorder.records.lock().unwrap();
            assert_eq!(records.len(), 2);
            let record = &records[0];
            assert_eq!(record.run_id.as_deref(), Some("run-test"));
            assert_eq!(record.sequence, Some(0));
            assert_eq!(records[1].sequence, Some(1));
            assert_eq!(record.protocol, ProtocolKind::ChatCompletions);
            assert_eq!(record.observation_source, ObservationSource::PlacementApi);
            assert_eq!(
                record.coverage_status,
                CoverageStatus::IncompleteObservation
            );
            assert_eq!(
                record.coverage_reason.as_deref(),
                Some(PLACEMENT_RECORD_SOURCE)
            );
            assert_eq!(record.actual.upstream, PLACEMENT_RECORD_SOURCE);
            assert_eq!(record.actual.supply_id, None);
            assert_eq!(record.actual.est_cost_usd, None);
            assert_eq!(record.actual.input_tokens, Some(1_000_000));
            assert_eq!(record.identity.app.as_deref(), Some("agent-7"));
            assert_eq!(record.identity.tags, vec!["team:payments"]);
            assert_eq!(
                record
                    .decision
                    .shadow
                    .as_ref()
                    .map(|shadow| shadow.supply_id.as_str()),
                response["recommended_supply_id"].as_str()
            );
            let encoded = serde_json::to_string(record).unwrap();
            assert!(encoded.len() < 4 * 1024, "{}", encoded.len());
            assert!(!encoded.contains("secret-task-name"));
            assert!(!encoded.contains("routing-test-secret"));
        }

        fn writer_options(
            directory: &std::path::Path,
            policy_digest: String,
            registry_digest: String,
            owned_cost_digest: Option<String>,
        ) -> ManagedWriterOptions {
            ManagedWriterOptions {
                directory: directory.to_path_buf(),
                policy_digest,
                registry_digest,
                attribution_digest: None,
                owned_cost_digest,
                passive_profile_digest: None,
                passive_input_digest: None,
                segment_bytes: 64 * 1024,
                max_segments: 8,
                queue_capacity: 8,
            }
        }

        fn writer_context(writer: ManagedWriter) -> anyhow::Result<PlacementContext> {
            PlacementContext::new(
                Arc::new(policy()),
                Arc::new(registry()),
                registry_digest(),
                QualityFloors::default(),
                owned_costs(),
                writer,
            )
        }

        #[tokio::test]
        async fn a_writer_bound_to_other_policy_registry_or_owned_costs_is_refused() {
            let owned_cost_digest = Some(owned_costs().normalized_digest().to_owned());
            for (policy_digest, registry_digest, owned_cost_digest) in [
                (
                    format!("sha256:{}", "1".repeat(64)),
                    registry_digest(),
                    owned_cost_digest.clone(),
                ),
                (
                    policy().digest().to_owned(),
                    format!("sha256:{}", "0".repeat(64)),
                    owned_cost_digest.clone(),
                ),
                (policy().digest().to_owned(), registry_digest(), None),
                (
                    policy().digest().to_owned(),
                    registry_digest(),
                    Some(OwnedCostCatalog::default().normalized_digest().to_owned()),
                ),
            ] {
                let ledger = tempfile::tempdir().unwrap();
                let writer = spawn_managed_writer(writer_options(
                    ledger.path(),
                    policy_digest,
                    registry_digest,
                    owned_cost_digest,
                ))
                .unwrap();
                let Err(refused) = writer_context(writer.clone()) else {
                    panic!("a mismatched writer was accepted");
                };
                assert!(refused.to_string().contains("different"), "{refused}");
                writer.shutdown(Duration::from_secs(1)).await.unwrap();
            }
        }

        #[tokio::test]
        async fn the_managed_writer_records_and_fails_closed_after_shutdown() {
            let ledger = tempfile::tempdir().unwrap();
            let writer = spawn_managed_writer(writer_options(
                ledger.path(),
                policy().digest().into(),
                registry_digest(),
                Some(owned_costs().normalized_digest().to_owned()),
            ))
            .unwrap();
            let (state, _directory) =
                placement_state(None, writer_context(writer.clone()).unwrap());
            for _ in 0..3 {
                let (status, _) = place(&state, request(json!({}))).await;
                assert_eq!(status, StatusCode::OK);
            }
            writer.shutdown(Duration::from_secs(2)).await.unwrap();
            let snapshot = writer.health().snapshot();
            assert_eq!(snapshot.accepted, 3);
            assert_eq!(snapshot.recorded, 3);
            assert_eq!(snapshot.dropped, 0);
            let (status, body) = call_placement(
                state,
                Some(AUTH),
                request(json!({})).to_string().into_bytes(),
            )
            .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body, r#"{"error":"placement_unavailable"}"#);
            assert_eq!(writer.health().snapshot().accepted, 3);
        }

        #[tokio::test]
        async fn a_stage_committed_before_a_record_failure_replays_unchanged_on_retry() {
            let recorder = Arc::new(StubRecorder {
                fail_record: AtomicBool::new(true),
                ..Default::default()
            });
            let (state, _directory) =
                placement_state(None, context_with_recorder(recorder.clone()));
            let mut body = request(json!({ "team": "payments" }));
            body["stage"] = json!({
                "route_id": "route-main",
                "task_id": "retry-task",
                "step_id": 1,
                "signals": ["write"]
            });
            let (status, failed) =
                call_placement(state.clone(), Some(AUTH), body.to_string().into_bytes()).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(failed, r#"{"error":"placement_unavailable"}"#);
            assert!(recorder.records.lock().unwrap().is_empty());

            // The step is committed: a different outcome for the same step is a conflict.
            let mut conflict = body.clone();
            conflict["stage"]["signals"] = json!(["test-failed"]);
            let (status, _) =
                call_placement(state.clone(), Some(AUTH), conflict.to_string().into_bytes()).await;
            assert_eq!(status, StatusCode::CONFLICT);

            recorder.fail_record.store(false, Ordering::SeqCst);
            let (status, retried) = place(&state, body.clone()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(retried["stage_decision"]["target"], "efficient");
            assert_eq!(retried["stage_decision"]["reason"], "recent-progress");
            let (status, replayed) = place(&state, body).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(replayed, retried);
            let (status, routed) = call(
                state.clone(),
                Some(AUTH),
                br#"{"schema_version":1,"route_id":"route-main","task_id":"retry-task","step_id":1,"signals":["write"]}"#.to_vec(),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let routed: Value = serde_json::from_str(&routed).unwrap();
            for field in ["target", "reason", "state_digest", "task_ref"] {
                assert_eq!(routed[field], retried["stage_decision"][field], "{field}");
            }
            let (status, response) =
                call_placement(state, Some(AUTH), conflict.to_string().into_bytes()).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(response, r#"{"error":"step_conflict"}"#);
            assert_eq!(recorder.records.lock().unwrap().len(), 2);
        }

        #[tokio::test]
        async fn calls_beyond_the_in_flight_bound_are_refused_as_overloaded() {
            let recorder = Arc::new(StubRecorder::default());
            let (state, _directory) =
                placement_state(None, context_with_recorder(recorder.clone()));
            let body = request(json!({})).to_string().into_bytes();
            let held = state
                .placement_permits
                .clone()
                .try_acquire_many_owned(MAX_PLACEMENT_IN_FLIGHT as u32)
                .unwrap();
            let (status, response) = call_placement(state.clone(), Some(AUTH), body.clone()).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response, r#"{"error":"overloaded"}"#);
            // Authorization is still checked first.
            let (status, _) = call_placement(state.clone(), None, body.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(recorder.records.lock().unwrap().is_empty());
            drop(held);
            let (status, _) = call_placement(state.clone(), Some(AUTH), body).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                state.placement_permits.available_permits(),
                MAX_PLACEMENT_IN_FLIGHT
            );
        }

        #[tokio::test]
        async fn an_unauthenticated_oversized_body_is_refused_before_it_is_read() {
            let oversized = vec![b' '; MAX_REQUEST_BYTES + 1];
            for authorization in [None, Some("Bearer wrong")] {
                let (state, _directory) = placement_state(None, context());
                let (status, body) =
                    call_placement(state.clone(), authorization, oversized.clone()).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(body, r#"{"error":"unauthorized"}"#);
                let (status, body) = call(state, authorization, oversized.clone()).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(body, r#"{"error":"unauthorized"}"#);
            }
        }

        #[test]
        fn bearer_comparison_matches_only_identical_bytes() {
            assert!(constant_time_eq(b"Bearer secret", b"Bearer secret"));
            assert!(constant_time_eq(b"", b""));
            let others: [&[u8]; 5] = [
                b"Bearer secreT",
                b"Bearer secre",
                b"Bearer secret ",
                b"bearer secret",
                b"",
            ];
            for other in others {
                assert!(!constant_time_eq(b"Bearer secret", other));
            }
        }

        fn golden_binding<'a>(
            digests: &'a [String; 6],
            floors: &'a QualityFloors,
            identity: &'a WorkloadIdentity,
            policy_feasible: Option<bool>,
        ) -> PlacementDecisionBinding<'a> {
            PlacementDecisionBinding {
                policy_digest: &digests[0],
                registry_digest: &digests[1],
                owned_cost_digest: &digests[2],
                floors,
                identity,
                protocol: PlacementProtocol::ChatCompletions,
                declared_task_class: Some(TaskClass::Judgment),
                est_input_tokens: 1_000,
                est_output_tokens: 500,
                stage: policy_feasible.map(|policy_feasible| StageDecisionBinding {
                    route_id: "chat-stage",
                    profile_digest: &digests[3],
                    route_digest: &digests[4],
                    decision_digest: &digests[5],
                    policy_feasible,
                }),
            }
        }

        /// Pins the `decision_id` derivation: the domain prefix, the binding field order, and
        /// the serialized form of every bound value.
        #[test]
        fn decision_id_golden_vector() {
            let digests = ['1', '2', '3', '4', '5', '6']
                .map(|hex| format!("sha256:{}", hex.to_string().repeat(64)));
            let floors = QualityFloors(BTreeMap::from([(TaskClass::Mechanical, 0.5)]));
            let identity = WorkloadIdentity {
                api_key_digest: None,
                route: "/v1/chat/completions".into(),
                app: Some("agent".into()),
                tags: vec!["team:payments".into()],
            };
            for (policy_feasible, expected) in [
                (
                    None,
                    "sha256:6fd55b9d206fe43fbcb5bb5ee25ec8168dace523d7c60b2f547bd7c794268d61",
                ),
                (
                    Some(false),
                    "sha256:3d3e1aca56a9ddc5b28747badce0e4a364ccf6c5a212980c566ee7244dfc2f05",
                ),
                (
                    Some(true),
                    "sha256:d8fb9c3773e691630ff12def2ad7682c4e0992eceb2d972e1e6c573d31ec4b4a",
                ),
            ] {
                let binding = golden_binding(&digests, &floors, &identity, policy_feasible);
                assert_eq!(
                    placement_decision_id(&binding),
                    expected,
                    "{policy_feasible:?}"
                );
            }
        }

        #[test]
        fn a_context_rejects_a_malformed_registry_digest() {
            for digest in ["", "sha256:abc", "registry-v1"] {
                assert!(PlacementContext::with_test_recorder(
                    Arc::new(policy()),
                    Arc::new(registry()),
                    digest,
                    QualityFloors::default(),
                    OwnedCostCatalog::default(),
                    Arc::new(StubRecorder::default()),
                )
                .is_err());
            }
        }
    }
}
