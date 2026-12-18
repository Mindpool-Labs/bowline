//! End-to-end tests of `POST /v1/placement/decision` on the authenticated advisory listener.
//!
//! Most tests serve the real router through `axum::serve` on an in-memory listener, so they need
//! no local port. The file-lease lifecycle test runs two gateways on loopback ports.

use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Once},
    time::Duration,
};

use bowline_core::{
    attribution::AttributionStatus,
    config::{
        load_owned_cost_catalog, Config, OwnedCostCatalog, RoutingApiConfig, RuntimeConfig,
        StateBackendConfig,
    },
    decision::{decide_explained, QualityFloors},
    enforcement::EnforcementConfig,
    ledger::{
        DecisionRecord, RecoveryOutcome, RoutingUnavailableCauseV3, SegmentedLedger, UsageSource,
    },
    policy::{PolicyBundle, WorkloadIdentity},
    report::{compute_report, ShadowReport},
    routing::{select_stage_cache_aware, RoutingSignal, RoutingStep},
    supply::{Registry, TaskClass},
    traffic::{CoverageStatus, ObservationSource},
};
use bowline_gateway::{
    routing_api::{PlacementContext, RoutingApiState, PLACEMENT_RECORD_SOURCE},
    routing_state::{RoutingStateStore, MAX_REQUEST_BYTES},
    serve_with_runtime_factory,
    writer::{spawn_managed_writer, ManagedWriter, ManagedWriterOptions},
    GatewayDeps,
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

const AUTH: &str = "Bearer placement-integration-secret";
const AUTH_ENV: &str = "BOWLINE_PLACEMENT_IT_AUTH";

/// Every test reads the same token from one variable. A single write, before the first listener
/// reads it, keeps parallel tests from racing `set_var`.
fn auth_env() -> &'static str {
    static SET: Once = Once::new();
    SET.call_once(|| std::env::set_var(AUTH_ENV, AUTH));
    AUTH_ENV
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/placement")
            .join(name),
    )
    .expect("placement fixture is readable")
}

fn policy() -> PolicyBundle {
    PolicyBundle::from_yaml(&fixture("policy.yaml")).unwrap()
}

fn registry() -> Registry {
    Registry::from_json(&fixture("registry.json")).unwrap()
}

fn registry_digest() -> String {
    format!(
        "sha256:{:x}",
        Sha256::digest(fixture("registry.json").as_bytes())
    )
}

fn owned_costs() -> OwnedCostCatalog {
    load_owned_cost_catalog(Some(&fixture("tco.yaml")), None, &registry()).unwrap()
}

fn writer_options(directory: &Path) -> ManagedWriterOptions {
    ManagedWriterOptions {
        directory: directory.to_path_buf(),
        policy_digest: policy().digest().to_owned(),
        registry_digest: registry_digest(),
        attribution_digest: None,
        owned_cost_digest: Some(owned_costs().normalized_digest().to_owned()),
        passive_profile_digest: None,
        passive_input_digest: None,
        segment_bytes: 1024 * 1024,
        max_segments: 8,
        queue_capacity: 1024,
    }
}

/// A managed writer on its own ledger directory.
struct Ledger {
    writer: ManagedWriter,
    directory: tempfile::TempDir,
}

impl Ledger {
    fn open() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let writer = spawn_managed_writer(writer_options(directory.path())).unwrap();
        Self { writer, directory }
    }

    fn context(&self) -> PlacementContext {
        PlacementContext::new(
            Arc::new(policy()),
            Arc::new(registry()),
            registry_digest(),
            QualityFloors::default(),
            owned_costs(),
            self.writer.clone(),
        )
        .unwrap()
    }

    /// Shuts the writer down and reads its run back.
    async fn records(&self) -> Vec<DecisionRecord> {
        self.writer.shutdown(Duration::from_secs(2)).await.unwrap();
        let snapshot = self.writer.health().snapshot();
        assert_eq!(snapshot.dropped, 0);
        let (records, _) = SegmentedLedger::read_run(
            &std::fs::canonicalize(self.directory.path()).unwrap(),
            &snapshot.run_id,
        )
        .unwrap();
        assert_eq!(records.len() as u64, snapshot.recorded);
        records
    }
}

fn wire<T: Serialize>(value: &T) -> Value {
    serde_json::from_slice(&serde_json::to_vec(value).unwrap()).unwrap()
}

/// Each test connection is one in-memory duplex stream.
struct MemoryListener {
    incoming: mpsc::Receiver<DuplexStream>,
}

impl axum::serve::Listener for MemoryListener {
    type Io = DuplexStream;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.incoming.recv().await {
            Some(stream) => (stream, ()),
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(())
    }
}

struct Harness {
    connect: mpsc::Sender<DuplexStream>,
    shutdown: watch::Sender<()>,
    server: JoinHandle<io::Result<()>>,
    _routing: tempfile::TempDir,
}

enum Store {
    Open,
    Unavailable,
}

async fn start(placement: Option<PlacementContext>, store: Store) -> Harness {
    let validated = EnforcementConfig::from_yaml(&fixture("enforcement.yaml"))
        .unwrap()
        .validate()
        .unwrap();
    let routing = tempfile::tempdir().unwrap();
    let (store, unavailable) = match store {
        Store::Open => (
            Some(Arc::new(
                RoutingStateStore::open(routing.path(), Default::default()).unwrap(),
            )),
            None,
        ),
        Store::Unavailable => (None, Some(RoutingUnavailableCauseV3::StateCorrupt)),
    };
    let mut state =
        RoutingApiState::from_validated(&validated, auth_env(), store, unavailable).unwrap();
    if let Some(placement) = placement {
        state = state.with_placement(placement);
    }
    let (connect, incoming) = mpsc::channel(8);
    let (shutdown, mut stopped) = watch::channel(());
    let router = state.router();
    let server = tokio::spawn(async move {
        axum::serve(MemoryListener { incoming }, router)
            .with_graceful_shutdown(async move {
                let _ = stopped.changed().await;
            })
            .await
    });
    Harness {
        connect,
        shutdown,
        server,
        _routing: routing,
    }
}

impl Harness {
    /// Sends one HTTP/1.1 request with `connection: close` and reads the response to EOF.
    async fn post_raw(
        &self,
        path: &str,
        authorization: Option<&str>,
        body: impl Into<Vec<u8>>,
    ) -> (u16, String) {
        let body = body.into();
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        self.connect.send(server).await.unwrap();
        let mut head = format!(
            "POST {path} HTTP/1.1\r\nhost: bowline.test\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
            body.len()
        );
        if let Some(authorization) = authorization {
            head.push_str(&format!("authorization: {authorization}\r\n"));
        }
        head.push_str("\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(&body).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("response arrives")
            .unwrap();
        let response = String::from_utf8(response).unwrap();
        let (head, body) = response
            .split_once("\r\n\r\n")
            .expect("response has a head");
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|status| status.parse().ok())
            .expect("response has a status");
        (status, body.to_owned())
    }

    async fn place(&self, body: &Value) -> (u16, Value) {
        let (status, body) = self
            .post_raw("/v1/placement/decision", Some(AUTH), body.to_string())
            .await;
        (status, serde_json::from_str(&body).unwrap())
    }

    async fn stop(self) {
        let _ = self.shutdown.send(());
        tokio::time::timeout(Duration::from_secs(2), self.server)
            .await
            .expect("listener drains")
            .unwrap()
            .unwrap();
    }
}

fn request(workload: Value, protocol: &str, input: u64, output: u64) -> Value {
    json!({
        "schema_version": 1,
        "workload": workload,
        "protocol": protocol,
        "est_input_tokens": input,
        "est_output_tokens": output
    })
}

/// The documented mapping from a request workload to the identity `decide` evaluates.
fn expected_identity(workload: &Value, protocol: &str) -> WorkloadIdentity {
    let mut tags = workload["tags"]
        .as_array()
        .map(|tags| {
            tags.iter()
                .map(|tag| tag.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for (field, namespace) in [
        ("team", "team"),
        ("environment", "environment"),
        ("cost_center", "cost-center"),
    ] {
        if let Some(value) = workload[field].as_str() {
            tags.push(format!("{namespace}:{value}"));
        }
    }
    let default_route = match protocol {
        "chat-completions" => "/v1/chat/completions",
        "responses" => "/v1/responses",
        "embeddings" => "/v1/embeddings",
        other => panic!("unexpected protocol {other}"),
    };
    WorkloadIdentity {
        api_key_digest: workload["api_key_digest"].as_str().map(str::to_owned),
        route: workload["route"]
            .as_str()
            .unwrap_or(default_route)
            .to_owned(),
        app: workload["app"].as_str().map(str::to_owned),
        tags,
    }
}

fn assert_library_parity(body: &Value, response: &Value) {
    let protocol = body["protocol"].as_str().unwrap();
    let identity = expected_identity(&body["workload"], protocol);
    let declared: Option<TaskClass> =
        serde_json::from_value(body["declared_task_class"].clone()).unwrap();
    let input = body["est_input_tokens"].as_u64().unwrap();
    let output = body["est_output_tokens"].as_u64().unwrap();
    let (decision, unplaceable) = decide_explained(
        &policy(),
        &registry(),
        &QualityFloors::default(),
        &identity,
        declared,
        input,
        output,
        &owned_costs(),
    );
    let expected = json!({
        "policy_digest": wire(&decision.policy_digest),
        "registry_digest": registry_digest(),
        "task_class": wire(&decision.task_class),
        "floor": wire(&decision.floor),
        "feasible_supply_ids": wire(&decision.feasible_ids),
        "recommended_supply_id": wire(&decision.shadow.as_ref().map(|shadow| &shadow.supply_id)),
        "recommended_est_cost_usd": wire(&decision.shadow.as_ref().and_then(|shadow| shadow.est_cost_usd)),
        "unplaceable_reason": wire(&unplaceable),
        "authority": "advisory-only",
    });
    for (field, value) in expected.as_object().unwrap() {
        assert_eq!(&response[field], value, "{field} for {body}");
    }
}

#[tokio::test]
async fn http_placement_is_byte_equivalent_to_the_core_library() {
    let ledger = Ledger::open();
    let harness = start(Some(ledger.context()), Store::Open).await;
    let workloads = [
        json!({}),
        json!({ "team": "payments", "environment": "prod", "cost_center": "cc-1" }),
        json!({ "app": "billing-agent" }),
        json!({ "api_key_digest": format!("sha256:{}", "e".repeat(64)), "route": "/v1/embeddings" }),
        json!({ "tags": ["batch", "nightly"], "app": "indexer" }),
    ];
    for workload in workloads {
        for protocol in ["chat-completions", "responses", "embeddings"] {
            for (input, output) in [(0, 0), (12_000, 800), (1_000_000, 500_000), (u64::MAX, 1)] {
                for declared in [Value::Null, json!("judgment"), json!("mechanical")] {
                    let mut body = request(workload.clone(), protocol, input, output);
                    if !declared.is_null() {
                        body["declared_task_class"] = declared;
                    }
                    let (status, response) = harness.place(&body).await;
                    assert_eq!(status, 200, "{body}");
                    assert_library_parity(&body, &response);
                    assert_eq!(response["stage_decision"], Value::Null);
                }
            }
        }
    }
    harness.stop().await;
    let records = ledger.records().await;
    assert_eq!(records.len(), 5 * 3 * 4 * 3);
}

/// An Envoy `ext_proc` filter or a LiteLLM pre-call hook builds the placement request from its
/// own workload metadata and the content-free `bowline-tack-signals-v1` headers.
fn adapt_reference_call(fixture: &Value, call: &Value) -> Value {
    let placement = &call["placement"];
    let mut body = json!({
        "schema_version": 1,
        "workload": placement["workload"],
        "protocol": placement["protocol"],
        "est_input_tokens": placement["est_input_tokens"],
        "est_output_tokens": placement["est_output_tokens"]
    });
    let headers = call["headers"].as_object().unwrap();
    if let Some(task_id) = headers.get("x-bowline-task-id") {
        let signals: Vec<RoutingSignal> =
            serde_json::from_str(headers["x-bowline-agent-signals"].as_str().unwrap()).unwrap();
        let mut stage = json!({
            "route_id": fixture["stage_route_id"],
            "task_id": task_id,
            "step_id": headers["x-bowline-step-id"].as_str().unwrap().parse::<u64>().unwrap(),
            "signals": signals,
        });
        if let Some(context) = headers.get("x-bowline-context-tokens") {
            stage["context_tokens"] = json!(context.as_str().unwrap().parse::<u64>().unwrap());
        }
        body["stage"] = stage;
    }
    body
}

/// The Spec 00 section 3.2 projection table of the `triage-ci-v1` pack.
fn triage_ci_projection(category: &str) -> Vec<RoutingSignal> {
    match category {
        "build" | "test" => vec![RoutingSignal::TestFailed],
        "environment" => vec![RoutingSignal::ToolError],
        "dependency-policy" => vec![RoutingSignal::CriticalError],
        "unclear" => vec![RoutingSignal::NoProgress],
        other => panic!("category {other} is not in the triage-ci-v1 projection table"),
    }
}

/// A call with a `tack` object forwards exactly the signals that Spec 00 section 3.2 projects. An
/// uncertain or absent outcome never claims progress.
fn assert_tack_projection(call: &Value) {
    let tack = &call["tack"];
    if tack.is_null() {
        return;
    }
    assert_eq!(tack["pack"], "triage-ci-v1", "{call}");
    let signals: Vec<RoutingSignal> = serde_json::from_str(
        call["headers"]["x-bowline-agent-signals"]
            .as_str()
            .expect("a tack projection forwards signals"),
    )
    .unwrap();
    match tack["category"].as_str() {
        Some(category) => assert_eq!(signals, triage_ci_projection(category), "{call}"),
        None => assert!(
            !signals
                .iter()
                .any(|signal| matches!(signal, RoutingSignal::Write | RoutingSignal::TestPassed)),
            "an uncertain tack outcome projected progress: {call}"
        ),
    }
}

#[tokio::test]
async fn envoy_and_litellm_reference_fixture_with_tack_signals() {
    let reference: Value = serde_json::from_str(&fixture("envoy-litellm-tack.json")).unwrap();
    assert_eq!(reference["fixture"], "bowline-placement-reference-v1");
    let ledger = Ledger::open();
    let harness = start(Some(ledger.context()), Store::Open).await;
    let calls = reference["calls"].as_array().unwrap();
    assert!(calls.len() >= 6);
    let mut callers = BTreeMap::<String, usize>::new();
    let mut feasibility = BTreeMap::<bool, usize>::new();
    for call in calls {
        assert_tack_projection(call);
        *callers
            .entry(call["caller"].as_str().unwrap().to_owned())
            .or_default() += 1;
        for header in call["headers"].as_object().unwrap().keys() {
            assert!(
                [
                    "x-bowline-task-id",
                    "x-bowline-step-id",
                    "x-bowline-agent-signals",
                    "x-bowline-context-tokens"
                ]
                .contains(&header.as_str()),
                "fixture header {header} is outside the tack signals contract"
            );
        }
        let body = adapt_reference_call(&reference, call);
        let (status, response) = harness.place(&body).await;
        assert_eq!(status, 200, "{body}");
        assert_library_parity(&body, &response);
        let expect = &call["expect"];
        assert_eq!(response["task_class"], expect["task_class"], "{body}");
        assert_eq!(
            response["recommended_supply_id"], expect["recommended_supply_id"],
            "{body}"
        );
        assert_eq!(
            response["unplaceable_reason"], expect["unplaceable_reason"],
            "{body}"
        );
        let stage = &response["stage_decision"];
        assert_eq!(stage["target"], expect["stage_target"], "{body}");
        assert_eq!(stage["reason"], expect["stage_reason"], "{body}");
        assert_eq!(
            stage["selected_supply_id"], expect["selected_supply_id"],
            "{body}"
        );
        assert_eq!(
            stage["policy_feasible"], expect["policy_feasible"],
            "{body}"
        );
        if let Some(feasible) = stage["policy_feasible"].as_bool() {
            *feasibility.entry(feasible).or_default() += 1;
            let selected = stage["selected_supply_id"].as_str().unwrap();
            assert!(registry().by_id(selected).is_some(), "{selected}");
            assert_eq!(
                response["feasible_supply_ids"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(selected)),
                feasible,
                "{body}"
            );
        }
        if let Some(task_id) = call["headers"]["x-bowline-task-id"].as_str() {
            assert!(!response.to_string().contains(task_id));
            // The routing endpoint replays the same commitment for the same step.
            let routing = json!({
                "schema_version": 1,
                "route_id": body["stage"]["route_id"],
                "task_id": task_id,
                "step_id": body["stage"]["step_id"],
                "signals": body["stage"]["signals"],
                "context_tokens": body["stage"]["context_tokens"],
            });
            let (status, routed) = harness
                .post_raw("/v1/routing/decision", Some(AUTH), routing.to_string())
                .await;
            assert_eq!(status, 200, "{routed}");
            let routed: Value = serde_json::from_str(&routed).unwrap();
            for field in [
                "target",
                "reason",
                "selected_supply_id",
                "state_digest",
                "task_ref",
            ] {
                assert_eq!(routed[field], stage[field], "{field} for {body}");
            }
        }
    }
    assert!(callers["envoy-ext-proc"] >= 1);
    assert!(callers["litellm-pre-call-hook"] >= 1);
    assert!(feasibility[&true] >= 1 && feasibility[&false] >= 1);
    harness.stop().await;
    assert_eq!(ledger.records().await.len(), calls.len());
}

/// The stage supply is advisory. When the policy does not allow it for the workload, the
/// response says so explicitly, and the flag is part of the decision id.
#[tokio::test]
async fn an_infeasible_stage_supply_reports_policy_feasible_false() {
    let ledger = Ledger::open();
    let harness = start(Some(ledger.context()), Store::Open).await;
    let staged = |workload: Value, task: &str, signals: Value| {
        let mut body = request(workload, "chat-completions", 1_000, 100);
        body["stage"] = json!({
            "route_id": "chat-stage", "task_id": task, "step_id": 1,
            "signals": signals, "context_tokens": 1_000
        });
        body
    };
    for (workload, task, signals, target, supply, feasible) in [
        // Customer data allows only owned and VPC supplies: the capable public supply is out.
        (
            json!({ "app": "billing-agent" }),
            "customer-capable",
            json!(["test-failed"]),
            "capable",
            "public/frontier",
            false,
        ),
        (
            json!({ "app": "billing-agent" }),
            "customer-efficient",
            json!(["write"]),
            "efficient",
            "local/qwen",
            true,
        ),
        (
            json!({ "team": "payments" }),
            "payments-capable",
            json!(["test-failed"]),
            "capable",
            "public/frontier",
            true,
        ),
    ] {
        let (status, response) = harness.place(&staged(workload, task, signals)).await;
        assert_eq!(status, 200, "{task}");
        let stage = &response["stage_decision"];
        assert_eq!(stage["target"], target, "{task}");
        assert_eq!(stage["selected_supply_id"], supply, "{task}");
        assert_eq!(stage["policy_feasible"], json!(feasible), "{task}");
        assert_eq!(
            response["feasible_supply_ids"]
                .as_array()
                .unwrap()
                .contains(&json!(supply)),
            feasible,
            "{task}"
        );
        assert_eq!(response["authority"], "advisory-only");
    }
    harness.stop().await;
}

/// `bowline report` reads placement records as advisory decisions, not as inference traffic.
#[tokio::test]
async fn the_report_counts_placement_records_apart_from_inference_traffic() {
    let ledger = Ledger::open();
    let harness = start(Some(ledger.context()), Store::Open).await;
    for body in [
        request(json!({}), "chat-completions", 12_000, 800),
        request(json!({ "app": "billing-agent" }), "responses", 4_000, 1_000),
        request(json!({ "team": "payments" }), "embeddings", 50_000, 0),
    ] {
        assert_eq!(harness.place(&body).await.0, 200);
    }
    harness.stop().await;
    let placements = ledger.records().await;
    assert_eq!(placements.len(), 3);
    assert!(placements
        .iter()
        .all(|record| record.observation_source == ObservationSource::PlacementApi));

    // One complete inline observation of the same workload.
    let mut inline = placements[0].clone();
    inline.id = "inline-observation".into();
    inline.observation_source = ObservationSource::Inline;
    inline.coverage_status = CoverageStatus::Supported;
    inline.coverage_reason = None;
    inline.actual.upstream = "https://upstream.invalid".into();
    inline.actual.supply_id = Some("public/mini".into());
    inline.actual.model = Some("mini".into());
    inline.actual.status = 200;
    inline.actual.latency_ms = 10;
    inline.actual.usage_source = UsageSource::Observed;
    inline.actual.attribution_status = AttributionStatus::StaticConfigured;
    let report = |records: &[DecisionRecord]| -> ShadowReport {
        compute_report(
            records,
            &RecoveryOutcome::Clean {
                records: records.len() as u64,
            },
            &registry(),
            &owned_costs(),
            &QualityFloors::default(),
            None,
        )
        .unwrap()
    };
    let inline_only = report(std::slice::from_ref(&inline));
    let mut records = placements.clone();
    records.push(inline);
    let mixed = report(&records);

    assert!(inline_only.complete);
    assert!(mixed.complete);
    let coverage = &mixed.protocol_coverage;
    assert!(coverage.complete);
    assert_eq!(
        (
            coverage.total_inference_records,
            coverage.supported_records,
            coverage.unsupported_records
        ),
        (1, 1, 0)
    );
    assert_eq!(
        coverage.by_source,
        BTreeMap::from([
            (ObservationSource::Inline, 1),
            (ObservationSource::PlacementApi, 3)
        ])
    );
    assert_eq!(
        coverage.by_protocol,
        inline_only.protocol_coverage.by_protocol
    );
    assert_eq!(coverage.by_status, inline_only.protocol_coverage.by_status);
    assert!(coverage.by_reason.is_empty());
    assert_eq!(mixed.generated_from_records, 4);
    let mixed = serde_json::to_value(&mixed).unwrap();
    let inline_only = serde_json::to_value(&inline_only).unwrap();
    for section in [
        "attribution",
        "sovereignty",
        "counterfactual",
        "tier_arbitrage",
        "policy_digests",
        "unplaceable",
        "unmapped_records",
        "unpriced_records",
    ] {
        assert_eq!(mixed[section], inline_only[section], "{section}");
    }

    // Placement records alone are complete, with no inference traffic to report.
    let alone = report(&placements);
    assert!(alone.complete);
    assert_eq!(alone.protocol_coverage.total_inference_records, 0);
    assert_eq!(alone.unplaceable, 0);
}

#[tokio::test]
async fn a_first_stage_step_matches_the_pure_cache_aware_selector() {
    let ledger = Ledger::open();
    let harness = start(Some(ledger.context()), Store::Open).await;
    let validated = EnforcementConfig::from_yaml(&fixture("enforcement.yaml"))
        .unwrap()
        .validate()
        .unwrap();
    let profile = validated
        .routing_profile_for_route("chat-stage")
        .unwrap()
        .clone();
    let cases: [(&[RoutingSignal], Option<u64>); 6] = [
        (&[RoutingSignal::Write], Some(1_000)),
        (&[RoutingSignal::Write], Some(64_001)),
        (&[RoutingSignal::Write], None),
        (&[RoutingSignal::TestFailed], Some(1_000)),
        (&[RoutingSignal::CriticalError], Some(1_000)),
        (&[], Some(1_000)),
    ];
    for (index, (signals, context_tokens)) in cases.into_iter().enumerate() {
        let mut body = request(json!({}), "chat-completions", 1_000, 100);
        body["stage"] = json!({
            "route_id": "chat-stage",
            "task_id": format!("selector-{index}"),
            "step_id": 1,
            "signals": signals,
            "context_tokens": context_tokens,
        });
        let (status, response) = harness.place(&body).await;
        assert_eq!(status, 200);
        let expected = select_stage_cache_aware(
            &profile,
            &[],
            &[],
            &RoutingStep {
                signals: signals.to_vec(),
            },
            context_tokens,
            false,
        )
        .unwrap();
        assert_eq!(
            response["stage_decision"]["target"],
            wire(&expected.target),
            "{body}"
        );
        assert_eq!(
            response["stage_decision"]["reason"],
            wire(&expected.reason),
            "{body}"
        );
    }
    harness.stop().await;
}

#[tokio::test]
async fn the_listener_fails_closed_for_auth_bounds_content_conflicts_and_unavailability() {
    let ledger = Ledger::open();
    let harness = start(Some(ledger.context()), Store::Open).await;
    let valid = request(json!({ "team": "payments" }), "chat-completions", 10, 10);

    for authorization in [
        None,
        Some("Bearer wrong"),
        Some("placement-integration-secret"),
    ] {
        let (status, body) = harness
            .post_raw("/v1/placement/decision", authorization, valid.to_string())
            .await;
        assert_eq!(status, 401);
        assert_eq!(body, r#"{"error":"unauthorized"}"#);
    }

    let mut padded = valid.to_string().into_bytes();
    padded.resize(MAX_REQUEST_BYTES + 1, b' ');
    // Authorization is checked before the body is read.
    let (status, body) = harness
        .post_raw("/v1/placement/decision", None, padded.clone())
        .await;
    assert_eq!(status, 401);
    assert_eq!(body, r#"{"error":"unauthorized"}"#);
    let (status, body) = harness
        .post_raw("/v1/placement/decision", Some(AUTH), padded)
        .await;
    assert_eq!(status, 413);
    assert_eq!(body, r#"{"error":"body_too_large"}"#);
    let mut at_limit = valid.to_string().into_bytes();
    at_limit.resize(MAX_REQUEST_BYTES, b' ');
    let (status, _) = harness
        .post_raw("/v1/placement/decision", Some(AUTH), at_limit)
        .await;
    assert_eq!(status, 200);

    for (name, body) in [
        ("raw api key field", {
            let mut body = valid.clone();
            body["workload"]["api_key"] = json!("sk-live-1234567890");
            body
        }),
        ("raw key as digest", {
            let mut body = valid.clone();
            body["workload"]["api_key_digest"] = json!("sk-live-1234567890");
            body
        }),
        ("prompt content", {
            let mut body = valid.clone();
            body["input"] = json!("Summarize the attached contract.");
            body
        }),
        ("stage unknown field", {
            let mut body = valid.clone();
            body["stage"] = json!({
                "route_id": "chat-stage", "task_id": "t-1", "step_id": 1,
                "signals": [], "diagnostic": "stack trace"
            });
            body
        }),
        ("tack probability", {
            let mut body = valid.clone();
            body["stage"] = json!({
                "route_id": "chat-stage", "task_id": "t-1", "step_id": 1,
                "signals": [{ "label": "test", "p": 0.93 }]
            });
            body
        }),
        ("schema version", {
            let mut body = valid.clone();
            body["schema_version"] = json!(3);
            body
        }),
    ] {
        let (status, response) = harness
            .post_raw("/v1/placement/decision", Some(AUTH), body.to_string())
            .await;
        assert_eq!(status, 400, "{name}");
        assert_eq!(response, r#"{"error":"invalid_request"}"#, "{name}");
    }

    let mut staged = valid.clone();
    staged["stage"] = json!({
        "route_id": "chat-stage", "task_id": "t-1", "step_id": 1,
        "signals": ["write"], "context_tokens": 1_000
    });
    assert_eq!(harness.place(&staged).await.0, 200);
    let mut conflict = staged.clone();
    conflict["stage"]["signals"] = json!(["test-failed"]);
    let (status, body) = harness
        .post_raw("/v1/placement/decision", Some(AUTH), conflict.to_string())
        .await;
    assert_eq!(status, 409);
    assert_eq!(body, r#"{"error":"step_conflict"}"#);
    let mut unknown = staged.clone();
    unknown["stage"]["route_id"] = json!("other-route");
    let (status, body) = harness
        .post_raw("/v1/placement/decision", Some(AUTH), unknown.to_string())
        .await;
    assert_eq!(status, 404);
    assert_eq!(body, r#"{"error":"unknown_route"}"#);
    harness.stop().await;

    let without_placement = start(None, Store::Open).await;
    let (status, body) = without_placement
        .post_raw("/v1/placement/decision", Some(AUTH), valid.to_string())
        .await;
    assert_eq!(status, 503);
    assert_eq!(body, r#"{"error":"placement_unavailable"}"#);
    without_placement.stop().await;

    let store_down = start(Some(ledger.context()), Store::Unavailable).await;
    let (status, body) = store_down
        .post_raw("/v1/placement/decision", Some(AUTH), staged.to_string())
        .await;
    assert_eq!(status, 503);
    assert_eq!(body, r#"{"error":"routing_unavailable"}"#);
    // Placement without a stage does not depend on the routing store.
    assert_eq!(store_down.place(&valid).await.0, 200);
    store_down.stop().await;
}

#[tokio::test]
async fn the_managed_ledger_holds_one_content_free_record_per_call_and_fails_closed() {
    let ledger = Ledger::open();
    let harness = start(Some(ledger.context()), Store::Open).await;
    let mut staged = request(
        json!({ "team": "payments", "api_key_digest": format!("sha256:{}", "d".repeat(64)) }),
        "chat-completions",
        12_000,
        800,
    );
    staged["stage"] = json!({
        "route_id": "chat-stage", "task_id": "private-task-name", "step_id": 1,
        "signals": ["write"], "context_tokens": 12_000
    });
    let (status, staged_response) = harness.place(&staged).await;
    assert_eq!(status, 200);
    let plain = request(json!({ "app": "billing-agent" }), "responses", 4_000, 1_000);
    assert_eq!(harness.place(&plain).await.0, 200);
    let embeddings = request(json!({}), "embeddings", 50_000, 0);
    assert_eq!(harness.place(&embeddings).await.0, 200);

    let records = ledger.records().await;
    let snapshot = ledger.writer.health().snapshot();
    assert_eq!(
        (snapshot.accepted, snapshot.recorded, snapshot.dropped),
        (3, 3, 0)
    );
    assert_eq!(records.len(), 3);
    for record in &records {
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
        let encoded = serde_json::to_string(record).unwrap();
        assert!(!encoded.contains("private-task-name"));
        assert!(!encoded.contains("placement-integration-secret"));
    }
    assert_eq!(
        records[0]
            .decision
            .shadow
            .as_ref()
            .map(|shadow| shadow.supply_id.as_str()),
        staged_response["recommended_supply_id"].as_str()
    );
    assert!(records[1].decision.shadow.is_none());

    // The writer is closed: the listener refuses rather than answering without evidence.
    let (status, body) = harness
        .post_raw("/v1/placement/decision", Some(AUTH), plain.to_string())
        .await;
    assert_eq!(status, 503);
    assert_eq!(body, r#"{"error":"placement_unavailable"}"#);
    harness.stop().await;
}

#[tokio::test]
async fn a_writer_bound_to_another_policy_registry_or_owned_costs_is_refused() {
    let mismatches: [fn(&mut ManagedWriterOptions); 3] = [
        |options| options.policy_digest = format!("sha256:{}", "1".repeat(64)),
        |options| options.registry_digest = format!("sha256:{}", "2".repeat(64)),
        |options| options.owned_cost_digest = Some(format!("sha256:{}", "3".repeat(64))),
    ];
    for mismatch in mismatches {
        let ledger = tempfile::tempdir().unwrap();
        let mut options = writer_options(ledger.path());
        mismatch(&mut options);
        let writer = spawn_managed_writer(options).unwrap();
        assert!(PlacementContext::new(
            Arc::new(policy()),
            Arc::new(registry()),
            registry_digest(),
            QualityFloors::default(),
            owned_costs(),
            writer.clone(),
        )
        .is_err());
        writer.shutdown(Duration::from_secs(1)).await.unwrap();
    }
}

fn unused_address() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    address
}

/// One placement call. `None` means the listener refused the connection.
async fn probe_placement(client: &reqwest::Client, address: SocketAddr) -> Option<u16> {
    let response = client
        .post(format!("http://{address}/v1/placement/decision"))
        .header("authorization", AUTH)
        .json(&request(
            json!({ "team": "payments" }),
            "chat-completions",
            1_000,
            100,
        ))
        .send()
        .await
        .ok()?;
    Some(response.status().as_u16())
}

async fn wait_until(what: &str, mut ready: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !ready().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Spec 04 AC3. A standby never binds the placement listener. The active gateway serves
/// placement without routing enforcement, and stops its listener before it releases the lease.
#[tokio::test]
async fn the_placement_listener_follows_the_file_lease() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let lease_dir = root.path().join("lease");
    std::fs::create_dir(&lease_dir).unwrap();
    std::fs::set_permissions(&lease_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let lease = lease_dir.join("active.lock");
    let ledger_dir = root.path().join("ledger");
    let config = |gateway: SocketAddr, routing: SocketAddr| Config {
        listen: gateway.to_string(),
        upstream: "http://127.0.0.1:9".into(),
        upstream_ca_file: None,
        upstream_client_cert_file: None,
        upstream_client_key_file: None,
        actual_supply_id: "public/mini".into(),
        policy_bundle: root.path().join("unused-policy.yaml"),
        registry_feed: root.path().join("unused-registry.json"),
        local_endpoints: Vec::new(),
        ledger_dir: ledger_dir.clone(),
        tco: None,
        attribution: None,
        floors: None,
        enforcement: None,
        authority_signing: None,
        promotion_approval: None,
        state_backend: Some(StateBackendConfig::FileLease {
            version: 1,
            path: lease.clone(),
            poll_interval_ms: 10,
            takeover_timeout_ms: 1_000,
        }),
        routing: Some(RoutingApiConfig {
            version: 1,
            listen: routing.to_string(),
            authorization_env: auth_env().into(),
            max_active_tasks: 16,
            segment_bytes: 64 * 1024,
            max_segments: 4,
            retention: None,
        }),
        switchyard_observe: None,
        advisory_observe: None,
        trusted_proxy_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        runtime: RuntimeConfig::default(),
    };
    let factory = |ledger_dir: std::path::PathBuf| {
        move || {
            let writer = spawn_managed_writer(writer_options(&ledger_dir))?;
            GatewayDeps::managed_with_provenance(
                policy(),
                &fixture("registry.json"),
                QualityFloors::default(),
                owned_costs(),
                writer,
            )
        }
    };
    let gateway = |config: Config, stopped: oneshot::Receiver<()>| {
        let factory = factory(ledger_dir.clone());
        tokio::spawn(async move {
            serve_with_runtime_factory(config, factory, async move {
                let _ = stopped.await;
            })
            .await
        })
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();

    let (first_gateway, first_routing) = (unused_address(), unused_address());
    let (second_gateway, second_routing) = (unused_address(), unused_address());
    let (first_stop, first_stopped) = oneshot::channel();
    let first = gateway(config(first_gateway, first_routing), first_stopped);
    wait_until("the first gateway serves placement", async || {
        probe_placement(&client, first_routing).await == Some(200)
    })
    .await;

    let (second_stop, second_stopped) = oneshot::channel();
    let second = gateway(config(second_gateway, second_routing), second_stopped);
    wait_until("the second gateway is live", async || {
        client
            .get(format!("http://{second_gateway}/health/live"))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    })
    .await;
    for _ in 0..10 {
        assert_eq!(
            probe_placement(&client, second_routing).await,
            None,
            "a standby bound the placement listener"
        );
        assert_eq!(probe_placement(&client, first_routing).await, Some(200));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The standalone listener has no stage routes.
    let mut staged = request(json!({}), "chat-completions", 10, 10);
    staged["stage"] =
        json!({ "route_id": "chat-stage", "task_id": "t", "step_id": 1, "signals": [] });
    let response = client
        .post(format!("http://{first_routing}/v1/placement/decision"))
        .header("authorization", AUTH)
        .json(&staged)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);

    // Handover: once the new active serves placement, the old listener is already closed.
    first_stop.send(()).unwrap();
    wait_until("the second gateway takes over placement", async || {
        if probe_placement(&client, second_routing).await != Some(200) {
            return false;
        }
        assert_eq!(
            probe_placement(&client, first_routing).await,
            None,
            "the released gateway kept its placement listener"
        );
        true
    })
    .await;
    tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(probe_placement(&client, first_routing).await, None);
    second_stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(probe_placement(&client, second_routing).await, None);
}
