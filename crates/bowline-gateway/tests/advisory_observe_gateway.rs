//! End-to-end isolation of the observe-only advisory adapter on the production gateway path.
//!
//! Each run boots the real gateway from configuration files, with `advisory_observe` built at
//! runtime activation, and sends real routed requests through it. A baseline run without the
//! adapter fixes the native target, authority records, fallback, kill state, upstream response
//! bytes, and `/health/ready`. Every advisory run must match the baseline exactly, while
//! `/health/status` records the exact advisory telemetry of that run.
//!
//! The process environment is set once, before any gateway reads it, and never changes again,
//! so parallel tests cannot race on it.

use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    body::Bytes,
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{any, post},
    Router,
};
use bowline_core::{
    advisory_observe::{
        AdvisoryConfidenceThresholds, AdvisoryObserveConfig, AdvisoryObserveProtocol,
    },
    config::{load_owned_cost_catalog, Config, RuntimeConfig},
    ledger::{AuthorityLedgerV2, AuthorityRecordV2},
    policy::PolicyBundle,
    supply::Registry,
};
use bowline_gateway::{
    proxy::{serve_with_runtime_factory, GatewayDeps},
    writer::{spawn_managed_writer, ManagedWriterOptions},
};
use tokio::{net::TcpListener, sync::mpsc};

const TOKEN_ENV: &str = "BOWLINE_ADVISORY_GATEWAY_TACK_TOKEN";
const MISSING_ENV: &str = "BOWLINE_ADVISORY_GATEWAY_MISSING_TOKEN";
const TOKEN: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const RAW_TASK_ID: &str = "raw-task-id-never-on-the-wire";
const PROMPT_MARKER: &str = "prompt-content-never-on-the-wire";
const UPSTREAM_BODY: &str =
    r#"{"model":"baseline-model","output":[],"usage":{"input_tokens":3,"output_tokens":5}}"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TackMode {
    /// Replies after the adapter timeout.
    Slow,
    Unavailable,
    Unauthorized,
    Malformed,
    /// Selects `efficient` while the native target is `capable`.
    Disagree,
    /// Never replies, so every exchange holds the worker until the adapter timeout.
    Hang,
}

/// Sets the token and clears the missing reference exactly once. Every test calls this before
/// it starts a gateway, so no gateway reads the environment while it changes.
fn token_env() -> &'static str {
    static ENV: std::sync::Once = std::sync::Once::new();
    ENV.call_once(|| {
        std::env::set_var(TOKEN_ENV, TOKEN);
        std::env::remove_var(MISSING_ENV);
    });
    TOKEN_ENV
}

struct Tack {
    base: String,
    received: mpsc::UnboundedReceiver<(HeaderMap, serde_json::Value)>,
    task: tokio::task::JoinHandle<()>,
}

async fn tack(mode: TackMode) -> Tack {
    let (sender, received) = mpsc::unbounded_channel();
    let app = Router::new().route(
        "/v1/decide",
        post(move |headers: HeaderMap, body: Bytes| {
            let sender = sender.clone();
            async move {
                let value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                let _ = sender.send((headers, value));
                match mode {
                    TackMode::Slow => {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        (StatusCode::OK, tack_selected("capable")).into_response()
                    }
                    TackMode::Hang => std::future::pending().await,
                    TackMode::Unavailable => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    TackMode::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
                    TackMode::Malformed => (StatusCode::OK, "not-json").into_response(),
                    TackMode::Disagree => {
                        (StatusCode::OK, tack_selected("efficient")).into_response()
                    }
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Tack {
        base: format!("http://{address}"),
        received,
        task,
    }
}

fn tack_selected(label: &str) -> String {
    serde_json::json!({
        "format": "tack-offline-decision-v1",
        "calibrated": true,
        "decisions": {
            "stage": {
                "status": {"status": "selected", "label": label},
                "probabilities": {"capable": 0.05, "efficient": 0.95},
                "top_probability": 0.95,
                "margin": 0.9,
            },
        },
    })
    .to_string()
}

struct Upstream {
    base: String,
    hits: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

async fn upstream() -> Upstream {
    let hits = Arc::new(AtomicUsize::new(0));
    let app = Router::new().fallback(any({
        let hits = Arc::clone(&hits);
        move || {
            let hits = Arc::clone(&hits);
            async move {
                hits.fetch_add(1, Ordering::AcqRel);
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    UPSTREAM_BODY,
                )
            }
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Upstream {
        base: format!("http://{address}"),
        hits,
        task,
    }
}

fn unused_address() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    address
}

/// The policy, registry, kill switch, and enforcement bundle for one observe-mode routed route.
struct Bundle {
    _root: tempfile::TempDir,
    root: PathBuf,
}

impl Bundle {
    fn create() -> Self {
        // The kill-switch reader refuses a symlinked trust root, and the system temp directory
        // can be one.
        let temp = std::env::temp_dir().canonicalize().unwrap();
        let root_dir = tempfile::tempdir_in(temp).unwrap();
        let root = root_dir.path().to_path_buf();
        let kill = root.join("kill");
        fs::create_dir(&kill).unwrap();
        fs::set_permissions(&kill, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(kill.join("state"), b"armed\n").unwrap();
        fs::set_permissions(kill.join("state"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(
            root.join("policy.yaml"),
            "version: 1\nidentities: []\nrules:\n  - name: default\n    default: true\n    require: {supply_class: [public-api, owned]}\n",
        )
        .unwrap();
        fs::write(root.join("registry.json"), r#"{"feed_version":"test","entries":[
          {"id":"baseline","model":"baseline-model","location":"public","attributes":{"class":"public-api","jurisdiction":"us","retention":"none","training_use":false,"cloud_act_exposure":false},"price":{"input_per_mtok_usd":1.0,"output_per_mtok_usd":1.0},"ratings":{"unclassified":0.9}},
          {"id":"candidate","model":"candidate-model","location":"local","attributes":{"class":"owned","jurisdiction":"local","retention":"none","training_use":false,"cloud_act_exposure":false},"price":null,"ratings":{"unclassified":0.9}}
        ]}"#).unwrap();
        fs::write(
            root.join("enforcement.yaml"),
            format!(
                r#"version: 2
global_candidate_in_flight: 1
kill_switch: {{trust_root: {}, relative_path: state}}
actuators: []
routing_profiles:
  - profile_id: stage-main
    kind: stage
    recent_window: 4
    error_threshold: 2
    exploration_threshold: 2
    progress_threshold: 1
    default_target: capable
  - profile_id: stage-unrouted
    kind: stage
    recent_window: 4
    error_threshold: 2
    exploration_threshold: 2
    progress_threshold: 1
    default_target: capable
routes:
  - route_id: route
    method: POST
    path: /v1/responses
    protocol: responses
    workload: {{app: support, resolved_tags: []}}
    mode: observe
    rollout_ppm: 0
    promoted_supply_id: candidate
    actual_supply_id: baseline
    task_class: unclassified
    routing_profile_id: stage-main
"#,
                kill.display()
            ),
        )
        .unwrap();
        Self {
            _root: root_dir,
            root,
        }
    }

    fn config(
        &self,
        name: &str,
        upstream: &str,
        advisory_observe: Option<AdvisoryObserveConfig>,
    ) -> Config {
        Config {
            listen: unused_address().to_string(),
            upstream: upstream.into(),
            upstream_ca_file: None,
            upstream_client_cert_file: None,
            upstream_client_key_file: None,
            actual_supply_id: "baseline".into(),
            policy_bundle: self.root.join("policy.yaml"),
            registry_feed: self.root.join("registry.json"),
            local_endpoints: Vec::new(),
            ledger_dir: self.root.join(format!("ledger-{name}")),
            tco: None,
            attribution: None,
            floors: None,
            enforcement: Some(self.root.join("enforcement.yaml")),
            authority_signing: None,
            promotion_approval: None,
            state_backend: None,
            routing: None,
            switchyard_observe: None,
            advisory_observe,
            trusted_proxy_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
            runtime: RuntimeConfig::default(),
        }
    }
}

fn advisory(base: &str, env: &str, timeout_ms: u64, capacity: usize) -> AdvisoryObserveConfig {
    AdvisoryObserveConfig {
        version: 1,
        protocol: AdvisoryObserveProtocol::TackV1,
        decision_api_url: format!("{base}/v1/decide"),
        profile_id: "stage-main".into(),
        authorization_env: env.into(),
        timeout_ms,
        capable_id: "capable".into(),
        efficient_id: "efficient".into(),
        observation_queue_capacity: capacity,
        remote_acknowledged: false,
        tack_pack_id: None,
        confidence: Some(AdvisoryConfidenceThresholds {
            minimum_top_probability: 0.9,
            minimum_margin: 0.25,
        }),
    }
}

/// The managed recording dependencies that `bowline serve` builds from the same files.
fn managed_deps(config: &Config) -> impl FnMut() -> anyhow::Result<GatewayDeps> + Send {
    let config = config.clone();
    move || {
        let policy = PolicyBundle::from_yaml(&fs::read_to_string(&config.policy_bundle)?)?;
        let registry_source = fs::read_to_string(&config.registry_feed)?;
        let registry = Registry::from_json(&registry_source)?;
        let owned_costs = load_owned_cost_catalog(None, Some(&config.actual_supply_id), &registry)?;
        let writer = spawn_managed_writer(ManagedWriterOptions {
            directory: config.ledger_dir.clone(),
            policy_digest: policy.digest().to_string(),
            registry_digest: "sha256:test-registry".into(),
            attribution_digest: None,
            owned_cost_digest: Some(owned_costs.normalized_digest().to_string()),
            passive_profile_digest: None,
            passive_input_digest: None,
            segment_bytes: config.runtime.ledger_segment_bytes,
            max_segments: config.runtime.ledger_max_segments,
            queue_capacity: config.runtime.writer_queue_capacity,
        })?;
        GatewayDeps::managed_with_provenance(
            policy,
            &registry_source,
            Default::default(),
            owned_costs,
            writer,
        )
    }
}

struct Gateway {
    address: SocketAddr,
    ledger_dir: PathBuf,
    client: reqwest::Client,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Gateway {
    async fn start(config: Config) -> Self {
        let address = config.listen.parse().unwrap();
        let ledger_dir = config.ledger_dir.clone();
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let factory = managed_deps(&config);
        let task = tokio::spawn(serve_with_runtime_factory(config, factory, async move {
            let _ = shutdown_rx.await;
        }));
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(response) = client
                .get(format!("http://{address}/health/ready"))
                .send()
                .await
            {
                if response.status() == StatusCode::OK {
                    break;
                }
            }
            assert!(!task.is_finished(), "gateway exited during startup");
            assert!(
                tokio::time::Instant::now() < deadline,
                "gateway never became ready"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self {
            address,
            ledger_dir,
            client,
            shutdown: Some(shutdown),
            task,
        }
    }

    /// One routed Responses step. The raw task ID and the prompt reach Bowline only.
    async fn step(&self, step_id: u64) -> (u16, Option<String>, Vec<u8>) {
        let response = self
            .client
            .post(format!("http://{}/v1/responses", self.address))
            .header("x-bowline-app", "support")
            .header("x-bowline-task-id", RAW_TASK_ID)
            .header("x-bowline-step-id", step_id.to_string())
            .header("x-bowline-agent-signals", r#"["write"]"#)
            .header("content-type", "application/json")
            .body(
                serde_json::json!({"model": "baseline-model", "input": PROMPT_MARKER}).to_string(),
            )
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|value| value.to_str().unwrap().to_owned());
        (
            status,
            content_type,
            response.bytes().await.unwrap().to_vec(),
        )
    }

    async fn ready(&self) -> (u16, serde_json::Value) {
        let response = self
            .client
            .get(format!("http://{}/health/ready", self.address))
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    }

    async fn status(&self) -> serde_json::Value {
        self.client
            .get(format!("http://{}/health/status", self.address))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn advisory_when(
        &self,
        mut done: impl FnMut(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let advisory = self.status().await["enforcement"]["advisory_observe"].clone();
            if done(&advisory) {
                return advisory;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "advisory telemetry never settled: {advisory}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Stops the gateway and returns its sealed authority records.
    async fn stop(mut self) -> Vec<serde_json::Value> {
        self.shutdown.take().unwrap().send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("gateway stops")
            .unwrap()
            .unwrap();
        authority_records(&self.ledger_dir)
    }
}

fn authority_records(ledger_dir: &Path) -> Vec<serde_json::Value> {
    let runs = fs::read_dir(ledger_dir.join("authority-v2"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(runs.len(), 1, "one authority run per activation");
    let manifest = fs::read_dir(&runs[0])
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("authority-run-") && name.ends_with(".json"))
        })
        .expect("authority run manifest");
    let run = AuthorityLedgerV2::read_validated_authority_run(&manifest).unwrap();
    run.records()
        .iter()
        .map(|record| {
            let mut value = match record {
                AuthorityRecordV2::Decision { decision, .. } => {
                    serde_json::json!({"decision": decision})
                }
                AuthorityRecordV2::Outcome { outcome, .. } => {
                    serde_json::json!({"outcome": outcome})
                }
            };
            strip_run_identity(&mut value);
            value
        })
        .collect()
}

/// Removes only the values that differ between two activations by construction: record IDs,
/// wall-clock times, and digests keyed by each activation's fresh routing-state salt.
fn strip_run_identity(value: &mut serde_json::Value) {
    const RUN_IDENTITY: [&str; 8] = [
        "decision_id",
        "replaces_decision_id",
        "ts_ms",
        "sequence",
        "routing_decision_digest",
        "routing_state_digest",
        "task_reference_digest",
        "duration_ms",
    ];
    match value {
        serde_json::Value::Object(object) => {
            for key in RUN_IDENTITY {
                object.remove(key);
            }
            object.values_mut().for_each(strip_run_identity);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_run_identity),
        _ => {}
    }
}

/// Everything `/health/status` reports except the advisory section itself.
fn status_without_advisory(mut status: serde_json::Value) -> serde_json::Value {
    let enforcement = status["enforcement"].as_object_mut().unwrap();
    assert!(enforcement.contains_key("advisory_observe"));
    enforcement.remove("advisory_observe");
    // Recording counters advance asynchronously; the authority records pin the request count.
    let object = status.as_object_mut().unwrap();
    for key in ["accepted", "recorded", "queue_depth"] {
        object.remove(key);
    }
    status
}

#[derive(Debug, PartialEq)]
struct NativeRun {
    responses: Vec<(u16, Option<String>, Vec<u8>)>,
    upstream_hits: usize,
    ready: (u16, serde_json::Value),
    status: serde_json::Value,
    authority: Vec<serde_json::Value>,
}

async fn native_run(
    bundle: &Bundle,
    name: &str,
    steps: u64,
    advisory_observe: Option<AdvisoryObserveConfig>,
) -> (NativeRun, serde_json::Value) {
    let upstream = upstream().await;
    let gateway = Gateway::start(bundle.config(name, &upstream.base, advisory_observe)).await;
    let mut responses = Vec::new();
    for step in 1..=steps {
        responses.push(gateway.step(step).await);
    }
    let advisory = gateway
        .advisory_when(|advisory| {
            advisory.is_null() || advisory["completed"] == advisory["observed"]
        })
        .await;
    let ready = gateway.ready().await;
    let status = status_without_advisory(gateway.status().await);
    let authority = gateway.stop().await;
    let run = NativeRun {
        responses,
        upstream_hits: upstream.hits.load(Ordering::Acquire),
        ready,
        status,
        authority,
    };
    upstream.task.abort();
    (run, advisory)
}

/// The exact advisory counters a run must report. Unlisted counters must be zero.
fn assert_telemetry(name: &str, advisory: &serde_json::Value, expected: &[(&str, u64)]) {
    const COUNTERS: [&str; 23] = [
        "queued",
        "observed",
        "dropped",
        "completed",
        "agreed",
        "native_capable",
        "native_efficient",
        "proposed_capable",
        "proposed_efficient",
        "proposed_uncertain",
        "quality_accepted",
        "quality_unaccepted",
        "timed_out",
        "invalid_proposal",
        "malformed_response",
        "authentication_failed",
        "unavailable",
        "response_overflow",
        "redirect_rejected",
        "queue_saturated",
        "invalid_task_digest",
        "adapter_version",
        "profile_version",
    ];
    for counter in COUNTERS {
        let want = expected.iter().find(|(key, _)| *key == counter).map_or(
            if counter.ends_with("_version") { 1 } else { 0 },
            |(_, value)| *value,
        );
        assert_eq!(advisory[counter], want, "{name} {counter}: {advisory}");
    }
    assert_eq!(advisory["protocol_kind"], "tack-v1", "{name}");
    assert!(
        advisory["config_digest"]
            .as_str()
            .is_some_and(|digest| digest.starts_with("sha256:")),
        "{name}"
    );
    let text = advisory.to_string();
    for forbidden in [
        TOKEN,
        RAW_TASK_ID,
        PROMPT_MARKER,
        "stage-main",
        "hmac-sha256",
        "task_ref",
    ] {
        assert!(
            !text.contains(forbidden),
            "{name} health leaked {forbidden}"
        );
    }
}

/// Every step sends `["write"]`, so each step in the window is one progress step.
fn assert_content_free_wire(
    name: &str,
    headers: &HeaderMap,
    body: &serde_json::Value,
    step_id: u64,
    window_steps: u64,
) {
    assert_eq!(
        headers.get(header::AUTHORIZATION).unwrap(),
        format!("Bearer {TOKEN}").as_str(),
        "{name}"
    );
    let keys = body
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(keys, ["controls", "questions", "state"], "{name}");
    let state = &body["state"];
    assert_eq!(
        state
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        ["protocol", "recent_window_summary", "signals", "step_id"],
        "{name}"
    );
    assert_eq!(state["protocol"], "responses", "{name}");
    assert_eq!(state["signals"], serde_json::json!(["write"]), "{name}");
    assert_eq!(state["step_id"], step_id, "{name}");
    assert_eq!(
        state["recent_window_summary"],
        serde_json::json!({
            "window_steps": window_steps,
            "progress_steps": window_steps,
            "error_steps": 0,
            "exploration_steps": 0,
            "no_progress_steps": 0,
        }),
        "{name}"
    );
    let text = body.to_string();
    for forbidden in [
        RAW_TASK_ID,
        PROMPT_MARKER,
        "baseline-model",
        "hmac-sha256",
        "task_ref",
        "task_id",
        "x-bowline",
        "support",
        "stage-main",
    ] {
        assert!(!text.contains(forbidden), "{name} wire leaked {forbidden}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advisory_failures_and_disagreement_leave_the_native_gateway_path_unchanged() {
    let env = token_env();
    let bundle = Bundle::create();

    let (baseline, none) = native_run(&bundle, "baseline", 1, None).await;
    assert!(none.is_null(), "an unconfigured adapter reports nothing");
    assert_eq!(baseline.upstream_hits, 1);
    assert_eq!(
        baseline.responses,
        [(
            200,
            Some("application/json".into()),
            UPSTREAM_BODY.as_bytes().to_vec()
        )]
    );
    assert_eq!(baseline.ready.0, 200);
    assert_eq!(baseline.ready.1["ready"], true);
    // The native gateway facts that every advisory run must reproduce.
    assert_eq!(baseline.authority.len(), 2, "{:?}", baseline.authority);
    let decision = &baseline.authority[0]["decision"];
    assert_eq!(decision["target"], "original");
    assert_eq!(decision["mode"], "observe");
    assert_eq!(decision["selection_facts"]["kill_state"], "armed");
    assert_eq!(decision["routing"]["kind"], "decision");
    assert_eq!(decision["routing"]["semantic_target"], "efficient");
    assert_eq!(baseline.authority[1]["outcome"]["actual_dispatch"], 1);
    assert_eq!(baseline.status["ready"], true);
    assert_eq!(baseline.status["enforcement"]["kill_state"], "armed");

    for (mode, timeout_ms, expected) in [
        (
            TackMode::Slow,
            25,
            vec![
                ("timed_out", 1),
                ("observed", 1),
                ("completed", 1),
                ("native_capable", 1),
            ],
        ),
        (
            TackMode::Unavailable,
            250,
            vec![
                ("unavailable", 1),
                ("observed", 1),
                ("completed", 1),
                ("native_capable", 1),
            ],
        ),
        (
            TackMode::Unauthorized,
            250,
            vec![
                ("authentication_failed", 1),
                ("observed", 1),
                ("completed", 1),
                ("native_capable", 1),
            ],
        ),
        (
            TackMode::Malformed,
            250,
            vec![
                ("malformed_response", 1),
                ("observed", 1),
                ("completed", 1),
                ("native_capable", 1),
            ],
        ),
        (
            TackMode::Disagree,
            250,
            vec![
                ("proposed_efficient", 1),
                ("quality_unaccepted", 1),
                ("observed", 1),
                ("completed", 1),
                ("native_capable", 1),
            ],
        ),
    ] {
        let name = format!("{mode:?}").to_lowercase();
        let mut server = tack(mode).await;
        let (run, advisory) = native_run(
            &bundle,
            &name,
            1,
            Some(advisory(&server.base, env, timeout_ms, 8)),
        )
        .await;
        assert_eq!(run, baseline, "{name} changed the native gateway path");
        assert_telemetry(&name, &advisory, &expected);
        let (headers, body) = server.received.try_recv().expect("one observation sent");
        assert_content_free_wire(&name, &headers, &body, 1, 1);
        assert!(
            server.received.try_recv().is_err(),
            "{name} sent more than once"
        );
        server.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advisory_observes_the_routing_window_once_per_committed_step() {
    let env = token_env();
    let bundle = Bundle::create();
    let mut server = tack(TackMode::Disagree).await;
    let upstream = upstream().await;
    let gateway = Gateway::start(bundle.config(
        "window",
        &upstream.base,
        Some(advisory(&server.base, env, 250, 8)),
    ))
    .await;
    for step in 1..=3 {
        assert_eq!(gateway.step(step).await.0, 200, "step {step}");
    }
    // A retry of step 3 replays its committed decision. It still reaches the upstream, but the
    // observer already received that step.
    assert_eq!(gateway.step(3).await.0, 200, "replayed step 3");
    let advisory = gateway
        .advisory_when(|advisory| advisory["completed"] == 3)
        .await;
    assert_telemetry(
        "window",
        &advisory,
        &[
            ("observed", 3),
            ("completed", 3),
            ("native_capable", 3),
            ("proposed_efficient", 3),
            ("quality_unaccepted", 3),
        ],
    );
    // The profile window is 4 steps, so steps 1 to 3 see a window of 1, 2, and 3 steps.
    for step in 1..=3 {
        let (headers, body) = server
            .received
            .try_recv()
            .expect("one observation per committed step");
        assert_content_free_wire("window", &headers, &body, step, step);
    }
    assert!(
        server.received.try_recv().is_err(),
        "the replayed step was observed again"
    );
    assert_eq!(upstream.hits.load(Ordering::Acquire), 4);
    gateway.stop().await;
    server.task.abort();
    upstream.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advisory_queue_saturation_never_degrades_readiness_or_dispatch() {
    let env = token_env();
    let bundle = Bundle::create();
    let mut server = tack(TackMode::Hang).await;
    let upstream = upstream().await;
    let gateway = Gateway::start(bundle.config(
        "saturated",
        &upstream.base,
        Some(advisory(&server.base, env, 1_000, 1)),
    ))
    .await;
    let mut responses = vec![gateway.step(1).await];
    tokio::time::timeout(Duration::from_secs(2), server.received.recv())
        .await
        .expect("the worker sends step 1")
        .unwrap();
    // The worker holds one exchange in flight and the queue holds one more, so the next step
    // overflows. Saturation is counted before the step responds. When the adapter timeout ends
    // an exchange first, the loop sends one more step, so it always stops on the first overflow.
    while gateway.status().await["enforcement"]["advisory_observe"]["queue_saturated"] == 0 {
        let step = responses.len() as u64 + 1;
        assert!(step <= 32, "the advisory queue never saturated");
        responses.push(gateway.step(step).await);
    }
    let steps = responses.len() as u64;
    let saturated = gateway.status().await["enforcement"]["advisory_observe"].clone();
    assert_eq!(saturated["queue_saturated"], 1, "{saturated}");
    assert_eq!(saturated["dropped"], 1, "{saturated}");
    let saturated_ready = gateway.ready().await;

    let advisory = gateway
        .advisory_when(|advisory| advisory["completed"] == steps)
        .await;
    assert_telemetry(
        "saturated",
        &advisory,
        &[
            ("observed", steps),
            ("completed", steps),
            ("dropped", 1),
            ("queue_saturated", 1),
            ("timed_out", steps - 1),
            ("native_capable", steps),
        ],
    );
    let run = NativeRun {
        responses,
        upstream_hits: upstream.hits.load(Ordering::Acquire),
        ready: gateway.ready().await,
        status: status_without_advisory(gateway.status().await),
        authority: gateway.stop().await,
    };
    server.task.abort();
    upstream.task.abort();

    let (baseline, _) = native_run(&bundle, "baseline", steps, None).await;
    assert_eq!(baseline.upstream_hits as u64, steps);
    assert_eq!(saturated_ready, baseline.ready);
    assert_eq!(
        run, baseline,
        "queue saturation changed the native gateway path"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advisory_startup_fails_closed_before_any_authority_side_effect() {
    let env = token_env();
    let bundle = Bundle::create();
    let mut unrouted = advisory("http://127.0.0.1:9", env, 25, 8);
    unrouted.profile_id = "stage-unrouted".into();
    for (name, advisory, expected) in [
        (
            "missing-credential",
            advisory("http://127.0.0.1:9", MISSING_ENV, 25, 8),
            "authorization environment reference is unavailable",
        ),
        (
            "unrouted-profile",
            unrouted,
            "advisory observe profile is not configured for a routed route",
        ),
    ] {
        let config = bundle.config(name, "http://127.0.0.1:9", Some(advisory));
        let listen = config.listen.clone();
        let ledger_dir = config.ledger_dir.clone();
        let factory = managed_deps(&config);
        let error = tokio::time::timeout(
            Duration::from_secs(10),
            serve_with_runtime_factory(config, factory, std::future::pending()),
        )
        .await
        .expect("startup refuses promptly")
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains(expected), "{name}: {message}");
        assert!(!message.contains(TOKEN), "{name} leaked the credential");
        assert!(
            !ledger_dir.join("authority-v2").exists(),
            "{name} created authority evidence before refusing"
        );
        assert!(
            std::net::TcpListener::bind(&listen).is_ok(),
            "{name} bound the gateway listener"
        );
    }
}
