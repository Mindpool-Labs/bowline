//! Loopback integration tests for the observe-only advisory adapter.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use bowline_core::{
    advisory_observe::{
        AdvisoryConfidenceThresholds, AdvisoryObserveConfig, AdvisoryObserveProtocol,
    },
    config::SwitchyardObserveConfig,
    routing::{
        select_stage, RoutingSelection, RoutingSignal, RoutingStep, RoutingTarget,
        StageProfileKind, StageRoutingProfile,
    },
};
use bowline_gateway::{
    advisory_observe::{
        AdvisoryObserveAdapter, AdvisoryObserveHealth, RecentWindowSummary, MAX_RESPONSE_BYTES,
    },
    switchyard_observe::SwitchyardObserveAdapter,
};
use tokio::sync::mpsc;

const TACK_ENV: &str = "BOWLINE_ADVISORY_TEST_TACK_TOKEN";
const SWITCHYARD_ENV: &str = "BOWLINE_ADVISORY_TEST_SWITCHYARD_AUTH";
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SWITCHYARD_AUTH: &str = "Bearer switchyard-fixture-secret";
const TASK_REF: &str =
    "hmac-sha256:00000000000000000000000000000000000000000000000000000000000000aa";
const RAW_TASK_ID: &str = "task-raw-0042";

fn summary() -> RecentWindowSummary {
    RecentWindowSummary {
        window_steps: 4,
        progress_steps: 1,
        error_steps: 2,
        exploration_steps: 1,
        no_progress_steps: 0,
    }
}

fn state_json() -> serde_json::Value {
    serde_json::json!({
        "protocol": "responses",
        "step_id": 7,
        "signals": ["test-failed"],
        "recent_window_summary": {
            "window_steps": 4,
            "progress_steps": 1,
            "error_steps": 2,
            "exploration_steps": 1,
            "no_progress_steps": 0,
        },
    })
}

fn set_credentials() {
    std::env::set_var(TACK_ENV, TOKEN);
    std::env::set_var(SWITCHYARD_ENV, SWITCHYARD_AUTH);
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    Selected(&'static str),
    Uncertain,
    QualityAccepted(&'static str),
    Slow(u64),
    Status(StatusCode),
    Redirect,
    Malformed,
    Overflow,
}

struct Mock {
    mode: Mode,
    captured: mpsc::UnboundedSender<(HeaderMap, serde_json::Value)>,
    redirected_hits: AtomicU64,
}

fn tack_reply(status: serde_json::Value, quality_accepted: bool) -> serde_json::Value {
    serde_json::json!({
        "format": "tack-offline-decision-v1",
        "calibrated": true,
        "prefix_cache_reused": false,
        "decisions": {
            "stage": {
                "status": status,
                "probabilities": {"capable": 0.6, "efficient": 0.4},
                "top_probability": 0.6,
                "margin": 0.2,
                "expected_score": null,
            },
        },
        "confidence": {
            "fit_sha256": "fixture",
            "fit": {"format": "tack-confidence-fit-v1", "quality_accepted": quality_accepted},
        },
    })
}

/// Mirrors the access checks of Tack's local server before it reads a body.
fn tack_access(headers: &HeaderMap, host: &str) -> Result<(), StatusCode> {
    if headers.contains_key(header::ORIGIN)
        || headers.get("host").and_then(|v| v.to_str().ok()) != Some(host)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if token != TOKEN {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

async fn decide(
    State((mock, host)): State<(Arc<Mock>, String)>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    mock.captured.send((headers.clone(), body)).unwrap();
    match mock.mode {
        Mode::Status(status) => return status.into_response(),
        Mode::Redirect => {
            return (
                StatusCode::FOUND,
                [(header::LOCATION, "/v1/redirected")],
                "",
            )
                .into_response()
        }
        _ => {}
    }
    if let Err(status) = tack_access(&headers, &host) {
        return status.into_response();
    }
    match mock.mode {
        Mode::Selected(label) => Json(tack_reply(
            serde_json::json!({"status":"selected","label":label}),
            false,
        ))
        .into_response(),
        Mode::QualityAccepted(label) => Json(tack_reply(
            serde_json::json!({"status":"selected","label":label}),
            true,
        ))
        .into_response(),
        Mode::Uncertain => Json(tack_reply(
            serde_json::json!({"status":"uncertain","reason":"below_margin"}),
            false,
        ))
        .into_response(),
        Mode::Slow(ms) => {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Json(tack_reply(
                serde_json::json!({"status":"selected","label":"capable"}),
                false,
            ))
            .into_response()
        }
        Mode::Malformed => (StatusCode::OK, "not-json").into_response(),
        Mode::Overflow => (StatusCode::OK, "x".repeat(MAX_RESPONSE_BYTES + 1)).into_response(),
        Mode::Status(_) | Mode::Redirect => unreachable!(),
    }
}

struct Server {
    base: String,
    mock: Arc<Mock>,
    captured: mpsc::UnboundedReceiver<(HeaderMap, serde_json::Value)>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn serve(mode: Mode, path: &'static str) -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let (captured_tx, captured) = mpsc::unbounded_channel();
    let mock = Arc::new(Mock {
        mode,
        captured: captured_tx,
        redirected_hits: AtomicU64::new(0),
    });
    let app = Router::new()
        .route(path, post(decide))
        .route(
            "/v1/redirected",
            post(|State((mock, _)): State<(Arc<Mock>, String)>| async move {
                mock.redirected_hits.fetch_add(1, Ordering::AcqRel);
                Json(serde_json::json!({}))
            }),
        )
        .with_state((Arc::clone(&mock), host.clone()));
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Server {
        base: format!("http://{host}"),
        mock,
        captured,
        handle,
    }
}

fn tack_config(base: &str) -> AdvisoryObserveConfig {
    AdvisoryObserveConfig {
        version: 1,
        protocol: AdvisoryObserveProtocol::TackV1,
        decision_api_url: format!("{base}/v1/decide"),
        profile_id: "stage-main".into(),
        authorization_env: TACK_ENV.into(),
        timeout_ms: 250,
        capable_id: "capable".into(),
        efficient_id: "efficient".into(),
        observation_queue_capacity: 4,
        remote_acknowledged: false,
        tack_pack_id: None,
        confidence: Some(AdvisoryConfidenceThresholds {
            minimum_top_probability: 0.9,
            minimum_margin: 0.25,
        }),
    }
}

fn switchyard_config(base: &str) -> AdvisoryObserveConfig {
    AdvisoryObserveConfig {
        protocol: AdvisoryObserveProtocol::SwitchyardV1,
        decision_api_url: format!("{base}/decision"),
        authorization_env: SWITCHYARD_ENV.into(),
        capable_id: "capable-backend".into(),
        efficient_id: "efficient-backend".into(),
        confidence: None,
        ..tack_config(base)
    }
}

fn observe(adapter: &AdvisoryObserveAdapter, native: RoutingTarget) {
    adapter.observe(
        TASK_REF.into(),
        "responses",
        7,
        vec![RoutingSignal::TestFailed],
        summary(),
        native,
    );
}

async fn wait_for(
    adapter: &AdvisoryObserveAdapter,
    mut done: impl FnMut(&AdvisoryObserveHealth) -> bool,
) -> AdvisoryObserveHealth {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let health = adapter.health();
        if done(&health) {
            return health;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "adapter did not settle: {health:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn run_one(mode: Mode, native: RoutingTarget) -> (AdvisoryObserveHealth, Server) {
    set_credentials();
    let server = serve(mode, "/v1/decide").await;
    let adapter = AdvisoryObserveAdapter::new(&tack_config(&server.base)).unwrap();
    observe(&adapter, native);
    let health = wait_for(&adapter, |health| health.completed == 1).await;
    (health, server)
}

fn error_total(health: &AdvisoryObserveHealth) -> u64 {
    health.timed_out
        + health.invalid_proposal
        + health.malformed_response
        + health.authentication_failed
        + health.unavailable
        + health.response_overflow
        + health.redirect_rejected
        + health.queue_saturated
        + health.invalid_task_digest
}

#[tokio::test]
async fn tack_selected_capable_agrees_and_sends_a_content_free_decision_input() {
    let (health, mut server) = run_one(Mode::Selected("capable"), RoutingTarget::Capable).await;
    assert_eq!(health.protocol_kind, "tack-v1");
    assert_eq!(health.proposed_capable, 1);
    assert_eq!(health.agreed, 1);
    assert_eq!(health.quality_unaccepted, 1);
    assert_eq!(health.quality_accepted, 0);
    assert_eq!(error_total(&health), 0);

    let (headers, body) = server.captured.recv().await.unwrap();
    assert_eq!(
        headers.get(header::AUTHORIZATION).unwrap(),
        &format!("Bearer {TOKEN}")
    );
    assert!(headers.get(header::ORIGIN).is_none());
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(
        body.as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>(),
        ["controls", "questions", "state"].into_iter().collect()
    );
    assert_eq!(body["state"], state_json());
    assert_eq!(
        body["questions"]["stage"]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|option| option["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["capable", "efficient"]
    );
    assert_eq!(
        body["controls"],
        serde_json::json!({"stage":{"minimum_top_probability":0.9,"minimum_margin":0.25}})
    );
    let serialized = body.to_string();
    for forbidden in [
        TASK_REF,
        "task_ref",
        "task_id",
        TOKEN,
        "stage-main",
        "native",
        "prompt",
        "messages",
        "input_text",
        "config_digest",
    ] {
        assert!(!serialized.contains(forbidden), "wire leaked {forbidden}");
    }
}

#[tokio::test]
async fn tack_selected_efficient_disagrees_with_capable_native() {
    let (health, _server) = run_one(Mode::Selected("efficient"), RoutingTarget::Capable).await;
    assert_eq!(health.proposed_efficient, 1);
    assert_eq!(health.agreed, 0);
    let (health, _server) = run_one(Mode::Selected("efficient"), RoutingTarget::Efficient).await;
    assert_eq!(health.agreed, 1);
}

#[tokio::test]
async fn tack_uncertain_is_tracked_separately_and_scored_as_capable() {
    let (health, _server) = run_one(Mode::Uncertain, RoutingTarget::Capable).await;
    assert_eq!(health.proposed_uncertain, 1);
    assert_eq!(health.proposed_capable, 0);
    assert_eq!(health.agreed, 1);

    let (health, _server) = run_one(Mode::Uncertain, RoutingTarget::Efficient).await;
    assert_eq!(health.proposed_uncertain, 1);
    assert_eq!(health.proposed_efficient, 0);
    assert_eq!(health.agreed, 0);
    assert_eq!(error_total(&health), 0);
}

#[tokio::test]
async fn tack_quality_accepted_flag_is_captured() {
    let (health, _server) = run_one(Mode::QualityAccepted("capable"), RoutingTarget::Capable).await;
    assert_eq!(health.quality_accepted, 1);
    assert_eq!(health.quality_unaccepted, 0);
}

#[tokio::test]
async fn tack_unmapped_label_is_an_invalid_proposal() {
    let (health, _server) = run_one(Mode::Selected("frontier"), RoutingTarget::Capable).await;
    assert_eq!(health.invalid_proposal, 1);
    assert_eq!(health.agreed, 0);
}

#[tokio::test]
async fn tack_pack_request_posts_the_state_only() {
    set_credentials();
    let mut server = serve(
        Mode::Selected("efficient"),
        "/v1/pack/bowline-stage-observe-v1",
    )
    .await;
    let mut config = tack_config(&server.base);
    config.decision_api_url = format!("{}/v1/pack/bowline-stage-observe-v1", server.base);
    config.tack_pack_id = Some("bowline-stage-observe-v1".into());
    config.confidence = None;
    let adapter = AdvisoryObserveAdapter::new(&config).unwrap();
    observe(&adapter, RoutingTarget::Efficient);
    let health = wait_for(&adapter, |health| health.completed == 1).await;
    assert_eq!(health.proposed_efficient, 1);
    assert_eq!(health.agreed, 1);
    let (_, body) = server.captured.recv().await.unwrap();
    // `tackd` `PackBody` denies unknown fields: the pack ID travels only in the URL path.
    assert_eq!(body, serde_json::json!({ "state": state_json() }));
}

#[tokio::test]
async fn timeout_is_classified() {
    set_credentials();
    let server = serve(Mode::Slow(300), "/v1/decide").await;
    let mut config = tack_config(&server.base);
    config.timeout_ms = 25;
    let adapter = AdvisoryObserveAdapter::new(&config).unwrap();
    observe(&adapter, RoutingTarget::Capable);
    let health = wait_for(&adapter, |health| health.completed == 1).await;
    assert_eq!(health.timed_out, 1);
    assert_eq!(health.proposed_capable + health.proposed_uncertain, 0);
}

#[tokio::test]
async fn unauthorized_and_forbidden_are_authentication_failures() {
    for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
        let (health, _server) = run_one(Mode::Status(status), RoutingTarget::Capable).await;
        assert_eq!(health.authentication_failed, 1, "{status}");
        assert_eq!(health.agreed, 0);
    }
}

#[tokio::test]
async fn wrong_token_is_rejected_by_the_tack_access_check() {
    set_credentials();
    let server = serve(Mode::Selected("capable"), "/v1/decide").await;
    let env = "BOWLINE_ADVISORY_TEST_WRONG_TOKEN";
    std::env::set_var(env, "f".repeat(64));
    let mut config = tack_config(&server.base);
    config.authorization_env = env.into();
    let adapter = AdvisoryObserveAdapter::new(&config).unwrap();
    observe(&adapter, RoutingTarget::Capable);
    let health = wait_for(&adapter, |health| health.completed == 1).await;
    assert_eq!(health.authentication_failed, 1);
}

#[tokio::test]
async fn redirect_is_rejected_and_not_followed() {
    let (health, server) = run_one(Mode::Redirect, RoutingTarget::Capable).await;
    assert_eq!(health.redirect_rejected, 1);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(server.mock.redirected_hits.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn unavailable_malformed_and_overflow_are_classified() {
    let (health, _server) = run_one(
        Mode::Status(StatusCode::SERVICE_UNAVAILABLE),
        RoutingTarget::Capable,
    )
    .await;
    assert_eq!(health.unavailable, 1);
    let (health, _server) = run_one(Mode::Malformed, RoutingTarget::Capable).await;
    assert_eq!(health.malformed_response, 1);
    let (health, _server) = run_one(Mode::Overflow, RoutingTarget::Capable).await;
    assert_eq!(health.response_overflow, 1);
}

#[tokio::test]
async fn connection_refused_is_unavailable() {
    set_credentials();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let adapter = AdvisoryObserveAdapter::new(&tack_config(&base)).unwrap();
    observe(&adapter, RoutingTarget::Capable);
    let health = wait_for(&adapter, |health| health.completed == 1).await;
    assert_eq!(health.unavailable, 1);
}

const PROXY_VARIABLES: [&str; 8] = [
    "ALL_PROXY",
    "all_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// Saves every proxy variable and restores it on drop, also when the test panics.
struct ProxyEnvGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl ProxyEnvGuard {
    fn set(proxy: &str) -> Self {
        let saved = PROXY_VARIABLES
            .iter()
            .map(|&name| (name, std::env::var_os(name)))
            .collect();
        for name in PROXY_VARIABLES {
            if name.eq_ignore_ascii_case("no_proxy") {
                std::env::remove_var(name);
            } else {
                std::env::set_var(name, proxy);
            }
        }
        Self { saved }
    }
}

impl Drop for ProxyEnvGuard {
    fn drop(&mut self) {
        for (name, value) in self.saved.drain(..) {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

#[tokio::test]
async fn ambient_proxy_variables_are_ignored() {
    set_credentials();
    // The decoy counts any connection a proxy-honoring client would open to it.
    let decoy_hits = Arc::new(AtomicU64::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::clone(&decoy_hits);
    let proxy_task = tokio::spawn(async move {
        while let Ok((_socket, _)) = listener.accept().await {
            hits.fetch_add(1, Ordering::AcqRel);
        }
    });
    let guard = ProxyEnvGuard::set(&proxy);
    let mut server = serve(Mode::Selected("capable"), "/v1/decide").await;
    let adapter = AdvisoryObserveAdapter::new(&tack_config(&server.base)).unwrap();
    observe(&adapter, RoutingTarget::Capable);
    let health = wait_for(&adapter, |health| health.completed == 1).await;
    drop(guard);
    assert_eq!(health.proposed_capable, 1, "{health:?}");
    assert!(server.captured.recv().await.is_some());
    assert_eq!(decoy_hits.load(Ordering::Acquire), 0);
    proxy_task.abort();
}

#[tokio::test]
async fn queue_saturation_drops_without_blocking_the_caller() {
    set_credentials();
    let server = serve(Mode::Slow(75), "/v1/decide").await;
    let mut config = tack_config(&server.base);
    config.observation_queue_capacity = 1;
    let adapter = AdvisoryObserveAdapter::new(&config).unwrap();
    let started = std::time::Instant::now();
    for _ in 0..8 {
        observe(&adapter, RoutingTarget::Capable);
    }
    assert!(
        started.elapsed() < Duration::from_millis(50),
        "observe blocked"
    );
    let health = wait_for(&adapter, |health| {
        health.queue_saturated > 0 && health.completed == health.observed
    })
    .await;
    assert_eq!(health.observed, 8);
    assert_eq!(health.native_capable, 8);
    assert!(health.dropped > 0);
    assert_eq!(health.dropped, health.queue_saturated);
    assert_eq!(health.queued, 0);
    assert_eq!(
        health.proposed_capable + health.dropped,
        health.observed,
        "{health:?}"
    );
}

#[tokio::test]
async fn switchyard_v1_parity_with_the_pilot_adapter() {
    set_credentials();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (captured_tx, mut captured) = mpsc::unbounded_channel::<(HeaderMap, serde_json::Value)>();
    let app = Router::new()
        .route(
            "/decision",
            post(
                |State(sender): State<mpsc::UnboundedSender<(HeaderMap, serde_json::Value)>>,
                 headers: HeaderMap,
                 Json(value): Json<serde_json::Value>| async move {
                    sender.send((headers, value)).unwrap();
                    Json(serde_json::json!({"backend_id":"efficient-backend"}))
                },
            ),
        )
        .with_state(captured_tx);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let advisory = AdvisoryObserveAdapter::new(&switchyard_config(&base)).unwrap();
    let pilot = SwitchyardObserveAdapter::new(&SwitchyardObserveConfig {
        version: 1,
        decision_api_url: format!("{base}/decision"),
        profile_id: "stage-main".into(),
        authorization_env: SWITCHYARD_ENV.into(),
        timeout_ms: 250,
        capable_backend_id: "capable-backend".into(),
        efficient_backend_id: "efficient-backend".into(),
        observation_queue_capacity: 4,
        remote_acknowledged: false,
    })
    .unwrap();

    observe(&advisory, RoutingTarget::Efficient);
    let (advisory_headers, advisory_body) = captured.recv().await.unwrap();
    pilot.observe(
        TASK_REF.into(),
        "responses",
        7,
        vec![RoutingSignal::TestFailed],
        RoutingTarget::Efficient,
    );
    let (pilot_headers, pilot_body) = captured.recv().await.unwrap();

    assert_eq!(advisory_body, pilot_body);
    assert_eq!(
        advisory_headers.get(header::AUTHORIZATION),
        pilot_headers.get(header::AUTHORIZATION)
    );
    assert_eq!(
        advisory_headers.get(header::AUTHORIZATION).unwrap(),
        SWITCHYARD_AUTH
    );

    let advisory = wait_for(&advisory, |health| health.completed == 1).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while pilot.health().completed != 1 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let pilot = pilot.health();
    assert_eq!(advisory.protocol_kind, "switchyard-v1");
    for (name, ours, theirs) in [
        ("observed", advisory.observed, pilot.observed),
        ("completed", advisory.completed, pilot.completed),
        ("agreed", advisory.agreed, pilot.agreed),
        (
            "native_efficient",
            advisory.native_efficient,
            pilot.native_efficient,
        ),
        (
            "proposed_efficient",
            advisory.proposed_efficient,
            pilot.proposed_efficient,
        ),
        (
            "proposed_capable",
            advisory.proposed_capable,
            pilot.proposed_capable,
        ),
    ] {
        assert_eq!(ours, theirs, "{name}");
    }
    assert_eq!(advisory.proposed_uncertain, 0);
    assert_eq!(advisory.quality_accepted + advisory.quality_unaccepted, 0);
    server.abort();
}

#[tokio::test]
async fn adapter_refuses_an_unvalidated_or_unavailable_configuration() {
    set_credentials();
    let mut remote = tack_config("http://tack.example");
    remote.remote_acknowledged = false;
    assert!(AdvisoryObserveAdapter::new(&remote).is_err());

    let mut missing = tack_config("http://127.0.0.1:9");
    missing.authorization_env = "BOWLINE_ADVISORY_TEST_MISSING_TOKEN".into();
    std::env::remove_var("BOWLINE_ADVISORY_TEST_MISSING_TOKEN");
    assert!(AdvisoryObserveAdapter::new(&missing).is_err());

    let env = "BOWLINE_ADVISORY_TEST_SPACED_TOKEN";
    std::env::set_var(env, format!("Bearer {TOKEN}"));
    let mut spaced = tack_config("http://127.0.0.1:9");
    spaced.authorization_env = env.into();
    assert!(AdvisoryObserveAdapter::new(&spaced).is_err());

    // `tack-v1` tokens must match the `tackd` grammar: exactly 64 ASCII hex characters.
    for (env, value) in [
        ("BOWLINE_ADVISORY_TEST_SHORT_TOKEN", TOKEN[1..].to_owned()),
        ("BOWLINE_ADVISORY_TEST_LONG_TOKEN", format!("{TOKEN}0")),
        ("BOWLINE_ADVISORY_TEST_NONHEX_TOKEN", "g".repeat(64)),
    ] {
        std::env::set_var(env, value);
        let mut bad = tack_config("http://127.0.0.1:9");
        bad.authorization_env = env.into();
        assert!(AdvisoryObserveAdapter::new(&bad).is_err(), "{env}");
    }
}

#[tokio::test]
async fn a_raw_task_id_is_never_transmitted() {
    set_credentials();
    for (path, make) in [
        (
            "/v1/decide",
            tack_config as fn(&str) -> AdvisoryObserveConfig,
        ),
        ("/decision", switchyard_config),
    ] {
        let mut server = serve(Mode::Selected("capable"), path).await;
        let adapter = AdvisoryObserveAdapter::new(&make(&server.base)).unwrap();
        adapter.observe(
            RAW_TASK_ID.into(),
            "responses",
            7,
            vec![RoutingSignal::TestFailed],
            summary(),
            RoutingTarget::Capable,
        );
        let health = adapter.health();
        assert_eq!(health.invalid_task_digest, 1, "{path}");
        assert_eq!(health.completed, 1, "{path}");
        assert_eq!(health.queued, 0, "{path}");
        // A keyed observation after it is the only request that the server receives.
        observe(&adapter, RoutingTarget::Capable);
        wait_for(&adapter, |health| health.completed == 2).await;
        let (_, body) = server.captured.recv().await.unwrap();
        assert!(!body.to_string().contains(RAW_TASK_ID), "{path}");
        assert!(server.captured.try_recv().is_err(), "{path}");
    }
}

#[tokio::test]
async fn dropping_the_adapter_stops_queued_requests() {
    set_credentials();
    let mut server = serve(Mode::Slow(150), "/v1/decide").await;
    let mut config = tack_config(&server.base);
    config.timeout_ms = 1_000;
    config.observation_queue_capacity = 4;
    let adapter = AdvisoryObserveAdapter::new(&config).unwrap();
    for _ in 0..4 {
        observe(&adapter, RoutingTarget::Capable);
    }
    // The first exchange is in flight once the server captures it.
    server.captured.recv().await.unwrap();
    drop(adapter);
    // Draining the queue would deliver the next request about 150 ms later.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        server.captured.try_recv().is_err(),
        "a queued observation fired after the adapter dropped"
    );
}

fn profile() -> StageRoutingProfile {
    StageRoutingProfile {
        profile_id: "stage-main".into(),
        kind: StageProfileKind::Stage,
        recent_window: 4,
        error_threshold: 2,
        exploration_threshold: 2,
        progress_threshold: 2,
        default_target: RoutingTarget::Capable,
        cache_guard: None,
    }
}

fn native(prior: &[RoutingStep], current: &RoutingStep) -> RoutingSelection {
    select_stage(&profile(), prior, current).unwrap()
}

/// Observe outcomes, successful or failed, never reach the native deterministic selection.
#[tokio::test]
async fn observe_outcomes_never_alter_native_selection() {
    set_credentials();
    let prior = vec![
        RoutingStep {
            signals: vec![RoutingSignal::Write],
        },
        RoutingStep {
            signals: vec![RoutingSignal::TestPassed],
        },
    ];
    let current = RoutingStep {
        signals: vec![RoutingSignal::TestPassed],
    };
    let before = native(&prior, &current);
    assert_eq!(before.target, RoutingTarget::Efficient);
    // `observe` returns unit: no advisory value can flow back into the selection.
    let _: fn(
        &AdvisoryObserveAdapter,
        String,
        &'static str,
        u64,
        Vec<RoutingSignal>,
        RecentWindowSummary,
        RoutingTarget,
    ) = AdvisoryObserveAdapter::observe;

    for mode in [
        Mode::Selected("capable"),
        Mode::Selected("efficient"),
        Mode::Selected("frontier"),
        Mode::Uncertain,
        Mode::QualityAccepted("capable"),
        Mode::Slow(300),
        Mode::Status(StatusCode::UNAUTHORIZED),
        Mode::Status(StatusCode::FORBIDDEN),
        Mode::Status(StatusCode::SERVICE_UNAVAILABLE),
        Mode::Redirect,
        Mode::Malformed,
        Mode::Overflow,
    ] {
        let server = serve(mode, "/v1/decide").await;
        let mut config = tack_config(&server.base);
        config.timeout_ms = 25;
        config.observation_queue_capacity = 1;
        let adapter = AdvisoryObserveAdapter::new(&config).unwrap();
        for _ in 0..3 {
            adapter.observe(
                TASK_REF.into(),
                "responses",
                3,
                current.signals.clone(),
                RecentWindowSummary::default(),
                before.target,
            );
        }
        let health = wait_for(&adapter, |health| health.completed == health.observed).await;
        assert_eq!(health.native_efficient, 3, "{mode:?}");
        assert_eq!(native(&prior, &current), before, "{mode:?}");
    }
}
