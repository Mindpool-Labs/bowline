//! Conformance of the placement API and the stage routing contract with their published JSON
//! schemas. The placement tests serve the real router on a loopback listener. They validate every
//! reference request and every live response, and they pin the golden vectors of
//! `schemas/golden/placement-decision-v1.golden.json` to the live responses.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use bowline_core::{
    config::load_owned_cost_catalog,
    decision::QualityFloors,
    enforcement::EnforcementConfig,
    policy::PolicyBundle,
    routing::{
        select_stage_cache_aware, target_reason_coherent, RoutingReason, RoutingSignal,
        RoutingStep, RoutingTarget, StageCacheGuard, StageProfileKind, StageRoutingProfile,
    },
    supply::Registry,
};
use bowline_gateway::{
    routing_api::{PlacementContext, RoutingApiServer, RoutingApiState},
    routing_state::RoutingStateStore,
    writer::{spawn_managed_writer, ManagedWriter, ManagedWriterOptions},
};
use jsonschema::{Draft, JSONSchema};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const AUTH: &str = "Bearer schema-conformance-secret";
const AUTH_ENV: &str = "BOWLINE_SCHEMA_CONFORMANCE_AUTH";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate lives under workspace root")
        .to_path_buf()
}

fn placement_fixture(name: &str) -> String {
    std::fs::read_to_string(
        workspace_root()
            .join("crates/bowline-gateway/tests/fixtures/placement")
            .join(name),
    )
    .expect("placement fixture is readable")
}

fn schema(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(workspace_root().join("schemas").join(name)).unwrap())
        .unwrap()
}

fn compile(schema: &Value) -> JSONSchema {
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(schema)
        .unwrap_or_else(|error| panic!("schema does not compile: {error}"))
}

/// A validator for one `$defs` entry of a schema document.
fn definition(schema: &Value, name: &str) -> JSONSchema {
    compile(&json!({
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": format!("#/$defs/{name}"),
    }))
}

fn assert_valid(validator: &JSONSchema, value: &Value) {
    if let Err(errors) = validator.validate(value) {
        panic!(
            "{value} failed schema validation: {}",
            errors
                .map(|error| error.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        );
    }
}

fn assert_invalid(validator: &JSONSchema, value: &Value) {
    assert!(
        !validator.is_valid(value),
        "{value} passed schema validation"
    );
}

fn enum_strings(schema: &Value, name: &str) -> Vec<String> {
    schema["$defs"][name]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn schemas_compile_as_draft_2020_12() {
    for name in [
        "placement-decision-v1.schema.json",
        "routing-signals-v1.schema.json",
        "routing-signals-v2.schema.json",
        "placement-decision-v2.schema.json",
    ] {
        let document = schema(name);
        assert_eq!(
            document["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        compile(&document);
        for definition_name in document["$defs"].as_object().unwrap().keys() {
            definition(&document, definition_name);
        }
    }
}

/// An Envoy `ext_proc` filter or a LiteLLM pre-call hook builds the placement request from its
/// own workload metadata and the content-free signal headers.
fn reference_request(fixture: &Value, call: &Value) -> Value {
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
        let signals: Value =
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

async fn post(client: &reqwest::Client, url: &str, body: &Value) -> (u16, Value) {
    let response = client
        .post(url)
        .header("authorization", AUTH)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = response.bytes().await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Writes a fixed task reference key before the store opens, so that a golden vector can pin
/// `task_ref`, `state_digest`, and `decision_id`.
fn seed_routing_state_salt(ledger_dir: &Path, salt: &[u8; 32]) {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    let root = ledger_dir.join("routing-state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("salt"))
        .unwrap()
        .write_all(salt)
        .unwrap();
}

/// The real placement router on a loopback listener, built from the placement fixtures.
struct LivePlacement {
    url: String,
    client: reqwest::Client,
    server: RoutingApiServer,
    writer: ManagedWriter,
    _ledger: tempfile::TempDir,
    _routing: tempfile::TempDir,
}

impl LivePlacement {
    async fn start(routing_state_salt: Option<[u8; 32]>) -> Self {
        std::env::set_var(AUTH_ENV, AUTH);
        let policy = PolicyBundle::from_yaml(&placement_fixture("policy.yaml")).unwrap();
        let registry = Registry::from_json(&placement_fixture("registry.json")).unwrap();
        let registry_digest = format!(
            "sha256:{:x}",
            Sha256::digest(placement_fixture("registry.json").as_bytes())
        );
        let owned_costs =
            load_owned_cost_catalog(Some(&placement_fixture("tco.yaml")), None, &registry).unwrap();
        let ledger = tempfile::tempdir().unwrap();
        let writer = spawn_managed_writer(ManagedWriterOptions {
            directory: ledger.path().to_path_buf(),
            policy_digest: policy.digest().to_owned(),
            registry_digest: registry_digest.clone(),
            attribution_digest: None,
            owned_cost_digest: Some(owned_costs.normalized_digest().to_owned()),
            passive_profile_digest: None,
            passive_input_digest: None,
            segment_bytes: 1024 * 1024,
            max_segments: 8,
            queue_capacity: 1024,
        })
        .unwrap();
        let placement = PlacementContext::new(
            Arc::new(policy),
            Arc::new(registry),
            registry_digest,
            QualityFloors::default(),
            owned_costs,
            writer.clone(),
        )
        .unwrap();
        let validated = EnforcementConfig::from_yaml(&placement_fixture("enforcement.yaml"))
            .unwrap()
            .validate()
            .unwrap();
        let routing = tempfile::tempdir().unwrap();
        if let Some(salt) = &routing_state_salt {
            seed_routing_state_salt(routing.path(), salt);
        }
        let store = Arc::new(RoutingStateStore::open(routing.path(), Default::default()).unwrap());
        if let Some(salt) = &routing_state_salt {
            assert_eq!(store.salt(), salt, "the store keeps the seeded salt");
        }
        let router = RoutingApiState::from_validated(&validated, AUTH_ENV, Some(store), None)
            .unwrap()
            .with_placement(placement)
            .router();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/v1/placement/decision",
            listener.local_addr().unwrap()
        );
        Self {
            url,
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            server: RoutingApiServer::start(listener, router),
            writer,
            _ledger: ledger,
            _routing: routing,
        }
    }

    async fn shutdown(self) {
        drop(self.client);
        self.server.shutdown(Duration::from_secs(2)).await.unwrap();
        self.writer.shutdown(Duration::from_secs(2)).await.unwrap();
    }
}

#[tokio::test]
async fn v2_capabilities_and_review_match_the_published_contracts() {
    let live = LivePlacement::start(None).await;
    for path in ["/v1/placement/capabilities", "/health/capabilities"] {
        let url = live.url.replace("/v1/placement/decision", path);
        assert_eq!(live.client.get(&url).send().await.unwrap().status(), 401);
        let response = live
            .client
            .get(url)
            .header("authorization", AUTH)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let value: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(
            value["supported_signal_schema_versions"],
            json!(["bowline-tack-signals-v1", "bowline-tack-signals-v2"])
        );
    }
    let placement = compile(&schema("placement-decision-v2.schema.json"));
    let routing = compile(&schema("routing-signals-v2.schema.json"));
    let mut request = valid_request();
    request["schema_version"] = json!(2);
    request["stage"]["signals"] = json!(["review-requested"]);
    request["stage"]["prefix_epoch"] = json!(42);
    assert_valid(&placement, &request);
    let (status, body) = post(&live.client, &live.url, &request).await;
    assert_eq!(status, 200);
    assert_valid(&placement, &body);
    assert_eq!(body["stage_decision"]["reason"], "current-review-requested");
    for (target, reason) in [
        ("capable", "current-review-requested"),
        ("efficient", "compaction-epoch-progress"),
    ] {
        assert_valid(&routing, &json!({"target":target,"reason":reason}));
    }
    live.shutdown().await;
}

#[tokio::test]
async fn reference_calls_and_live_responses_conform_to_the_placement_schema() {
    let document = schema("placement-decision-v1.schema.json");
    let root = compile(&document);
    let request_schema = definition(&document, "placementRequest");
    let response_schema = definition(&document, "placementResponse");
    let error_schema = definition(&document, "errorResponse");

    let live = LivePlacement::start(None).await;
    let (client, url) = (&live.client, live.url.as_str());

    let fixture: Value =
        serde_json::from_str(&placement_fixture("envoy-litellm-tack.json")).unwrap();
    let calls = fixture["calls"].as_array().unwrap();
    assert!(!calls.is_empty());
    for call in calls {
        let body = reference_request(&fixture, call);
        assert_valid(&request_schema, &body);
        assert_valid(&root, &body);

        let (status, response) = post(client, url, &body).await;
        assert_eq!(status, 200, "{body} -> {response}");
        assert_valid(&response_schema, &response);
        assert_valid(&root, &response);
        assert_invalid(&request_schema, &response);
        assert_invalid(&response_schema, &body);

        let expect = &call["expect"];
        assert_eq!(response["task_class"], expect["task_class"], "{body}");
        assert_eq!(
            response["recommended_supply_id"],
            expect["recommended_supply_id"]
        );
        assert_eq!(response["unplaceable_reason"], expect["unplaceable_reason"]);
        let stage = &response["stage_decision"];
        assert_eq!(stage["target"], expect["stage_target"], "{body}");
        assert_eq!(stage["reason"], expect["stage_reason"], "{body}");
    }

    // The server and the schema reject the same content-bearing field.
    let mut content = reference_request(&fixture, &calls[0]);
    content["prompt"] = json!("redacted");
    assert_invalid(&request_schema, &content);
    let (status, response) = post(client, url, &content).await;
    assert_eq!(status, 400);
    assert_eq!(response, json!({ "error": "invalid_request" }));
    assert_valid(&error_schema, &response);

    live.shutdown().await;
}

fn golden_vectors() -> Value {
    serde_json::from_slice(
        &std::fs::read(workspace_root().join("schemas/golden/placement-decision-v1.golden.json"))
            .unwrap(),
    )
    .unwrap()
}

fn decode_salt(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "golden salt is 32 bytes of hex");
    let mut salt = [0u8; 32];
    for (index, byte) in salt.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    salt
}

/// Every golden vector is schema-valid, and the live router returns each golden response exactly.
/// The vectors run in order because a stage step depends on the prior steps of its task.
#[tokio::test]
async fn golden_vectors_conform_to_the_schema_and_match_the_live_placement_api() {
    let document = schema("placement-decision-v1.schema.json");
    let root = compile(&document);
    let request_schema = definition(&document, "placementRequest");
    let response_schema = definition(&document, "placementResponse");

    let golden = golden_vectors();
    assert_eq!(golden["golden"], "bowline-placement-decision-golden-v1");
    assert_eq!(
        golden["schema"],
        "schemas/placement-decision-v1.schema.json"
    );
    assert_eq!(
        golden["fixture_dir"],
        "crates/bowline-gateway/tests/fixtures/placement"
    );
    let salt = decode_salt(golden["routing_state_salt_hex"].as_str().unwrap());
    let vectors = golden["vectors"].as_array().unwrap();

    let live = LivePlacement::start(Some(salt)).await;
    let mut mismatches = Vec::new();
    for vector in vectors {
        let request = &vector["request"];
        assert_valid(&request_schema, request);
        assert_valid(&root, request);
        if let Some(stage) = request.get("stage") {
            assert_eq!(stage["route_id"], golden["stage_route_id"]);
        }
        let (status, response) = post(&live.client, &live.url, request).await;
        if status != 200 || response != vector["response"] {
            mismatches.push(format!(
                "{}: live {status} {response} != golden {}",
                vector["name"], vector["response"]
            ));
        }
    }
    live.shutdown().await;
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));

    for vector in vectors {
        let response = &vector["response"];
        assert_valid(&response_schema, response);
        assert_valid(&root, response);
        assert_invalid(&request_schema, response);
        assert_invalid(&response_schema, &vector["request"]);
        assert_eq!(response["authority"], "advisory-only");
    }

    // The set covers a plain placement, a placement with a Tack-projected stage, and an
    // unplaceable floor rejection.
    let any = |predicate: &dyn Fn(&Value) -> bool| vectors.iter().any(predicate);
    assert!(any(&|vector| vector["request"].get("stage").is_none()
        && vector["response"]["stage_decision"].is_null()
        && vector["response"]["recommended_supply_id"].is_string()));
    assert!(any(&|vector| vector["tack"].is_object()
        && vector["response"]["stage_decision"].is_object()
        && vector["response"]["recommended_supply_id"].is_string()));
    assert!(any(&|vector| vector["response"]["stage_decision"]
        ["target"]
        == "efficient"));
    assert!(any(&|vector| vector["response"]["recommended_supply_id"]
        .is_null()
        && vector["response"]["unplaceable_reason"]
            == "no-supply-clears-floor"));
    assert!(any(&|vector| vector["response"]["stage_decision"]
        ["policy_feasible"]
        == false));
}

fn valid_request() -> Value {
    json!({
        "schema_version": 1,
        "workload": {
            "api_key_digest": format!("sha256:{}", "1f".repeat(32)),
            "route": "/v1/chat/completions",
            "app": "billing-agent",
            "team": "payments",
            "environment": "prod",
            "cost_center": "cc-1042",
            "tags": ["batch"]
        },
        "protocol": "chat-completions",
        "declared_task_class": "judgment",
        "est_input_tokens": 12000,
        "est_output_tokens": 800,
        "stage": {
            "route_id": "chat-stage",
            "task_id": "task-1",
            "step_id": 1,
            "signals": ["write"],
            "context_tokens": 12000
        }
    })
}

fn valid_response() -> Value {
    json!({
        "schema_version": 1,
        "decision_id": format!("sha256:{}", "a".repeat(64)),
        "policy_digest": format!("sha256:{}", "b".repeat(64)),
        "registry_digest": format!("sha256:{}", "c".repeat(64)),
        "task_class": "heavy-lifting",
        "floor": 0.55,
        "feasible_supply_ids": ["local/qwen", "public/frontier"],
        "recommended_supply_id": "local/qwen",
        "recommended_est_cost_usd": 0.01,
        "unplaceable_reason": null,
        "stage_decision": {
            "target": "efficient",
            "selected_supply_id": "local/qwen",
            "policy_feasible": true,
            "reason": "recent-progress",
            "state_digest": format!("sha256:{}", "d".repeat(64)),
            "task_ref": format!("hmac-sha256:{}", "e".repeat(64))
        },
        "authority": "advisory-only"
    })
}

fn with(mut value: Value, pointer: &str, replacement: Value) -> Value {
    let (parent, field) = pointer.rsplit_once('/').unwrap();
    value.pointer_mut(parent).unwrap()[field] = replacement;
    value
}

#[test]
fn schemas_reject_content_authority_and_unknown_vocabulary() {
    let placement = schema("placement-decision-v1.schema.json");
    let request = definition(&placement, "placementRequest");
    let response = definition(&placement, "placementResponse");
    assert_valid(&request, &valid_request());
    assert_valid(&response, &valid_response());

    for (pointer, replacement) in [
        ("/prompt", json!("redacted")),
        ("/messages", json!([])),
        ("/response", json!({})),
        ("/api_key", json!("redacted")),
        ("/workload/api_key", json!("redacted")),
        ("/stage/messages", json!([])),
        ("/schema_version", json!(2)),
        ("/protocol", json!("completions")),
        ("/declared_task_class", json!("creative")),
        (
            "/workload/api_key_digest",
            json!(format!("sha256:{}", "A".repeat(64))),
        ),
        ("/workload/route", json!("v1/chat")),
        ("/workload/team", json!("pay ments")),
        ("/workload/tags", json!(vec!["t"; 17])),
        ("/workload/tags", json!(["team:forged"])),
        ("/est_input_tokens", json!(-1)),
        ("/stage/step_id", json!(0)),
        ("/stage/signals", json!(["deploy"])),
        ("/stage/signals", json!(vec!["write"; 33])),
        ("/stage/context_tokens", json!(1.5)),
    ] {
        assert_invalid(&request, &with(valid_request(), pointer, replacement));
    }

    for (pointer, replacement) in [
        ("/authority", json!("enforced")),
        ("/authority", json!("advisory")),
        ("/decision_id", json!("sha256:abc")),
        ("/decision_id", json!(format!("sha256:{}", "A".repeat(64)))),
        ("/decision_id", json!(format!("md5:{}", "a".repeat(64)))),
        ("/prompt", json!("redacted")),
        ("/schema_version", json!(2)),
        ("/unplaceable_reason", json!("no-supply-clears-floor")),
        ("/recommended_supply_id", json!(null)),
        ("/stage_decision/reason", json!("default-capable")),
        ("/stage_decision/target", json!("capable")),
        ("/stage_decision/task_ref", json!("task-1")),
        ("/stage_decision/replayed", json!(false)),
    ] {
        assert_invalid(&response, &with(valid_response(), pointer, replacement));
    }

    let signals = schema("routing-signals-v1.schema.json");
    let envelope = definition(&signals, "signalProjectionEnvelope");
    let root = compile(&signals);
    for valid in [
        json!({ "status": "selected", "signals": ["write", "test-passed"] }),
        json!({ "status": "uncertain", "signals": [] }),
        json!({ "status": "uncertain", "signals": ["no-progress"] }),
        json!({ "status": "uncertain", "signals": ["critical-error"] }),
    ] {
        assert_valid(&envelope, &valid);
        assert_valid(&root, &valid);
    }
    for invalid in [
        json!({ "status": "selected", "signals": ["deploy"] }),
        json!({ "status": "uncertain", "signals": ["write"] }),
        json!({ "status": "uncertain", "signals": ["test-passed"] }),
        json!({ "status": "uncertain", "signals": ["no-progress", "test-passed"] }),
        json!({ "status": "abstained", "signals": [] }),
        json!({ "status": "selected", "signals": vec!["write"; 33] }),
        json!({ "status": "selected", "signals": [], "label": "build" }),
    ] {
        assert_invalid(&envelope, &invalid);
        assert_invalid(&root, &invalid);
    }
}

fn guarded_profile(guard: StageCacheGuard) -> StageRoutingProfile {
    StageRoutingProfile {
        profile_id: "stage-main".into(),
        kind: StageProfileKind::Stage,
        recent_window: 4,
        error_threshold: 2,
        exploration_threshold: 2,
        progress_threshold: 1,
        default_target: RoutingTarget::Capable,
        cache_guard: Some(guard),
    }
}

fn step(signals: &[RoutingSignal]) -> RoutingStep {
    RoutingStep {
        signals: signals.to_vec(),
    }
}

#[test]
fn stage_cache_guards_and_live_outcomes_conform_to_the_routing_signals_schema() {
    let document = schema("routing-signals-v1.schema.json");
    let root = compile(&document);
    let guard_schema = definition(&document, "stageCacheGuard");
    let outcome_schema = definition(&document, "routingOutcome");

    // The schema vocabulary is exactly the serde vocabulary.
    for signal in enum_strings(&document, "routingSignal") {
        serde_json::from_value::<RoutingSignal>(json!(signal)).unwrap();
    }
    assert!(serde_json::from_value::<RoutingSignal>(json!("deploy")).is_err());
    for target in enum_strings(&document, "routingTarget") {
        let target: RoutingTarget = serde_json::from_value(json!(target)).unwrap();
        for reason in enum_strings(&document, "routingReason") {
            let reason: RoutingReason = serde_json::from_value(json!(reason)).unwrap();
            let outcome = json!({ "target": target, "reason": reason });
            assert_eq!(
                outcome_schema.is_valid(&outcome),
                target_reason_coherent(reason, target),
                "{outcome}"
            );
        }
    }

    // The schema bounds are exactly the guard validation bounds.
    let guard = |max_switches_per_task: u32,
                 min_dwell_steps: u32,
                 context: Option<u64>,
                 break_even: Option<u32>| StageCacheGuard {
        max_switches_per_task,
        min_dwell_steps,
        max_switch_context_tokens: context,
        compaction_epoch_guard: None,
        min_break_even_steps: break_even,
    };
    for candidate in [
        guard(4, 1, Some(64_000), None),
        guard(2, 1, Some(64_000), Some(4)),
        guard(1, 64, None, None),
        guard(64, 1, Some(10_000_000), Some(64)),
        guard(0, 1, None, None),
        guard(65, 1, None, None),
        guard(1, 0, None, None),
        guard(1, 65, None, None),
        guard(1, 1, Some(0), None),
        guard(1, 1, Some(10_000_001), None),
        guard(1, 1, None, Some(0)),
        guard(1, 1, None, Some(65)),
    ] {
        let value = serde_json::to_value(candidate).unwrap();
        assert_eq!(
            guard_schema.is_valid(&value),
            candidate.validate().is_ok(),
            "{value}"
        );
    }
    let mut unknown = serde_json::to_value(guard(4, 1, None, None)).unwrap();
    unknown["max_switches"] = json!(4);
    assert_invalid(&guard_schema, &unknown);

    let one_switch = guarded_profile(guard(1, 1, Some(1_000), None));
    let dwell_two = guarded_profile(guard(4, 2, Some(1_000), None));
    for profile in [&one_switch, &dwell_two] {
        let value = serde_json::to_value(profile.cache_guard.unwrap()).unwrap();
        assert_valid(&guard_schema, &value);
        assert_valid(&root, &value);
    }
    let after_switch_back = [
        step(&[RoutingSignal::Write]),
        step(&[RoutingSignal::CriticalError]),
    ];
    let fresh: (&[RoutingStep], &[RoutingTarget]) = (&[], &[]);
    let switched_back: (&[RoutingStep], &[RoutingTarget]) = (
        &after_switch_back,
        &[RoutingTarget::Efficient, RoutingTarget::Capable],
    );
    let cases = [
        (
            &dwell_two,
            fresh,
            RoutingSignal::Write,
            Some(500),
            ("efficient", "recent-progress"),
        ),
        (
            &dwell_two,
            fresh,
            RoutingSignal::CriticalError,
            Some(500),
            ("capable", "current-critical-error"),
        ),
        (
            &dwell_two,
            fresh,
            RoutingSignal::Write,
            Some(5_000),
            ("capable", "switch-context-too-large"),
        ),
        (
            &one_switch,
            switched_back,
            RoutingSignal::Write,
            Some(500),
            ("capable", "switch-budget-exhausted"),
        ),
        (
            &dwell_two,
            switched_back,
            RoutingSignal::Write,
            Some(500),
            ("capable", "switch-dwell-active"),
        ),
    ];
    for (profile, (prior_steps, prior_targets), signal, context, (target, reason)) in cases {
        let selection = select_stage_cache_aware(
            profile,
            prior_steps,
            prior_targets,
            &step(&[signal]),
            context,
            false,
        )
        .unwrap();
        let outcome = serde_json::to_value(&selection).unwrap();
        assert_eq!(outcome, json!({ "target": target, "reason": reason }));
        assert_valid(&outcome_schema, &outcome);
        assert_valid(&root, &outcome);
    }
}
