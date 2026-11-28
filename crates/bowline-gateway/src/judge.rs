use std::{
    sync::{Arc, OnceLock},
    time::Instant,
};

pub use bowline_core::quality::{CanaryPreJudgeConfig, CanaryPreJudgeKind};
use bowline_core::{
    quality::{EvaluatorStatus, ObservedCandidateResponse, QualityCase, QualityRequest},
    quality_run::{
        JudgeErrorCode, JudgeOutcomeEvidence, JudgeTier, PreJudgeDecision, PreJudgeIdentity,
        PreJudgeOutcomeEvidence, PreJudgeUncertainReason,
    },
    supply::{Price, Registry},
};
use futures_util::StreamExt;
use reqwest::{header::HeaderValue, Client};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    canary::{validate_base_url, validate_env_name, validate_id},
    provenance_digest::{
        digest, JUDGE_AUTHORIZATION_REFERENCE_DOMAIN, JUDGE_CONFIG_DOMAIN, JUDGE_ENDPOINT_DOMAIN,
        JUDGE_MODEL_DOMAIN, JUDGE_RUBRIC_DOMAIN, JUDGE_TEMPLATE_DOMAIN, PRE_JUDGE_CONFIG_DOMAIN,
    },
};

pub const MAX_RUBRIC_BYTES: usize = 64 * 1024;
pub const JUDGE_TEMPLATE_VERSION: &str = "bowline-subjective-judge-v1";
pub const JUDGE_SYSTEM_INSTRUCTION: &str = "Bowline subjective quality judge v1. Evaluate only the supplied case, expected value, and candidate result against the rubric. Return exactly one JSON object with only a finite score from 0.0 through 1.0: {\"score\":0.0}. Do not return rationale or prose.";

/// The canary judge stage. The System 2 fields are all present or all absent. They may be
/// absent only when `pre_judge` is present. `Some(value)` serializes exactly as `value`, so a
/// configuration without `pre_judge` keeps its digest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supply_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rubric_file: Option<String>,
    pub required: bool,
    pub send_customer_content: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_threshold: Option<f64>,
    pub concurrency: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_judge: Option<CanaryPreJudgeConfig>,
}

/// The resolved System 2 judge fields.
struct System2Fields<'a> {
    supply_id: &'a str,
    base_url: &'a str,
    authorization_env: &'a str,
    rubric_file: &'a str,
    score_threshold: f64,
    request_timeout_ms: u64,
    max_response_bytes: usize,
}

impl JudgeConfig {
    /// `Ok(None)` when no System 2 judge is configured. `Err` when it is partly configured.
    fn system2(&self) -> Result<Option<System2Fields<'_>>, ()> {
        match (
            &self.supply_id,
            &self.base_url,
            &self.authorization_env,
            &self.rubric_file,
            self.score_threshold,
            self.request_timeout_ms,
            self.max_response_bytes,
        ) {
            (
                Some(supply_id),
                Some(base_url),
                Some(authorization_env),
                Some(rubric_file),
                Some(score_threshold),
                Some(request_timeout_ms),
                Some(max_response_bytes),
            ) => Ok(Some(System2Fields {
                supply_id,
                base_url,
                authorization_env,
                rubric_file,
                score_threshold,
                request_timeout_ms,
                max_response_bytes,
            })),
            (None, None, None, None, None, None, None) => Ok(None),
            _ => Err(()),
        }
    }

    /// True when a System 2 judge is configured.
    pub fn has_system2(&self) -> bool {
        matches!(self.system2(), Ok(Some(_)))
    }
}

#[derive(Clone)]
pub(crate) struct PreparedJudge {
    pub(crate) config: JudgeConfig,
    pub(crate) score_threshold: f64,
    pub(crate) request_timeout_ms: u64,
    pub(crate) max_response_bytes: usize,
    pub(crate) model: String,
    pub(crate) endpoint: String,
    pub(crate) authorization: HeaderValue,
    pub(crate) rubric: String,
    pub(crate) price: Option<Price>,
    pub(crate) model_digest: String,
    pub(crate) rubric_digest: String,
    pub(crate) template_digest: String,
    pub(crate) config_digest: String,
    pub(crate) endpoint_digest: String,
    pub(crate) authorization_reference_digest: String,
}

pub(crate) struct JudgeExecution {
    pub(crate) evidence: JudgeOutcomeEvidence,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct JudgeEgress<'a> {
    request: Value,
    expected: &'a std::collections::BTreeMap<String, Value>,
    candidate_text: &'a Option<String>,
    candidate_tool_calls: &'a [bowline_core::quality::ObservedToolCall],
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScoreResponse {
    score: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JudgeApiResponse {
    choices: Vec<JudgeChoice>,
    usage: JudgeUsage,
    #[serde(default)]
    #[serde(rename = "id")]
    _id: Option<String>,
    #[serde(default)]
    #[serde(rename = "object")]
    _object: Option<String>,
    #[serde(default)]
    #[serde(rename = "created")]
    _created: Option<u64>,
    #[serde(default)]
    #[serde(rename = "model")]
    _model: Option<String>,
    #[serde(default)]
    #[serde(rename = "system_fingerprint")]
    _system_fingerprint: Option<String>,
    #[serde(default)]
    #[serde(rename = "service_tier")]
    _service_tier: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JudgeChoice {
    message: JudgeMessage,
    #[serde(default)]
    #[serde(rename = "index")]
    _index: Option<u64>,
    #[serde(default)]
    #[serde(rename = "finish_reason")]
    _finish_reason: Option<String>,
    #[serde(default)]
    #[serde(rename = "logprobs")]
    _logprobs: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JudgeMessage {
    role: String,
    content: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JudgeUsage {
    #[serde(default)]
    prompt_tokens: Option<u64>,
    #[serde(default)]
    completion_tokens: Option<u64>,
    #[serde(default)]
    input_tokens: Option<u64>,
    #[serde(default)]
    output_tokens: Option<u64>,
    #[serde(default)]
    #[serde(rename = "total_tokens")]
    _total_tokens: Option<u64>,
    #[serde(default)]
    #[serde(rename = "prompt_tokens_details")]
    _prompt_tokens_details: Option<Value>,
    #[serde(default)]
    #[serde(rename = "completion_tokens_details")]
    _completion_tokens_details: Option<Value>,
    #[serde(default)]
    #[serde(rename = "input_tokens_details")]
    _input_tokens_details: Option<Value>,
    #[serde(default)]
    #[serde(rename = "output_tokens_details")]
    _output_tokens_details: Option<Value>,
}

struct ParsedJudgeResponse {
    score: f64,
    input_tokens: u64,
    output_tokens: u64,
}

pub(crate) fn validate_judge_config(
    config: &JudgeConfig,
    global_concurrency: usize,
    wall_time_ms: u64,
) -> Result<(), ()> {
    if !config.send_customer_content
        || config.concurrency == 0
        || config.concurrency > global_concurrency
    {
        return Err(());
    }
    if let Some(pre_judge) = &config.pre_judge {
        if pre_judge.validate().is_err() || pre_judge.request_timeout_ms > wall_time_ms {
            return Err(());
        }
    }
    match config.system2()? {
        None if config.pre_judge.is_none() => Err(()),
        None => Ok(()),
        Some(system2) => {
            if validate_id(system2.supply_id).is_err()
                || validate_env_name(system2.authorization_env).is_err()
                || !safe_relative_file(system2.rubric_file)
                || !system2.score_threshold.is_finite()
                || !(0.0..=1.0).contains(&system2.score_threshold)
                || system2.request_timeout_ms == 0
                || system2.request_timeout_ms > wall_time_ms
                || system2.max_response_bytes == 0
                || system2.max_response_bytes > bowline_core::quality::MAX_RESPONSE_BYTES
                || validate_base_url(system2.base_url, true).is_err()
            {
                return Err(());
            }
            Ok(())
        }
    }
}

/// Prepares the System 2 judge. The caller passes a configuration with a System 2 judge.
pub(crate) fn prepare_judge<F>(
    config: JudgeConfig,
    registry: &Registry,
    rubric_bytes: &[u8],
    mut resolve_env: F,
) -> Result<PreparedJudge, ()>
where
    F: FnMut(&str) -> Option<String>,
{
    if rubric_bytes.is_empty() || rubric_bytes.len() > MAX_RUBRIC_BYTES {
        return Err(());
    }
    let rubric = std::str::from_utf8(rubric_bytes).map_err(|_| ())?;
    if rubric.contains('\0') {
        return Err(());
    }
    let system2 = config.system2()?.ok_or(())?;
    let entry = registry.by_id(system2.supply_id).ok_or(())?;
    let authorization = resolve_env(system2.authorization_env).ok_or(())?;
    if authorization.is_empty()
        || authorization.len() > 8192
        || authorization.contains(['\r', '\n'])
    {
        return Err(());
    }
    let authorization = HeaderValue::from_str(&authorization).map_err(|_| ())?;
    // The System 2 digest excludes the pre-judge block, so a configuration without
    // `pre_judge` keeps its existing digest.
    let normalized = serde_json::to_vec(&JudgeConfig {
        pre_judge: None,
        ..config.clone()
    })
    .map_err(|_| ())?;
    let base_url = system2.base_url.trim_end_matches('/').to_owned();
    let authorization_env = system2.authorization_env.to_owned();
    let score_threshold = system2.score_threshold;
    let request_timeout_ms = system2.request_timeout_ms;
    let max_response_bytes = system2.max_response_bytes;
    Ok(PreparedJudge {
        score_threshold,
        request_timeout_ms,
        max_response_bytes,
        model: entry.model.clone(),
        endpoint: base_url.clone(),
        authorization,
        rubric: rubric.to_owned(),
        price: entry.price,
        model_digest: digest(JUDGE_MODEL_DOMAIN, &[entry.model.as_bytes()]),
        rubric_digest: digest(JUDGE_RUBRIC_DOMAIN, &[rubric_bytes]),
        template_digest: digest(
            JUDGE_TEMPLATE_DOMAIN,
            &[
                JUDGE_TEMPLATE_VERSION.as_bytes(),
                JUDGE_SYSTEM_INSTRUCTION.as_bytes(),
            ],
        ),
        config_digest: digest(JUDGE_CONFIG_DOMAIN, &[&normalized]),
        endpoint_digest: digest(JUDGE_ENDPOINT_DOMAIN, &[base_url.as_bytes()]),
        authorization_reference_digest: digest(
            JUDGE_AUTHORIZATION_REFERENCE_DOMAIN,
            &[authorization_env.as_bytes()],
        ),
        config,
    })
}

pub(crate) fn build_request(
    judge: &PreparedJudge,
    case: &QualityCase,
    observed: &ObservedCandidateResponse,
) -> Result<Value, ()> {
    let request = match &case.request {
        QualityRequest::Chat(request) => serde_json::to_value(request),
        QualityRequest::Responses(request) => serde_json::to_value(request),
    }
    .map_err(|_| ())?;
    let user = serde_json::to_string(&JudgeEgress {
        request,
        expected: &case.expected,
        candidate_text: &observed.text,
        candidate_tool_calls: &observed.tool_calls,
    })
    .map_err(|_| ())?;
    Ok(serde_json::json!({
        "model": judge.model,
        "stream": false,
        "messages": [
            {
                "role": "system",
                "content": format!("{JUDGE_SYSTEM_INSTRUCTION}\n\nRubric:\n{}", judge.rubric)
            },
            {"role": "user", "content": user}
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "bowline_subjective_score_v1",
                "strict": true,
                "schema": {
                    "type": "object",
                    "properties": {"score": {"type": "number", "minimum": 0.0, "maximum": 1.0}},
                    "required": ["score"],
                    "additionalProperties": false
                }
            }
        },
        "max_completion_tokens": 32
    }))
}

pub(crate) async fn execute_judge(
    client: &Client,
    judge: &PreparedJudge,
    case: &QualityCase,
    observed: &ObservedCandidateResponse,
) -> JudgeExecution {
    let started = Instant::now();
    let request = match build_request(judge, case, observed) {
        Ok(request) => request,
        Err(()) => return failed(judge, JudgeErrorCode::InvalidResponse, None, None),
    };
    let url = format!("{}/chat/completions", judge.endpoint.trim_end_matches('/'));
    let response = client
        .post(url)
        .header(reqwest::header::AUTHORIZATION, judge.authorization.clone())
        .json(&request)
        .send()
        .await;
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            let code = if error.is_connect() {
                JudgeErrorCode::Transport
            } else {
                JudgeErrorCode::Disconnect
            };
            return failed(judge, code, None, None);
        }
    };
    if !response.status().is_success() {
        return failed(judge, JudgeErrorCode::HttpStatus, None, None);
    }
    let body = match bounded_body(response, judge.max_response_bytes).await {
        Ok(body) => body,
        Err(code) => return failed(judge, code, None, None),
    };
    let parsed = match parse_response(&body) {
        Some(parsed) => parsed,
        None if parse_usage(&body).is_none() => {
            return failed(judge, JudgeErrorCode::MissingUsage, None, None)
        }
        None => {
            let usage = parse_usage(&body);
            let cost = usage.and_then(|(input, output)| {
                judge.price.map(|price| price_cost(price, input, output))
            });
            return failed(judge, JudgeErrorCode::InvalidResponse, usage, cost);
        }
    };
    let input_tokens = parsed.input_tokens;
    let output_tokens = parsed.output_tokens;
    let score = parsed.score;
    let cost = judge
        .price
        .map(|price| price_cost(price, input_tokens, output_tokens));
    let status = if score >= judge.score_threshold {
        EvaluatorStatus::Pass
    } else {
        EvaluatorStatus::Fail
    };
    let _latency = started.elapsed();
    JudgeExecution {
        evidence: JudgeOutcomeEvidence {
            required: judge.config.required,
            subjective: true,
            status,
            score: Some(score),
            threshold: judge.score_threshold,
            error_code: None,
            input_tokens: Some(input_tokens),
            output_tokens: Some(output_tokens),
            cost_usd: cost,
            judge_tier: None,
            pre_judge: None,
        },
    }
}

pub(crate) fn timeout(judge: &PreparedJudge) -> JudgeExecution {
    failed(judge, JudgeErrorCode::Timeout, None, None)
}

pub(crate) fn scheduler_error(judge: &PreparedJudge) -> JudgeExecution {
    failed(judge, JudgeErrorCode::SchedulerError, None, None)
}

fn failed(
    judge: &PreparedJudge,
    error_code: JudgeErrorCode,
    usage: Option<(u64, u64)>,
    cost_usd: Option<f64>,
) -> JudgeExecution {
    JudgeExecution {
        evidence: JudgeOutcomeEvidence {
            required: judge.config.required,
            subjective: true,
            status: EvaluatorStatus::Error,
            score: None,
            threshold: judge.score_threshold,
            error_code: Some(error_code),
            input_tokens: usage.map(|value| value.0),
            output_tokens: usage.map(|value| value.1),
            cost_usd,
            judge_tier: None,
            pre_judge: None,
        },
    }
}

async fn bounded_body(response: reqwest::Response, max: usize) -> Result<Vec<u8>, JudgeErrorCode> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| JudgeErrorCode::Disconnect)?;
        if body.len().saturating_add(chunk.len()) > max {
            return Err(JudgeErrorCode::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse_response(body: &[u8]) -> Option<ParsedJudgeResponse> {
    let response: JudgeApiResponse = serde_json::from_slice(body).ok()?;
    if response.choices.len() != 1 {
        return None;
    }
    let choice = response.choices.into_iter().next()?;
    if choice.message.role != "assistant" {
        return None;
    }
    let score: ScoreResponse = serde_json::from_str(&choice.message.content).ok()?;
    let score = score
        .score
        .is_finite()
        .then_some(score.score)
        .filter(|score| (0.0..=1.0).contains(score))?;
    let input_tokens = response
        .usage
        .prompt_tokens
        .or(response.usage.input_tokens)?;
    let output_tokens = response
        .usage
        .completion_tokens
        .or(response.usage.output_tokens)?;
    Some(ParsedJudgeResponse {
        score,
        input_tokens,
        output_tokens,
    })
}

fn parse_usage(body: &[u8]) -> Option<(u64, u64)> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let usage = value.get("usage")?;
    let input = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))?
        .as_u64()?;
    let output = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))?
        .as_u64()?;
    Some((input, output))
}

#[cfg(test)]
fn score(body: &[u8]) -> Option<f64> {
    parse_response(body).map(|response| response.score)
}

fn price_cost(price: Price, input: u64, output: u64) -> f64 {
    (input as f64 * price.input_per_mtok_usd + output as f64 * price.output_per_mtok_usd)
        / 1_000_000.0
}

fn safe_relative_file(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && !value.starts_with('/')
        && !value.starts_with('~')
        && !value
            .split(['/', '\\'])
            .any(|part| part.is_empty() || part == "." || part == "..")
}

/// Length of a `tackd` bearer token: 32 bytes as hex.
const TACK_TOKEN_HEX_LEN: usize = 64;
/// Upper bound on the `tackd` `/health` reply.
const MAX_PRE_JUDGE_HEALTH_BYTES: usize = 16 * 1024;
/// Tolerance when the reply's top probability is compared with the selected label.
const PROBABILITY_TOLERANCE: f64 = 1e-9;

/// The prepared local pre-judge. It holds the bearer token, so it never implements `Debug`.
#[derive(Clone)]
pub(crate) struct PreparedPreJudge {
    pub(crate) config: CanaryPreJudgeConfig,
    pub(crate) required: bool,
    pack_url: String,
    health_url: String,
    authorization: HeaderValue,
    client: Client,
    pub(crate) config_digest: String,
    /// Raw lowercase hex identity from `/health`. Set only by `bind_identity`.
    model_identity: Option<String>,
    /// Raw lowercase hex pack digest from the first pack reply after `bind_identity`. Every
    /// clone shares it, so a pack that changes during the run is an identity mismatch.
    pack_sha256: Arc<OnceLock<String>>,
}

/// The classified result of one pre-judge request.
pub(crate) enum PreJudgeResult {
    /// The decision cleared the controls and maps to `Pass` or `Fail`.
    Selected(EvaluatorStatus, PreJudgeOutcomeEvidence),
    Uncertain(PreJudgeOutcomeEvidence),
    Error(PreJudgeOutcomeEvidence),
}

#[derive(Serialize)]
struct PreJudgeControls {
    minimum_top_probability: f64,
    minimum_margin: f64,
}

/// The `tackd` `PackBody`: exactly `state` and `controls`. The pack ID is in the URL path only.
#[derive(Serialize)]
struct PackBody<'a> {
    state: JudgeEgress<'a>,
    controls: std::collections::BTreeMap<&'a str, PreJudgeControls>,
}

/// The `tackd` `PackOutcome` fields that Bowline reads. Other fields are ignored.
#[derive(Deserialize)]
struct PackReply {
    pack_id: String,
    pack_sha256: String,
    calibrated: bool,
    model_identity_sha256: String,
    controls: std::collections::BTreeMap<String, ReplyControls>,
    decisions: std::collections::BTreeMap<String, PackDecision>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplyControls {
    minimum_top_probability: f64,
    minimum_margin: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackDecision {
    status: PackStatus,
    probabilities: std::collections::BTreeMap<String, f64>,
    top_probability: f64,
    margin: f64,
    #[serde(default, rename = "expected_score")]
    _expected_score: Option<f64>,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum PackStatus {
    Selected { label: String },
    Uncertain { reason: PackUncertainReason },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PackUncertainReason {
    CallerAbstained,
    TiedTopLabels,
    BelowProbability,
    BelowMargin,
}

/// The `tackd` `/health` fields that Bowline binds. Other fields are ignored.
#[derive(Deserialize)]
struct TackHealth {
    ready: bool,
    model_identity_sha256: String,
    calibration_fit_sha256: Option<String>,
    quality_accepted: bool,
    loaded_packs: Vec<String>,
}

/// Prepares the pre-judge. The token must match the `tackd` token grammar exactly.
pub(crate) fn prepare_pre_judge<F>(
    judge: &JudgeConfig,
    mut resolve_env: F,
) -> Result<Option<PreparedPreJudge>, ()>
where
    F: FnMut(&str) -> Option<String>,
{
    let Some(config) = judge.pre_judge.clone() else {
        return Ok(None);
    };
    config.validate().map_err(|_| ())?;
    let token = resolve_env(&config.authorization_env).ok_or(())?;
    if token.len() != TACK_TOKEN_HEX_LEN || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(());
    }
    let mut authorization = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| ())?;
    authorization.set_sensitive(true);
    let timeout = std::time::Duration::from_millis(config.request_timeout_ms);
    let client = Client::builder()
        // The validated endpoint is the whole transport boundary. A redirect could move the
        // case content and the bearer to a host that validation never saw.
        .redirect(reqwest::redirect::Policy::none())
        // Ambient proxy variables are a weaker boundary than the validated configuration.
        .no_proxy()
        .connect_timeout(timeout)
        .timeout(timeout)
        .build()
        .map_err(|_| ())?;
    let root = config.base_url.trim_end_matches('/').to_owned();
    let normalized = serde_json::to_vec(judge).map_err(|_| ())?;
    Ok(Some(PreparedPreJudge {
        pack_url: format!("{root}/v1/pack/{}", config.pack_id),
        health_url: format!("{root}/health"),
        required: judge.required,
        authorization,
        client,
        config_digest: digest(PRE_JUDGE_CONFIG_DOMAIN, &[&normalized]),
        model_identity: None,
        pack_sha256: Arc::new(OnceLock::new()),
        config,
    }))
}

impl PreparedPreJudge {
    /// Reads the `tackd` identity once, before the run, so the manifest can bind it. Each
    /// pack reply must then name the same model identity and pack.
    pub(crate) async fn bind_identity(&mut self) -> Result<PreJudgeIdentity, &'static str> {
        let response = self
            .client
            .get(&self.health_url)
            .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
            .send()
            .await
            .map_err(|_| "pre_judge health request failed")?;
        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err("pre_judge authentication failed");
        }
        if !status.is_success() {
            return Err("pre_judge health request was not successful");
        }
        let body = bounded_body(response, MAX_PRE_JUDGE_HEALTH_BYTES)
            .await
            .map_err(|_| "pre_judge health reply is invalid")?;
        let health: TackHealth =
            serde_json::from_slice(&body).map_err(|_| "pre_judge health reply is invalid")?;
        // A pre-judge without a calibration fit has no measured confidence to trust.
        if !health.ready
            || !tack_sha256_hex(&health.model_identity_sha256)
            || !health
                .calibration_fit_sha256
                .as_deref()
                .is_some_and(tack_sha256_hex)
        {
            return Err("pre_judge health reply is invalid");
        }
        if !health.loaded_packs.contains(&self.config.pack_id) {
            return Err("pre_judge pack is not loaded");
        }
        let identity = PreJudgeIdentity {
            model_identity_sha256: format!("sha256:{}", health.model_identity_sha256),
            calibration_fit_sha256: health
                .calibration_fit_sha256
                .map(|fit| format!("sha256:{fit}")),
            quality_accepted: health.quality_accepted,
        };
        self.model_identity = Some(health.model_identity_sha256);
        self.pack_sha256 = Arc::new(OnceLock::new());
        Ok(identity)
    }

    pub(crate) fn identity_bound(&self) -> bool {
        self.model_identity.is_some()
    }

    /// Asks the pre-judge for one case. Every failure is an `Error`, never an escalation.
    pub(crate) async fn execute(
        &self,
        case: &QualityCase,
        observed: &ObservedCandidateResponse,
    ) -> PreJudgeResult {
        let started = Instant::now();
        let result = self.exchange(case, observed).await;
        let latency_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        match result {
            Ok(mut result) => {
                match &mut result {
                    PreJudgeResult::Selected(_, evidence)
                    | PreJudgeResult::Uncertain(evidence)
                    | PreJudgeResult::Error(evidence) => evidence.latency_ms = latency_ms,
                }
                result
            }
            Err(code) => PreJudgeResult::Error(pre_judge_error(code, latency_ms)),
        }
    }

    async fn exchange(
        &self,
        case: &QualityCase,
        observed: &ObservedCandidateResponse,
    ) -> Result<PreJudgeResult, JudgeErrorCode> {
        let bound = self
            .model_identity
            .as_deref()
            .ok_or(JudgeErrorCode::IdentityMismatch)?;
        let request = match &case.request {
            QualityRequest::Chat(request) => serde_json::to_value(request),
            QualityRequest::Responses(request) => serde_json::to_value(request),
        }
        .map_err(|_| JudgeErrorCode::InvalidResponse)?;
        let body = serde_json::to_vec(&PackBody {
            state: JudgeEgress {
                request,
                expected: &case.expected,
                candidate_text: &observed.text,
                candidate_tool_calls: &observed.tool_calls,
            },
            controls: [(
                self.config.question_id.as_str(),
                PreJudgeControls {
                    minimum_top_probability: self.config.minimum_top_probability,
                    minimum_margin: self.config.minimum_margin,
                },
            )]
            .into_iter()
            .collect(),
        })
        .map_err(|_| JudgeErrorCode::InvalidResponse)?;
        if body.len() > bowline_core::quality::MAX_PRE_JUDGE_REQUEST_BYTES {
            return Err(JudgeErrorCode::RequestTooLarge);
        }
        let response = self
            .client
            .post(&self.pack_url)
            .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    JudgeErrorCode::Timeout
                } else if error.is_connect() {
                    JudgeErrorCode::Transport
                } else {
                    JudgeErrorCode::Disconnect
                }
            })?;
        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(JudgeErrorCode::AuthenticationFailed);
        }
        if status.is_redirection() {
            return Err(JudgeErrorCode::RedirectRejected);
        }
        if !status.is_success() {
            return Err(JudgeErrorCode::HttpStatus);
        }
        if response
            .content_length()
            .is_some_and(|length| length > self.config.max_response_bytes as u64)
        {
            return Err(JudgeErrorCode::ResponseTooLarge);
        }
        let body = bounded_body(response, self.config.max_response_bytes).await?;
        self.classify(&body, bound)
    }

    /// Checks the reply against the bound identity and the configured controls. A `Selected`
    /// reply that does not clear the controls is a schema error, never a local decision.
    fn classify(&self, body: &[u8], bound: &str) -> Result<PreJudgeResult, JudgeErrorCode> {
        let mut reply: PackReply =
            serde_json::from_slice(body).map_err(|_| JudgeErrorCode::InvalidResponse)?;
        if !reply.calibrated || !tack_sha256_hex(&reply.pack_sha256) {
            return Err(JudgeErrorCode::InvalidResponse);
        }
        if reply.pack_id != self.config.pack_id
            || reply.model_identity_sha256 != bound
            || *self.pack_sha256.get_or_init(|| reply.pack_sha256.clone()) != reply.pack_sha256
        {
            return Err(JudgeErrorCode::IdentityMismatch);
        }
        let question = self.config.question_id.as_str();
        let decision = reply
            .decisions
            .remove(question)
            .ok_or(JudgeErrorCode::InvalidResponse)?;
        let controls = reply
            .controls
            .get(question)
            .ok_or(JudgeErrorCode::InvalidResponse)?;
        let unit = |value: f64| value.is_finite() && (0.0..=1.0).contains(&value);
        // The effective controls are max(fitted, pack default, caller). They can never be
        // weaker than the configured controls.
        if !unit(controls.minimum_top_probability)
            || !unit(controls.minimum_margin)
            || controls.minimum_top_probability < self.config.minimum_top_probability
            || controls.minimum_margin < self.config.minimum_margin
            || !unit(decision.top_probability)
            || !unit(decision.margin)
            || decision.probabilities.values().any(|value| !unit(*value))
        {
            return Err(JudgeErrorCode::InvalidResponse);
        }
        match decision.status {
            PackStatus::Selected { label } => {
                let status = if label == self.config.pass_label {
                    EvaluatorStatus::Pass
                } else if label == self.config.fail_label {
                    EvaluatorStatus::Fail
                } else {
                    return Err(JudgeErrorCode::InvalidResponse);
                };
                let consistent = decision.probabilities.get(&label).is_some_and(|value| {
                    (value - decision.top_probability).abs() <= PROBABILITY_TOLERANCE
                });
                if !consistent
                    || decision.margin <= 0.0
                    || decision.top_probability < controls.minimum_top_probability
                    || decision.margin < controls.minimum_margin
                {
                    return Err(JudgeErrorCode::InvalidResponse);
                }
                Ok(PreJudgeResult::Selected(
                    status,
                    PreJudgeOutcomeEvidence {
                        decision: PreJudgeDecision::Selected,
                        uncertain_reason: None,
                        top_probability: Some(decision.top_probability),
                        margin: Some(decision.margin),
                        error_code: None,
                        latency_ms: None,
                    },
                ))
            }
            PackStatus::Uncertain { reason } => {
                Ok(PreJudgeResult::Uncertain(PreJudgeOutcomeEvidence {
                    decision: PreJudgeDecision::Uncertain,
                    uncertain_reason: Some(match reason {
                        PackUncertainReason::CallerAbstained => {
                            PreJudgeUncertainReason::CallerAbstained
                        }
                        PackUncertainReason::TiedTopLabels => {
                            PreJudgeUncertainReason::TiedTopLabels
                        }
                        PackUncertainReason::BelowProbability => {
                            PreJudgeUncertainReason::BelowProbability
                        }
                        PackUncertainReason::BelowMargin => PreJudgeUncertainReason::BelowMargin,
                    }),
                    top_probability: Some(decision.top_probability),
                    margin: Some(decision.margin),
                    error_code: None,
                    latency_ms: None,
                }))
            }
        }
    }

    /// Judge evidence for a local outcome: no score, no API tokens, and zero API spend.
    pub(crate) fn local_evidence(
        &self,
        status: EvaluatorStatus,
        error_code: Option<JudgeErrorCode>,
        pre_judge: PreJudgeOutcomeEvidence,
    ) -> JudgeOutcomeEvidence {
        JudgeOutcomeEvidence {
            required: self.required,
            subjective: true,
            status,
            score: None,
            threshold: self.config.minimum_top_probability,
            error_code,
            input_tokens: None,
            output_tokens: None,
            cost_usd: Some(0.0),
            judge_tier: Some(JudgeTier::LocalPreJudge),
            pre_judge: Some(pre_judge),
        }
    }

    /// Judge evidence for a pre-judge that failed before or during its request.
    pub(crate) fn error_evidence(&self, code: JudgeErrorCode) -> JudgeOutcomeEvidence {
        self.local_evidence(
            EvaluatorStatus::Error,
            Some(code),
            pre_judge_error(code, None),
        )
    }
}

fn pre_judge_error(code: JudgeErrorCode, latency_ms: Option<u64>) -> PreJudgeOutcomeEvidence {
    PreJudgeOutcomeEvidence {
        decision: PreJudgeDecision::Error,
        uncertain_reason: None,
        top_probability: None,
        margin: None,
        error_code: Some(code),
        latency_ms,
    }
}

fn tack_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        canary::{
            planned_candidate_requests, prepare_canary_with_rubric, run_canary, CanaryConfig,
            CanaryRunSummary, CandidateConfig, PreparedCanary, PromotionConfig, RunnerConfig,
        },
        quality_writer::{spawn_managed_quality_writer, ManagedQualityWriterOptions},
    };
    use axum::{
        body::Body,
        extract::State,
        http::{HeaderMap, StatusCode},
        response::Response,
        routing::post,
        Json, Router,
    };
    use bowline_core::{
        config::OwnedCostCatalog,
        policy::PolicyBundle,
        quality::{
            assess_promotion, load_quality_dataset, LoadedQualityDataset, PromotionCriteria,
            PromotionInput, PromotionVerdict, PromotionWorkload,
        },
        quality_report::{canonical_outcomes_digest, QualityReport},
        quality_run::{
            QualityAttemptStatus, QualityLedger, QualityOutcome, QualityProvenance,
            QualityRunManifest, QualityRunPlan, QualityRunStore,
        },
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };

    #[derive(Default)]
    struct EndpointState {
        candidate_calls: AtomicUsize,
        judge_calls: AtomicUsize,
        active: AtomicUsize,
        maximum: AtomicUsize,
        judge_active: AtomicUsize,
        judge_maximum: AtomicUsize,
        mode: Mutex<String>,
        judge_requests: Mutex<Vec<Value>>,
        judge_authorizations: Mutex<Vec<String>>,
    }

    struct ActiveGuard {
        state: Arc<EndpointState>,
        judge: bool,
    }

    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.state.active.fetch_sub(1, Ordering::SeqCst);
            if self.judge {
                self.state.judge_active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    async fn candidate_endpoint(
        State(state): State<Arc<EndpointState>>,
        Json(_body): Json<Value>,
    ) -> Response<Body> {
        state.candidate_calls.fetch_add(1, Ordering::SeqCst);
        let active = state.active.fetch_add(1, Ordering::SeqCst) + 1;
        state.maximum.fetch_max(active, Ordering::SeqCst);
        let _active = ActiveGuard {
            state: Arc::clone(&state),
            judge: false,
        };
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        Response::new(Body::from(
            serde_json::to_vec(&serde_json::json!({
                "output":[{"type":"message","content":[{"type":"output_text","text":"wrong"}]}],
                "usage":{"input_tokens":4,"output_tokens":2}
            }))
            .unwrap(),
        ))
    }

    async fn judge_endpoint(
        State(state): State<Arc<EndpointState>>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Response<Body> {
        state.judge_calls.fetch_add(1, Ordering::SeqCst);
        let active = state.active.fetch_add(1, Ordering::SeqCst) + 1;
        state.maximum.fetch_max(active, Ordering::SeqCst);
        let judge_active = state.judge_active.fetch_add(1, Ordering::SeqCst) + 1;
        state
            .judge_maximum
            .fetch_max(judge_active, Ordering::SeqCst);
        let _active = ActiveGuard {
            state: Arc::clone(&state),
            judge: true,
        };
        state.judge_requests.lock().unwrap().push(body);
        state.judge_authorizations.lock().unwrap().push(
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
        );
        let mode = state.mode.lock().unwrap().clone();
        if mode == "timeout" {
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        } else if mode == "slow-pass" {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
        if mode == "http" {
            return Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::empty())
                .unwrap();
        }
        if mode == "oversize" {
            return Response::new(Body::from("x".repeat(20_000)));
        }
        let content = match mode.as_str() {
            "low" => "{\"score\":0.1}",
            "invalid" => "score 0.9 because rationale",
            _ => "{\"score\":0.9}",
        };
        let mut response = serde_json::json!({
            "choices":[{"message":{"role":"assistant","content":content}}]
        });
        if mode != "missing-usage" {
            response["usage"] = serde_json::json!({"prompt_tokens":2,"completion_tokens":1});
        }
        Response::new(Body::from(serde_json::to_vec(&response).unwrap()))
    }

    async fn fake_endpoint() -> (String, Arc<EndpointState>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(EndpointState::default());
        let app = Router::new()
            .route("/v1/responses", post(candidate_endpoint))
            .route("/v1/chat/completions", post(judge_endpoint))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{address}/v1/"), state, task)
    }

    fn registry(judge_price: bool) -> Registry {
        Registry::from_json(
            &serde_json::json!({
                "feed_version":"test",
                "entries":[
                    {"id":"public/candidate","model":"candidate-model","location":"test","attributes":{"class":"public-api","jurisdiction":"us","retention":"none","training_use":false,"cloud_act_exposure":false},"price":{"input_per_mtok_usd":1.0,"output_per_mtok_usd":2.0},"ratings":{},"available":true},
                    {"id":"public/judge","model":"judge-model","location":"test","attributes":{"class":"public-api","jurisdiction":"us","retention":"none","training_use":false,"cloud_act_exposure":false},"price": if judge_price { serde_json::json!({"input_per_mtok_usd":3.0,"output_per_mtok_usd":4.0}) } else { Value::Null },"ratings":{},"available":true}
                ]
            })
            .to_string(),
        )
        .unwrap()
    }

    fn dataset(cases: usize) -> Arc<LoadedQualityDataset> {
        let manifest = b"version: 1\ndataset_id: judge-test\nprotocol: responses\ncases_file: cases.jsonl\ntask_class: mechanical\npolicy_identity:\n  app: support\n  tags: [test]\n";
        let rows = (0..cases)
            .map(|index| serde_json::json!({"case_id":format!("case-{index}"),"request":{"input":format!("prompt-{index}")},"expected":{"answer":"ok"}}).to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let evaluators = b"version: 1\nevaluators:\n  - { id: answer, kind: exact-match, expected_key: answer, required: true }\n";
        Arc::new(load_quality_dataset(manifest, rows.as_bytes(), evaluators).unwrap())
    }

    fn prepared(
        base_url: &str,
        required: bool,
        max_tokens: u64,
        judge_price: bool,
    ) -> PreparedCanary {
        prepare_canary_with_rubric(
            CanaryConfig {
                version: 1,
                candidates: vec![CandidateConfig {
                    supply_id: "public/candidate".into(),
                    base_url: base_url.into(),
                    authorization_env: "BOWLINE_TEST_CANDIDATE_AUTH".into(),
                }],
                runner: RunnerConfig {
                    send_customer_content: false,
                    concurrency: 4,
                    per_candidate_concurrency: 1,
                    max_requests: 100,
                    max_wall_time_ms: 2_000,
                    request_timeout_ms: 500,
                    shutdown_grace_ms: 1_000,
                    max_response_bytes: 65_536,
                    max_observed_tokens: max_tokens,
                    max_observed_cost_usd: 10.0,
                    writer_queue_capacity: 32,
                },
                promotion: PromotionConfig {
                    min_samples: 1,
                    min_pass_rate: 0.0,
                    min_wilson_lower_95: 0.0,
                    max_error_rate: 1.0,
                    max_p95_latency_ms: 2_000,
                    max_age_ms: 60_000,
                },
                judge: Some(JudgeConfig {
                    supply_id: Some("public/judge".into()),
                    base_url: Some(base_url.into()),
                    authorization_env: Some("BOWLINE_TEST_JUDGE_AUTH".into()),
                    rubric_file: Some("rubric.md".into()),
                    required,
                    send_customer_content: true,
                    score_threshold: Some(0.8),
                    concurrency: 1,
                    request_timeout_ms: Some(500),
                    max_response_bytes: Some(16_384),
                    pre_judge: None,
                }),
            },
            &registry(judge_price),
            Some(b"Synthetic rubric only."),
            |_| Some("Bearer synthetic-secret".into()),
        )
        .unwrap()
    }

    fn provenance(data: &LoadedQualityDataset, prepared: &PreparedCanary) -> QualityProvenance {
        provenance_with(data, prepared, None)
    }

    fn provenance_with(
        data: &LoadedQualityDataset,
        prepared: &PreparedCanary,
        pre_judge_identity: Option<bowline_core::quality_run::PreJudgeIdentity>,
    ) -> QualityProvenance {
        let judge = prepared.judge_provenance();
        QualityProvenance {
            dataset_manifest_digest: data.digests.dataset_manifest_digest.clone(),
            cases_digest: data.digests.cases_digest.clone(),
            dataset_digest: data.digests.dataset_digest.clone(),
            evaluator_digest: data.digests.evaluator_digest.clone(),
            candidate_config_digest: prepared.candidate_config_digest.clone(),
            policy_digest: policy().digest().to_owned(),
            registry_digest: format!("sha256:{}", "b".repeat(64)),
            owned_cost_digest: Some(OwnedCostCatalog::default().normalized_digest().to_owned()),
            judge_model_digest: judge.as_ref().map(|value| value.model_digest.clone()),
            judge_rubric_digest: judge.as_ref().map(|value| value.rubric_digest.clone()),
            judge_template_digest: judge.as_ref().map(|value| value.template_digest.clone()),
            judge_config_digest: judge.as_ref().map(|value| value.config_digest.clone()),
            judge_endpoint_digest: judge.as_ref().map(|value| value.endpoint_digest.clone()),
            judge_authorization_reference_digest: judge
                .as_ref()
                .map(|value| value.authorization_reference_digest.clone()),
            pre_judge_config_digest: prepared.pre_judge_config_digest(),
            pre_judge_identity,
        }
    }

    fn policy() -> PolicyBundle {
        PolicyBundle::from_yaml(
            "version: 1\nidentities: []\nrules:\n  - name: default\n    default: true\n    require:\n      supply_class: [public-api]\n",
        )
        .unwrap()
    }

    async fn run_once(
        base_url: &str,
        state: &EndpointState,
        mode: &str,
        required: bool,
        cases: usize,
        max_tokens: u64,
        judge_price: bool,
    ) -> (CanaryRunSummary, bool, Vec<QualityOutcome>) {
        let (summary, incomplete, outcomes, _) = run_once_with_manifest(
            base_url,
            state,
            mode,
            required,
            cases,
            max_tokens,
            judge_price,
        )
        .await;
        (summary, incomplete, outcomes)
    }

    async fn run_once_with_manifest(
        base_url: &str,
        state: &EndpointState,
        mode: &str,
        required: bool,
        cases: usize,
        max_tokens: u64,
        judge_price: bool,
    ) -> (
        CanaryRunSummary,
        bool,
        Vec<QualityOutcome>,
        QualityRunManifest,
    ) {
        *state.mode.lock().unwrap() = mode.into();
        let data = dataset(cases);
        let prepared = prepared(base_url, required, max_tokens, judge_price);
        let candidate_credits = prepared.candidate_request_count(cases).unwrap();
        let judge_credits = prepared.judge_request_count(cases).unwrap();
        let planned = planned_candidate_requests(&prepared, cases).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let writer = spawn_managed_quality_writer(ManagedQualityWriterOptions {
            root: temp.path().join("quality-runs"),
            provenance: provenance(&data, &prepared),
            plan: QualityRunPlan {
                planned_request_upper_bound: planned,
                reserved_candidate_credits: candidate_credits,
                reserved_judge_credits: judge_credits,
                max_age_ms: 60_000,
            },
            queue_capacity: 32,
        })
        .unwrap();
        let directory = writer.directory().to_owned();
        let (summary, incomplete) = run_canary(prepared, data, writer).await.unwrap();
        let outcomes = QualityLedger::read_all(&directory, summary.accepted)
            .unwrap()
            .outcomes;
        let manifest = QualityRunStore::load_manifest(&directory.join("manifest.json")).unwrap();
        (summary, incomplete, outcomes, manifest)
    }

    fn runtime_report_verdict(
        manifest: &QualityRunManifest,
        outcomes: &[QualityOutcome],
        judge_required: bool,
        judge_price: bool,
    ) -> (PromotionVerdict, bowline_core::quality::GateResult) {
        let report = runtime_report(manifest, outcomes, judge_required, judge_price, 1);
        (
            report.candidates[0].assessment.completion_verdict,
            report.candidates[0].assessment.gates.cost,
        )
    }

    fn runtime_report(
        manifest: &QualityRunManifest,
        outcomes: &[QualityOutcome],
        judge_required: bool,
        judge_price: bool,
        cases: usize,
    ) -> QualityReport {
        let data = dataset(cases);
        let registry = registry(judge_price);
        let owned_costs = OwnedCostCatalog::default();
        let overlay = assess_promotion(PromotionInput {
            manifest,
            outcomes,
            gaps: &[],
            policy: &policy(),
            registry: &registry,
            registry_digest: &manifest.provenance.registry_digest,
            owned_costs: &owned_costs,
            workload: &PromotionWorkload {
                app: data.manifest.policy_identity.app.clone(),
                tags: data.manifest.policy_identity.tags.clone(),
            },
            candidate_supply_id: "public/candidate",
            task_class: data.manifest.task_class,
            protocol: data.manifest.protocol,
            dataset_digest: &data.digests.dataset_digest,
            evaluator_digest: &data.digests.evaluator_digest,
            criteria: PromotionCriteria {
                min_samples: 1,
                min_pass_rate: 0.0,
                min_wilson_lower_95: 0.0,
                max_candidate_error_rate: 1.0,
                max_p95_latency_ms: 2_000,
            },
            judge_required,
            as_of_ms: manifest.completed_at_ms.unwrap(),
        })
        .unwrap();
        QualityReport::new(
            manifest,
            vec![overlay],
            manifest.completed_at_ms.unwrap(),
            true,
            judge_required,
            canonical_outcomes_digest(outcomes).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn optional_judge_boundary_is_strict_bounded_and_content_free() {
        let config = JudgeConfig {
            supply_id: Some("public/judge".into()),
            base_url: Some("http://127.0.0.1:2/v1/".into()),
            authorization_env: Some("BOWLINE_TEST_JUDGE_AUTHORIZATION".into()),
            rubric_file: Some("rubric.md".into()),
            required: true,
            send_customer_content: true,
            score_threshold: Some(0.8),
            concurrency: 1,
            request_timeout_ms: Some(500),
            max_response_bytes: Some(16_384),
            pre_judge: None,
        };
        assert!(validate_judge_config(&config, 2, 1_000).is_ok());
        for mutate in [
            |value: &mut JudgeConfig| value.send_customer_content = false,
            |value: &mut JudgeConfig| value.score_threshold = Some(f64::NAN),
            |value: &mut JudgeConfig| value.concurrency = 0,
            |value: &mut JudgeConfig| value.request_timeout_ms = Some(0),
            |value: &mut JudgeConfig| value.max_response_bytes = Some(0),
            |value: &mut JudgeConfig| value.rubric_file = Some("../secret".into()),
            |value: &mut JudgeConfig| value.base_url = Some("https://example.com/token/v1/".into()),
            // A partial System 2 judge, and a judge with neither tier, are both rejected.
            |value: &mut JudgeConfig| value.rubric_file = None,
            |value: &mut JudgeConfig| {
                value.supply_id = None;
                value.base_url = None;
                value.authorization_env = None;
                value.rubric_file = None;
                value.score_threshold = None;
                value.request_timeout_ms = None;
                value.max_response_bytes = None;
            },
        ] {
            let mut invalid = config.clone();
            mutate(&mut invalid);
            assert!(validate_judge_config(&invalid, 2, 1_000).is_err());
        }
        assert!(score(br#"{"id":"judge-1","object":"chat.completion","created":1,"model":"judge-model","system_fingerprint":"fp","service_tier":"default","choices":[{"index":0,"finish_reason":"stop","logprobs":null,"message":{"role":"assistant","content":"{\"score\":0.8}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#).is_some());
        for invalid in [
            br#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"content":"{\"score\":0.8}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"role":"user","content":"{\"score\":0.8}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"role":"system","content":"{\"score\":0.8}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"role":"assistant","content":[{"type":"text","text":"{\"score\":0.8}"}]}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"role":"assistant","content":"{\"score\":0.8}","name":"extra"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"role":"assistant","content":"{\"score\":0.8}"}},{"message":{"role":"assistant","content":"{\"score\":0.8}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"provider_extension":true,"choices":[{"message":{"role":"assistant","content":"{\"score\":0.8}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"role":"assistant","content":"{\"score\":2}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"role":"assistant","content":"{\"score\":0.8,\"rationale\":\"x\"}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#.as_slice(),
        ] {
            assert!(score(invalid).is_none());
        }
        assert!(!format!("{config:?}").contains("Bearer"));
        assert_eq!(config.request_timeout_ms, Some(500));
        assert!(serde_yaml::from_str::<JudgeConfig>(
            "supply_id: x\nbase_url: http://127.0.0.1/v1/\nauthorization_env: AUTH\nrubric_file: r\nrequired: true\nsend_customer_content: true\nscore_threshold: 0.5\nconcurrency: 1\nrequest_timeout_ms: 1\nmax_response_bytes: 1\nunknown: true\n"
        )
        .is_err());
        let first = prepare_judge(config.clone(), &registry(true), b"rubric-a", |_| {
            Some("Bearer first-secret".into())
        })
        .unwrap();
        let second = prepare_judge(config.clone(), &registry(true), b"rubric-b", |_| {
            Some("Bearer second-secret".into())
        })
        .unwrap();
        assert_ne!(first.rubric_digest, second.rubric_digest);
        assert_eq!(first.config_digest, second.config_digest);
        assert_eq!(
            first.authorization_reference_digest,
            second.authorization_reference_digest
        );
        let normalized_judge_config = serde_json::to_vec(&config).unwrap();
        assert_eq!(
            first.config_digest,
            crate::provenance_digest::digest(
                crate::provenance_digest::JUDGE_CONFIG_DOMAIN,
                &[&normalized_judge_config],
            )
        );
        assert_eq!(
            first.model_digest,
            crate::provenance_digest::digest(
                crate::provenance_digest::JUDGE_MODEL_DOMAIN,
                &[first.model.as_bytes()],
            )
        );
        assert_eq!(
            first.template_digest,
            crate::provenance_digest::digest(
                crate::provenance_digest::JUDGE_TEMPLATE_DOMAIN,
                &[
                    JUDGE_TEMPLATE_VERSION.as_bytes(),
                    JUDGE_SYSTEM_INSTRUCTION.as_bytes(),
                ],
            )
        );
        assert_eq!(
            first.rubric_digest,
            crate::provenance_digest::digest(
                crate::provenance_digest::JUDGE_RUBRIC_DOMAIN,
                &[b"rubric-a"],
            )
        );
        assert_eq!(
            first.endpoint_digest,
            crate::provenance_digest::digest(
                crate::provenance_digest::JUDGE_ENDPOINT_DOMAIN,
                &[first.endpoint.as_bytes()],
            )
        );
        assert_eq!(
            first.authorization_reference_digest,
            crate::provenance_digest::digest(
                crate::provenance_digest::JUDGE_AUTHORIZATION_REFERENCE_DOMAIN,
                &[config.authorization_env.as_deref().unwrap().as_bytes()],
            )
        );
        assert!(
            prepare_judge(config.clone(), &registry(true), b"", |_| Some(
                "Bearer x".into()
            ))
            .is_err()
        );
        assert!(prepare_judge(
            config.clone(),
            &registry(true),
            &[b'x'; MAX_RUBRIC_BYTES + 1],
            |_| Some("Bearer x".into())
        )
        .is_err());
        assert!(
            prepare_judge(config.clone(), &registry(true), b"rubric", |_| Some(
                "Bearer x\r\nInjected: y".into()
            ))
            .is_err()
        );
        assert!(prepare_judge(config, &registry(true), b"rubric", |_| None).is_err());
    }

    #[tokio::test]
    async fn judge_runtime_reservation_required_optional_and_budget_matrix() {
        let (base_url, state, server) = fake_endpoint().await;
        let candidate_start = state.candidate_calls.load(Ordering::SeqCst);
        let judge_start = state.judge_calls.load(Ordering::SeqCst);

        let (pass, incomplete, outcomes) =
            run_once(&base_url, &state, "pass", true, 1, 1_000, true).await;
        assert!(!incomplete && pass.candidate_dispatches == 1 && pass.judge_dispatches == 1);
        assert_eq!(pass.unused_judge_credits, 0);
        assert_eq!(
            (pass.candidate_observed_tokens, pass.judge_observed_tokens),
            (6, 3)
        );
        let judged = outcomes[0].judge.as_ref().unwrap();
        assert!(judged.subjective && judged.status == EvaluatorStatus::Pass);
        assert_eq!(
            (judged.input_tokens, judged.output_tokens),
            (Some(2), Some(1))
        );
        assert_eq!(
            outcomes[0].evaluator_outcomes[0].status,
            EvaluatorStatus::Fail
        );

        let (_, _, low) = run_once(&base_url, &state, "low", true, 1, 1_000, true).await;
        assert_eq!(low[0].judge.as_ref().unwrap().status, EvaluatorStatus::Fail);
        let (_, _, required_error) =
            run_once(&base_url, &state, "invalid", true, 1, 1_000, true).await;
        assert_eq!(required_error[0].status, QualityAttemptStatus::JudgeError);
        let (_, optional_incomplete, optional_error) =
            run_once(&base_url, &state, "invalid", false, 1, 1_000, true).await;
        assert!(!optional_incomplete);
        assert_eq!(optional_error[0].status, QualityAttemptStatus::Completed);
        assert_eq!(
            optional_error[0].judge.as_ref().unwrap().status,
            EvaluatorStatus::Error
        );
        let (_, _, missing_usage) =
            run_once(&base_url, &state, "missing-usage", true, 1, 1_000, true).await;
        assert_eq!(missing_usage[0].status, QualityAttemptStatus::JudgeError);
        let (_, _, http_error) = run_once(&base_url, &state, "http", true, 1, 1_000, true).await;
        assert_eq!(http_error[0].status, QualityAttemptStatus::JudgeError);
        let (_, _, timeout_error) =
            run_once(&base_url, &state, "timeout", true, 1, 1_000, true).await;
        assert_eq!(timeout_error[0].status, QualityAttemptStatus::JudgeError);
        let (_, _, oversize_error) =
            run_once(&base_url, &state, "oversize", true, 1, 1_000, true).await;
        assert_eq!(oversize_error[0].status, QualityAttemptStatus::JudgeError);

        let (bounded, bounded_incomplete, bounded_outcomes) =
            run_once(&base_url, &state, "pass", true, 2, 5, true).await;
        assert!(bounded_incomplete && bounded.cancelled);
        assert_eq!(
            (bounded.candidate_dispatches, bounded.judge_dispatches),
            (1, 1)
        );
        assert_eq!(
            (bounded.unused_judge_credits, bounded.cancelled_outcomes),
            (1, 1)
        );
        assert_eq!(
            (
                bounded.candidate_observed_tokens,
                bounded.judge_observed_tokens
            ),
            (6, 3)
        );
        assert_eq!(bounded_outcomes.len(), 2);

        let (_, _, unknown_cost, unknown_manifest) =
            run_once_with_manifest(&base_url, &state, "pass", true, 1, 1_000, false).await;
        assert_eq!(unknown_cost[0].judge.as_ref().unwrap().cost_usd, None);
        assert_eq!(
            runtime_report_verdict(&unknown_manifest, &unknown_cost, true, false),
            (
                PromotionVerdict::CostUnknown,
                bowline_core::quality::GateResult::Unknown
            )
        );
        let (_, _, optional_unknown, optional_unknown_manifest) =
            run_once_with_manifest(&base_url, &state, "pass", false, 1, 1_000, false).await;
        assert_eq!(
            runtime_report_verdict(&optional_unknown_manifest, &optional_unknown, false, false,),
            (
                PromotionVerdict::CostUnknown,
                bowline_core::quality::GateResult::Unknown
            )
        );
        let (_, _, optional_missing_usage, optional_missing_manifest) =
            run_once_with_manifest(&base_url, &state, "missing-usage", false, 1, 1_000, true).await;
        assert_eq!(
            runtime_report_verdict(
                &optional_missing_manifest,
                &optional_missing_usage,
                false,
                true,
            ),
            (
                PromotionVerdict::CostUnknown,
                bowline_core::quality::GateResult::Unknown
            )
        );
        let (concurrent, concurrent_incomplete, _) =
            run_once(&base_url, &state, "slow-pass", true, 4, 1_000, true).await;
        assert!(!concurrent_incomplete);
        assert_eq!(
            (concurrent.candidate_dispatches, concurrent.judge_dispatches),
            (4, 4)
        );
        assert_eq!(state.judge_maximum.load(Ordering::SeqCst), 1);
        assert!(state.maximum.load(Ordering::SeqCst) <= 4);

        let mut reservation = prepared(&base_url, true, 1_000, true);
        reservation.config.runner.max_requests = 1;
        assert!(planned_candidate_requests(&reservation, 1).is_err());
        assert_eq!(
            state.candidate_calls.load(Ordering::SeqCst) - candidate_start,
            16
        );
        assert_eq!(state.judge_calls.load(Ordering::SeqCst) - judge_start, 16);
        assert!(state
            .judge_authorizations
            .lock()
            .unwrap()
            .iter()
            .all(|value| value == "Bearer synthetic-secret"));
        let request = state.judge_requests.lock().unwrap().last().unwrap().clone();
        assert_eq!(request["model"], "judge-model");
        assert_eq!(request["stream"], false);
        let user: Value =
            serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            user.as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            [
                "candidate_text",
                "candidate_tool_calls",
                "expected",
                "request"
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
        let serialized = serde_json::to_string(&outcomes).unwrap();
        for forbidden in ["wrong", "Synthetic rubric", "rationale", "synthetic-secret"] {
            assert!(!serialized.contains(forbidden));
        }
        server.abort();
    }

    const TACK_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TACK_TOKEN_ENV: &str = "BOWLINE_TEST_TACK_TOKEN";
    const PACK_ID: &str = "canary-rubric-v1";

    fn model_hex() -> String {
        "a".repeat(64)
    }

    fn fit_hex() -> String {
        "b".repeat(64)
    }

    #[derive(Default)]
    struct TackState {
        health_calls: AtomicUsize,
        pack_calls: AtomicUsize,
        mode: Mutex<String>,
        bodies: Mutex<Vec<Value>>,
        authorizations: Mutex<Vec<String>>,
        content_types: Mutex<Vec<String>>,
        redirect_to: Mutex<String>,
    }

    fn header(headers: &HeaderMap, name: axum::http::header::HeaderName) -> String {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    async fn tack_health(
        State(state): State<Arc<TackState>>,
        headers: HeaderMap,
    ) -> Response<Body> {
        state.health_calls.fetch_add(1, Ordering::SeqCst);
        if header(&headers, axum::http::header::AUTHORIZATION) != format!("Bearer {TACK_TOKEN}") {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Body::empty())
                .unwrap();
        }
        let mode = state.mode.lock().unwrap().clone();
        let body = serde_json::json!({
            "ready": mode != "health-unready",
            "model_loaded": false,
            "model_identity_sha256": if mode == "health-bad-identity" { "XYZ".to_owned() } else { model_hex() },
            "device": "cpu",
            "quantization": "f32",
            "calibrated": true,
            "calibration_fit_sha256": match mode.as_str() {
                "health-no-fit" => Value::Null,
                "health-bad-fit" => "XYZ".into(),
                _ => fit_hex().into(),
            },
            "quality_accepted": false,
            "loaded_packs": if mode == "health-no-pack" { vec!["other-pack"] } else { vec![PACK_ID] },
            "idle_timeout_secs": 0.0,
            "queue": {"capacity": 8},
            "backend": {"loads": 0},
        });
        Response::new(Body::from(serde_json::to_vec(&body).unwrap()))
    }

    fn pack_reply(
        status: Value,
        top: f64,
        margin: f64,
        controls: (f64, f64),
        model: &str,
    ) -> Value {
        let (pass, fail) = match status["label"].as_str() {
            Some("fail") => (1.0 - top, top),
            _ => (top, 1.0 - top),
        };
        serde_json::json!({
            "pack_id": PACK_ID,
            "pack_sha256": "c".repeat(64),
            "calibrated": true,
            "model_identity_sha256": model,
            "controls": {"verdict": {"minimum_top_probability": controls.0, "minimum_margin": controls.1}},
            "decisions": {
                "verdict": {
                    "status": status,
                    "probabilities": {"pass": pass, "fail": fail},
                    "top_probability": top,
                    "margin": margin,
                    "expected_score": null,
                },
            },
        })
    }

    async fn tack_pack(
        State(state): State<Arc<TackState>>,
        headers: HeaderMap,
        axum::Json(body): axum::Json<Value>,
    ) -> Response<Body> {
        let call = state.pack_calls.fetch_add(1, Ordering::SeqCst);
        state
            .authorizations
            .lock()
            .unwrap()
            .push(header(&headers, axum::http::header::AUTHORIZATION));
        state
            .content_types
            .lock()
            .unwrap()
            .push(header(&headers, axum::http::header::CONTENT_TYPE));
        state.bodies.lock().unwrap().push(body);
        if header(&headers, axum::http::header::AUTHORIZATION) != format!("Bearer {TACK_TOKEN}") {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Body::empty())
                .unwrap();
        }
        let mode = state.mode.lock().unwrap().clone();
        let selected = |label: &str| serde_json::json!({"status": "selected", "label": label});
        let model = model_hex();
        let reply = match mode.as_str() {
            "pass" => pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model),
            "fail" => pack_reply(selected("fail"), 0.95, 0.9, (0.9, 0.25), &model),
            "uncertain" => pack_reply(
                serde_json::json!({"status": "uncertain", "reason": "below_margin"}),
                0.6,
                0.2,
                (0.9, 0.25),
                &model,
            ),
            "identity" => pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &"d".repeat(64)),
            "weak-selected" => pack_reply(selected("pass"), 0.7, 0.4, (0.9, 0.25), &model),
            "weak-controls" => pack_reply(selected("pass"), 0.97, 0.94, (0.5, 0.25), &model),
            "unknown-label" => pack_reply(selected("maybe"), 0.97, 0.94, (0.9, 0.25), &model),
            "uncalibrated" => {
                let mut reply = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
                reply["calibrated"] = false.into();
                reply
            }
            // A daemon that swaps its pack mid-run: consecutive replies name different packs.
            "pack-swap" => {
                let mut reply = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
                if call % 2 == 1 {
                    reply["pack_sha256"] = "e".repeat(64).into();
                }
                reply
            }
            "unauthorized" => {
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(Body::empty())
                    .unwrap()
            }
            "redirect" => {
                return Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header(
                        axum::http::header::LOCATION,
                        state.redirect_to.lock().unwrap().clone(),
                    )
                    .body(Body::empty())
                    .unwrap()
            }
            "http-500" => {
                return Response::builder()
                    .status(StatusCode::UNPROCESSABLE_ENTITY)
                    .body(Body::empty())
                    .unwrap()
            }
            "malformed" => return Response::new(Body::from("not-json")),
            "oversize" => return Response::new(Body::from("x".repeat(8_192))),
            "slow" => {
                tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model)
            }
            _ => Value::Null,
        };
        Response::new(Body::from(serde_json::to_vec(&reply).unwrap()))
    }

    async fn fake_tackd() -> (String, Arc<TackState>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(TackState::default());
        let app = Router::new()
            .route("/health", axum::routing::get(tack_health))
            .route(&format!("/v1/pack/{PACK_ID}"), post(tack_pack))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{address}"), state, task)
    }

    fn pre_judge_config(tack_url: &str) -> CanaryPreJudgeConfig {
        CanaryPreJudgeConfig {
            kind: CanaryPreJudgeKind::TackLocalHttp,
            base_url: tack_url.into(),
            authorization_env: TACK_TOKEN_ENV.into(),
            remote_acknowledged: false,
            pack_id: PACK_ID.into(),
            question_id: "verdict".into(),
            pass_label: "pass".into(),
            fail_label: "fail".into(),
            minimum_top_probability: 0.9,
            minimum_margin: 0.25,
            request_timeout_ms: 300,
            max_response_bytes: 4_096,
        }
    }

    fn tiered_judge(base_url: &str, tack_url: &str, required: bool, system2: bool) -> JudgeConfig {
        JudgeConfig {
            supply_id: system2.then(|| "public/judge".into()),
            base_url: system2.then(|| base_url.into()),
            authorization_env: system2.then(|| "BOWLINE_TEST_JUDGE_AUTH".into()),
            rubric_file: system2.then(|| "rubric.md".into()),
            required,
            send_customer_content: true,
            score_threshold: system2.then_some(0.8),
            concurrency: 1,
            request_timeout_ms: system2.then_some(500),
            max_response_bytes: system2.then_some(16_384),
            pre_judge: Some(pre_judge_config(tack_url)),
        }
    }

    fn resolve_test_env(name: &str) -> Option<String> {
        Some(if name == TACK_TOKEN_ENV {
            TACK_TOKEN.into()
        } else {
            "Bearer synthetic-secret".into()
        })
    }

    fn prepared_tiered(
        base_url: &str,
        tack_url: &str,
        required: bool,
        system2: bool,
    ) -> PreparedCanary {
        let mut config = prepared(base_url, required, 1_000, true).config;
        config.judge = Some(tiered_judge(base_url, tack_url, required, system2));
        prepare_canary_with_rubric(
            config,
            &registry(true),
            system2.then_some(b"Synthetic rubric only.".as_slice()),
            resolve_test_env,
        )
        .unwrap()
    }

    struct TieredRun {
        summary: CanaryRunSummary,
        incomplete: bool,
        outcomes: Vec<QualityOutcome>,
        manifest: QualityRunManifest,
        prepared: PreparedCanary,
    }

    async fn run_tiered(mut prepared: PreparedCanary, cases: usize) -> TieredRun {
        let data = dataset(cases);
        let identity = prepared.bind_pre_judge_identity().await.unwrap();
        let candidate_credits = prepared.candidate_request_count(cases).unwrap();
        let judge_credits = prepared.judge_request_count(cases).unwrap();
        let planned = planned_candidate_requests(&prepared, cases).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let writer = spawn_managed_quality_writer(ManagedQualityWriterOptions {
            root: temp.path().join("quality-runs"),
            provenance: provenance_with(&data, &prepared, identity),
            plan: QualityRunPlan {
                planned_request_upper_bound: planned,
                reserved_candidate_credits: candidate_credits,
                reserved_judge_credits: judge_credits,
                max_age_ms: 60_000,
            },
            queue_capacity: 32,
        })
        .unwrap();
        let directory = writer.directory().to_owned();
        let (summary, incomplete) = run_canary(prepared.clone(), data, writer).await.unwrap();
        let outcomes = QualityLedger::read_all(&directory, summary.accepted)
            .unwrap()
            .outcomes;
        let manifest = QualityRunStore::load_manifest(&directory.join("manifest.json")).unwrap();
        TieredRun {
            summary,
            incomplete,
            outcomes,
            manifest,
            prepared,
        }
    }

    #[test]
    fn judge_config_without_pre_judge_keeps_its_exact_encoding() {
        let legacy = "supply_id: public/judge\nbase_url: http://127.0.0.1:2/v1/\nauthorization_env: BOWLINE_TEST_JUDGE_AUTHORIZATION\nrubric_file: rubric.md\nrequired: true\nsend_customer_content: true\nscore_threshold: 0.8\nconcurrency: 1\nrequest_timeout_ms: 500\nmax_response_bytes: 16384\n";
        let config: JudgeConfig = serde_yaml::from_str(legacy).unwrap();
        assert!(validate_judge_config(&config, 2, 1_000).is_ok());
        // Golden vector: the normalized System 2 encoding, and so its digest, is unchanged.
        assert_eq!(
            serde_json::to_string(&config).unwrap(),
            r#"{"supply_id":"public/judge","base_url":"http://127.0.0.1:2/v1/","authorization_env":"BOWLINE_TEST_JUDGE_AUTHORIZATION","rubric_file":"rubric.md","required":true,"send_customer_content":true,"score_threshold":0.8,"concurrency":1,"request_timeout_ms":500,"max_response_bytes":16384}"#
        );
        let prepared = prepare_judge(config.clone(), &registry(true), b"rubric", |_| {
            Some("Bearer x".into())
        })
        .unwrap();
        assert_eq!(
            prepared.config_digest,
            crate::provenance_digest::digest(
                crate::provenance_digest::JUDGE_CONFIG_DOMAIN,
                &[br#"{"supply_id":"public/judge","base_url":"http://127.0.0.1:2/v1/","authorization_env":"BOWLINE_TEST_JUDGE_AUTHORIZATION","rubric_file":"rubric.md","required":true,"send_customer_content":true,"score_threshold":0.8,"concurrency":1,"request_timeout_ms":500,"max_response_bytes":16384}"#],
            )
        );
        assert!(prepare_pre_judge(&config, resolve_test_env)
            .unwrap()
            .is_none());

        let tiered = format!(
            "{legacy}pre_judge:\n  kind: tack-local-http\n  base_url: http://127.0.0.1:9000\n  authorization_env: BOWLINE_TEST_TACK_TOKEN\n  pack_id: {PACK_ID}\n  question_id: verdict\n  pass_label: pass\n  fail_label: fail\n  minimum_top_probability: 0.90\n  minimum_margin: 0.25\n  request_timeout_ms: 500\n  max_response_bytes: 4096\n"
        );
        let tiered: JudgeConfig = serde_yaml::from_str(&tiered).unwrap();
        assert!(validate_judge_config(&tiered, 2, 1_000).is_ok());
        // The System 2 digest ignores the pre-judge block. The pre-judge digest binds it all.
        let tiered_system2 = prepare_judge(tiered.clone(), &registry(true), b"rubric", |_| {
            Some("Bearer x".into())
        })
        .unwrap();
        assert_eq!(tiered_system2.config_digest, prepared.config_digest);
        let pre_judge = prepare_pre_judge(&tiered, resolve_test_env)
            .unwrap()
            .unwrap();
        assert_eq!(
            pre_judge.config_digest,
            crate::provenance_digest::digest(
                crate::provenance_digest::PRE_JUDGE_CONFIG_DOMAIN,
                &[&serde_json::to_vec(&tiered).unwrap()],
            )
        );
        assert_ne!(pre_judge.config_digest, prepared.config_digest);
        assert!(pre_judge.pack_url.ends_with("/v1/pack/canary-rubric-v1"));
        assert!(pre_judge.authorization.is_sensitive());

        // A pre-judge alone is a complete judge stage.
        let alone = tiered_judge("unused", "http://[::1]:9000/", true, false);
        assert!(validate_judge_config(&alone, 2, 1_000).is_ok());
        assert!(
            prepare_judge(alone.clone(), &registry(true), b"rubric", resolve_test_env).is_err()
        );
        // A pre-judge timeout above the wall-clock budget is rejected.
        assert!(validate_judge_config(&alone, 2, 299).is_err());
        for invalid in [
            "pre_judge:\n  kind: tack-remote\n",
            "pre_judge:\n  kind: tack-local-http\n  base_url: http://127.0.0.1:9000\n  authorization_env: T\n  pack_id: p\n  question_id: q\n  pass_label: a\n  fail_label: b\n  minimum_top_probability: 0.9\n  minimum_margin: 0.2\n  request_timeout_ms: 1\n  max_response_bytes: 1\n  unknown: true\n",
        ] {
            assert!(serde_yaml::from_str::<JudgeConfig>(&format!("{legacy}{invalid}")).is_err());
        }
        // The token must match the `tackd` grammar exactly. A bad token is never sent.
        for token in [
            "short".to_owned(),
            format!("Bearer {TACK_TOKEN}"),
            "g".repeat(64),
            format!("{TACK_TOKEN}0"),
        ] {
            assert!(prepare_pre_judge(&tiered, |_| Some(token.clone())).is_err());
        }
        assert!(prepare_pre_judge(&tiered, |_| None).is_err());
    }

    #[tokio::test]
    async fn pre_judge_selected_skips_system2_and_binds_content_free_provenance() {
        let (base_url, state, server) = fake_endpoint().await;
        let (tack_url, tack, tack_server) = fake_tackd().await;
        *state.mode.lock().unwrap() = "pass".into();
        *tack.mode.lock().unwrap() = "pass".into();
        let judge_start = state.judge_calls.load(Ordering::SeqCst);
        let run = run_tiered(prepared_tiered(&base_url, &tack_url, true, true), 2).await;

        // Zero System 2 egress: no request reached the remote judge.
        assert_eq!(state.judge_calls.load(Ordering::SeqCst) - judge_start, 0);
        assert!(!run.incomplete);
        assert_eq!(run.summary.judge_dispatches, 0);
        assert_eq!(run.summary.unused_judge_credits, 2);
        assert_eq!(run.summary.judge_observed_tokens, 0);
        assert_eq!(run.summary.judge_observed_cost_usd, 0.0);
        assert_eq!(run.manifest.reserved_judge_credits, 2);
        assert!(run.manifest.clean_shutdown && run.manifest.reconciled());
        assert_eq!(tack.health_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tack.pack_calls.load(Ordering::SeqCst), 2);
        for outcome in &run.outcomes {
            assert_eq!(outcome.status, QualityAttemptStatus::Completed);
            let judge = outcome.judge.as_ref().unwrap();
            assert_eq!(judge.judge_tier, Some(JudgeTier::LocalPreJudge));
            assert_eq!(judge.status, EvaluatorStatus::Pass);
            assert_eq!((judge.score, judge.input_tokens), (None, None));
            assert_eq!(judge.cost_usd, Some(0.0));
            let pre = judge.pre_judge.as_ref().unwrap();
            assert_eq!(pre.decision, PreJudgeDecision::Selected);
            assert_eq!((pre.top_probability, pre.margin), (Some(0.97), Some(0.94)));
        }

        // Wire golden vector: the `tackd` `PackBody` is exactly `state` and `controls`.
        let bodies = tack.bodies.lock().unwrap().clone();
        let keys = |value: &Value| {
            value
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
        };
        for body in &bodies {
            assert_eq!(keys(body), ["controls", "state"].map(str::to_owned).into());
            assert_eq!(
                body["controls"],
                serde_json::json!({"verdict": {"minimum_top_probability": 0.9, "minimum_margin": 0.25}})
            );
            assert_eq!(
                keys(&body["state"]),
                [
                    "candidate_text",
                    "candidate_tool_calls",
                    "expected",
                    "request"
                ]
                .map(str::to_owned)
                .into()
            );
            assert!(!body.to_string().contains("Synthetic rubric"));
        }
        assert!(tack
            .authorizations
            .lock()
            .unwrap()
            .iter()
            .all(|value| *value == format!("Bearer {TACK_TOKEN}")));
        assert!(tack
            .content_types
            .lock()
            .unwrap()
            .iter()
            .all(|value| value == "application/json"));

        // Provenance binds the configuration digest and the observed `tackd` identity.
        let provenance = &run.manifest.provenance;
        assert_eq!(
            provenance.pre_judge_config_digest,
            run.prepared.pre_judge_config_digest()
        );
        assert_eq!(
            provenance.pre_judge_config_digest.as_deref(),
            Some(
                crate::provenance_digest::digest(
                    crate::provenance_digest::PRE_JUDGE_CONFIG_DOMAIN,
                    &[&serde_json::to_vec(run.prepared.config.judge.as_ref().unwrap()).unwrap()],
                )
                .as_str()
            )
        );
        assert_eq!(
            provenance.pre_judge_identity,
            Some(bowline_core::quality_run::PreJudgeIdentity {
                model_identity_sha256: format!("sha256:{}", model_hex()),
                calibration_fit_sha256: Some(format!("sha256:{}", fit_hex())),
                quality_accepted: false,
            })
        );
        assert!(provenance.judge_config_digest.is_some());
        let data = dataset(2);
        let offline = provenance_with(&data, &run.prepared, None);
        assert!(offline.configured_eq(provenance));
        assert_ne!(&offline, provenance);

        // The report carries the same provenance, and a zero local cost is a known cost.
        let report = runtime_report(&run.manifest, &run.outcomes, true, true, 2);
        assert_eq!(&report.provenance, provenance);
        let assessment = &report.candidates[0].assessment;
        assert_eq!(
            assessment.gates.cost,
            bowline_core::quality::GateResult::Pass
        );
        assert_eq!(assessment.metrics.judge_cost_usd, Some(0.0));
        assert_eq!(assessment.metrics.quality_sample_count, 2);
        // The fake `tackd` is not quality-accepted, so its local decisions never promote.
        assert_eq!(
            assessment.completion_verdict,
            PromotionVerdict::InsufficientEvidence
        );
        assert!(assessment
            .blockers
            .contains(&bowline_core::quality::PromotionBlocker::PreJudgeNotQualityAccepted));
        let markdown = bowline_core::quality_report::render_quality_markdown(&report);
        assert!(markdown.contains("- Local pre-judge: `true` (quality accepted: `false`)"));
        let serialized = format!(
            "{}{}{}{markdown}",
            serde_json::to_string(&run.outcomes).unwrap(),
            serde_json::to_string(&run.manifest).unwrap(),
            serde_json::to_string(&report).unwrap(),
        );
        for forbidden in [
            "prompt-",
            "wrong",
            "Synthetic rubric",
            "synthetic-secret",
            TACK_TOKEN,
            "probabilities",
        ] {
            assert!(!serialized.contains(forbidden), "{forbidden}");
        }

        *tack.mode.lock().unwrap() = "fail".into();
        let failed = run_tiered(prepared_tiered(&base_url, &tack_url, true, true), 1).await;
        let judge = failed.outcomes[0].judge.as_ref().unwrap();
        assert_eq!(
            (judge.status, judge.judge_tier),
            (EvaluatorStatus::Fail, Some(JudgeTier::LocalPreJudge))
        );
        assert_eq!(failed.outcomes[0].status, QualityAttemptStatus::Completed);
        assert_eq!(state.judge_calls.load(Ordering::SeqCst) - judge_start, 0);
        tack_server.abort();
        server.abort();
    }

    #[tokio::test]
    async fn pre_judge_uncertain_escalates_to_system2_or_records_inconclusive() {
        let (base_url, state, server) = fake_endpoint().await;
        let (tack_url, tack, tack_server) = fake_tackd().await;
        *state.mode.lock().unwrap() = "pass".into();
        *tack.mode.lock().unwrap() = "uncertain".into();
        let judge_start = state.judge_calls.load(Ordering::SeqCst);
        let run = run_tiered(prepared_tiered(&base_url, &tack_url, true, true), 2).await;
        assert_eq!(state.judge_calls.load(Ordering::SeqCst) - judge_start, 2);
        assert_eq!(
            (
                run.summary.judge_dispatches,
                run.summary.unused_judge_credits
            ),
            (2, 0)
        );
        assert_eq!(run.summary.judge_observed_tokens, 6);
        assert!(run.manifest.clean_shutdown && run.manifest.reconciled());
        for outcome in &run.outcomes {
            assert_eq!(outcome.status, QualityAttemptStatus::Completed);
            let judge = outcome.judge.as_ref().unwrap();
            assert_eq!(judge.judge_tier, Some(JudgeTier::System2));
            assert_eq!(
                (judge.status, judge.score),
                (EvaluatorStatus::Pass, Some(0.9))
            );
            assert_eq!(judge.threshold, 0.8);
            let pre = judge.pre_judge.as_ref().unwrap();
            assert_eq!(pre.decision, PreJudgeDecision::Uncertain);
            assert_eq!(
                pre.uncertain_reason,
                Some(bowline_core::quality_run::PreJudgeUncertainReason::BelowMargin)
            );
        }

        // Without a System 2 judge, an uncertain case is inconclusive and reserves no credit.
        let alone = run_tiered(prepared_tiered(&base_url, &tack_url, true, false), 2).await;
        assert_eq!(state.judge_calls.load(Ordering::SeqCst) - judge_start, 2);
        assert_eq!(alone.manifest.reserved_judge_credits, 0);
        assert_eq!(alone.summary.judge_dispatches, 0);
        assert!(alone.manifest.clean_shutdown && alone.manifest.reconciled());
        assert!(alone.manifest.provenance.judge_config_digest.is_none());
        assert!(alone.manifest.provenance.pre_judge_config_digest.is_some());
        for outcome in &alone.outcomes {
            assert_eq!(outcome.status, QualityAttemptStatus::JudgeError);
            let judge = outcome.judge.as_ref().unwrap();
            assert_eq!(judge.error_code, Some(JudgeErrorCode::Inconclusive));
            assert_eq!(judge.judge_tier, Some(JudgeTier::LocalPreJudge));
        }
        let report = runtime_report(&alone.manifest, &alone.outcomes, true, true, 2);
        assert_eq!(
            report.candidates[0].assessment.completion_verdict,
            PromotionVerdict::InsufficientEvidence
        );
        assert!(report.candidates[0]
            .assessment
            .blockers
            .contains(&bowline_core::quality::PromotionBlocker::PreJudgeWithoutSystem2));
        let optional = run_tiered(prepared_tiered(&base_url, &tack_url, false, false), 1).await;
        assert_eq!(optional.outcomes[0].status, QualityAttemptStatus::Completed);
        assert_eq!(
            optional.outcomes[0].judge.as_ref().unwrap().status,
            EvaluatorStatus::Error
        );
        tack_server.abort();
        server.abort();
    }

    #[tokio::test]
    async fn pre_judge_failures_never_fall_back_to_system2() {
        let (base_url, state, server) = fake_endpoint().await;
        let (tack_url, tack, tack_server) = fake_tackd().await;
        *state.mode.lock().unwrap() = "pass".into();
        // A followed redirect would reach the System 2 judge endpoint and count a call.
        *tack.redirect_to.lock().unwrap() = format!("{base_url}chat/completions");
        let judge_start = state.judge_calls.load(Ordering::SeqCst);
        for (mode, code) in [
            ("unauthorized", JudgeErrorCode::AuthenticationFailed),
            ("redirect", JudgeErrorCode::RedirectRejected),
            ("http-500", JudgeErrorCode::HttpStatus),
            ("malformed", JudgeErrorCode::InvalidResponse),
            ("oversize", JudgeErrorCode::ResponseTooLarge),
            ("identity", JudgeErrorCode::IdentityMismatch),
            ("weak-selected", JudgeErrorCode::InvalidResponse),
            ("weak-controls", JudgeErrorCode::InvalidResponse),
            ("unknown-label", JudgeErrorCode::InvalidResponse),
            ("uncalibrated", JudgeErrorCode::InvalidResponse),
            ("slow", JudgeErrorCode::Timeout),
        ] {
            *tack.mode.lock().unwrap() = mode.into();
            let run = run_tiered(prepared_tiered(&base_url, &tack_url, true, true), 1).await;
            let outcome = &run.outcomes[0];
            assert_eq!(outcome.status, QualityAttemptStatus::JudgeError, "{mode}");
            let judge = outcome.judge.as_ref().unwrap();
            assert_eq!(judge.error_code, Some(code), "{mode}");
            assert_eq!(judge.judge_tier, Some(JudgeTier::LocalPreJudge), "{mode}");
            assert_eq!(
                judge.pre_judge.as_ref().unwrap().decision,
                PreJudgeDecision::Error
            );
            assert_eq!(
                (
                    run.summary.judge_dispatches,
                    run.summary.unused_judge_credits
                ),
                (0, 1),
                "{mode}"
            );
            assert!(run.manifest.reconciled(), "{mode}");
            let (verdict, _) = runtime_report_verdict(&run.manifest, &run.outcomes, true, true);
            assert_eq!(verdict, PromotionVerdict::InsufficientEvidence, "{mode}");
        }
        // An optional judge records the error. It still never escalates.
        *tack.mode.lock().unwrap() = "malformed".into();
        let optional = run_tiered(prepared_tiered(&base_url, &tack_url, false, true), 1).await;
        assert_eq!(optional.outcomes[0].status, QualityAttemptStatus::Completed);
        assert_eq!(
            optional.outcomes[0].judge.as_ref().unwrap().error_code,
            Some(JudgeErrorCode::InvalidResponse)
        );

        // A transport failure after binding is an error, not an escalation.
        *tack.mode.lock().unwrap() = "pass".into();
        let mut prepared = prepared_tiered(&base_url, &tack_url, true, true);
        prepared.bind_pre_judge_identity().await.unwrap();
        tack_server.abort();
        let _ = tack_server.await;
        let data = dataset(1);
        let temp = tempfile::tempdir().unwrap();
        let writer = spawn_managed_quality_writer(ManagedQualityWriterOptions {
            root: temp.path().join("quality-runs"),
            provenance: provenance_with(
                &data,
                &prepared,
                Some(bowline_core::quality_run::PreJudgeIdentity {
                    model_identity_sha256: format!("sha256:{}", model_hex()),
                    calibration_fit_sha256: None,
                    quality_accepted: false,
                }),
            ),
            plan: QualityRunPlan {
                planned_request_upper_bound: 2,
                reserved_candidate_credits: 1,
                reserved_judge_credits: 1,
                max_age_ms: 60_000,
            },
            queue_capacity: 8,
        })
        .unwrap();
        let directory = writer.directory().to_owned();
        let (summary, _) = run_canary(prepared, data, writer).await.unwrap();
        let outcomes = QualityLedger::read_all(&directory, summary.accepted)
            .unwrap()
            .outcomes;
        assert_eq!(outcomes[0].status, QualityAttemptStatus::JudgeError);
        assert_eq!(
            outcomes[0].judge.as_ref().unwrap().error_code,
            Some(JudgeErrorCode::Transport)
        );
        assert_eq!(state.judge_calls.load(Ordering::SeqCst) - judge_start, 0);
        server.abort();
    }

    #[tokio::test]
    async fn pre_judge_identity_must_be_bound_before_the_run() {
        let (base_url, _state, server) = fake_endpoint().await;
        let (tack_url, tack, tack_server) = fake_tackd().await;
        let unbound = prepared_tiered(&base_url, &tack_url, true, true);
        let data = dataset(1);
        let temp = tempfile::tempdir().unwrap();
        let writer = spawn_managed_quality_writer(ManagedQualityWriterOptions {
            root: temp.path().join("quality-runs"),
            provenance: provenance(&data, &build_legacy(&base_url)),
            plan: QualityRunPlan {
                planned_request_upper_bound: 2,
                reserved_candidate_credits: 1,
                reserved_judge_credits: 1,
                max_age_ms: 60_000,
            },
            queue_capacity: 8,
        })
        .unwrap();
        assert!(matches!(
            run_canary(unbound, data, writer).await,
            Err(crate::canary::CanaryError::PreJudge(_))
        ));
        assert_eq!(tack.pack_calls.load(Ordering::SeqCst), 0);
        for mode in [
            "health-unready",
            "health-no-pack",
            "health-bad-identity",
            "health-no-fit",
            "health-bad-fit",
        ] {
            *tack.mode.lock().unwrap() = mode.into();
            let mut prepared = prepared_tiered(&base_url, &tack_url, true, true);
            assert!(prepared.bind_pre_judge_identity().await.is_err(), "{mode}");
        }
        *tack.mode.lock().unwrap() = "pass".into();
        let mut config = prepared(&base_url, true, 1_000, true).config;
        config.judge = Some(tiered_judge(&base_url, &tack_url, true, true));
        let other_token = "f".repeat(64);
        let mut wrong_token =
            prepare_canary_with_rubric(config, &registry(true), Some(b"rubric"), |name| {
                Some(if name == TACK_TOKEN_ENV {
                    other_token.clone()
                } else {
                    "Bearer synthetic-secret".into()
                })
            })
            .unwrap();
        assert!(matches!(
            wrong_token.bind_pre_judge_identity().await,
            Err(crate::canary::CanaryError::PreJudge(
                "pre_judge authentication failed"
            ))
        ));
        let mut legacy = build_legacy(&base_url);
        assert_eq!(legacy.bind_pre_judge_identity().await.unwrap(), None);
        assert_eq!(legacy.pre_judge_config_digest(), None);
        tack_server.abort();
        server.abort();
    }

    fn build_legacy(base_url: &str) -> PreparedCanary {
        prepared(base_url, true, 1_000, true)
    }

    #[test]
    fn pre_judge_pack_digest_is_bound_across_replies() {
        let pre_judge = prepare_pre_judge(
            &tiered_judge("unused", "http://127.0.0.1:9000", true, true),
            resolve_test_env,
        )
        .unwrap()
        .unwrap();
        let model = model_hex();
        let reply = |pack: &str| {
            let mut reply = pack_reply(
                serde_json::json!({"status": "selected", "label": "pass"}),
                0.97,
                0.94,
                (0.9, 0.25),
                &model,
            );
            reply["pack_sha256"] = pack.into();
            serde_json::to_vec(&reply).unwrap()
        };
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        assert!(matches!(
            pre_judge.classify(&reply(&first), &model),
            Ok(PreJudgeResult::Selected(EvaluatorStatus::Pass, _))
        ));
        // A changed pack on a later reply is a mid-run swap, never a local decision.
        assert!(matches!(
            pre_judge.classify(&reply(&second), &model),
            Err(JudgeErrorCode::IdentityMismatch)
        ));
        // Every clone of the prepared pre-judge shares the first observed pack.
        let clone = pre_judge.clone();
        assert!(matches!(
            clone.classify(&reply(&second), &model),
            Err(JudgeErrorCode::IdentityMismatch)
        ));
        assert!(matches!(
            clone.classify(&reply(&first), &model),
            Ok(PreJudgeResult::Selected(EvaluatorStatus::Pass, _))
        ));
    }

    #[tokio::test]
    async fn pre_judge_pack_swap_during_a_run_is_an_identity_mismatch() {
        let (base_url, state, server) = fake_endpoint().await;
        let (tack_url, tack, tack_server) = fake_tackd().await;
        *state.mode.lock().unwrap() = "pass".into();
        *tack.mode.lock().unwrap() = "pack-swap".into();
        let run = run_tiered(prepared_tiered(&base_url, &tack_url, true, true), 2).await;
        let codes: Vec<_> = run
            .outcomes
            .iter()
            .map(|outcome| outcome.judge.as_ref().unwrap().error_code)
            .collect();
        assert_eq!(
            codes
                .iter()
                .filter(|code| **code == Some(JudgeErrorCode::IdentityMismatch))
                .count(),
            1,
            "{codes:?}"
        );
        assert_eq!(codes.iter().filter(|code| code.is_none()).count(), 1);
        tack_server.abort();
        server.abort();
    }

    /// Socket-free coverage of the reply classifier that the loopback tests exercise.
    #[test]
    fn pre_judge_reply_classification_is_strict() {
        let pre_judge = prepare_pre_judge(
            &tiered_judge("unused", "http://127.0.0.1:9000", true, true),
            resolve_test_env,
        )
        .unwrap()
        .unwrap();
        let model = model_hex();
        let selected = |label: &str| serde_json::json!({"status": "selected", "label": label});
        let classify =
            |reply: Value| pre_judge.classify(&serde_json::to_vec(&reply).unwrap(), &model);
        match classify(pack_reply(
            selected("pass"),
            0.97,
            0.94,
            (0.9, 0.25),
            &model,
        )) {
            Ok(PreJudgeResult::Selected(EvaluatorStatus::Pass, evidence)) => {
                assert_eq!(evidence.decision, PreJudgeDecision::Selected);
                assert_eq!(
                    (evidence.top_probability, evidence.margin),
                    (Some(0.97), Some(0.94))
                );
            }
            _ => panic!("selected pass"),
        }
        assert!(matches!(
            classify(pack_reply(selected("fail"), 0.95, 0.9, (0.9, 0.25), &model)),
            Ok(PreJudgeResult::Selected(EvaluatorStatus::Fail, _))
        ));
        match classify(pack_reply(
            serde_json::json!({"status": "uncertain", "reason": "below_probability"}),
            0.6,
            0.2,
            (0.95, 0.3),
            &model,
        )) {
            Ok(PreJudgeResult::Uncertain(evidence)) => assert_eq!(
                evidence.uncertain_reason,
                Some(PreJudgeUncertainReason::BelowProbability)
            ),
            _ => panic!("uncertain"),
        }
        let mut renamed = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        renamed["pack_id"] = "other-pack".into();
        let mut missing = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        missing["decisions"] =
            serde_json::json!({"other": missing["decisions"]["verdict"].clone()});
        let mut inconsistent = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        inconsistent["decisions"]["verdict"]["probabilities"]["pass"] = 0.5.into();
        let mut extra_field = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        extra_field["decisions"]["verdict"]["rationale"] = "prose".into();
        let mut bad_reason = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        bad_reason["decisions"]["verdict"]["status"] =
            serde_json::json!({"status": "uncertain", "reason": "unknown_reason"});
        let mut uncalibrated = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        uncalibrated["calibrated"] = false.into();
        let mut no_calibrated = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        no_calibrated.as_object_mut().unwrap().remove("calibrated");
        let mut bad_pack_digest = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        bad_pack_digest["pack_sha256"] = "C".repeat(64).into();
        let mut no_pack_digest = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        no_pack_digest
            .as_object_mut()
            .unwrap()
            .remove("pack_sha256");
        let mut swapped_pack = pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &model);
        swapped_pack["pack_sha256"] = "e".repeat(64).into();
        for (reply, code) in [
            (
                pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.25), &"d".repeat(64)),
                JudgeErrorCode::IdentityMismatch,
            ),
            (renamed, JudgeErrorCode::IdentityMismatch),
            (swapped_pack, JudgeErrorCode::IdentityMismatch),
            // An uncalibrated reply or a malformed pack digest is never a local decision.
            (uncalibrated, JudgeErrorCode::InvalidResponse),
            (no_calibrated, JudgeErrorCode::InvalidResponse),
            (bad_pack_digest, JudgeErrorCode::InvalidResponse),
            (no_pack_digest, JudgeErrorCode::InvalidResponse),
            (missing, JudgeErrorCode::InvalidResponse),
            (inconsistent, JudgeErrorCode::InvalidResponse),
            (extra_field, JudgeErrorCode::InvalidResponse),
            (bad_reason, JudgeErrorCode::InvalidResponse),
            // A selected decision below the configured controls is never a local decision.
            (
                pack_reply(selected("pass"), 0.7, 0.4, (0.9, 0.25), &model),
                JudgeErrorCode::InvalidResponse,
            ),
            (
                pack_reply(selected("pass"), 0.95, 0.2, (0.9, 0.25), &model),
                JudgeErrorCode::InvalidResponse,
            ),
            // Effective controls weaker than the configured controls mean the floor was lost.
            (
                pack_reply(selected("pass"), 0.97, 0.94, (0.5, 0.25), &model),
                JudgeErrorCode::InvalidResponse,
            ),
            (
                pack_reply(selected("pass"), 0.97, 0.94, (0.9, 0.1), &model),
                JudgeErrorCode::InvalidResponse,
            ),
            (
                pack_reply(selected("maybe"), 0.97, 0.94, (0.9, 0.25), &model),
                JudgeErrorCode::InvalidResponse,
            ),
            (
                pack_reply(selected("pass"), 1.5, 0.94, (0.9, 0.25), &model),
                JudgeErrorCode::InvalidResponse,
            ),
        ] {
            assert!(
                matches!(classify(reply.clone()), Err(found) if found == code),
                "{reply}"
            );
        }
        assert!(matches!(
            pre_judge.classify(b"not-json", &model),
            Err(JudgeErrorCode::InvalidResponse)
        ));

        // Error evidence carries no probabilities and zero API spend.
        let error = pre_judge.error_evidence(JudgeErrorCode::Transport);
        assert_eq!(error.judge_tier, Some(JudgeTier::LocalPreJudge));
        assert_eq!((error.score, error.cost_usd), (None, Some(0.0)));
        let pre = error.pre_judge.unwrap();
        assert_eq!(
            (pre.decision, pre.top_probability, pre.error_code),
            (
                PreJudgeDecision::Error,
                None,
                Some(JudgeErrorCode::Transport)
            )
        );
    }
}
