//! Vendor-neutral, observe-only advisory adapter configuration.
//!
//! An advisory service receives only content-free stage metadata. Its proposal is telemetry,
//! never a Bowline plan, target, authority, fallback, kill-state, or dispatch input.

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::{
    config::ConfigError,
    identifier::{is_bounded_identifier, is_routing_request_identifier},
};

pub const MIN_TIMEOUT_MS: u64 = 1;
pub const MAX_TIMEOUT_MS: u64 = 1_000;
pub const DEFAULT_TIMEOUT_MS: u64 = 25;
pub const MIN_QUEUE_CAPACITY: usize = 1;
pub const MAX_QUEUE_CAPACITY: usize = 1_024;
pub const TACK_DECIDE_PATH: &str = "/v1/decide";
pub const TACK_PACK_PATH_PREFIX: &str = "/v1/pack/";
/// The fixed `tack-v1` stage choice labels. Configurable labels could invert the mapping.
pub const TACK_CAPABLE_LABEL: &str = "capable";
pub const TACK_EFFICIENT_LABEL: &str = "efficient";

/// The wire contract that the advisory endpoint speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisoryObserveProtocol {
    /// NeMo Relay 0.6.0 Switchyard decision contract (deprecated).
    SwitchyardV1,
    /// Tack `POST /v1/decide`, or `POST /v1/pack/<tack_pack_id>` when a pack is configured.
    TackV1,
}

impl AdvisoryObserveProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SwitchyardV1 => "switchyard-v1",
            Self::TackV1 => "tack-v1",
        }
    }
}

/// Operator thresholds sent as Tack `ConfidenceControls` for the stage question.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryConfidenceThresholds {
    pub minimum_top_probability: f64,
    pub minimum_margin: f64,
}

/// Bounded, observe-only external proposal adapter. It is never an allocation or dispatch policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryObserveConfig {
    pub version: u32,
    pub protocol: AdvisoryObserveProtocol,
    pub decision_api_url: String,
    pub profile_id: String,
    pub authorization_env: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Switchyard backend ID that means `capable`. `tack-v1` requires exactly `capable`.
    pub capable_id: String,
    /// Switchyard backend ID that means `efficient`. `tack-v1` requires exactly `efficient`.
    pub efficient_id: String,
    pub observation_queue_capacity: usize,
    #[serde(default)]
    pub remote_acknowledged: bool,
    /// `tack-v1` only. Selects the installed Tack decision pack instead of an inline question.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tack_pack_id: Option<String>,
    /// `tack-v1` inline question only. A pack applies its own controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<AdvisoryConfidenceThresholds>,
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

fn invalid(field: &'static str, reason: &str) -> ConfigError {
    ConfigError::InvalidField {
        field,
        reason: reason.into(),
    }
}

impl AdvisoryObserveConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(invalid("advisory_observe.version", "must equal 1"));
        }
        let url = self.validate_url()?;
        for (field, value) in [
            ("advisory_observe.profile_id", &self.profile_id),
            ("advisory_observe.capable_id", &self.capable_id),
            ("advisory_observe.efficient_id", &self.efficient_id),
        ] {
            if !is_bounded_identifier(value) {
                return Err(invalid(field, "must be a bounded identifier"));
            }
        }
        if self.capable_id == self.efficient_id {
            return Err(invalid(
                "advisory_observe",
                "capable and efficient IDs must differ",
            ));
        }
        validate_secret_environment_reference(&self.authorization_env)?;
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(invalid(
                "advisory_observe.timeout_ms",
                "must be within 1..=1000",
            ));
        }
        if !(MIN_QUEUE_CAPACITY..=MAX_QUEUE_CAPACITY).contains(&self.observation_queue_capacity) {
            return Err(invalid(
                "advisory_observe.observation_queue_capacity",
                "must be within 1..=1024",
            ));
        }
        match self.protocol {
            AdvisoryObserveProtocol::SwitchyardV1 => {
                if self.tack_pack_id.is_some() {
                    return Err(invalid(
                        "advisory_observe.tack_pack_id",
                        "is only valid for tack-v1",
                    ));
                }
                if self.confidence.is_some() {
                    return Err(invalid(
                        "advisory_observe.confidence",
                        "is only valid for tack-v1",
                    ));
                }
            }
            AdvisoryObserveProtocol::TackV1 => self.validate_tack(&url)?,
        }
        Ok(())
    }

    fn validate_url(&self) -> Result<Url, ConfigError> {
        const FIELD: &str = "advisory_observe.decision_api_url";
        let url = Url::parse(&self.decision_api_url)
            .map_err(|_| invalid(FIELD, "must be an absolute URL"))?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid(
                FIELD,
                "must not carry credentials, a query, or a fragment",
            ));
        }
        // Only IP literals count as loopback: a resolved name is not a validated boundary.
        let loopback = matches!(url.host(), Some(Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(url.host(), Some(Host::Ipv6(ip)) if ip.is_loopback());
        if !(url.scheme() == "http" && loopback
            || url.scheme() == "https" && !loopback && self.remote_acknowledged)
        {
            return Err(invalid(
                FIELD,
                "must be loopback HTTP or acknowledged remote HTTPS",
            ));
        }
        Ok(url)
    }

    fn validate_tack(&self, url: &Url) -> Result<(), ConfigError> {
        for (field, value, label) in [
            (
                "advisory_observe.capable_id",
                &self.capable_id,
                TACK_CAPABLE_LABEL,
            ),
            (
                "advisory_observe.efficient_id",
                &self.efficient_id,
                TACK_EFFICIENT_LABEL,
            ),
        ] {
            if value != label {
                return Err(invalid(field, "must equal the fixed tack-v1 stage label"));
            }
        }
        match (&self.tack_pack_id, &self.confidence) {
            (Some(_), Some(_)) => Err(invalid(
                "advisory_observe.confidence",
                "must be absent when tack_pack_id selects a pack",
            )),
            (None, None) => Err(invalid(
                "advisory_observe.confidence",
                "is required for the inline tack-v1 question",
            )),
            (Some(pack_id), None) => {
                if !is_routing_request_identifier(pack_id) {
                    return Err(invalid(
                        "advisory_observe.tack_pack_id",
                        "must be a bounded ASCII identifier",
                    ));
                }
                if url.path() != format!("{TACK_PACK_PATH_PREFIX}{pack_id}") {
                    return Err(invalid(
                        "advisory_observe.decision_api_url",
                        "path must be /v1/pack/<tack_pack_id>",
                    ));
                }
                Ok(())
            }
            (None, Some(confidence)) => {
                for (field, value) in [
                    (
                        "advisory_observe.confidence.minimum_top_probability",
                        confidence.minimum_top_probability,
                    ),
                    (
                        "advisory_observe.confidence.minimum_margin",
                        confidence.minimum_margin,
                    ),
                ] {
                    if !(value.is_finite() && (0.0..=1.0).contains(&value)) {
                        return Err(invalid(field, "must be finite and within [0, 1]"));
                    }
                }
                if url.path() != TACK_DECIDE_PATH {
                    return Err(invalid(
                        "advisory_observe.decision_api_url",
                        "path must be /v1/decide",
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Mirrors the private `config::validate_secret_environment_reference` grammar.
fn validate_secret_environment_reference(value: &str) -> Result<(), ConfigError> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_uppercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        && ["TOKEN", "KEY", "SECRET", "AUTH"]
            .iter()
            .any(|word| value.contains(word));
    if valid {
        Ok(())
    } else {
        Err(invalid(
            "advisory_observe.authorization_env",
            "must be a bounded uppercase credential environment reference",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tack() -> AdvisoryObserveConfig {
        AdvisoryObserveConfig {
            version: 1,
            protocol: AdvisoryObserveProtocol::TackV1,
            decision_api_url: "http://127.0.0.1:9000/v1/decide".into(),
            profile_id: "stage-main".into(),
            authorization_env: "TACK_SERVER_TOKEN".into(),
            timeout_ms: 25,
            capable_id: "capable".into(),
            efficient_id: "efficient".into(),
            observation_queue_capacity: 8,
            remote_acknowledged: false,
            tack_pack_id: None,
            confidence: Some(AdvisoryConfidenceThresholds {
                minimum_top_probability: 0.9,
                minimum_margin: 0.25,
            }),
        }
    }

    fn switchyard() -> AdvisoryObserveConfig {
        AdvisoryObserveConfig {
            protocol: AdvisoryObserveProtocol::SwitchyardV1,
            decision_api_url: "http://127.0.0.1:8081/decision".into(),
            authorization_env: "BOWLINE_SWITCHYARD_AUTH".into(),
            capable_id: "capable-backend".into(),
            efficient_id: "efficient-backend".into(),
            confidence: None,
            ..tack()
        }
    }

    fn field(config: &AdvisoryObserveConfig) -> &'static str {
        match config.validate() {
            Err(ConfigError::InvalidField { field, .. }) => field,
            other => panic!("expected an invalid field, got {other:?}"),
        }
    }

    #[test]
    fn valid_tack_and_switchyard_configs_pass() {
        tack().validate().unwrap();
        switchyard().validate().unwrap();
        let mut ipv6 = tack();
        ipv6.decision_api_url = "http://[::1]:9000/v1/decide".into();
        ipv6.validate().unwrap();
    }

    #[test]
    fn yaml_parses_with_defaults_and_rejects_unknown_fields() {
        let source = "version: 1\nprotocol: tack-v1\ndecision_api_url: http://127.0.0.1:9000/v1/decide\nprofile_id: stage-main\nauthorization_env: TACK_SERVER_TOKEN\ncapable_id: capable\nefficient_id: efficient\nobservation_queue_capacity: 8\nconfidence:\n  minimum_top_probability: 0.9\n  minimum_margin: 0.25\n";
        let config: AdvisoryObserveConfig = serde_yaml::from_str(source).unwrap();
        assert_eq!(config.timeout_ms, DEFAULT_TIMEOUT_MS);
        assert!(!config.remote_acknowledged);
        assert_eq!(config, tack());
        config.validate().unwrap();
        assert!(serde_yaml::from_str::<AdvisoryObserveConfig>(&format!(
            "{source}prompt: leaked\n"
        ))
        .is_err());
        assert!(serde_yaml::from_str::<AdvisoryObserveConfig>(
            &source.replace("tack-v1", "learned-router")
        )
        .is_err());
        let switchyard: AdvisoryObserveConfig = serde_yaml::from_str(
            &source
                .replace("tack-v1", "switchyard-v1")
                .replace("/v1/decide", "/decision")
                .replace(
                    "confidence:\n  minimum_top_probability: 0.9\n  minimum_margin: 0.25\n",
                    "",
                ),
        )
        .unwrap();
        assert_eq!(switchyard.protocol, AdvisoryObserveProtocol::SwitchyardV1);
        switchyard.validate().unwrap();
    }

    #[test]
    fn protocol_names_are_stable() {
        assert_eq!(
            AdvisoryObserveProtocol::SwitchyardV1.as_str(),
            "switchyard-v1"
        );
        assert_eq!(AdvisoryObserveProtocol::TackV1.as_str(), "tack-v1");
        assert_eq!(
            serde_json::to_value(AdvisoryObserveProtocol::TackV1).unwrap(),
            "tack-v1"
        );
    }

    #[test]
    fn version_must_equal_one() {
        let mut config = tack();
        config.version = 2;
        assert_eq!(field(&config), "advisory_observe.version");
    }

    #[test]
    fn transport_is_loopback_http_or_acknowledged_remote_https() {
        for (url, acknowledged, valid) in [
            ("http://127.0.0.1:9000/v1/decide", false, true),
            ("http://127.0.0.2:9000/v1/decide", false, true),
            ("http://[::1]:9000/v1/decide", false, true),
            ("http://localhost:9000/v1/decide", false, false),
            ("http://tack.example/v1/decide", false, false),
            ("http://tack.example/v1/decide", true, false),
            ("https://tack.example/v1/decide", false, false),
            ("https://tack.example/v1/decide", true, true),
            ("https://127.0.0.1:9000/v1/decide", true, false),
            ("http://10.0.0.1:9000/v1/decide", false, false),
            ("ftp://127.0.0.1/v1/decide", false, false),
            ("/v1/decide", false, false),
            ("http://user:pass@127.0.0.1:9000/v1/decide", false, false),
            ("http://127.0.0.1:9000/v1/decide?token=x", false, false),
            ("http://127.0.0.1:9000/v1/decide#x", false, false),
        ] {
            let mut config = tack();
            config.decision_api_url = url.into();
            config.remote_acknowledged = acknowledged;
            assert_eq!(config.validate().is_ok(), valid, "{url} ack={acknowledged}");
            if !valid {
                assert_eq!(field(&config), "advisory_observe.decision_api_url", "{url}");
            }
        }
    }

    #[test]
    fn timeout_and_queue_bounds_match_switchyard() {
        for (timeout, valid) in [
            (0, false),
            (1, true),
            (25, true),
            (1_000, true),
            (1_001, false),
        ] {
            let mut config = tack();
            config.timeout_ms = timeout;
            assert_eq!(config.validate().is_ok(), valid, "timeout {timeout}");
        }
        for (capacity, valid) in [(0, false), (1, true), (1_024, true), (1_025, false)] {
            let mut config = tack();
            config.observation_queue_capacity = capacity;
            assert_eq!(config.validate().is_ok(), valid, "capacity {capacity}");
        }
    }

    #[test]
    fn identifiers_are_bounded_and_distinct() {
        let long = "x".repeat(crate::identifier::MAX_IDENTIFIER_BYTES + 1);
        for value in ["", " padded", "line\nbreak", long.as_str()] {
            let mut config = tack();
            config.profile_id = value.into();
            assert_eq!(field(&config), "advisory_observe.profile_id");
            let mut config = tack();
            config.capable_id = value.into();
            assert_eq!(field(&config), "advisory_observe.capable_id");
            let mut config = tack();
            config.efficient_id = value.into();
            assert_eq!(field(&config), "advisory_observe.efficient_id");
        }
        let mut config = tack();
        config.efficient_id = config.capable_id.clone();
        assert_eq!(field(&config), "advisory_observe");
    }

    #[test]
    fn authorization_env_is_a_credential_reference() {
        for (value, valid) in [
            ("TACK_SERVER_TOKEN", true),
            ("BOWLINE_SWITCHYARD_AUTH", true),
            ("API_KEY_2", true),
            ("", false),
            ("tack_server_token", false),
            ("_TACK_TOKEN", false),
            ("2_TACK_TOKEN", false),
            ("TACK-SERVER-TOKEN", false),
            ("TACK_SERVER", false),
            (&*format!("TOKEN{}", "A".repeat(124)), false),
        ] {
            let mut config = tack();
            config.authorization_env = value.into();
            assert_eq!(config.validate().is_ok(), valid, "{value}");
        }
    }

    #[test]
    fn confidence_thresholds_are_finite_unit_interval() {
        for (top, margin, valid) in [
            (0.0, 0.0, true),
            (1.0, 1.0, true),
            (-0.01, 0.2, false),
            (0.9, 1.01, false),
            (f64::NAN, 0.2, false),
            (0.9, f64::INFINITY, false),
        ] {
            let mut config = tack();
            config.confidence = Some(AdvisoryConfidenceThresholds {
                minimum_top_probability: top,
                minimum_margin: margin,
            });
            assert_eq!(config.validate().is_ok(), valid, "{top} {margin}");
        }
    }

    #[test]
    fn tack_inline_question_requires_confidence_and_decide_path() {
        let mut config = tack();
        config.confidence = None;
        assert_eq!(field(&config), "advisory_observe.confidence");
        let mut config = tack();
        config.decision_api_url = "http://127.0.0.1:9000/v1/other".into();
        assert_eq!(field(&config), "advisory_observe.decision_api_url");
    }

    #[test]
    fn tack_pack_binds_its_path_and_forbids_inline_confidence() {
        let mut config = tack();
        config.tack_pack_id = Some("bowline-stage-observe-v1".into());
        config.confidence = None;
        config.decision_api_url = "http://127.0.0.1:9000/v1/pack/bowline-stage-observe-v1".into();
        config.validate().unwrap();

        let mut both = config.clone();
        both.confidence = tack().confidence;
        assert_eq!(field(&both), "advisory_observe.confidence");

        let mut wrong_path = config.clone();
        wrong_path.decision_api_url = "http://127.0.0.1:9000/v1/pack/other-pack".into();
        assert_eq!(field(&wrong_path), "advisory_observe.decision_api_url");

        let mut decide_path = config.clone();
        decide_path.decision_api_url = "http://127.0.0.1:9000/v1/decide".into();
        assert_eq!(field(&decide_path), "advisory_observe.decision_api_url");

        for pack_id in ["", "../escape", "has space", "pack/nested"] {
            let mut bad = config.clone();
            bad.tack_pack_id = Some(pack_id.into());
            assert_eq!(field(&bad), "advisory_observe.tack_pack_id", "{pack_id}");
        }
    }

    #[test]
    fn tack_labels_are_fixed_and_cannot_be_inverted() {
        let mut inverted = tack();
        inverted.capable_id = "efficient".into();
        inverted.efficient_id = "capable".into();
        assert_eq!(field(&inverted), "advisory_observe.capable_id");
        let mut renamed = tack();
        renamed.efficient_id = "cheap".into();
        assert_eq!(field(&renamed), "advisory_observe.efficient_id");
        let mut renamed = tack();
        renamed.capable_id = "strong".into();
        assert_eq!(field(&renamed), "advisory_observe.capable_id");

        // Switchyard keeps arbitrary distinct backend IDs, inverted or not.
        let mut switchyard = switchyard();
        switchyard.capable_id = "efficient".into();
        switchyard.efficient_id = "capable".into();
        switchyard.validate().unwrap();
    }

    #[test]
    fn switchyard_rejects_tack_only_fields() {
        let mut config = switchyard();
        config.tack_pack_id = Some("bowline-stage-observe-v1".into());
        assert_eq!(field(&config), "advisory_observe.tack_pack_id");
        let mut config = switchyard();
        config.confidence = tack().confidence;
        assert_eq!(field(&config), "advisory_observe.confidence");
    }
}
