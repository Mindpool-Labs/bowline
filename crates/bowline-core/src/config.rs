use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::{Host, Url};

use crate::{
    advisory_observe::AdvisoryObserveConfig,
    attribution::{AttributionRef, AttributionResolver, AttributionRule},
    decision::QualityFloors,
    ledger::{MAX_SEGMENTS, MAX_SEGMENT_BYTES},
    supply::{Registry, SupplyClass},
};

/// Compiled upper bound on `promotion_approval.max_age_seconds` (365 days), mirroring
/// `crate::enforcement::MAX_ECONOMICS_AGE_MS` so an operator cannot configure an approval
/// freshness window unrepresentable elsewhere in the evidence pipeline.
pub const MAX_PROMOTION_APPROVAL_MAX_AGE_SECONDS: u64 = 31_536_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub upstream: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_ca_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_client_cert_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_client_key_file: Option<PathBuf>,
    #[serde(default)]
    pub actual_supply_id: String,
    pub policy_bundle: PathBuf,
    pub registry_feed: PathBuf,
    #[serde(default)]
    pub local_endpoints: Vec<LocalEndpoint>,
    pub ledger_dir: PathBuf,
    #[serde(default)]
    pub tco: Option<PathBuf>,
    #[serde(default)]
    pub attribution: Option<InlineAttributionConfig>,
    #[serde(default)]
    pub floors: Option<QualityFloors>,
    #[serde(default)]
    pub enforcement: Option<PathBuf>,
    #[serde(default)]
    pub authority_signing: Option<AuthoritySigningConfig>,
    #[serde(default)]
    pub promotion_approval: Option<PromotionApprovalConfig>,
    #[serde(default)]
    pub state_backend: Option<StateBackendConfig>,
    #[serde(default)]
    pub routing: Option<RoutingApiConfig>,
    #[serde(default)]
    pub switchyard_observe: Option<SwitchyardObserveConfig>,
    /// Vendor-neutral observe-only advisory adapter. Mutually exclusive with
    /// `switchyard_observe`, which it supersedes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_observe: Option<AdvisoryObserveConfig>,
    #[serde(default = "default_trusted_proxy_cidrs")]
    pub trusted_proxy_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub runtime: RuntimeConfig,
}

/// Local, advisory-only routing decision listener.  This is deliberately not part of the
/// OpenAI-compatible listener and cannot grant dispatch authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingApiConfig {
    pub version: u32,
    pub listen: String,
    pub authorization_env: String,
    #[serde(default = "default_routing_max_active_tasks")]
    pub max_active_tasks: usize,
    #[serde(default = "default_routing_segment_bytes")]
    pub segment_bytes: u64,
    #[serde(default = "default_routing_max_segments")]
    pub max_segments: u32,
    /// Optional working-state retention. Absent, the store refuses new history at capacity,
    /// exactly as before this block existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<RoutingRetentionConfig>,
}

/// Bounded retention for the routing working state. Routing state is an operational working
/// set; the authority ledger keeps the durable decision history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingRetentionConfig {
    #[serde(default)]
    pub mode: RoutingRetentionMode,
    #[serde(default = "default_routing_idle_task_ttl_ms")]
    pub idle_task_ttl_ms: u64,
    #[serde(default = "default_routing_compact_at_segment_ratio_ppm")]
    pub compact_at_segment_ratio_ppm: u32,
}

impl Default for RoutingRetentionConfig {
    fn default() -> Self {
        Self {
            mode: RoutingRetentionMode::default(),
            idle_task_ttl_ms: default_routing_idle_task_ttl_ms(),
            compact_at_segment_ratio_ppm: default_routing_compact_at_segment_ratio_ppm(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingRetentionMode {
    /// Refuse new history once the task or segment budget is spent.
    #[default]
    RefuseAtCapacity,
    /// Evict idle and least-recently-used tasks and compact the log into a snapshot.
    CompactLruTtl,
}

/// The largest accepted idle-task TTL: 365 days.
pub const MAX_ROUTING_IDLE_TASK_TTL_MS: u64 = 365 * 24 * 60 * 60 * 1_000;

fn default_routing_idle_task_ttl_ms() -> u64 {
    86_400_000
}
fn default_routing_compact_at_segment_ratio_ppm() -> u32 {
    750_000
}

/// Bounded, observe-only external proposal pilot. It is never an allocation or dispatch policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchyardObserveConfig {
    pub version: u32,
    pub decision_api_url: String,
    pub profile_id: String,
    pub authorization_env: String,
    #[serde(default = "default_switchyard_timeout_ms")]
    pub timeout_ms: u64,
    pub capable_backend_id: String,
    pub efficient_backend_id: String,
    pub observation_queue_capacity: usize,
    #[serde(default)]
    pub remote_acknowledged: bool,
}

fn default_switchyard_timeout_ms() -> u64 {
    25
}

fn default_routing_max_active_tasks() -> usize {
    1_024
}
fn default_routing_segment_bytes() -> u64 {
    1_048_576
}
fn default_routing_max_segments() -> u32 {
    16
}

/// Optional, bring-your-own-key signing policy for promotion/authority evidence. When absent,
/// signature verification is entirely inert and evidence loads exactly as it did before this
/// section existed. When present, every promotion authorization file loaded under the
/// enforcement bundle is checked against `<authorization_path>.signature.json` (see
/// `bowline_core::envelope`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritySigningConfig {
    pub version: u32,
    pub required: bool,
    pub verify_keys: Vec<String>,
}

/// Optional, bring-your-own-workflow external-approval policy for promotion evidence. When
/// absent, approval-artifact binding is entirely inert and promotion grants build exactly as
/// they did before this section existed. When present, every promoted route additionally
/// requires `<authorization_path>.approval.json` (with signature envelope
/// `<authorization_path>.approval.json.signature.json`) to verify, name the exact evidence
/// digests it is bound to, and be fresh — see `bowline_core::approval`. Bowline never
/// interprets who `approver` names or what process produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionApprovalConfig {
    pub version: u32,
    pub required: bool,
    pub verify_keys: Vec<String>,
    pub max_age_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StateBackendConfig {
    Local {
        version: u32,
    },
    FileLease {
        version: u32,
        path: PathBuf,
        poll_interval_ms: u64,
        takeover_timeout_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineAttributionConfig {
    pub version: u32,
    pub response_header: String,
    pub namespace: String,
    pub mappings: Vec<InlineAttributionMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineAttributionMapping {
    pub value: String,
    pub supply_id: String,
}

impl InlineAttributionConfig {
    pub fn rules(&self) -> Vec<AttributionRule> {
        self.mappings
            .iter()
            .map(|mapping| AttributionRule {
                namespace: self.namespace.clone(),
                value: mapping.value.clone(),
                supply_id: mapping.supply_id.clone(),
            })
            .collect()
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(ConfigError::invalid("attribution.version", "must equal 1"));
        }
        validate_response_header(&self.response_header)?;
        if self.mappings.is_empty() || self.mappings.len() > 1_024 {
            return Err(ConfigError::invalid(
                "attribution.mappings",
                "must contain 1..=1024 mappings",
            ));
        }
        let mut keys = std::collections::BTreeSet::new();
        for mapping in &self.mappings {
            AttributionRef {
                namespace: self.namespace.clone(),
                value: mapping.value.clone(),
            }
            .validate()
            .map_err(|error| ConfigError::invalid("attribution.mappings", error.to_string()))?;
            if mapping.supply_id.trim().is_empty() {
                return Err(ConfigError::invalid(
                    "attribution.mappings",
                    "supply id must not be empty",
                ));
            }
            if !keys.insert(mapping.value.as_str()) {
                return Err(ConfigError::invalid(
                    "attribution.mappings",
                    "duplicate namespace/value key",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_response_header_timeout_ms")]
    pub response_header_timeout_ms: u64,
    #[serde(default = "default_stream_idle_timeout_ms")]
    pub stream_idle_timeout_ms: u64,
    #[serde(default = "default_shutdown_grace_ms")]
    pub shutdown_grace_ms: u64,
    #[serde(default = "default_writer_queue_capacity")]
    pub writer_queue_capacity: usize,
    #[serde(default = "default_accounting_limit_bytes")]
    pub accounting_limit_bytes: usize,
    #[serde(default = "default_ledger_segment_bytes")]
    pub ledger_segment_bytes: u64,
    #[serde(default = "default_ledger_max_segments")]
    pub ledger_max_segments: u32,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: default_connect_timeout_ms(),
            response_header_timeout_ms: default_response_header_timeout_ms(),
            stream_idle_timeout_ms: default_stream_idle_timeout_ms(),
            shutdown_grace_ms: default_shutdown_grace_ms(),
            writer_queue_capacity: default_writer_queue_capacity(),
            accounting_limit_bytes: default_accounting_limit_bytes(),
            ledger_segment_bytes: default_ledger_segment_bytes(),
            ledger_max_segments: default_ledger_max_segments(),
        }
    }
}

impl RuntimeConfig {
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms)
    }

    pub fn response_header_timeout(&self) -> Duration {
        Duration::from_millis(self.response_header_timeout_ms)
    }

    pub fn stream_idle_timeout(&self) -> Duration {
        Duration::from_millis(self.stream_idle_timeout_ms)
    }

    pub fn shutdown_grace(&self) -> Duration {
        Duration::from_millis(self.shutdown_grace_ms)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        validate_positive("runtime.connect_timeout_ms", self.connect_timeout_ms)?;
        validate_positive(
            "runtime.response_header_timeout_ms",
            self.response_header_timeout_ms,
        )?;
        validate_positive(
            "runtime.stream_idle_timeout_ms",
            self.stream_idle_timeout_ms,
        )?;
        validate_positive("runtime.shutdown_grace_ms", self.shutdown_grace_ms)?;
        validate_positive("runtime.writer_queue_capacity", self.writer_queue_capacity)?;
        validate_positive(
            "runtime.accounting_limit_bytes",
            self.accounting_limit_bytes,
        )?;
        validate_positive("runtime.ledger_segment_bytes", self.ledger_segment_bytes)?;
        validate_positive("runtime.ledger_max_segments", self.ledger_max_segments)?;
        if self.ledger_segment_bytes > MAX_SEGMENT_BYTES {
            return Err(ConfigError::invalid(
                "runtime.ledger_segment_bytes",
                format!("must not exceed {MAX_SEGMENT_BYTES}"),
            ));
        }
        if self.ledger_max_segments > MAX_SEGMENTS {
            return Err(ConfigError::invalid(
                "runtime.ledger_max_segments",
                format!("must not exceed {MAX_SEGMENTS}"),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalEndpoint {
    pub supply_id: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcoInputs {
    pub monthly_amortization_usd: f64,
    pub monthly_power_usd: f64,
    pub monthly_ops_usd: f64,
    pub monthly_capacity_mtok: f64,
}

#[derive(Debug, Clone)]
pub struct OwnedCostCatalog {
    costs_per_mtok: BTreeMap<String, f64>,
    normalized_digest: String,
}

impl Default for OwnedCostCatalog {
    fn default() -> Self {
        Self::from_costs(BTreeMap::new())
    }
}

impl OwnedCostCatalog {
    fn from_costs(costs_per_mtok: BTreeMap<String, f64>) -> Self {
        let normalized = serde_json::to_vec(&costs_per_mtok)
            .expect("a string-to-f64 cost map is JSON serializable");
        let normalized_digest = format!("sha256:{:x}", Sha256::digest(normalized));
        Self {
            costs_per_mtok,
            normalized_digest,
        }
    }

    pub fn cost_per_mtok(&self, supply_id: &str) -> Option<f64> {
        self.costs_per_mtok.get(supply_id).copied()
    }

    pub fn normalized_digest(&self) -> &str {
        &self.normalized_digest
    }

    #[cfg(test)]
    pub(crate) fn for_test(costs_per_mtok: BTreeMap<String, f64>) -> Self {
        Self::from_costs(costs_per_mtok)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedCostCatalogV2 {
    version: u32,
    supplies: BTreeMap<String, TcoInputs>,
}

impl TcoInputs {
    pub fn owned_cost_per_mtok(&self) -> f64 {
        (self.monthly_amortization_usd + self.monthly_power_usd + self.monthly_ops_usd)
            / self.monthly_capacity_mtok
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_non_negative_finite("monthly_amortization_usd", self.monthly_amortization_usd)?;
        validate_non_negative_finite("monthly_power_usd", self.monthly_power_usd)?;
        validate_non_negative_finite("monthly_ops_usd", self.monthly_ops_usd)?;
        if !self.monthly_capacity_mtok.is_finite() || self.monthly_capacity_mtok <= 0.0 {
            return Err(ConfigError::invalid(
                "monthly_capacity_mtok",
                "must be finite and greater than zero",
            ));
        }
        Ok(())
    }
}

impl Config {
    pub fn from_yaml(s: &str) -> Result<Self, ConfigError> {
        serde_yaml::from_str(s).map_err(|err| ConfigError::Parse(err.to_string()))
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let listen = self
            .listen
            .parse::<SocketAddr>()
            .map_err(|_| ConfigError::invalid("listen", "must be a valid IP socket address"))?;
        let upstream = Url::parse(&self.upstream)
            .map_err(|_| ConfigError::invalid("upstream", "must be a valid HTTP(S) URL"))?;
        if !matches!(upstream.scheme(), "http" | "https") || upstream.host().is_none() {
            return Err(ConfigError::invalid(
                "upstream",
                "must be a valid HTTP(S) URL",
            ));
        }
        if self.upstream_client_cert_file.is_some() != self.upstream_client_key_file.is_some() {
            return Err(ConfigError::invalid(
                "upstream_client_cert_file",
                "must be set together with upstream_client_key_file",
            ));
        }
        if upstream.scheme() != "https"
            && (self.upstream_ca_file.is_some() || self.upstream_client_cert_file.is_some())
        {
            return Err(ConfigError::invalid("upstream", "TLS files require HTTPS"));
        }
        if !upstream.username().is_empty() || upstream.password().is_some() {
            return Err(ConfigError::invalid(
                "upstream",
                "must not contain URL userinfo; provide credentials through an approved secret source",
            ));
        }
        if upstream
            .query_pairs()
            .any(|(key, _)| is_sensitive_query_key(&key))
        {
            return Err(ConfigError::invalid(
                "upstream",
                "must not contain credential-bearing query parameters",
            ));
        }
        if self.attribution.is_none() && self.actual_supply_id.trim().is_empty() {
            return Err(ConfigError::invalid(
                "actual_supply_id",
                "must name the registry entry representing the configured upstream",
            ));
        }
        if let Some(attribution) = &self.attribution {
            attribution.validate()?;
        }
        if !listen.ip().is_loopback() && self.trusted_proxy_cidrs.is_empty() {
            return Err(ConfigError::invalid(
                "trusted_proxy_cidrs",
                "a non-loopback listener requires at least one trusted proxy CIDR",
            ));
        }
        if let Some(floors) = &self.floors {
            for value in floors.0.values() {
                if !value.is_finite() || !(0.0..=1.0).contains(value) {
                    return Err(ConfigError::invalid(
                        "floors",
                        "every quality floor must be finite and within 0.0..=1.0",
                    ));
                }
            }
        }
        if self
            .enforcement
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(ConfigError::invalid(
                "enforcement",
                "must name an enforcement bundle when present",
            ));
        }
        if let Some(signing) = self.authority_signing.as_ref() {
            if signing.version != 1 {
                return Err(ConfigError::invalid(
                    "authority_signing.version",
                    "must equal 1",
                ));
            }
            if signing.verify_keys.is_empty() {
                return Err(ConfigError::invalid(
                    "authority_signing.verify_keys",
                    "must name at least one standard minisign public key",
                ));
            }
            for key in &signing.verify_keys {
                crate::envelope::validate_configured_key(key).map_err(|_| {
                    ConfigError::invalid(
                        "authority_signing.verify_keys",
                        "must be a standard minisign public key",
                    )
                })?;
            }
        }
        if let Some(approval) = self.promotion_approval.as_ref() {
            if approval.version != 1 {
                return Err(ConfigError::invalid(
                    "promotion_approval.version",
                    "must equal 1",
                ));
            }
            if approval.verify_keys.is_empty() {
                return Err(ConfigError::invalid(
                    "promotion_approval.verify_keys",
                    "must name at least one standard minisign public key",
                ));
            }
            for key in &approval.verify_keys {
                crate::envelope::validate_configured_key(key).map_err(|_| {
                    ConfigError::invalid(
                        "promotion_approval.verify_keys",
                        "must be a standard minisign public key",
                    )
                })?;
            }
            if approval.max_age_seconds == 0
                || approval.max_age_seconds > MAX_PROMOTION_APPROVAL_MAX_AGE_SECONDS
            {
                return Err(ConfigError::invalid(
                    "promotion_approval.max_age_seconds",
                    "must be positive and within the compiled bound",
                ));
            }
        }
        if let Some(state_backend) = self.state_backend.as_ref() {
            let version = match state_backend {
                StateBackendConfig::Local { version }
                | StateBackendConfig::FileLease { version, .. } => *version,
            };
            if version != 1 {
                return Err(ConfigError::invalid(
                    "state_backend.version",
                    "must equal 1",
                ));
            }
            if let StateBackendConfig::FileLease {
                path,
                poll_interval_ms,
                takeover_timeout_ms,
                ..
            } = state_backend
            {
                if path.as_os_str().is_empty() {
                    return Err(ConfigError::invalid(
                        "state_backend.path",
                        "must name a lease file",
                    ));
                }
                validate_positive("state_backend.poll_interval_ms", *poll_interval_ms)?;
                validate_positive("state_backend.takeover_timeout_ms", *takeover_timeout_ms)?;
                if takeover_timeout_ms < poll_interval_ms {
                    return Err(ConfigError::invalid(
                        "state_backend.takeover_timeout_ms",
                        "must be greater than or equal to poll_interval_ms",
                    ));
                }
            }
        }
        if let Some(routing) = self.routing.as_ref() {
            if routing.version != 1 {
                return Err(ConfigError::invalid("routing.version", "must equal 1"));
            }
            let listener = routing.listen.parse::<SocketAddr>().map_err(|_| {
                ConfigError::invalid(
                    "routing.listen",
                    "must be a valid loopback IP socket address",
                )
            })?;
            if !listener.ip().is_loopback() {
                return Err(ConfigError::invalid(
                    "routing.listen",
                    "version 1 must bind only to loopback",
                ));
            }
            validate_secret_environment_reference(
                "routing.authorization_env",
                &routing.authorization_env,
            )?;
            if routing.max_active_tasks == 0 || routing.max_active_tasks > 16_384 {
                return Err(ConfigError::invalid(
                    "routing.max_active_tasks",
                    "must be within 1..=16384",
                ));
            }
            if routing.segment_bytes == 0 || routing.segment_bytes > MAX_SEGMENT_BYTES {
                return Err(ConfigError::invalid(
                    "routing.segment_bytes",
                    "must be positive and within the compiled bound",
                ));
            }
            if routing.max_segments == 0 || routing.max_segments > MAX_SEGMENTS {
                return Err(ConfigError::invalid(
                    "routing.max_segments",
                    "must be positive and within the compiled bound",
                ));
            }
            if let Some(retention) = routing.retention.as_ref() {
                if retention.idle_task_ttl_ms == 0
                    || retention.idle_task_ttl_ms > MAX_ROUTING_IDLE_TASK_TTL_MS
                {
                    return Err(ConfigError::invalid(
                        "routing.retention.idle_task_ttl_ms",
                        "must be within 1..=31536000000",
                    ));
                }
                if retention.compact_at_segment_ratio_ppm == 0
                    || retention.compact_at_segment_ratio_ppm > 1_000_000
                {
                    return Err(ConfigError::invalid(
                        "routing.retention.compact_at_segment_ratio_ppm",
                        "must be within 1..=1000000",
                    ));
                }
            }
        }
        if let Some(switchyard) = self.switchyard_observe.as_ref() {
            if switchyard.version != 1 {
                return Err(ConfigError::invalid(
                    "switchyard_observe.version",
                    "must equal 1",
                ));
            }
            let url = Url::parse(&switchyard.decision_api_url).map_err(|_| {
                ConfigError::invalid(
                    "switchyard_observe.decision_api_url",
                    "must be an absolute URL",
                )
            })?;
            let loopback = matches!(url.host(), Some(Host::Ipv4(ip)) if ip.is_loopback())
                || matches!(url.host(), Some(Host::Ipv6(ip)) if ip.is_loopback());
            if !(url.scheme() == "http" && loopback
                || url.scheme() == "https" && !loopback && switchyard.remote_acknowledged)
            {
                return Err(ConfigError::invalid(
                    "switchyard_observe.decision_api_url",
                    "must be loopback HTTP or acknowledged remote HTTPS",
                ));
            }
            for (field, value) in [
                ("switchyard_observe.profile_id", &switchyard.profile_id),
                (
                    "switchyard_observe.capable_backend_id",
                    &switchyard.capable_backend_id,
                ),
                (
                    "switchyard_observe.efficient_backend_id",
                    &switchyard.efficient_backend_id,
                ),
            ] {
                if !crate::identifier::is_bounded_identifier(value) {
                    return Err(ConfigError::invalid(field, "must be a bounded identifier"));
                }
            }
            if switchyard.capable_backend_id == switchyard.efficient_backend_id {
                return Err(ConfigError::invalid(
                    "switchyard_observe",
                    "backend IDs must differ",
                ));
            }
            validate_secret_environment_reference(
                "switchyard_observe.authorization_env",
                &switchyard.authorization_env,
            )?;
            if switchyard.timeout_ms == 0 || switchyard.timeout_ms > 1_000 {
                return Err(ConfigError::invalid(
                    "switchyard_observe.timeout_ms",
                    "must be within 1..=1000",
                ));
            }
            if switchyard.observation_queue_capacity == 0
                || switchyard.observation_queue_capacity > 1_024
            {
                return Err(ConfigError::invalid(
                    "switchyard_observe.observation_queue_capacity",
                    "must be within 1..=1024",
                ));
            }
        }
        if let Some(advisory) = self.advisory_observe.as_ref() {
            // Two observers on one routed step would double-count and blur which contract
            // produced a proposal.
            if self.switchyard_observe.is_some() {
                return Err(ConfigError::invalid(
                    "advisory_observe",
                    "must not be configured together with switchyard_observe",
                ));
            }
            advisory.validate()?;
        }
        self.runtime.validate()
    }

    pub fn attribution_resolver(
        &self,
        registry: &Registry,
    ) -> Result<AttributionResolver, ConfigError> {
        let rules = self
            .attribution
            .as_ref()
            .map(InlineAttributionConfig::rules)
            .unwrap_or_default();
        let legacy =
            (!self.actual_supply_id.trim().is_empty()).then(|| self.actual_supply_id.clone());
        AttributionResolver::new(rules, legacy, registry)
            .map_err(|error| ConfigError::invalid("attribution", error.to_string()))
    }

    pub fn attribution_digest(&self, registry: &Registry) -> Result<String, ConfigError> {
        let resolver = self.attribution_resolver(registry)?;
        let header = self
            .attribution
            .as_ref()
            .map(|config| config.response_header.to_ascii_lowercase());
        let namespace = self
            .attribution
            .as_ref()
            .map(|config| config.namespace.as_str());
        let normalized =
            serde_json::to_vec(&(1_u32, header, namespace, resolver.normalized_digest()))
                .map_err(|error| ConfigError::Parse(error.to_string()))?;
        Ok(format!("sha256:{:x}", Sha256::digest(normalized)))
    }
}

pub(crate) fn validate_secret_environment_reference(
    field: &'static str,
    value: &str,
) -> Result<(), ConfigError> {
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
        Err(ConfigError::invalid(
            field,
            "must be a bounded uppercase credential environment reference",
        ))
    }
}

fn validate_response_header(value: &str) -> Result<(), ConfigError> {
    if value != value.trim() {
        return Err(ConfigError::invalid(
            "attribution.response_header",
            "must not contain leading or trailing whitespace",
        ));
    }
    let header = value.to_ascii_lowercase();
    if header.is_empty() || header.len() > 128 {
        return Err(ConfigError::invalid(
            "attribution.response_header",
            "must contain 1..=128 bytes",
        ));
    }
    if !header
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(ConfigError::invalid(
            "attribution.response_header",
            "must be a valid HTTP header name",
        ));
    }
    let compact = header.replace('-', "");
    if [
        "authorization",
        "cookie",
        "apikey",
        "token",
        "secret",
        "proxyauth",
    ]
    .iter()
    .any(|forbidden| compact.contains(forbidden))
    {
        return Err(ConfigError::invalid(
            "attribution.response_header",
            "must not name a credential-bearing or secret header",
        ));
    }
    Ok(())
}

pub fn load_tco(s: &str) -> Result<TcoInputs, ConfigError> {
    serde_yaml::from_str(s).map_err(|err| ConfigError::Parse(err.to_string()))
}

pub fn load_owned_cost_catalog(
    source: Option<&str>,
    legacy_actual_supply_id: Option<&str>,
    registry: &Registry,
) -> Result<OwnedCostCatalog, ConfigError> {
    let Some(source) = source else {
        return Ok(OwnedCostCatalog::default());
    };
    let value: serde_yaml::Value =
        serde_yaml::from_str(source).map_err(|err| ConfigError::Parse(err.to_string()))?;
    let mut inputs = BTreeMap::new();
    if value.get("version").is_some() {
        let catalog: OwnedCostCatalogV2 =
            serde_yaml::from_value(value).map_err(|err| ConfigError::Parse(err.to_string()))?;
        if catalog.version != 2 {
            return Err(ConfigError::invalid("tco.version", "must equal 2"));
        }
        inputs = catalog.supplies;
    } else {
        let supply_id = legacy_actual_supply_id
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                ConfigError::invalid(
                    "actual_supply_id",
                    "is required to bind a legacy TCO document to an exact owned supply",
                )
            })?;
        let legacy: TcoInputs =
            serde_yaml::from_value(value).map_err(|err| ConfigError::Parse(err.to_string()))?;
        inputs.insert(supply_id.to_string(), legacy);
    }

    let mut costs = BTreeMap::new();
    for (supply_id, input) in inputs {
        if supply_id.trim().is_empty() {
            return Err(ConfigError::invalid(
                "tco.supplies",
                "supply id must not be empty",
            ));
        }
        let entry = registry.by_id(&supply_id).ok_or_else(|| {
            ConfigError::invalid("tco.supplies", format!("unknown supply id {supply_id}"))
        })?;
        if entry.attributes.class != SupplyClass::Owned {
            return Err(ConfigError::invalid(
                "tco.supplies",
                format!("supply id {supply_id} is not owned"),
            ));
        }
        input.validate()?;
        costs.insert(supply_id, input.owned_cost_per_mtok());
    }
    Ok(OwnedCostCatalog::from_costs(costs))
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to parse config: {0}")]
    Parse(String),
    #[error("invalid configuration field {field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
}

impl ConfigError {
    fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidField {
            field,
            reason: reason.into(),
        }
    }
}

pub fn redact_url(value: &str) -> String {
    let Ok(mut url) = Url::parse(value) else {
        return "<invalid-url>".to_string();
    };
    if !url.username().is_empty() {
        let _ = url.set_username("");
    }
    if url.password().is_some() {
        let _ = url.set_password(None);
    }
    let pairs = url
        .query_pairs()
        .map(|(key, value)| {
            let redacted = if is_sensitive_query_key(&key) {
                "REDACTED"
            } else {
                value.as_ref()
            };
            (key.into_owned(), redacted.to_string())
        })
        .collect::<Vec<_>>();
    if !pairs.is_empty() {
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }
    url.to_string()
}

pub fn endpoint_identity(value: &str) -> String {
    let Ok(mut url) = Url::parse(value) else {
        return "<invalid-url>".to_string();
    };
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string().trim_end_matches('/').to_string()
}

fn is_sensitive_query_key(key: &str) -> bool {
    let normalized = key
        .chars()
        .map(|character| match character {
            '-' | '.' => '_',
            _ => character.to_ascii_lowercase(),
        })
        .collect::<String>();

    matches!(
        normalized.as_str(),
        "api_key"
            | "apikey"
            | "key"
            | "token"
            | "access_token"
            | "password"
            | "secret"
            | "x_api_key"
            | "client_secret"
            | "refresh_token"
            | "id_token"
            | "authorization"
            | "auth"
            | "sig"
            | "signature"
            | "x_amz_signature"
            | "x_amz_credential"
            | "x_amz_security_token"
            | "x_goog_signature"
            | "x_goog_credential"
    )
}

/// Shared credential-free endpoint contract for canary and enforcement actuators.
#[derive(Debug, Error)]
#[error("invalid credential-free endpoint")]
pub struct EndpointValidationError;

pub fn validate_credential_free_endpoint(
    source: &str,
    remote_acknowledged: bool,
    require_v1_path: bool,
) -> Result<Url, EndpointValidationError> {
    if source.contains('%') || source.chars().any(char::is_control) {
        return Err(EndpointValidationError);
    }
    let url = Url::parse(source).map_err(|_| EndpointValidationError)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.scheme(), "http" | "https")
        || require_v1_path && !(url.path().ends_with("/v1/") || url.path().ends_with("/v1"))
        || path_contains_credential_material(url.path())
    {
        return Err(EndpointValidationError);
    }
    let loopback = url.host().is_some_and(|host| match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    });
    if (!remote_acknowledged || url.scheme() == "http") && !loopback {
        return Err(EndpointValidationError);
    }
    Ok(url)
}

fn path_contains_credential_material(path: &str) -> bool {
    path.contains('%')
        || path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .any(|segment| {
                let normalized = segment.to_ascii_lowercase();
                matches!(
                    normalized.as_str(),
                    "apikey" | "authtoken" | "accesstoken" | "clientsecret"
                ) || normalized
                    .split(|character: char| !character.is_ascii_alphanumeric())
                    .any(|word| {
                        matches!(
                            word,
                            "token"
                                | "key"
                                | "secret"
                                | "password"
                                | "auth"
                                | "authorization"
                                | "credential"
                                | "credentials"
                                | "bearer"
                                | "sk"
                        )
                    })
            })
}

fn validate_positive<T>(field: &'static str, value: T) -> Result<(), ConfigError>
where
    T: PartialEq + Default,
{
    if value == T::default() {
        Err(ConfigError::invalid(field, "must be greater than zero"))
    } else {
        Ok(())
    }
}

fn validate_non_negative_finite(field: &'static str, value: f64) -> Result<(), ConfigError> {
    if !value.is_finite() || value < 0.0 {
        Err(ConfigError::invalid(
            field,
            "must be finite and non-negative",
        ))
    } else {
        Ok(())
    }
}

fn default_trusted_proxy_cidrs() -> Vec<IpNet> {
    [
        IpAddr::from([127, 0, 0, 1]),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ]
    .into_iter()
    .map(IpNet::from)
    .collect()
}

fn default_connect_timeout_ms() -> u64 {
    2_000
}

fn default_response_header_timeout_ms() -> u64 {
    300_000
}

fn default_stream_idle_timeout_ms() -> u64 {
    300_000
}

fn default_shutdown_grace_ms() -> u64 {
    30_000
}

fn default_writer_queue_capacity() -> usize {
    1_024
}

fn default_accounting_limit_bytes() -> usize {
    2 * 1024 * 1024
}

fn default_ledger_segment_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_ledger_max_segments() -> u32 {
    32
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::supply::Registry;

    use super::*;

    #[test]
    fn example_config_parses() {
        let config = Config::from_yaml(include_str!("../../../bowline.example.yaml"))
            .expect("example parses");

        assert_eq!(config.listen, "0.0.0.0:8080");
        assert_eq!(config.upstream, "http://127.0.0.1:9999");
        assert_eq!(config.policy_bundle, PathBuf::from("policies/default.yaml"));
        assert_eq!(config.registry_feed, PathBuf::from("registry/feed.json"));
        assert_eq!(config.ledger_dir, PathBuf::from("./ledger"));
        assert_eq!(config.tco, None);
    }

    #[test]
    fn switchyard_observe_is_strict_and_remote_transport_is_explicit() {
        let source = format!(
            "{}\nswitchyard_observe:\n  version: 1\n  decision_api_url: http://127.0.0.1:8081/decision\n  profile_id: stage-main\n  authorization_env: BOWLINE_SWITCHYARD_AUTH\n  capable_backend_id: capable-backend\n  efficient_backend_id: efficient-backend\n  observation_queue_capacity: 8\n",
            valid_yaml()
        );
        let config = Config::from_yaml(&source).unwrap();
        config.validate().unwrap();
        assert!(Config::from_yaml(&source.replace(
            "observation_queue_capacity: 8",
            "observation_queue_capacity: 8\n  prompt: leaked"
        ))
        .is_err());
        let remote = source.replace(
            "http://127.0.0.1:8081/decision",
            "https://relay.example/decision",
        );
        assert!(Config::from_yaml(&remote).unwrap().validate().is_err());
        assert!(
            Config::from_yaml(&(remote + "  remote_acknowledged: true\n"))
                .unwrap()
                .validate()
                .is_ok()
        );
        assert!(Config::from_yaml(&source.replace(
            "http://127.0.0.1:8081/decision",
            "http://relay.example/decision"
        ))
        .unwrap()
        .validate()
        .is_err());
        assert!(Config::from_yaml(&source.replace(
            "http://127.0.0.1:8081/decision",
            "http://localhost:8081/decision"
        ))
        .unwrap()
        .validate()
        .is_err());
    }

    const ADVISORY_OBSERVE_YAML: &str = "advisory_observe:\n  version: 1\n  protocol: tack-v1\n  decision_api_url: http://127.0.0.1:9000/v1/decide\n  profile_id: stage-main\n  authorization_env: TACK_SERVER_TOKEN\n  capable_id: capable\n  efficient_id: efficient\n  observation_queue_capacity: 8\n  confidence:\n    minimum_top_probability: 0.9\n    minimum_margin: 0.25\n";
    const SWITCHYARD_OBSERVE_YAML: &str = "switchyard_observe:\n  version: 1\n  decision_api_url: http://127.0.0.1:8081/decision\n  profile_id: stage-main\n  authorization_env: BOWLINE_SWITCHYARD_AUTH\n  capable_backend_id: capable-backend\n  efficient_backend_id: efficient-backend\n  observation_queue_capacity: 8\n";

    #[test]
    fn advisory_observe_is_optional_strict_and_validated_through_config() {
        let absent = Config::from_yaml(&valid_yaml()).unwrap();
        assert!(absent.advisory_observe.is_none());
        absent.validate().unwrap();
        // An absent block adds no serialized key, so existing configuration bytes are unchanged.
        assert!(!serde_json::to_string(&absent)
            .unwrap()
            .contains("advisory_observe"));

        let source = format!("{}{ADVISORY_OBSERVE_YAML}", valid_yaml());
        let config = Config::from_yaml(&source).unwrap();
        config.validate().unwrap();
        let advisory = config.advisory_observe.as_ref().unwrap();
        assert_eq!(advisory.profile_id, "stage-main");
        assert_eq!(
            advisory.timeout_ms,
            crate::advisory_observe::DEFAULT_TIMEOUT_MS
        );

        assert!(Config::from_yaml(&source.replace(
            "observation_queue_capacity: 8",
            "observation_queue_capacity: 8\n  prompt: leaked"
        ))
        .is_err());
        // Config validation runs the advisory grammar, so a bad block fails at load time.
        let invalid =
            Config::from_yaml(&source.replace("http://127.0.0.1:9000", "http://localhost:9000"))
                .unwrap()
                .validate()
                .unwrap_err();
        assert!(
            matches!(
                invalid,
                ConfigError::InvalidField {
                    field: "advisory_observe.decision_api_url",
                    ..
                }
            ),
            "{invalid:?}"
        );
    }

    #[test]
    fn advisory_and_switchyard_observe_are_mutually_exclusive() {
        let both = format!(
            "{}{SWITCHYARD_OBSERVE_YAML}{ADVISORY_OBSERVE_YAML}",
            valid_yaml()
        );
        let error = Config::from_yaml(&both).unwrap().validate().unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::InvalidField {
                    field: "advisory_observe",
                    ..
                }
            ),
            "{error:?}"
        );
        for single in [SWITCHYARD_OBSERVE_YAML, ADVISORY_OBSERVE_YAML] {
            Config::from_yaml(&format!("{}{single}", valid_yaml()))
                .unwrap()
                .validate()
                .unwrap();
        }
    }

    #[test]
    fn advisory_authorization_env_shares_the_config_secret_reference_grammar() {
        for value in [
            "TACK_SERVER_TOKEN",
            "API_KEY_2",
            "",
            "tack_server_token",
            "_TACK_TOKEN",
            "2_TACK_TOKEN",
            "TACK-SERVER-TOKEN",
            "TACK_SERVER",
            &format!("TOKEN{}", "A".repeat(124)),
        ] {
            let source = format!(
                "{}{}",
                valid_yaml(),
                ADVISORY_OBSERVE_YAML.replace("TACK_SERVER_TOKEN", &format!("'{value}'"))
            );
            let advisory = Config::from_yaml(&source).unwrap().validate();
            let shared =
                validate_secret_environment_reference("advisory_observe.authorization_env", value);
            assert_eq!(advisory.is_ok(), shared.is_ok(), "{value:?}");
            if let (Err(advisory), Err(shared)) = (advisory, shared) {
                assert_eq!(advisory.to_string(), shared.to_string(), "{value:?}");
            }
        }
    }

    #[test]
    fn routing_retention_is_optional_strict_and_bounded() {
        let routing = format!(
            "{}\nrouting:\n  version: 1\n  listen: 127.0.0.1:8091\n  authorization_env: BOWLINE_ROUTING_AUTH\n",
            valid_yaml()
        );
        let absent = Config::from_yaml(&routing).unwrap();
        absent.validate().unwrap();
        assert_eq!(absent.routing.as_ref().unwrap().retention, None);
        // An absent block serializes exactly as before it existed.
        assert!(!serde_yaml::to_string(&absent)
            .unwrap()
            .contains("retention"));

        let empty = Config::from_yaml(&format!("{routing}  retention: {{}}\n")).unwrap();
        empty.validate().unwrap();
        assert_eq!(
            empty.routing.unwrap().retention,
            Some(RoutingRetentionConfig {
                mode: RoutingRetentionMode::RefuseAtCapacity,
                idle_task_ttl_ms: 86_400_000,
                compact_at_segment_ratio_ppm: 750_000,
            })
        );

        let compact = format!(
            "{routing}  retention:\n    mode: compact-lru-ttl\n    idle_task_ttl_ms: 60000\n    compact_at_segment_ratio_ppm: 500000\n"
        );
        let parsed = Config::from_yaml(&compact).unwrap();
        parsed.validate().unwrap();
        assert_eq!(
            parsed.routing.unwrap().retention.unwrap().mode,
            RoutingRetentionMode::CompactLruTtl
        );
        for (from, to) in [
            ("idle_task_ttl_ms: 60000", "idle_task_ttl_ms: 0"),
            ("idle_task_ttl_ms: 60000", "idle_task_ttl_ms: 31536000001"),
            (
                "compact_at_segment_ratio_ppm: 500000",
                "compact_at_segment_ratio_ppm: 0",
            ),
            (
                "compact_at_segment_ratio_ppm: 500000",
                "compact_at_segment_ratio_ppm: 1000001",
            ),
        ] {
            assert!(
                Config::from_yaml(&compact.replace(from, to))
                    .unwrap()
                    .validate()
                    .is_err(),
                "{to} must be rejected"
            );
        }
        for invalid in [
            compact.replace("compact-lru-ttl", "learned"),
            compact.replace(
                "idle_task_ttl_ms: 60000",
                "idle_task_ttl_ms: 60000\n    task_ids: true",
            ),
        ] {
            assert!(Config::from_yaml(&invalid).is_err());
        }
    }

    #[test]
    fn upstream_tls_requires_https_and_a_complete_identity() {
        let https = valid_yaml().replace("http://", "https://");
        let cert = "upstream_client_cert_file: client.pem";
        let key = "upstream_client_key_file: client.key";
        for option in [cert, key] {
            let config = Config::from_yaml(&format!("{https}\n{option}")).unwrap();
            assert!(config.validate().is_err());
        }
        Config::from_yaml(&format!("{https}\n{cert}\n{key}"))
            .unwrap()
            .validate()
            .unwrap();
        assert!(
            Config::from_yaml(&format!("{}\nupstream_ca_file: roots.pem", valid_yaml()))
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn unknown_field_rejected() {
        let yaml = r#"
listen: 0.0.0.0:8080
upstream: http://127.0.0.1:9999
policy_bundle: policies/default.yaml
registry_feed: registry/feed.json
ledger_dir: ./ledger
surprise: nope
"#;

        let err = Config::from_yaml(yaml).expect_err("unknown field should fail");

        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn tco_cost_per_mtok_math() {
        let tco = load_tco(include_str!("../../../tco.example.yaml")).expect("example tco parses");

        assert_eq!(tco.monthly_amortization_usd, 1200.0);
        assert_eq!(tco.monthly_power_usd, 300.0);
        assert_eq!(tco.monthly_ops_usd, 500.0);
        assert_eq!(tco.monthly_capacity_mtok, 2000.0);
        assert_eq!(tco.owned_cost_per_mtok(), 1.0);
    }

    #[test]
    fn owned_cost_catalog_prices_exact_supply_ids() {
        let registry = Registry::from_json(
            r#"{"feed_version":"test","entries":[
              {"id":"owned/a","model":"a","location":"a","attributes":{"class":"owned","jurisdiction":"local","retention":"none","training_use":false,"cloud_act_exposure":false},"price":null,"ratings":{}},
              {"id":"owned/b","model":"b","location":"b","attributes":{"class":"owned","jurisdiction":"local","retention":"none","training_use":false,"cloud_act_exposure":false},"price":null,"ratings":{}},
              {"id":"public/c","model":"c","location":"c","attributes":{"class":"public-api","jurisdiction":"us","retention":"none","training_use":false,"cloud_act_exposure":true},"price":{"input_per_mtok_usd":1.0,"output_per_mtok_usd":1.0},"ratings":{}}
            ]}"#,
        )
        .expect("registry parses");

        let legacy = load_owned_cost_catalog(Some(&tco_yaml()), Some("owned/a"), &registry)
            .expect("legacy catalog loads");
        assert_eq!(legacy.cost_per_mtok("owned/a"), Some(1.0));
        assert_eq!(legacy.cost_per_mtok("owned/b"), None);

        let v2 = load_owned_cost_catalog(
            Some(
                r#"version: 2
supplies:
  owned/a: {monthly_amortization_usd: 100, monthly_power_usd: 0, monthly_ops_usd: 0, monthly_capacity_mtok: 100}
  owned/b: {monthly_amortization_usd: 300, monthly_power_usd: 0, monthly_ops_usd: 0, monthly_capacity_mtok: 100}
"#,
            ),
            Some("owned/a"),
            &registry,
        )
        .expect("v2 catalog loads");
        assert_eq!(v2.cost_per_mtok("owned/a"), Some(1.0));
        assert_eq!(v2.cost_per_mtok("owned/b"), Some(3.0));
        assert_eq!(v2.cost_per_mtok("missing"), None);

        for invalid in [
            "version: 2\nsupplies:\n  missing: {monthly_amortization_usd: 1, monthly_power_usd: 0, monthly_ops_usd: 0, monthly_capacity_mtok: 1}\n",
            "version: 2\nsupplies:\n  public/c: {monthly_amortization_usd: 1, monthly_power_usd: 0, monthly_ops_usd: 0, monthly_capacity_mtok: 1}\n",
        ] {
            assert!(load_owned_cost_catalog(Some(invalid), None, &registry).is_err());
        }
    }

    #[test]
    fn production_config_rejects_unsafe_values() {
        let invalid = [
            (
                "listen",
                valid_yaml().replace("0.0.0.0:8080", "not-a-socket"),
            ),
            (
                "upstream scheme",
                valid_yaml().replace("http://127.0.0.1:9999", "ftp://example.test"),
            ),
            (
                "connect timeout",
                valid_yaml().replace("connect_timeout_ms: 2000", "connect_timeout_ms: 0"),
            ),
            (
                "queue capacity",
                valid_yaml().replace("writer_queue_capacity: 1024", "writer_queue_capacity: 0"),
            ),
            (
                "accounting limit",
                valid_yaml().replace(
                    "accounting_limit_bytes: 2097152",
                    "accounting_limit_bytes: 0",
                ),
            ),
            (
                "segment bytes",
                valid_yaml().replace("ledger_segment_bytes: 67108864", "ledger_segment_bytes: 0"),
            ),
            (
                "segment bytes above compiled ceiling",
                valid_yaml().replace(
                    "ledger_segment_bytes: 67108864",
                    "ledger_segment_bytes: 67108865",
                ),
            ),
            (
                "segment count",
                valid_yaml().replace("ledger_max_segments: 32", "ledger_max_segments: 0"),
            ),
            (
                "segment count above compiled ceiling",
                valid_yaml().replace("ledger_max_segments: 32", "ledger_max_segments: 1025"),
            ),
            (
                "trusted proxy",
                valid_yaml().replace("127.0.0.0/8", "not-a-cidr"),
            ),
            (
                "actual supply",
                valid_yaml().replace(
                    "actual_supply_id: openai/gpt-5-mini",
                    "actual_supply_id: ''",
                ),
            ),
        ];

        for (name, yaml) in invalid {
            if let Ok(config) = Config::from_yaml(&yaml) {
                assert!(config.validate().is_err(), "{name} must fail validation");
            }
        }
    }

    #[test]
    fn authority_signing_is_absent_by_default_and_inert() {
        let config = Config::from_yaml(&valid_yaml()).expect("fixture parses");
        assert_eq!(config.authority_signing, None);
        assert!(config.validate().is_ok());
    }

    fn signing_test_key() -> &'static str {
        "untrusted comment: minisign public key 7D993CA9D5D0C222\nRWQiwtDVqTyZfVHo3bp+lvtyh0CIvHkliMEzW6bESmSglCOlNnEB5Fxq\n"
    }

    #[test]
    fn authority_signing_parses_and_validates_when_present() {
        let yaml = format!(
            "{}\nauthority_signing:\n  version: 1\n  required: true\n  verify_keys:\n    - {:?}\n",
            valid_yaml(),
            signing_test_key(),
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");
        let signing = config
            .authority_signing
            .as_ref()
            .expect("authority_signing section present");
        assert_eq!(signing.version, 1);
        assert!(signing.required);
        assert_eq!(signing.verify_keys.len(), 1);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn authority_signing_rejects_unsupported_version() {
        let yaml = format!(
            "{}\nauthority_signing:\n  version: 2\n  required: true\n  verify_keys:\n    - {:?}\n",
            valid_yaml(),
            signing_test_key(),
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidField {
                field: "authority_signing.version",
                ..
            })
        ));
    }

    #[test]
    fn authority_signing_rejects_empty_verify_keys() {
        let yaml = format!(
            "{}\nauthority_signing:\n  version: 1\n  required: true\n  verify_keys: []\n",
            valid_yaml(),
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidField {
                field: "authority_signing.verify_keys",
                ..
            })
        ));
    }

    #[test]
    fn authority_signing_rejects_malformed_verify_key() {
        let yaml = format!(
            "{}\nauthority_signing:\n  version: 1\n  required: true\n  verify_keys:\n    - \"not a minisign key\"\n",
            valid_yaml(),
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidField {
                field: "authority_signing.verify_keys",
                ..
            })
        ));
    }

    #[test]
    fn promotion_approval_is_absent_by_default_and_inert() {
        let config = Config::from_yaml(&valid_yaml()).expect("fixture parses");
        assert_eq!(config.promotion_approval, None);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn promotion_approval_parses_and_validates_when_present() {
        let yaml = format!(
            "{}\npromotion_approval:\n  version: 1\n  required: true\n  verify_keys:\n    - {:?}\n  max_age_seconds: 86400\n",
            valid_yaml(),
            signing_test_key(),
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");
        let approval = config
            .promotion_approval
            .as_ref()
            .expect("promotion_approval section present");
        assert_eq!(approval.version, 1);
        assert!(approval.required);
        assert_eq!(approval.verify_keys.len(), 1);
        assert_eq!(approval.max_age_seconds, 86_400);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn promotion_approval_rejects_unsupported_version() {
        let yaml = format!(
            "{}\npromotion_approval:\n  version: 2\n  required: true\n  verify_keys:\n    - {:?}\n  max_age_seconds: 86400\n",
            valid_yaml(),
            signing_test_key(),
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidField {
                field: "promotion_approval.version",
                ..
            })
        ));
    }

    #[test]
    fn promotion_approval_rejects_empty_verify_keys() {
        let yaml = format!(
            "{}\npromotion_approval:\n  version: 1\n  required: true\n  verify_keys: []\n  max_age_seconds: 86400\n",
            valid_yaml(),
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidField {
                field: "promotion_approval.verify_keys",
                ..
            })
        ));
    }

    #[test]
    fn promotion_approval_rejects_malformed_verify_key() {
        let yaml = format!(
            "{}\npromotion_approval:\n  version: 1\n  required: true\n  verify_keys:\n    - \"not a minisign key\"\n  max_age_seconds: 86400\n",
            valid_yaml(),
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidField {
                field: "promotion_approval.verify_keys",
                ..
            })
        ));
    }

    #[test]
    fn promotion_approval_rejects_zero_and_over_bound_max_age_seconds() {
        for max_age in ["0", "31536001"] {
            let yaml = format!(
                "{}\npromotion_approval:\n  version: 1\n  required: true\n  verify_keys:\n    - {:?}\n  max_age_seconds: {max_age}\n",
                valid_yaml(),
                signing_test_key(),
            );
            let config = Config::from_yaml(&yaml).expect("fixture parses");
            assert!(
                matches!(
                    config.validate(),
                    Err(ConfigError::InvalidField {
                        field: "promotion_approval.max_age_seconds",
                        ..
                    })
                ),
                "max_age_seconds {max_age} must fail validation"
            );
        }
    }

    #[test]
    fn non_loopback_listener_requires_trusted_proxy() {
        let yaml = valid_yaml().replace(
            "trusted_proxy_cidrs:\n  - 127.0.0.0/8",
            "trusted_proxy_cidrs: []",
        );
        let config = Config::from_yaml(&yaml).expect("fixture parses");

        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidField {
                field: "trusted_proxy_cidrs",
                ..
            })
        ));
    }

    #[test]
    fn tco_rejects_negative_non_finite_and_zero_capacity() {
        for (field, yaml) in [
            (
                "monthly_amortization_usd",
                tco_yaml().replace(
                    "monthly_amortization_usd: 1200",
                    "monthly_amortization_usd: -1",
                ),
            ),
            (
                "monthly_power_usd",
                tco_yaml().replace("monthly_power_usd: 300", "monthly_power_usd: .inf"),
            ),
            (
                "monthly_capacity_mtok",
                tco_yaml().replace("monthly_capacity_mtok: 2000", "monthly_capacity_mtok: 0"),
            ),
        ] {
            let tco = load_tco(&yaml).expect("fixture parses");
            assert!(
                matches!(tco.validate(), Err(ConfigError::InvalidField { field: actual, .. }) if actual == field),
                "{field} must fail validation"
            );
        }
    }

    #[test]
    fn quality_floor_outside_unit_interval_is_rejected() {
        let yaml = format!("{}\nfloors:\n  judgment: 1.1\n", valid_yaml());
        let config = Config::from_yaml(&yaml).expect("fixture parses");

        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidField {
                field: "floors",
                ..
            })
        ));
    }

    #[test]
    fn upstream_url_redaction_removes_userinfo_and_sensitive_query_values() {
        assert_eq!(
            redact_url("https://user:secret@example.test/v1?api_key=secret&region=us"),
            "https://example.test/v1?api_key=REDACTED&region=us"
        );
        assert_eq!(
            redact_url("https://example.test/v1?token=secret&password=secret&key=secret"),
            "https://example.test/v1?token=REDACTED&password=REDACTED&key=REDACTED"
        );
    }

    #[test]
    fn endpoint_identity_removes_credentials_query_and_fragment() {
        assert_eq!(
            endpoint_identity(
                "https://user:secret@example.test/v1?token=secret&region=us#fragment"
            ),
            "https://example.test/v1",
        );
    }

    #[test]
    fn endpoint_identity_is_stable_for_invalid_input() {
        assert_eq!(endpoint_identity("not a url"), "<invalid-url>");
    }

    #[test]
    fn upstream_rejects_userinfo_credentials() {
        for upstream in [
            "https://user@example.test/v1",
            "https://user:secret@example.test/v1",
        ] {
            let config =
                Config::from_yaml(&valid_yaml().replace("http://127.0.0.1:9999", upstream))
                    .expect("fixture parses");

            assert!(matches!(
                config.validate(),
                Err(ConfigError::InvalidField {
                    field: "upstream",
                    ..
                })
            ));
        }
    }

    #[test]
    fn upstream_rejects_sensitive_query_credentials_case_insensitively() {
        for key in [
            "api_key",
            "apikey",
            "key",
            "token",
            "access_token",
            "password",
            "secret",
            "API_KEY",
        ] {
            let upstream = format!("https://example.test/v1?{key}=credential&region=us");
            let config =
                Config::from_yaml(&valid_yaml().replace("http://127.0.0.1:9999", &upstream))
                    .expect("fixture parses");

            assert!(matches!(
                config.validate(),
                Err(ConfigError::InvalidField {
                    field: "upstream",
                    ..
                })
            ));
        }
    }

    #[test]
    fn upstream_rejects_common_credential_query_variants() {
        for key in [
            "x_api_key",
            "x-api-key",
            "X.Api.Key",
            "client_secret",
            "client-secret",
            "refresh_token",
            "refresh.token",
            "id_token",
            "authorization",
            "auth",
            "sig",
            "signature",
            "x_amz_signature",
            "X-Amz-Credential",
            "x.amz.security.token",
            "x_goog_signature",
            "X-Goog-Credential",
        ] {
            let upstream = format!("https://example.test/v1?{key}=credential&region=us");
            let config =
                Config::from_yaml(&valid_yaml().replace("http://127.0.0.1:9999", &upstream))
                    .expect("fixture parses");

            assert!(
                matches!(
                    config.validate(),
                    Err(ConfigError::InvalidField {
                        field: "upstream",
                        ..
                    })
                ),
                "{key} must fail validation"
            );
        }
    }

    #[test]
    fn upstream_redacts_common_credential_query_variants() {
        for key in [
            "x_api_key",
            "x-api-key",
            "X.Api.Key",
            "client_secret",
            "client-secret",
            "refresh_token",
            "refresh.token",
            "id_token",
            "authorization",
            "auth",
            "sig",
            "signature",
            "x_amz_signature",
            "X-Amz-Credential",
            "x.amz.security.token",
            "x_goog_signature",
            "X-Goog-Credential",
        ] {
            let upstream = format!("https://example.test/v1?{key}=credential&region=us");

            assert_eq!(
                redact_url(&upstream),
                format!("https://example.test/v1?{key}=REDACTED&region=us"),
                "{key} must be redacted"
            );
        }
    }

    #[test]
    fn upstream_allows_non_sensitive_query_parameters() {
        let config = Config::from_yaml(&valid_yaml().replace(
            "http://127.0.0.1:9999",
            "https://example.test/v1?api-version=2025-01-01&region=us&signature-version=v4&tokenizer=bpe",
        ))
        .expect("fixture parses");

        config.validate().expect("non-sensitive query is valid");
        assert_eq!(
            redact_url(&config.upstream),
            "https://example.test/v1?api-version=2025-01-01&region=us&signature-version=v4&tokenizer=bpe"
        );
    }

    fn valid_yaml() -> String {
        r#"listen: 0.0.0.0:8080
upstream: http://127.0.0.1:9999
actual_supply_id: openai/gpt-5-mini
policy_bundle: policies/default.yaml
registry_feed: registry/feed.json
ledger_dir: ./ledger
trusted_proxy_cidrs:
  - 127.0.0.0/8
runtime:
  connect_timeout_ms: 2000
  response_header_timeout_ms: 300000
  stream_idle_timeout_ms: 300000
  shutdown_grace_ms: 30000
  writer_queue_capacity: 1024
  accounting_limit_bytes: 2097152
  ledger_segment_bytes: 67108864
  ledger_max_segments: 32
"#
        .to_string()
    }

    fn tco_yaml() -> String {
        r#"monthly_amortization_usd: 1200
monthly_power_usd: 300
monthly_ops_usd: 500
monthly_capacity_mtok: 2000
"#
        .to_string()
    }
}
