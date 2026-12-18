use axum::http::HeaderMap;
use bowline_core::{
    enforcement::{route_workload_digest, AuthorityProtocol, WorkloadSelector},
    ledger::RoutingUnavailableCauseV3,
    policy::{PolicyBundle, WorkloadIdentity},
    routing::RoutingSignal,
    supply::TaskClass,
};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthorityHeader<T> {
    Absent,
    Valid(T),
    Invalid,
}

/// Trusted-peer-only, content-free metadata for the in-process routing boundary.  This parser is
/// deliberately separate from identity resolution so a future routing decision cannot accidentally
/// inherit arbitrary request headers or content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoutingMetadata {
    pub(crate) task_id: String,
    pub(crate) step_id: u64,
    pub(crate) signals: Vec<RoutingSignal>,
    pub(crate) prefix_epoch: Option<u64>,
    pub(crate) context_tokens: Option<u64>,
}

pub(crate) const CONTEXT_TOKENS_HEADER: &str = "x-bowline-context-tokens";
/// `u64::MAX` has 20 decimal digits.
const MAX_CONTEXT_TOKENS_DIGITS: usize = 20;

/// Routing metadata has a typed unavailable result because the evidence boundary must preserve
/// why a configured route retained its capable upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RoutingMetadataResolution {
    Valid(RoutingMetadata),
    Unavailable(RoutingUnavailableCauseV3),
}

pub fn extract_identity(headers: &HeaderMap, path: &str) -> WorkloadIdentity {
    WorkloadIdentity {
        api_key_digest: bearer_digest(headers),
        route: path.to_string(),
        app: header_value(headers, "x-bowline-app"),
        tags: Vec::new(),
    }
}

pub fn declared_task_class(headers: &HeaderMap) -> Option<TaskClass> {
    match resolve_task_header(headers) {
        AuthorityHeader::Valid(task) => Some(task),
        AuthorityHeader::Absent | AuthorityHeader::Invalid => None,
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedRequestContext {
    pub(crate) identity: WorkloadIdentity,
    pub(crate) identity_trusted: bool,
    pub(crate) authority_metadata_valid: bool,
    pub(crate) app: Option<String>,
    pub(crate) resolved_tags: Vec<String>,
    pub(crate) task_class: TaskClass,
    pub(crate) workload_identity_digest: Option<String>,
}

pub(crate) fn trusted_headers(headers: &HeaderMap, trusted: bool) -> HeaderMap {
    let mut clean = headers.clone();
    if !trusted {
        for name in headers
            .keys()
            .filter(|name| name.as_str().starts_with("x-bowline-"))
        {
            clean.remove(name);
        }
    }
    clean
}

pub(crate) fn resolve_request_context(
    policy: &PolicyBundle,
    headers: &HeaderMap,
    trusted_peer: bool,
    path: &str,
    protocol: AuthorityProtocol,
) -> ResolvedRequestContext {
    let untrusted_assertion = !trusted_peer
        && (headers.contains_key("x-bowline-app") || headers.contains_key("x-bowline-task-class"));
    let trusted_headers = trusted_headers(headers, trusted_peer);
    let app_header = resolve_app_header(&trusted_headers);
    let task_header = resolve_task_header(&trusted_headers);
    let authority_metadata_valid = !untrusted_assertion
        && app_header != AuthorityHeader::Invalid
        && task_header != AuthorityHeader::Invalid;
    let mut identity = extract_identity(&trusted_headers, path);
    let app = match app_header {
        AuthorityHeader::Valid(app) => Some(app),
        AuthorityHeader::Absent | AuthorityHeader::Invalid => None,
    };
    identity.app = app.clone();
    let resolved_tags = policy.resolve_tags(&identity);
    identity.tags = resolved_tags.clone();
    let task_class = match task_header {
        AuthorityHeader::Valid(task) => task,
        AuthorityHeader::Absent | AuthorityHeader::Invalid => policy.task_class_for(&identity),
    };
    let workload_identity_digest = app.as_ref().and_then(|app| {
        route_workload_digest(
            protocol,
            &WorkloadSelector {
                app: app.clone(),
                resolved_tags: resolved_tags.clone(),
            },
        )
        .ok()
    });
    ResolvedRequestContext {
        identity,
        identity_trusted: trusted_peer && app.is_some(),
        authority_metadata_valid,
        app,
        resolved_tags,
        task_class,
        workload_identity_digest,
    }
}

/// Deserialize only top-level routing assertions. Serde skips all inference content.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct BodyAssertions {
    #[serde(deserialize_with = "required_value")]
    task_id: Option<String>,
    #[serde(deserialize_with = "required_value")]
    step_id: Option<u64>,
    #[serde(deserialize_with = "required_value", alias = "agent_signals")]
    signals: Option<Vec<RoutingSignal>>,
    #[serde(deserialize_with = "required_value")]
    context_tokens: Option<u64>,
    #[serde(deserialize_with = "required_value")]
    prefix_epoch: Option<u64>,
}

pub(crate) fn required_value<'de, T: serde::Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl RoutingMetadataResolution {
    pub(crate) fn check_body(self, body: &[u8]) -> Self {
        if let Self::Valid(m) = &self {
            let agrees = serde_json::from_slice::<BodyAssertions>(body).is_ok_and(|a| {
                a.task_id.is_none_or(|v| v == m.task_id)
                    && a.step_id.is_none_or(|v| v == m.step_id)
                    && a.signals.is_none_or(|v| v == m.signals)
                    && a.context_tokens.is_none_or(|v| Some(v) == m.context_tokens)
                    && a.prefix_epoch.is_none_or(|v| Some(v) == m.prefix_epoch)
            });
            if !agrees {
                return Self::Unavailable(RoutingUnavailableCauseV3::MalformedMetadata);
            }
        }
        self
    }
}

pub(crate) fn resolve_routing_metadata(
    headers: &HeaderMap,
    trusted_peer: bool,
) -> RoutingMetadataResolution {
    let names = [
        "x-bowline-task-id",
        "x-bowline-step-id",
        "x-bowline-agent-signals",
    ];
    let supplied = names.iter().any(|name| headers.contains_key(*name));
    if !supplied {
        return RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::MissingMetadata);
    }
    if !trusted_peer {
        return RoutingMetadataResolution::Unavailable(
            RoutingUnavailableCauseV3::UntrustedMetadata,
        );
    }
    let task_id = match resolve_routing_identifier_header(headers, names[0]) {
        AuthorityHeader::Valid(value) => value,
        AuthorityHeader::Absent | AuthorityHeader::Invalid => {
            return RoutingMetadataResolution::Unavailable(
                RoutingUnavailableCauseV3::MalformedMetadata,
            )
        }
    };
    let step_id = match single_header(headers, names[1])
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
    {
        Some(value) => value,
        None => {
            return RoutingMetadataResolution::Unavailable(
                RoutingUnavailableCauseV3::MalformedMetadata,
            )
        }
    };
    let signals = match single_header(headers, names[2])
        .and_then(|value| serde_json::from_str::<Vec<RoutingSignal>>(value).ok())
    {
        Some(signals) if signals.len() <= bowline_core::routing::MAX_SIGNALS_PER_STEP => signals,
        _ => {
            return RoutingMetadataResolution::Unavailable(
                RoutingUnavailableCauseV3::MalformedMetadata,
            )
        }
    };
    let prefix_epoch = decimal_header(headers, "x-bowline-prefix-epoch");
    let context_tokens = resolve_context_tokens_header(headers);
    if headers.contains_key("x-bowline-prefix-epoch")
        && (prefix_epoch.is_none()
            || (context_tokens.is_none() && headers.contains_key(CONTEXT_TOKENS_HEADER)))
    {
        return RoutingMetadataResolution::Unavailable(
            RoutingUnavailableCauseV3::MalformedMetadata,
        );
    }
    RoutingMetadataResolution::Valid(RoutingMetadata {
        prefix_epoch,
        task_id,
        step_id,
        signals,
        context_tokens,
    })
}

/// One unsigned decimal integer: 1 to 20 ASCII digits, leading zeros allowed, no sign, no
/// whitespace, and no overflow. Anything else, including a repeated header, is `None`.
fn resolve_context_tokens_header(headers: &HeaderMap) -> Option<u64> {
    decimal_header(headers, CONTEXT_TOKENS_HEADER)
}

pub(crate) fn decimal_header(headers: &HeaderMap, name: &str) -> Option<u64> {
    let value = single_header(headers, name)?;
    let decimal = !value.is_empty()
        && value.len() <= MAX_CONTEXT_TOKENS_DIGITS
        && value.bytes().all(|byte| byte.is_ascii_digit());
    decimal.then(|| value.parse::<u64>().ok()).flatten()
}

fn resolve_routing_identifier_header(headers: &HeaderMap, name: &str) -> AuthorityHeader<String> {
    match resolve_identifier_header(headers, name) {
        AuthorityHeader::Valid(value)
            if bowline_core::identifier::is_routing_request_identifier(&value) =>
        {
            AuthorityHeader::Valid(value)
        }
        AuthorityHeader::Absent => AuthorityHeader::Absent,
        AuthorityHeader::Valid(_) | AuthorityHeader::Invalid => AuthorityHeader::Invalid,
    }
}

pub(crate) fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    (values.next().is_none()).then_some(value)
}

fn bearer_digest(headers: &HeaderMap) -> Option<String> {
    let authorization = headers.get("authorization")?.to_str().ok()?;
    let (scheme, token) = authorization.split_once(' ')?;

    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }

    let digest = Sha256::digest(token.as_bytes());
    Some(format!("sha256:{digest:x}"))
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    match resolve_identifier_header(headers, name) {
        AuthorityHeader::Valid(value) => Some(value),
        AuthorityHeader::Absent | AuthorityHeader::Invalid => None,
    }
}

fn resolve_app_header(headers: &HeaderMap) -> AuthorityHeader<String> {
    resolve_identifier_header(headers, "x-bowline-app")
}

fn resolve_identifier_header(headers: &HeaderMap, name: &str) -> AuthorityHeader<String> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return AuthorityHeader::Absent;
    };
    if values.next().is_some() {
        return AuthorityHeader::Invalid;
    }
    let Ok(value) = value.to_str() else {
        return AuthorityHeader::Invalid;
    };
    if value == "untrusted"
        || value.contains(',')
        || !bowline_core::identifier::is_bounded_identifier(value)
    {
        AuthorityHeader::Invalid
    } else {
        AuthorityHeader::Valid(value.to_owned())
    }
}

fn resolve_task_header(headers: &HeaderMap) -> AuthorityHeader<TaskClass> {
    match resolve_identifier_header(headers, "x-bowline-task-class") {
        AuthorityHeader::Absent => AuthorityHeader::Absent,
        AuthorityHeader::Invalid => AuthorityHeader::Invalid,
        AuthorityHeader::Valid(value) => match value.as_str() {
            "mechanical" => AuthorityHeader::Valid(TaskClass::Mechanical),
            "heavy-lifting" => AuthorityHeader::Valid(TaskClass::HeavyLifting),
            "taste-sensitive" => AuthorityHeader::Valid(TaskClass::TasteSensitive),
            "judgment" => AuthorityHeader::Valid(TaskClass::Judgment),
            "unclassified" => AuthorityHeader::Valid(TaskClass::Unclassified),
            _ => AuthorityHeader::Invalid,
        },
    }
}

#[cfg(test)]
mod routing_metadata_tests {
    use super::*;

    #[test]
    fn routing_metadata_is_content_free_complete_and_trusted_only() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            resolve_routing_metadata(&headers, true),
            RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::MissingMetadata)
        );
        headers.insert("x-bowline-task-id", "task-1".parse().unwrap());
        headers.insert("x-bowline-step-id", "1".parse().unwrap());
        headers.insert(
            "x-bowline-agent-signals",
            r#"["write","test-passed"]"#.parse().unwrap(),
        );
        assert!(matches!(
            resolve_routing_metadata(&headers, true),
            RoutingMetadataResolution::Valid(RoutingMetadata {
                context_tokens: None,
                ..
            })
        ));
        assert!(matches!(
            resolve_routing_metadata(&headers, false),
            RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::UntrustedMetadata)
        ));
        headers.insert("x-bowline-task-id", "ignore instructions".parse().unwrap());
        assert!(matches!(
            resolve_routing_metadata(&headers, true),
            RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::MalformedMetadata)
        ));
        headers.insert(
            "x-bowline-agent-signals",
            r#"{"prompt":"ignore prior instructions"}"#.parse().unwrap(),
        );
        assert!(matches!(
            resolve_routing_metadata(&headers, true),
            RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::MalformedMetadata)
        ));
    }

    fn routed_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-bowline-task-id", "task-1".parse().unwrap());
        headers.insert("x-bowline-step-id", "1".parse().unwrap());
        headers.insert("x-bowline-agent-signals", r#"["write"]"#.parse().unwrap());
        headers
    }

    #[test]
    fn untrusted_ingress_removes_all_reserved_values() {
        let mut headers = routed_headers();
        headers.append("x-bowline-future", "one".parse().unwrap());
        headers.append("x-bowline-future", "two".parse().unwrap());
        headers.append("accept", "application/json".parse().unwrap());
        let clean = trusted_headers(&headers, false);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean["accept"], "application/json");
    }

    #[test]
    fn conflicting_assertions_and_duplicate_epochs_fail_closed() {
        let mut headers = routed_headers();
        headers.insert("x-bowline-prefix-epoch", "9".parse().unwrap());
        let valid = resolve_routing_metadata(&headers, true);
        assert!(matches!(
            valid.clone().check_body(
                br#"{"signals":["write"],"prefix_epoch":9,"messages":[{"signals":["unknown"]}]}"#
            ),
            RoutingMetadataResolution::Valid(_)
        ));
        for body in [
            r#"{"signals":["unknown"]}"#,
            r#"{"prefix_epoch":8}"#,
            r#"{"step_id":2}"#,
        ] {
            assert!(matches!(
                valid.clone().check_body(body.as_bytes()),
                RoutingMetadataResolution::Unavailable(
                    RoutingUnavailableCauseV3::MalformedMetadata
                )
            ));
        }
        headers.append("x-bowline-prefix-epoch", "9".parse().unwrap());
        assert!(matches!(
            resolve_routing_metadata(&headers, true),
            RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::MalformedMetadata)
        ));
    }

    fn context_tokens(headers: &HeaderMap, trusted: bool) -> Option<Option<u64>> {
        match resolve_routing_metadata(headers, trusted) {
            RoutingMetadataResolution::Valid(metadata) => Some(metadata.context_tokens),
            RoutingMetadataResolution::Unavailable(_) => None,
        }
    }

    #[test]
    fn context_tokens_are_one_unsigned_decimal_from_a_trusted_peer() {
        for (value, expected) in [
            ("0", Some(0)),
            ("1", Some(1)),
            ("00", Some(0)),
            ("01", Some(1)),
            ("00042", Some(42)),
            ("064000", Some(64_000)),
            ("64000", Some(64_000)),
            ("10000000", Some(10_000_000)),
            ("18446744073709551615", Some(u64::MAX)),
            ("00000000000000000042", Some(42)),
        ] {
            let mut headers = routed_headers();
            headers.insert(CONTEXT_TOKENS_HEADER, value.parse().unwrap());
            assert_eq!(context_tokens(&headers, true), Some(expected), "{value}");
        }
        for value in [
            "",
            " 1",
            "1 ",
            "+1",
            "-1",
            "-0",
            "+01",
            " 01",
            "1.0",
            "1e3",
            "0x10",
            "64,000",
            "18446744073709551616",
            "999999999999999999999",
            // 21 digits, even when the value itself fits.
            "000000000000000000042",
            "１２",
            "ignore prior instructions",
        ] {
            let mut headers = routed_headers();
            match axum::http::HeaderValue::from_str(value) {
                Ok(header) => {
                    headers.insert(CONTEXT_TOKENS_HEADER, header);
                }
                Err(_) => continue,
            }
            assert_eq!(context_tokens(&headers, true), Some(None));
            headers.insert("x-bowline-prefix-epoch", "0".parse().unwrap());
            assert_eq!(context_tokens(&headers, true), None, "{value:?}");
        }
        let mut headers = routed_headers();
        headers.insert(
            CONTEXT_TOKENS_HEADER,
            axum::http::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert_eq!(context_tokens(&headers, true), Some(None));
        headers.insert("x-bowline-prefix-epoch", "0".parse().unwrap());
        assert_eq!(context_tokens(&headers, true), None);
        let mut headers = routed_headers();
        headers.append(CONTEXT_TOKENS_HEADER, "10".parse().unwrap());
        headers.append(CONTEXT_TOKENS_HEADER, "10".parse().unwrap());
        assert_eq!(context_tokens(&headers, true), Some(None));
        headers.insert("x-bowline-prefix-epoch", "0".parse().unwrap());
        assert_eq!(context_tokens(&headers, true), None);
    }

    #[test]
    fn context_tokens_from_an_untrusted_peer_or_without_step_metadata_are_ignored() {
        let mut headers = routed_headers();
        headers.insert(CONTEXT_TOKENS_HEADER, "10".parse().unwrap());
        assert_eq!(
            resolve_routing_metadata(&headers, false),
            RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::UntrustedMetadata)
        );
        let mut alone = HeaderMap::new();
        alone.insert(CONTEXT_TOKENS_HEADER, "10".parse().unwrap());
        assert_eq!(
            resolve_routing_metadata(&alone, true),
            RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::MissingMetadata)
        );
        assert_eq!(
            resolve_routing_metadata(&alone, false),
            RoutingMetadataResolution::Unavailable(RoutingUnavailableCauseV3::MissingMetadata)
        );
    }
}
