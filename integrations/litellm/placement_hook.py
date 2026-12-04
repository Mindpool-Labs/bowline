"""Content-free client and LiteLLM pre-call hook for Bowline's advisory placement API.

The module calls `POST /v1/placement/decision` with a workload identity, token estimates, and
optional `bowline-tack-signals-v1` stage headers. It uses the Python standard library only. It
never reads or sends prompts, messages, inputs, responses, or a raw API key. Every decision is
advisory-only: the caller keeps its own routing, and an unavailable decision changes nothing.
"""

import asyncio
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.parse

PLACEMENT_PATH = "/v1/placement/decision"
DEFAULT_AUTHORIZATION_ENV = "BOWLINE_PLACEMENT_AUTHORIZATION"
MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
DEFAULT_TIMEOUT_S = 1.0
MAX_TIMEOUT_S = 5.0
MAX_HEADER_VALUE_BYTES = 1024
MAX_AUTHORIZATION_BYTES = 4096
MAX_TAGS = 16
MAX_SIGNALS = 32
MAX_U64 = 2**64 - 1

PROTOCOLS = ("chat-completions", "responses", "embeddings")
TASK_CLASSES = ("mechanical", "heavy-lifting", "taste-sensitive", "judgment", "unclassified")
ROUTING_SIGNALS = (
    "exploration",
    "write",
    "test-passed",
    "test-failed",
    "tool-error",
    "no-progress",
    "critical-error",
    "context-pressure",
)
ROUTING_TARGETS = ("capable", "efficient")
ROUTING_REASONS = (
    "current-critical-error",
    "current-context-pressure",
    "recent-no-progress",
    "recent-errors",
    "recent-exploration",
    "recent-progress",
    "default-capable",
    "switch-budget-exhausted",
    "switch-dwell-active",
    "switch-context-too-large",
)
UNPLACEABLE_REASONS = (
    "no-policy-feasible-supply",
    "no-available-supply",
    "no-supply-clears-floor",
    "no-modeled-cost",
)

ROUTE_ID_HEADER = "x-bowline-route-id"
TASK_ID_HEADER = "x-bowline-task-id"
STEP_ID_HEADER = "x-bowline-step-id"
SIGNALS_HEADER = "x-bowline-agent-signals"
SIGNALS_HEADER_ALIAS = "x-bowline-signals"
CONTEXT_TOKENS_HEADER = "x-bowline-context-tokens"
STAGE_HEADERS = (
    ROUTE_ID_HEADER,
    TASK_ID_HEADER,
    STEP_ID_HEADER,
    SIGNALS_HEADER,
    SIGNALS_HEADER_ALIAS,
    CONTEXT_TOKENS_HEADER,
)

# LiteLLM call types that map to a placement protocol. Every other call type is unsupported.
CALL_TYPE_PROTOCOLS = {
    "completion": "chat-completions",
    "acompletion": "chat-completions",
    "responses": "responses",
    "aresponses": "responses",
    "embedding": "embeddings",
    "aembedding": "embeddings",
}

_IDENTIFIER = re.compile(r"[A-Za-z0-9._-]{1,128}")
_ROUTE = re.compile(r"/[A-Za-z0-9/._-]{0,127}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_TASK_REFERENCE = re.compile(r"hmac-sha256:[0-9a-f]{64}")
_DECIMAL = re.compile(r"[0-9]{1,20}")
_CONTENT_LENGTH = re.compile(r"[0-9]{1,10}")
READ_CHUNK_BYTES = 8192
_HEADER_VALUE = re.compile(r"[\x20-\x7e]*")

_WORKLOAD_IDENTIFIERS = ("app", "team", "environment", "cost_center")
_REQUEST_KEYS = frozenset(
    (
        "schema_version",
        "workload",
        "protocol",
        "declared_task_class",
        "est_input_tokens",
        "est_output_tokens",
        "stage",
    )
)
_WORKLOAD_KEYS = frozenset(("api_key_digest", "route", "tags") + _WORKLOAD_IDENTIFIERS)
_STAGE_KEYS = frozenset(("route_id", "task_id", "step_id", "signals", "context_tokens"))
_REQUIRED_REQUEST_KEYS = frozenset(
    ("schema_version", "workload", "protocol", "est_input_tokens", "est_output_tokens")
)
_REQUIRED_STAGE_KEYS = frozenset(("route_id", "task_id", "step_id", "signals"))
_RESPONSE_KEYS = frozenset(
    (
        "schema_version",
        "decision_id",
        "policy_digest",
        "registry_digest",
        "task_class",
        "floor",
        "feasible_supply_ids",
        "recommended_supply_id",
        "recommended_est_cost_usd",
        "unplaceable_reason",
        "stage_decision",
        "authority",
    )
)
_STAGE_DECISION_KEYS = frozenset(
    ("target", "selected_supply_id", "policy_feasible", "reason", "state_digest", "task_ref")
)


class PlacementConfigError(ValueError):
    """The client configuration is unsafe or malformed. The client refuses to start."""


class PlacementInputError(ValueError):
    """A request value is outside the bounded content-free grammar. Nothing is sent."""


class PlacementAdvisory:
    """One advisory placement result. `available` is False when no valid decision exists."""

    __slots__ = ("available", "error", "http_status", "decision")

    def __init__(self, available, error=None, http_status=None, decision=None):
        self.available = available
        self.error = error
        self.http_status = http_status
        self.decision = decision

    @classmethod
    def unavailable(cls, error, http_status=None):
        return cls(False, error=error, http_status=http_status)

    def to_dict(self):
        return {
            "available": self.available,
            "error": self.error,
            "http_status": self.http_status,
            "decision": self.decision,
        }

    def __repr__(self):
        return "PlacementAdvisory(available=%r, error=%r)" % (self.available, self.error)


def api_key_digest(raw_key):
    """Return the `sha256:` digest of a raw API key. The raw key never leaves this function."""
    if not isinstance(raw_key, str) or not raw_key:
        raise PlacementInputError("api key must be a non-empty string")
    try:
        encoded = raw_key.encode("utf-8")
    except UnicodeEncodeError:
        raise PlacementInputError("api key is not valid text") from None
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def is_identifier(value):
    return isinstance(value, str) and _IDENTIFIER.fullmatch(value) is not None


def bounded_integer(value, name, minimum=0):
    """Accept only a real integer inside the unsigned 64-bit range."""
    if type(value) is not int or not minimum <= value <= MAX_U64:
        raise PlacementInputError("%s is not a bounded integer" % name)
    return value


def decimal_header(value, name, minimum=0):
    """Parse a decimal header value into a bounded integer."""
    if not isinstance(value, str) or _DECIMAL.fullmatch(value) is None:
        raise PlacementInputError("%s is not a decimal integer" % name)
    return bounded_integer(int(value), name, minimum)


def single_headers(headers, names):
    """Return the named headers as a lower-case map of single printable ASCII values.

    A repeated name, a non-text value, a control character such as CR or LF, or an oversized value
    is rejected. Headers outside `names` are never read.
    """
    if headers is None:
        return {}
    if not hasattr(headers, "items"):
        raise PlacementInputError("headers must be a mapping")
    found = {}
    for name, value in headers.items():
        if not isinstance(name, str):
            continue
        name = name.lower()
        if name not in names:
            continue
        if isinstance(value, (list, tuple)) and len(value) == 1:
            value = value[0]
        if (
            name in found
            or not isinstance(value, str)
            or len(value) > MAX_HEADER_VALUE_BYTES
            or _HEADER_VALUE.fullmatch(value) is None
        ):
            raise PlacementInputError("header %s is repeated or malformed" % name)
        found[name] = value
    return found


def parse_stage_headers(headers, stage_route_id=None):
    """Build the optional `stage` object from `bowline-tack-signals-v1` headers.

    Returns None when the task, step, and signal headers are all absent. A partial or malformed
    set is rejected. `x-bowline-signals` is an accepted alias of `x-bowline-agent-signals`; a
    request that carries both is rejected.
    """
    found = single_headers(headers, STAGE_HEADERS)
    if SIGNALS_HEADER in found and SIGNALS_HEADER_ALIAS in found:
        raise PlacementInputError("both signal headers are present")
    signals_text = found.get(SIGNALS_HEADER, found.get(SIGNALS_HEADER_ALIAS))
    task_id = found.get(TASK_ID_HEADER)
    step_text = found.get(STEP_ID_HEADER)
    if task_id is None and step_text is None and signals_text is None:
        return None
    if task_id is None or step_text is None or signals_text is None:
        raise PlacementInputError("stage headers are incomplete")
    route_id = found.get(ROUTE_ID_HEADER, stage_route_id)
    if not is_identifier(route_id) or not is_identifier(task_id):
        raise PlacementInputError("stage route or task identifier is invalid")
    try:
        signals = json.loads(signals_text)
    except (ValueError, RecursionError):
        raise PlacementInputError("signals header is not JSON") from None
    if (
        type(signals) is not list
        or len(signals) > MAX_SIGNALS
        or not all(type(signal) is str and signal in ROUTING_SIGNALS for signal in signals)
    ):
        raise PlacementInputError("signals are outside the canonical vocabulary")
    stage = {
        "route_id": route_id,
        "task_id": task_id,
        "step_id": decimal_header(step_text, STEP_ID_HEADER, minimum=1),
        "signals": signals,
    }
    if CONTEXT_TOKENS_HEADER in found:
        stage["context_tokens"] = decimal_header(
            found[CONTEXT_TOKENS_HEADER], CONTEXT_TOKENS_HEADER
        )
    return stage


def assemble_placement_request(
    *,
    workload,
    protocol,
    est_input_tokens,
    est_output_tokens,
    api_key=None,
    declared_task_class=None,
    stage=None,
):
    """Validate every value and return a schema-valid placement request.

    `workload` may carry only `route`, `app`, `team`, `environment`, `cost_center`, and `tags`.
    A None value is omitted. Any other invalid or oversized value is rejected.
    """
    if not isinstance(workload, dict):
        raise PlacementInputError("workload must be a mapping")
    unknown = set(workload) - set(_WORKLOAD_IDENTIFIERS) - {"route", "tags"}
    if unknown:
        raise PlacementInputError("workload carries an unsupported field")
    wire_workload = {}
    if api_key is not None:
        wire_workload["api_key_digest"] = api_key_digest(api_key)
    route = workload.get("route")
    if route is not None:
        if not isinstance(route, str) or _ROUTE.fullmatch(route) is None:
            raise PlacementInputError("route is invalid")
        wire_workload["route"] = route
    for name in _WORKLOAD_IDENTIFIERS:
        value = workload.get(name)
        if value is not None:
            if not is_identifier(value):
                raise PlacementInputError("%s is invalid" % name)
            wire_workload[name] = value
    tags = workload.get("tags")
    if tags is not None:
        if (
            not isinstance(tags, (list, tuple))
            or len(tags) > MAX_TAGS
            or not all(is_identifier(tag) for tag in tags)
        ):
            raise PlacementInputError("tags are invalid")
        if tags:
            wire_workload["tags"] = list(tags)
    if protocol not in PROTOCOLS:
        raise PlacementInputError("protocol is unsupported")
    request = {
        "schema_version": 1,
        "workload": wire_workload,
        "protocol": protocol,
        "est_input_tokens": bounded_integer(est_input_tokens, "est_input_tokens"),
        "est_output_tokens": bounded_integer(est_output_tokens, "est_output_tokens"),
    }
    if declared_task_class is not None:
        if declared_task_class not in TASK_CLASSES:
            raise PlacementInputError("declared task class is unsupported")
        request["declared_task_class"] = declared_task_class
    if stage is not None:
        request["stage"] = stage
    validate_placement_request(request)
    if len(encode_request(request)) > MAX_REQUEST_BYTES:
        raise PlacementInputError("request is too large")
    return request


def build_placement_request(
    metadata=None,
    *,
    protocol,
    est_input_tokens,
    est_output_tokens,
    api_key=None,
    headers=None,
    declared_task_class=None,
    stage_route_id=None,
):
    """Build a placement request from LiteLLM-style metadata and optional stage headers.

    Only the `route`, `app`, `team`, `environment`, `cost_center`, and `tags` keys of
    `metadata["bowline"]` are read. `api_key` is hashed and never sent. `headers` supplies only
    the `x-bowline-*` stage headers.
    """
    bowline = {}
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise PlacementInputError("metadata must be a mapping")
        bowline = metadata.get("bowline", {})
        if not isinstance(bowline, dict):
            raise PlacementInputError("metadata.bowline must be a mapping")
    workload = {
        name: bowline.get(name) for name in ("route", "tags") + _WORKLOAD_IDENTIFIERS
    }
    return assemble_placement_request(
        workload=workload,
        protocol=protocol,
        est_input_tokens=est_input_tokens,
        est_output_tokens=est_output_tokens,
        api_key=api_key,
        declared_task_class=declared_task_class,
        stage=parse_stage_headers(headers, stage_route_id),
    )


def encode_request(request):
    return json.dumps(request, sort_keys=True, separators=(",", ":")).encode("ascii")


def has_only_schema_fields(request):
    """True when a request carries no field outside the placement request schema."""
    if not isinstance(request, dict) or not set(request) <= _REQUEST_KEYS:
        return False
    workload = request.get("workload")
    stage = request.get("stage")
    return (
        isinstance(workload, dict)
        and set(workload) <= _WORKLOAD_KEYS
        and (stage is None or (isinstance(stage, dict) and set(stage) <= _STAGE_KEYS))
    )


def _is_enum(value, members):
    return type(value) is str and value in members


def validate_placement_request(request):
    """Check every field and value of a request against the `placementRequest` schema.

    The check runs at the send boundary, so a caller that builds a request by hand cannot put a
    raw API key, free text, or a wrong value type on the wire.
    """
    if not has_only_schema_fields(request) or not _REQUIRED_REQUEST_KEYS <= set(request):
        raise PlacementInputError("request fields do not match the schema")
    if type(request["schema_version"]) is not int or request["schema_version"] != 1:
        raise PlacementInputError("schema version is unsupported")
    if not _is_enum(request["protocol"], PROTOCOLS):
        raise PlacementInputError("protocol is unsupported")
    declared = request.get("declared_task_class")
    if declared is not None and not _is_enum(declared, TASK_CLASSES):
        raise PlacementInputError("declared task class is unsupported")
    bounded_integer(request["est_input_tokens"], "est_input_tokens")
    bounded_integer(request["est_output_tokens"], "est_output_tokens")

    workload = request["workload"]
    digest = workload.get("api_key_digest")
    if digest is not None and not _is_digest(digest):
        raise PlacementInputError("api key digest is invalid")
    route = workload.get("route")
    if route is not None and (type(route) is not str or _ROUTE.fullmatch(route) is None):
        raise PlacementInputError("route is invalid")
    for name in _WORKLOAD_IDENTIFIERS:
        value = workload.get(name)
        if value is not None and not is_identifier(value):
            raise PlacementInputError("%s is invalid" % name)
    if "tags" in workload:
        tags = workload["tags"]
        if (
            type(tags) is not list
            or len(tags) > MAX_TAGS
            or not all(is_identifier(tag) for tag in tags)
        ):
            raise PlacementInputError("tags are invalid")

    stage = request.get("stage")
    if stage is None:
        return
    if not _REQUIRED_STAGE_KEYS <= set(stage):
        raise PlacementInputError("stage fields do not match the schema")
    if not is_identifier(stage["route_id"]) or not is_identifier(stage["task_id"]):
        raise PlacementInputError("stage route or task identifier is invalid")
    bounded_integer(stage["step_id"], "step_id", minimum=1)
    signals = stage["signals"]
    if (
        type(signals) is not list
        or len(signals) > MAX_SIGNALS
        or not all(_is_enum(signal, ROUTING_SIGNALS) for signal in signals)
    ):
        raise PlacementInputError("signals are outside the canonical vocabulary")
    if stage.get("context_tokens") is not None:
        bounded_integer(stage["context_tokens"], "context_tokens")


def _reject_constant(_name):
    raise ValueError("non-finite number")


def _is_number(value, maximum=None):
    return (
        type(value) in (int, float)
        and value == value
        and value >= 0
        and (maximum is None or value <= maximum)
        and value != float("inf")
    )


def _is_supply_id(value):
    return isinstance(value, str) and value != ""


def _is_digest(value):
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _valid_stage_decision(stage):
    if stage is None:
        return True
    return (
        isinstance(stage, dict)
        and set(stage) == _STAGE_DECISION_KEYS
        and stage["target"] in ROUTING_TARGETS
        and stage["reason"] in ROUTING_REASONS
        and (stage["target"] == "efficient") == (stage["reason"] == "recent-progress")
        and _is_supply_id(stage["selected_supply_id"])
        and type(stage["policy_feasible"]) is bool
        and _is_digest(stage["state_digest"])
        and isinstance(stage["task_ref"], str)
        and _TASK_REFERENCE.fullmatch(stage["task_ref"]) is not None
    )


def _valid_decision(body):
    """Check a response against the `placementResponse` schema rules."""
    if set(body) != _RESPONSE_KEYS:
        return False
    feasible = body["feasible_supply_ids"]
    recommended = body["recommended_supply_id"]
    if not (
        _is_digest(body["decision_id"])
        and _is_digest(body["policy_digest"])
        and _is_digest(body["registry_digest"])
        and body["task_class"] in TASK_CLASSES
        and _is_number(body["floor"], maximum=1)
        and type(feasible) is list
        and all(_is_supply_id(supply) for supply in feasible)
        and len(set(feasible)) == len(feasible)
        and _valid_stage_decision(body["stage_decision"])
    ):
        return False
    if recommended is None:
        return (
            body["recommended_est_cost_usd"] is None
            and body["unplaceable_reason"] in UNPLACEABLE_REASONS
        )
    cost = body["recommended_est_cost_usd"]
    return (
        _is_supply_id(recommended)
        and (cost is None or _is_number(cost))
        and body["unplaceable_reason"] is None
    )


def parse_decision(payload):
    """Turn response bytes into an advisory. Every defect yields `available=False`."""
    try:
        body = json.loads(payload.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return PlacementAdvisory.unavailable("invalid-response")
    if not isinstance(body, dict):
        return PlacementAdvisory.unavailable("invalid-response")
    version = body.get("schema_version")
    if type(version) is not int or version != 1:
        return PlacementAdvisory.unavailable("unsupported-schema-version")
    if body.get("authority") != "advisory-only":
        return PlacementAdvisory.unavailable("wrong-authority")
    try:
        valid = _valid_decision(body)
    except TypeError:
        valid = False
    if not valid:
        return PlacementAdvisory.unavailable("invalid-response")
    return PlacementAdvisory(True, http_status=200, decision=body)


def _abort(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _arm(sock, deadline):
    """Limit the next socket operation to the time that remains before the deadline."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("placement deadline passed")
    sock.settimeout(remaining)


class BowlinePlacementClient:
    """Bounded HTTP client for one placement endpoint.

    Plain HTTP is accepted only for a loopback endpoint. Any other endpoint must use HTTPS. The
    client sends one `Authorization` header from the configured environment variable, never
    follows a redirect, and bounds the request, the response, and the total call time.
    """

    def __init__(
        self,
        endpoint,
        authorization_env=DEFAULT_AUTHORIZATION_ENV,
        timeout_s=DEFAULT_TIMEOUT_S,
    ):
        try:
            parts = urllib.parse.urlsplit(endpoint)
            port = parts.port
        except (ValueError, TypeError, AttributeError):
            raise PlacementConfigError("placement endpoint is not a URL") from None
        host = parts.hostname
        if (
            parts.scheme not in ("http", "https")
            or not host
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or parts.path != PLACEMENT_PATH
            or _HEADER_VALUE.fullmatch(parts.netloc) is None
        ):
            raise PlacementConfigError(
                "placement endpoint must be http(s)://host[:port]" + PLACEMENT_PATH
            )
        loopback = host == "localhost"
        if not loopback:
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = False
        if parts.scheme == "http" and not loopback:
            raise PlacementConfigError("a non-loopback placement endpoint requires https")
        if (
            type(timeout_s) not in (int, float)
            or not 0 < timeout_s <= MAX_TIMEOUT_S
        ):
            raise PlacementConfigError("timeout must be above 0 and at most 5 seconds")
        if not isinstance(authorization_env, str) or not authorization_env:
            raise PlacementConfigError("authorization environment variable name is required")
        self._secure = parts.scheme == "https"
        # `localhost` is dialed as 127.0.0.1 so that name resolution cannot leave loopback.
        self._host = "127.0.0.1" if host == "localhost" else host
        self._port = port or (443 if self._secure else 80)
        self._host_header = parts.netloc
        self._authorization_env = authorization_env
        self._timeout_s = float(timeout_s)

    def _authorization(self):
        value = os.environ.get(self._authorization_env, "")
        if (
            not value
            or len(value) > MAX_AUTHORIZATION_BYTES
            or not value.isascii()
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
        ):
            return None
        return value

    def _connection(self):
        if self._secure:
            return http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=self._timeout_s,
                context=ssl.create_default_context(),
            )
        return http.client.HTTPConnection(self._host, self._port, timeout=self._timeout_s)

    def decide(self, request):
        """Send one placement request. The result is always a `PlacementAdvisory`."""
        try:
            body = encode_request(request)
        except (PlacementInputError, TypeError, ValueError):
            return PlacementAdvisory.unavailable("invalid-input")
        if len(body) > MAX_REQUEST_BYTES:
            return PlacementAdvisory.unavailable("request-too-large")
        try:
            snapshot = json.loads(body.decode("utf-8"))
            validate_placement_request(snapshot)
        except (PlacementInputError, TypeError, ValueError):
            return PlacementAdvisory.unavailable("invalid-input")
        authorization = self._authorization()
        if authorization is None:
            return PlacementAdvisory.unavailable("authorization-unavailable")
        deadline = time.monotonic() + self._timeout_s
        connection = self._connection()
        watchdog = None
        response = None
        payload = b""
        try:
            connection.connect()
            # `connection.sock` becomes None when the response takes over a close-delimited
            # body. The captured socket stays valid for the watchdog and for each timeout.
            sock = connection.sock
            _arm(sock, deadline)
            # The socket timeout bounds one operation. The watchdog bounds the whole call.
            watchdog = threading.Timer(deadline - time.monotonic(), _abort, args=(sock,))
            watchdog.daemon = True
            watchdog.start()
            connection.putrequest("POST", PLACEMENT_PATH, skip_host=True)
            connection.putheader("Host", self._host_header)
            connection.putheader("Authorization", authorization)
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", str(len(body)))
            connection.putheader("Connection", "close")
            connection.endheaders(body)
            _arm(sock, deadline)
            response = connection.getresponse()
            if response.status != 200:
                return PlacementAdvisory.unavailable("http-status", response.status)
            declared = response.getheader("Content-Length")
            if declared is not None:
                if _CONTENT_LENGTH.fullmatch(declared) is None:
                    return PlacementAdvisory.unavailable("invalid-response", 200)
                if int(declared) > MAX_RESPONSE_BYTES:
                    return PlacementAdvisory.unavailable("response-too-large", 200)
            # A response that reads its last byte closes the socket, so the loop stops there.
            while len(payload) <= MAX_RESPONSE_BYTES and not response.isclosed():
                _arm(sock, deadline)
                chunk = response.read1(
                    min(READ_CHUNK_BYTES, MAX_RESPONSE_BYTES + 1 - len(payload))
                )
                if not chunk:
                    break
                payload += chunk
        except (OSError, http.client.HTTPException) as error:
            if isinstance(error, TimeoutError) or time.monotonic() >= deadline:
                return PlacementAdvisory.unavailable("timeout")
            return PlacementAdvisory.unavailable("unreachable")
        finally:
            if watchdog is not None:
                watchdog.cancel()
            if response is not None:
                response.close()
            connection.close()
        if time.monotonic() >= deadline:
            return PlacementAdvisory.unavailable("timeout")
        if len(payload) > MAX_RESPONSE_BYTES:
            return PlacementAdvisory.unavailable("response-too-large", 200)
        return parse_decision(payload)


class BowlinePlacementHook:
    """Standalone placement client and LiteLLM-style pre-call hook.

    The hook attaches the advisory result to `data["metadata"]["bowline_placement"]`. It never
    changes the model, the deployment, or any other request field, and it never raises.
    """

    def __init__(
        self,
        endpoint,
        authorization_env=DEFAULT_AUTHORIZATION_ENV,
        timeout_s=DEFAULT_TIMEOUT_S,
        stage_route_id=None,
    ):
        if stage_route_id is not None and not is_identifier(stage_route_id):
            raise PlacementConfigError("stage route identifier is invalid")
        self._client = BowlinePlacementClient(endpoint, authorization_env, timeout_s)
        self._stage_route_id = stage_route_id

    def decide(
        self,
        metadata=None,
        *,
        protocol,
        est_input_tokens,
        est_output_tokens,
        api_key=None,
        headers=None,
        declared_task_class=None,
    ):
        """Build and send one placement request. Invalid input yields `available=False`."""
        try:
            request = build_placement_request(
                metadata,
                protocol=protocol,
                est_input_tokens=est_input_tokens,
                est_output_tokens=est_output_tokens,
                api_key=api_key,
                headers=headers,
                declared_task_class=declared_task_class,
                stage_route_id=self._stage_route_id,
            )
        except PlacementInputError:
            return PlacementAdvisory.unavailable("invalid-input")
        except Exception:
            return PlacementAdvisory.unavailable("internal-error")
        try:
            return self._client.decide(request)
        except Exception:
            return PlacementAdvisory.unavailable("internal-error")

    def _decide_for_call(self, user_api_key_dict, data, call_type):
        protocol = CALL_TYPE_PROTOCOLS.get(call_type) if isinstance(call_type, str) else None
        if protocol is None:
            return PlacementAdvisory.unavailable("unsupported-call-type")
        metadata = data.get("metadata")
        bowline = metadata.get("bowline") if isinstance(metadata, dict) else None
        if not isinstance(bowline, dict):
            return PlacementAdvisory.unavailable("invalid-input")
        proxy_request = data.get("proxy_server_request")
        headers = proxy_request.get("headers") if isinstance(proxy_request, dict) else None
        return self.decide(
            metadata,
            protocol=protocol,
            est_input_tokens=bowline.get("est_input_tokens"),
            est_output_tokens=bowline.get("est_output_tokens"),
            api_key=getattr(user_api_key_dict, "api_key", None),
            headers=headers,
            declared_task_class=bowline.get("task_class"),
        )

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        """LiteLLM pre-call hook signature. Returns `data` with the advisory attached."""
        if not isinstance(data, dict):
            return data
        try:
            advisory = await asyncio.to_thread(
                self._decide_for_call, user_api_key_dict, data, call_type
            )
        except Exception:
            advisory = PlacementAdvisory.unavailable("internal-error")
        metadata = data.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
            data["metadata"] = metadata
        metadata["bowline_placement"] = advisory.to_dict()
        return data
