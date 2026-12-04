"""Content-free Envoy bridge for Bowline's advisory placement API.

The bridge maps request headers to one `POST /v1/placement/decision` call and maps the decision
to advisory headers. It uses the Python standard library only and reuses the bounded client of
`integrations/litellm/placement_hook.py`. It never parses, stores, or forwards a request body,
and it never forwards a raw `Authorization` value: the bearer token is hashed first.

`serve_sidecar` is a loopback HTTP service for an Envoy HTTP filter that sends request headers
to a side service, such as `ext_authz` with `http_service`. A gRPC `ext_proc` server can call
`BowlineEnvoyPlacementBridge.advisory_headers` with the header map that Envoy supplies. Every
decision is advisory-only. The sidecar answers 200 for every request that it handles and never
denies one. It handles at most `MAX_CONCURRENT_REQUESTS` connections at a time and answers 503 to
a connection above that limit. Envoy treats a 503 from the side service as a service failure, so
`failure_mode_allow: true` lets the request continue.
"""

import argparse
import ipaddress
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from integrations.litellm.placement_hook import (
    DEFAULT_AUTHORIZATION_ENV,
    DEFAULT_TIMEOUT_S,
    STAGE_HEADERS,
    BowlinePlacementClient,
    PlacementAdvisory,
    PlacementConfigError,
    PlacementInputError,
    assemble_placement_request,
    decimal_header,
    is_identifier,
    parse_stage_headers,
    single_headers,
)

PATH_HEADER = ":path"
AUTHORIZATION_HEADER = "authorization"
APP_HEADER = "x-bowline-app"
TEAM_HEADER = "x-bowline-team"
ENVIRONMENT_HEADER = "x-bowline-environment"
COST_CENTER_HEADER = "x-bowline-cost-center"
TAGS_HEADER = "x-bowline-tags"
TASK_CLASS_HEADER = "x-bowline-task-class"
EST_INPUT_TOKENS_HEADER = "x-bowline-est-input-tokens"
EST_OUTPUT_TOKENS_HEADER = "x-bowline-est-output-tokens"
WORKLOAD_HEADERS = (
    PATH_HEADER,
    AUTHORIZATION_HEADER,
    APP_HEADER,
    TEAM_HEADER,
    ENVIRONMENT_HEADER,
    COST_CENTER_HEADER,
    TAGS_HEADER,
    TASK_CLASS_HEADER,
    EST_INPUT_TOKENS_HEADER,
    EST_OUTPUT_TOKENS_HEADER,
)
# The only request headers that the bridge reads. The sidecar drops every other header.
REQUEST_HEADERS = frozenset(WORKLOAD_HEADERS + STAGE_HEADERS)

PATH_PROTOCOLS = {
    "/v1/chat/completions": "chat-completions",
    "/v1/responses": "responses",
    "/v1/embeddings": "embeddings",
}

STATUS_HEADER = "x-bowline-placement-status"
ERROR_HEADER = "x-bowline-placement-error"
AUTHORITY_HEADER = "x-bowline-authority"
DECISION_ID_HEADER = "x-bowline-decision-id"
RECOMMENDED_SUPPLY_HEADER = "x-bowline-recommended-supply"
UNPLACEABLE_REASON_HEADER = "x-bowline-unplaceable-reason"
STAGE_TARGET_HEADER = "x-bowline-stage-target"
STAGE_REASON_HEADER = "x-bowline-stage-reason"
STAGE_SUPPLY_HEADER = "x-bowline-stage-supply"
STAGE_POLICY_FEASIBLE_HEADER = "x-bowline-stage-policy-feasible"
# Every reply carries every advisory header, so a value that a client forged is overwritten.
ADVISORY_HEADERS = (
    STATUS_HEADER,
    ERROR_HEADER,
    AUTHORITY_HEADER,
    DECISION_ID_HEADER,
    RECOMMENDED_SUPPLY_HEADER,
    UNPLACEABLE_REASON_HEADER,
    STAGE_TARGET_HEADER,
    STAGE_REASON_HEADER,
    STAGE_SUPPLY_HEADER,
    STAGE_POLICY_FEASIBLE_HEADER,
)
ABSENT = "none"
MAX_ADVISORY_VALUE_BYTES = 256
MAX_DISCARDED_BODY_BYTES = 64 * 1024
MAX_CONCURRENT_REQUESTS = 32
# The limit covers every header line of one request, with names, separators, and line ends.
MAX_HEADER_BYTES = 64 * 1024
# The time from accept until the sidecar has read the whole request.
SIDECAR_REQUEST_DEADLINE_S = 5.0
SIDECAR_WRITE_TIMEOUT_S = 1.0
READ_CHUNK_BYTES = 8192
CAPACITY_REPLY = (
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
)
_CONTENT_LENGTH = re.compile(r"[0-9]{1,10}")


def build_placement_request_from_headers(headers, stage_route_id=None):
    """Build a placement request from an Envoy request header map.

    `:path` selects the protocol and the workload route. A bearer `authorization` token becomes
    `api_key_digest`. The `x-bowline-*` headers supply the remaining identity, the token
    estimates, and the optional stage. A missing, repeated, or malformed value is rejected.
    """
    found = single_headers(headers, WORKLOAD_HEADERS)
    path = found.get(PATH_HEADER, "").split("?", 1)[0]
    protocol = PATH_PROTOCOLS.get(path)
    if protocol is None:
        raise PlacementInputError("path is not a supported inference route")
    api_key = None
    scheme, _, token = found.get(AUTHORIZATION_HEADER, "").partition(" ")
    if scheme.lower() == "bearer" and token:
        api_key = token
    tags = None
    if TAGS_HEADER in found:
        tags = [tag.strip() for tag in found[TAGS_HEADER].split(",")]
    if EST_INPUT_TOKENS_HEADER not in found or EST_OUTPUT_TOKENS_HEADER not in found:
        raise PlacementInputError("token estimate headers are missing")
    return assemble_placement_request(
        workload={
            "route": path,
            "app": found.get(APP_HEADER),
            "team": found.get(TEAM_HEADER),
            "environment": found.get(ENVIRONMENT_HEADER),
            "cost_center": found.get(COST_CENTER_HEADER),
            "tags": tags,
        },
        protocol=protocol,
        est_input_tokens=decimal_header(found[EST_INPUT_TOKENS_HEADER], EST_INPUT_TOKENS_HEADER),
        est_output_tokens=decimal_header(
            found[EST_OUTPUT_TOKENS_HEADER], EST_OUTPUT_TOKENS_HEADER
        ),
        api_key=api_key,
        declared_task_class=found.get(TASK_CLASS_HEADER),
        stage=parse_stage_headers(headers, stage_route_id),
    )


def _unavailable_headers(error):
    headers = dict.fromkeys(ADVISORY_HEADERS, ABSENT)
    headers[STATUS_HEADER] = "unavailable"
    headers[ERROR_HEADER] = error if is_identifier(error) else "internal-error"
    return headers


def format_advisory_headers(advisory):
    """Map an advisory to the complete advisory header set.

    An absent value is the literal `none`. A decision value that is not a short printable token
    makes the whole result unavailable, so a response value cannot inject a header.
    """
    if not isinstance(advisory, PlacementAdvisory) or not advisory.available:
        return _unavailable_headers(getattr(advisory, "error", None))
    try:
        decision = advisory.decision
        stage = decision["stage_decision"] or {}
        values = {
            AUTHORITY_HEADER: decision["authority"],
            DECISION_ID_HEADER: decision["decision_id"],
            RECOMMENDED_SUPPLY_HEADER: decision["recommended_supply_id"],
            UNPLACEABLE_REASON_HEADER: decision["unplaceable_reason"],
            STAGE_TARGET_HEADER: stage.get("target"),
            STAGE_REASON_HEADER: stage.get("reason"),
            STAGE_SUPPLY_HEADER: stage.get("selected_supply_id"),
        }
        if stage:
            values[STAGE_POLICY_FEASIBLE_HEADER] = "true" if stage["policy_feasible"] else "false"
    except (AttributeError, KeyError, TypeError):
        return _unavailable_headers("invalid-response")
    headers = dict.fromkeys(ADVISORY_HEADERS, ABSENT)
    headers[STATUS_HEADER] = "available"
    for name, value in values.items():
        if value is None:
            continue
        if (
            not isinstance(value, str)
            or not 0 < len(value) <= MAX_ADVISORY_VALUE_BYTES
            or not value.isascii()
            or any(not 0x21 <= ord(char) <= 0x7E for char in value)
            or value == ABSENT
        ):
            return _unavailable_headers("invalid-response")
        headers[name] = value
    return headers


class BowlineEnvoyPlacementBridge:
    """Maps one Envoy header map to one advisory placement call. It never raises."""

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

    def decide(self, headers):
        try:
            request = build_placement_request_from_headers(headers, self._stage_route_id)
        except PlacementInputError:
            return PlacementAdvisory.unavailable("invalid-input")
        except Exception:
            return PlacementAdvisory.unavailable("internal-error")
        try:
            return self._client.decide(request)
        except Exception:
            return PlacementAdvisory.unavailable("internal-error")

    def advisory_headers(self, headers):
        return format_advisory_headers(self.decide(headers))


class _RequestReader:
    """Reads one request from a socket under a total deadline and a header byte budget."""

    def __init__(self, sock, deadline):
        self._sock = sock
        self._deadline = deadline
        self._buffer = b""
        self._eof = False
        self._budget = None
        self.over_budget = False

    def limit(self, budget):
        self._budget = budget

    def _fill(self):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline passed")
        self._sock.settimeout(remaining)
        data = self._sock.recv(READ_CHUNK_BYTES)
        if not data:
            self._eof = True
        self._buffer += data

    def _take(self, size):
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        return data

    def readline(self, limit=-1):
        if self.over_budget:
            return b""
        caps = [cap for cap in (limit, self._budget) if cap is not None and cap >= 0]
        # One byte above the budget is enough to prove that the line exceeds it.
        cap = min(caps) + (1 if self._budget is not None else 0) if caps else None
        while True:
            end = self._buffer.find(b"\n") + 1
            if end or self._eof or (cap is not None and len(self._buffer) >= cap):
                break
            self._fill()
        size = end or len(self._buffer)
        if limit >= 0:
            size = min(size, limit)
        if self._budget is not None:
            if size > self._budget:
                self.over_budget = True
                return b""
            self._budget -= size
        return self._take(size)

    def read(self, size):
        while len(self._buffer) < size and not self._eof:
            self._fill()
        return self._take(size)

    def drain(self, limit):
        """Discard at most `limit` bytes until the peer closes or the deadline passes."""
        seen = len(self._buffer)
        self._buffer = b""
        try:
            while not self._eof and seen <= limit:
                self._fill()
                seen += len(self._buffer)
                self._buffer = b""
        except OSError:
            pass

    def close(self):
        self._buffer = b""


def _sidecar_handler(bridge):
    class Handler(BaseHTTPRequestHandler):
        timeout = SIDECAR_REQUEST_DEADLINE_S

        def setup(self):
            super().setup()
            self.rfile = _RequestReader(
                self.connection, time.monotonic() + SIDECAR_REQUEST_DEADLINE_S
            )

        def parse_request(self):
            self.rfile.limit(MAX_HEADER_BYTES)
            try:
                return super().parse_request()
            finally:
                self.rfile.limit(None)

        def _reply(self, advisory):
            self.connection.settimeout(SIDECAR_WRITE_TIMEOUT_S)
            self.send_response(200)
            for name in ADVISORY_HEADERS:
                self.send_header(name, advisory[name])
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

        def _advise(self):
            if self.rfile.over_budget:
                self._reply(_unavailable_headers("headers-too-large"))
                # The unread header bytes are discarded so that the close does not reset the
                # connection before the peer reads the reply.
                try:
                    self.connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                self.rfile.drain(MAX_DISCARDED_BODY_BYTES)
                return
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) > 1 or (lengths and _CONTENT_LENGTH.fullmatch(lengths[0]) is None):
                self._reply(_unavailable_headers("invalid-input"))
                return
            # A bounded body is discarded unparsed so that the connection closes cleanly.
            if lengths and 0 < int(lengths[0]) <= MAX_DISCARDED_BODY_BYTES:
                self.rfile.read(int(lengths[0]))
            # Only the allowlisted headers are collected.
            headers = {}
            for name in set(name.lower() for name in self.headers.keys()):
                if name in REQUEST_HEADERS:
                    headers[name] = self.headers.get_all(name)
            headers[PATH_HEADER] = self.path
            self._reply(bridge.advisory_headers(headers))

        do_GET = do_POST = _advise

        def log_message(self, *_args):
            pass

    return Handler


class _SidecarServer(ThreadingHTTPServer):
    """Handles a bounded number of connections. A connection above the bound gets a 503."""

    daemon_threads = True

    def __init__(self, *arguments):
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        super().__init__(*arguments)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            # No thread starts for a refused connection. The reply fits the empty send buffer.
            try:
                request.settimeout(SIDECAR_WRITE_TIMEOUT_S)
                request.sendall(CAPACITY_REPLY)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _Ipv6SidecarServer(_SidecarServer):
    address_family = socket.AF_INET6


def serve_sidecar(bridge, host="127.0.0.1", port=0):
    """Return a loopback HTTP server for the bridge. The caller runs `serve_forever()`."""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        raise PlacementConfigError("the sidecar listens on a loopback address only")
    server_class = _Ipv6SidecarServer if ":" in host else _SidecarServer
    return server_class((host, port), _sidecar_handler(bridge))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--placement-url", required=True)
    parser.add_argument("--authorization-env", default=DEFAULT_AUTHORIZATION_ENV)
    parser.add_argument("--timeout-s", type=float, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--stage-route-id")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, required=True)
    arguments = parser.parse_args(argv)
    bridge = BowlineEnvoyPlacementBridge(
        arguments.placement_url,
        authorization_env=arguments.authorization_env,
        timeout_s=arguments.timeout_s,
        stage_route_id=arguments.stage_route_id,
    )
    server = serve_sidecar(bridge, arguments.listen_host, arguments.listen_port)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
