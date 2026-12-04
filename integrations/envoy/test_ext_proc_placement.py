import hashlib
import http.client
import json
import os
import pathlib
import select
import socket
import threading
import time
import unittest
from unittest import mock

from integrations.envoy import ext_proc_placement
from integrations.envoy.ext_proc_placement import (
    ADVISORY_HEADERS,
    BowlineEnvoyPlacementBridge,
    build_placement_request_from_headers,
    format_advisory_headers,
    serve_sidecar,
)
from integrations.litellm.placement_hook import (
    MAX_RESPONSE_BYTES,
    PlacementAdvisory,
    PlacementConfigError,
    PlacementInputError,
    parse_decision,
)
from integrations.litellm.test_placement_hook import (
    CONTENT,
    GOLDEN,
    RAW_KEY,
    MockBowline,
    assert_schema_shaped,
    decision,
)

AUTH_ENV = "BOWLINE_ENVOY_BRIDGE_TEST_AUTH"
AUTH = "Bearer synthetic-listener-credential"
UNAVAILABLE = dict.fromkeys(ADVISORY_HEADERS, "none")
UNAVAILABLE["x-bowline-placement-status"] = "unavailable"


def unavailable(error):
    return dict(UNAVAILABLE, **{"x-bowline-placement-error": error})


def request_headers(**changes):
    headers = {
        ":path": "/v1/chat/completions",
        "authorization": "Bearer " + RAW_KEY,
        "x-bowline-app": "billing-agent",
        "x-bowline-team": "payments",
        "x-bowline-environment": "prod",
        "x-bowline-cost-center": "cc-1042",
        "x-bowline-tags": "batch, nightly",
        "x-bowline-task-class": "heavy-lifting",
        "x-bowline-est-input-tokens": "12000",
        "x-bowline-est-output-tokens": "800",
        "x-bowline-task-id": "ci-triage-42",
        "x-bowline-step-id": "1",
        "x-bowline-agent-signals": '["test-failed"]',
        "x-bowline-context-tokens": "12000",
    }
    for name, value in changes.items():
        if value is None:
            headers.pop(name, None)
        else:
            headers[name] = value
    return headers


class EnvoyPlacementBridgeTest(unittest.TestCase):
    def setUp(self):
        os.environ[AUTH_ENV] = AUTH
        self.addCleanup(os.environ.pop, AUTH_ENV, None)
        self.mock = MockBowline()
        self.addCleanup(self.mock.close)
        self.bridge = BowlineEnvoyPlacementBridge(
            self.mock.url, stage_route_id="chat-stage", authorization_env=AUTH_ENV
        )

    def start_sidecar(self):
        server = serve_sidecar(self.bridge)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join()

        self.addCleanup(stop)
        return server.server_address[1]

    def call_sidecar(self, port, headers, method="POST", path="/v1/chat/completions", body=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.putrequest(method, path)
            for name, value in headers:
                connection.putheader(name, value)
            connection.endheaders(body)
            response = connection.getresponse()
            payload = response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, payload
        finally:
            connection.close()

    def raw_sidecar(self, port, request):
        """Send raw request bytes and return (status line, lower-case headers) of the reply."""
        with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
            connection.sendall(request)
            reply = b""
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                reply += chunk
        head = reply.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        headers = dict(line.split(": ", 1) for line in head[1:])
        return head[0], {name.lower(): value for name, value in headers.items()}

    def test_sidecar_refuses_connections_above_the_concurrency_limit(self):
        self.assertEqual(ext_proc_placement.MAX_CONCURRENT_REQUESTS, 32)
        with mock.patch.object(ext_proc_placement, "MAX_CONCURRENT_REQUESTS", 2):
            port = self.start_sidecar()
        # Two idle connections hold both slots. Each handler waits for a request line.
        idle = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(2)]
        try:
            for _ in range(3):
                with socket.create_connection(("127.0.0.1", port), timeout=5) as refused:
                    reply = b""
                    while True:
                        chunk = refused.recv(4096)
                        if not chunk:
                            break
                        reply += chunk
                self.assertTrue(
                    reply.startswith(b"HTTP/1.1 503 Service Unavailable\r\n"), reply
                )
                self.assertNotIn(b"x-bowline-", reply.lower())
        finally:
            for connection in idle:
                connection.close()
        self.assertEqual(self.mock.requests, [])

        # The slots return when the idle connections close.
        headers = [
            (name, value) for name, value in request_headers().items() if name != ":path"
        ]
        deadline = time.monotonic() + 5
        status = None
        while status != 200 and time.monotonic() < deadline:
            try:
                status, reply, _ = self.call_sidecar(port, headers)
            except (OSError, http.client.HTTPException):
                status = None
            if status != 200:
                time.sleep(0.02)
        self.assertEqual(status, 200)
        self.assertEqual(reply["x-bowline-placement-status"], "available")

    def test_sidecar_caps_the_aggregate_header_bytes(self):
        self.assertEqual(ext_proc_placement.MAX_HEADER_BYTES, 65536)
        port = self.start_sidecar()
        headers = [
            (name, value) for name, value in request_headers().items() if name != ":path"
        ]

        def filler(count):
            # Each line is under the per-line limit. Only the aggregate can exceed the cap.
            return [("x-filler-%d" % index, "f" * 9000) for index in range(count)]

        status, reply, _ = self.call_sidecar(port, filler(6) + headers)
        self.assertEqual((status, reply["x-bowline-placement-status"]), (200, "available"))
        self.assertEqual(len(self.mock.requests), 1)

        for oversized in (filler(8) + headers, headers + filler(8)):
            status, reply, _ = self.call_sidecar(port, oversized)
            self.assertEqual(status, 200)
            self.assertEqual(
                {name: reply[name] for name in ADVISORY_HEADERS},
                unavailable("headers-too-large"),
            )
        self.assertEqual(len(self.mock.requests), 1)

    def test_sidecar_ends_a_slow_request_at_the_total_deadline(self):
        with mock.patch.object(ext_proc_placement, "SIDECAR_REQUEST_DEADLINE_S", 0.3):
            port = self.start_sidecar()
            closed = False
            started = time.monotonic()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                connection.sendall(b"POST /v1/chat/completions HTTP/1.1\r\n")
                # Each header line arrives well inside the deadline, so a per-read timeout
                # never fires. Only the total deadline ends the request.
                while not closed and time.monotonic() - started < 3:
                    try:
                        connection.sendall(b"x-slow: 1\r\n")
                        if select.select([connection], [], [], 0.05)[0]:
                            closed = connection.recv(4096) == b""
                    except OSError:
                        closed = True
            elapsed = time.monotonic() - started
        self.assertTrue(closed)
        self.assertGreaterEqual(elapsed, 0.3)
        self.assertLess(elapsed, 2.0)
        self.assertEqual(self.mock.requests, [])

    def test_sidecar_rejects_a_non_ascii_or_malformed_content_length(self):
        port = self.start_sidecar()
        for lines in (
            [b"Content-Length: \xb2"],
            [b"Content-Length: \xd9\xa3"],
            [b"Content-Length: +1"],
            [b"Content-Length: -1"],
            [b"Content-Length: 1e1"],
            [b"Content-Length: " + b"1" * 11],
            [b"Content-Length: 0", b"Content-Length: 0"],
        ):
            request = b"\r\n".join(
                [
                    b"POST /v1/chat/completions HTTP/1.1",
                    b"x-bowline-est-input-tokens: 1",
                    b"x-bowline-est-output-tokens: 1",
                ]
                + lines
                + [b"", b""]
            )
            status, reply = self.raw_sidecar(port, request)
            self.assertEqual(status, "HTTP/1.0 200 OK", lines)
            self.assertEqual(
                {name: reply[name] for name in ADVISORY_HEADERS},
                unavailable("invalid-input"),
                lines,
            )
        self.assertEqual(self.mock.requests, [])

        request = (
            b"POST /v1/chat/completions HTTP/1.1\r\nx-bowline-est-input-tokens: 1\r\n"
            b"x-bowline-est-output-tokens: 1\r\nContent-Length: 2\r\n\r\n{}"
        )
        status, reply = self.raw_sidecar(port, request)
        self.assertEqual(reply["x-bowline-placement-status"], "available")

    def test_envoy_example_removes_client_advisory_headers_before_ext_authz(self):
        text = (
            pathlib.Path(ext_proc_placement.__file__).with_name("envoy-placement-example.yaml")
        ).read_text()
        config = "\n".join(
            line for line in text.splitlines() if not line.lstrip().startswith("#")
        )
        scrub = config.index("- name: envoy.filters.http.header_mutation")
        authz = config.index("- name: envoy.filters.http.ext_authz")
        router = config.index("- name: envoy.filters.http.router")
        self.assertLess(scrub, authz)
        self.assertLess(authz, router)
        self.assertIn("request_mutations:", config[scrub:authz])
        self.assertIn("failure_mode_allow: true", config[authz:router])
        removed = [
            line.split("- remove:", 1)[1].strip()
            for line in config[scrub:authz].splitlines()
            if "- remove:" in line
        ]
        self.assertEqual(sorted(removed), sorted(ADVISORY_HEADERS))
        # The router applies a route-level removal list after ext_authz. Such a list would also
        # remove the headers that the bridge adds.
        self.assertNotIn("request_headers_to_remove", config)

    def test_golden_vectors_build_the_exact_wire_request_and_advisory_headers(self):
        for vector in GOLDEN["vectors"]:
            request = build_placement_request_from_headers(
                vector["envoy"]["headers"], GOLDEN["stage_route_id"]
            )
            self.assertEqual(request, vector["request"], vector["name"])
            assert_schema_shaped(self, request)

            response = vector["response"]
            stage = response["stage_decision"] or {}
            headers = format_advisory_headers(parse_decision(json.dumps(response).encode()))
            self.assertEqual(tuple(sorted(headers)), tuple(sorted(ADVISORY_HEADERS)))
            self.assertEqual(headers["x-bowline-placement-status"], "available")
            self.assertEqual(headers["x-bowline-placement-error"], "none")
            self.assertEqual(headers["x-bowline-authority"], "advisory-only")
            self.assertEqual(headers["x-bowline-decision-id"], response["decision_id"])
            self.assertEqual(
                headers["x-bowline-recommended-supply"],
                response["recommended_supply_id"] or "none",
            )
            self.assertEqual(
                headers["x-bowline-unplaceable-reason"], response["unplaceable_reason"] or "none"
            )
            self.assertEqual(headers["x-bowline-stage-target"], stage.get("target", "none"))
            self.assertEqual(headers["x-bowline-stage-reason"], stage.get("reason", "none"))
            self.assertEqual(
                headers["x-bowline-stage-supply"], stage.get("selected_supply_id", "none")
            )
            self.assertEqual(
                headers["x-bowline-stage-policy-feasible"],
                {True: "true", False: "false", None: "none"}[stage.get("policy_feasible")],
            )

    def test_loopback_sidecar_roundtrip_is_content_free(self):
        port = self.start_sidecar()
        headers = [
            (name, value) for name, value in request_headers().items() if name != ":path"
        ]
        headers += [
            ("cookie", CONTENT),
            ("x-user-content", CONTENT),
            ("x-bowline-decision-id", "forged"),
            ("x-bowline-stage-supply", "forged"),
            ("content-type", "application/json"),
        ]
        body = json.dumps({"messages": [{"role": "user", "content": CONTENT}]}).encode()
        headers.append(("content-length", str(len(body))))

        status, reply, payload = self.call_sidecar(port, headers, body=body)

        self.assertEqual((status, payload), (200, b""))
        expected = decision()
        self.assertEqual(reply["x-bowline-placement-status"], "available")
        self.assertEqual(reply["x-bowline-decision-id"], expected["decision_id"])
        self.assertEqual(reply["x-bowline-recommended-supply"], "local/qwen")
        self.assertEqual(reply["x-bowline-authority"], "advisory-only")
        self.assertEqual(reply["x-bowline-stage-target"], "capable")
        self.assertEqual(reply["x-bowline-stage-reason"], "default-capable")
        self.assertEqual(reply["x-bowline-stage-supply"], "public/frontier")
        self.assertEqual(reply["x-bowline-stage-policy-feasible"], "true")
        for name in ADVISORY_HEADERS:
            self.assertIn(name, reply)

        request = self.mock.requests[-1]
        sent = json.loads(request["body"])
        assert_schema_shaped(self, sent)
        self.assertEqual(
            sent,
            {
                "schema_version": 1,
                "workload": {
                    "api_key_digest": "sha256:" + hashlib.sha256(RAW_KEY.encode()).hexdigest(),
                    "route": "/v1/chat/completions",
                    "app": "billing-agent",
                    "team": "payments",
                    "environment": "prod",
                    "cost_center": "cc-1042",
                    "tags": ["batch", "nightly"],
                },
                "protocol": "chat-completions",
                "declared_task_class": "heavy-lifting",
                "est_input_tokens": 12000,
                "est_output_tokens": 800,
                "stage": {
                    "route_id": "chat-stage",
                    "task_id": "ci-triage-42",
                    "step_id": 1,
                    "signals": ["test-failed"],
                    "context_tokens": 12000,
                },
            },
        )
        authorization = [value for name, value in request["headers"] if name == "authorization"]
        self.assertEqual(authorization, [AUTH])
        wire = self.mock.wire()
        for forbidden in (RAW_KEY, CONTENT, "messages", "cookie", "forged"):
            self.assertNotIn(forbidden, wire)

    def test_sidecar_get_without_stage_headers_and_query_is_supported(self):
        port = self.start_sidecar()
        headers = [
            ("x-bowline-app", "search-indexer"),
            ("x-bowline-est-input-tokens", "50000"),
            ("x-bowline-est-output-tokens", "0"),
        ]

        status, reply, _ = self.call_sidecar(
            port, headers, method="GET", path="/v1/embeddings?trace=1"
        )

        self.assertEqual((status, reply["x-bowline-placement-status"]), (200, "available"))
        self.assertEqual(
            json.loads(self.mock.requests[-1]["body"]),
            {
                "schema_version": 1,
                "workload": {"route": "/v1/embeddings", "app": "search-indexer"},
                "protocol": "embeddings",
                "est_input_tokens": 50000,
                "est_output_tokens": 0,
            },
        )

    def test_raw_authorization_is_hashed_like_the_gateway_bearer_digest(self):
        digest = "sha256:" + hashlib.sha256(RAW_KEY.encode("utf-8")).hexdigest()
        for value, expected in (
            ("Bearer " + RAW_KEY, digest),
            ("bearer " + RAW_KEY, digest),
            ("Basic " + RAW_KEY, None),
            ("Bearer ", None),
            (RAW_KEY, None),
            (None, None),
        ):
            request = build_placement_request_from_headers(
                request_headers(authorization=value), "chat-stage"
            )
            self.assertEqual(request["workload"].get("api_key_digest"), expected, value)
            self.assertNotIn(RAW_KEY, json.dumps(request))

    def test_tack_signal_headers_are_parsed_into_the_stage(self):
        request = build_placement_request_from_headers(
            request_headers(
                **{
                    "x-bowline-agent-signals": None,
                    "x-bowline-signals": '["critical-error","no-progress"]',
                    "x-bowline-step-id": "7",
                    "x-bowline-route-id": "other-stage",
                    "x-bowline-context-tokens": None,
                }
            ),
            "chat-stage",
        )
        self.assertEqual(
            request["stage"],
            {
                "route_id": "other-stage",
                "task_id": "ci-triage-42",
                "step_id": 7,
                "signals": ["critical-error", "no-progress"],
            },
        )

        no_stage = request_headers(
            **{
                "x-bowline-task-id": None,
                "x-bowline-step-id": None,
                "x-bowline-agent-signals": None,
            }
        )
        self.assertNotIn("stage", build_placement_request_from_headers(no_stage))

    def test_crlf_injection_and_malformed_headers_are_rejected_before_any_request(self):
        for changes in (
            {"x-bowline-app": "billing-agent\r\nx-injected: 1"},
            {"x-bowline-team": "payments\nx-injected: 1"},
            {"x-bowline-task-id": "task\r\n"},
            {"x-bowline-agent-signals": '["write"]\r\nx-injected: 1'},
            {"authorization": "Bearer key\r\nx-injected: 1"},
            {":path": "/v1/chat/completions\r\nx-injected: 1"},
            {":path": "/v1/models"},
            {":path": None},
            {"x-bowline-app": "billing agent"},
            {"x-bowline-app": ["billing-agent", "other"]},
            {"X-Bowline-App": "other"},
            {"x-bowline-tags": "batch,team:forged"},
            {"x-bowline-tags": ""},
            {"x-bowline-tags": ",".join(["t"] * 17)},
            {"x-bowline-task-class": "creative"},
            {"x-bowline-est-input-tokens": None},
            {"x-bowline-est-input-tokens": "-1"},
            {"x-bowline-est-output-tokens": "1e3"},
            {"x-bowline-agent-signals": '["deploy"]'},
            {"x-bowline-signals": '["write"]'},
            {"x-bowline-step-id": None},
            {"x-bowline-step-id": "0"},
            {"x-bowline-cost-center": "c" * 1025},
        ):
            headers = request_headers(**changes)
            with self.assertRaises(PlacementInputError, msg=changes):
                build_placement_request_from_headers(headers, "chat-stage")
            self.assertEqual(self.bridge.advisory_headers(headers), unavailable("invalid-input"))
        self.assertEqual(self.bridge.advisory_headers(None), unavailable("invalid-input"))
        self.assertEqual(self.mock.requests, [])

    def test_sidecar_rejects_a_repeated_header(self):
        port = self.start_sidecar()
        headers = [
            ("x-bowline-app", "billing-agent"),
            ("x-bowline-app", "search-indexer"),
            ("x-bowline-est-input-tokens", "1"),
            ("x-bowline-est-output-tokens", "1"),
        ]

        status, reply, _ = self.call_sidecar(port, headers)

        self.assertEqual(status, 200)
        self.assertEqual(
            {name: reply[name] for name in ADVISORY_HEADERS}, unavailable("invalid-input")
        )
        self.assertEqual(self.mock.requests, [])

    def test_a_response_value_cannot_inject_an_advisory_header(self):
        for supply in ("local/qwen\r\nx-injected: 1", "local qwen", "s" * 257, "none", "café"):
            advisory = PlacementAdvisory(True, decision=decision(recommended_supply_id=supply))
            self.assertEqual(
                format_advisory_headers(advisory), unavailable("invalid-response"), supply
            )
        self.assertEqual(format_advisory_headers(None), unavailable("internal-error"))
        self.assertEqual(
            format_advisory_headers(PlacementAdvisory(True, decision={"authority": "x"})),
            unavailable("invalid-response"),
        )
        self.assertEqual(
            format_advisory_headers(PlacementAdvisory.unavailable("bad\r\ncode")),
            unavailable("internal-error"),
        )

    def test_oversized_and_wrong_authority_responses_fail_closed(self):
        port = self.start_sidecar()
        headers = [
            (name, value) for name, value in request_headers().items() if name != ":path"
        ]
        for payload, error in (
            (json.dumps(decision()).encode().ljust(MAX_RESPONSE_BYTES + 1), "response-too-large"),
            (json.dumps(decision(authority="enforced")).encode(), "wrong-authority"),
            (json.dumps(decision(schema_version=2)).encode(), "unsupported-schema-version"),
            (b"not json", "invalid-response"),
        ):
            self.mock.payload = payload
            self.assertEqual(
                self.bridge.advisory_headers(request_headers()), unavailable(error)
            )
            status, reply, _ = self.call_sidecar(port, headers)
            self.assertEqual(status, 200)
            self.assertEqual({name: reply[name] for name in ADVISORY_HEADERS}, unavailable(error))
        self.mock.status = 503
        self.assertEqual(self.bridge.advisory_headers(request_headers()), unavailable("http-status"))

    def test_unreachable_bowline_falls_back_to_unavailable_headers(self):
        closed = MockBowline()
        closed.close()
        self.bridge = BowlineEnvoyPlacementBridge(
            closed.url, stage_route_id="chat-stage", authorization_env=AUTH_ENV
        )
        port = self.start_sidecar()
        headers = [
            ("x-bowline-est-input-tokens", "1"),
            ("x-bowline-est-output-tokens", "1"),
        ]

        advisory = self.bridge.decide(request_headers())
        status, reply, _ = self.call_sidecar(port, headers)

        self.assertEqual((advisory.available, advisory.error), (False, "unreachable"))
        self.assertEqual(status, 200)
        self.assertEqual(
            {name: reply[name] for name in ADVISORY_HEADERS}, unavailable("unreachable")
        )

    def test_unsafe_configuration_is_rejected(self):
        with self.assertRaises(PlacementConfigError):
            BowlineEnvoyPlacementBridge("http://192.0.2.10:8080/v1/placement/decision")
        with self.assertRaises(PlacementConfigError):
            BowlineEnvoyPlacementBridge(self.mock.url, stage_route_id="stage one")
        for host in ("0.0.0.0", "192.0.2.10", "::", "localhost.example.test"):
            with self.assertRaises(PlacementConfigError, msg=host):
                serve_sidecar(self.bridge, host=host)
        self.assertEqual(ext_proc_placement.ABSENT, "none")


if __name__ == "__main__":
    unittest.main()
