import asyncio
import hashlib
import json
import os
import pathlib
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from integrations.litellm import placement_hook
from integrations.litellm.placement_hook import (
    BowlinePlacementClient,
    BowlinePlacementHook,
    PlacementConfigError,
    PlacementInputError,
    build_placement_request,
    parse_decision,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
GOLDEN = json.loads(
    (REPO_ROOT / "schemas" / "golden" / "placement-decision-v1.golden.json").read_text()
)
AUTH_ENV = "BOWLINE_PLACEMENT_HOOK_TEST_AUTH"
AUTH = "Bearer synthetic-listener-credential"
RAW_KEY = "SENSITIVE_KEY_SENTINEL"
CONTENT = "SENSITIVE_CONTENT_SENTINEL"

REQUEST_KEYS = {
    "schema_version",
    "workload",
    "protocol",
    "declared_task_class",
    "est_input_tokens",
    "est_output_tokens",
    "stage",
}
WORKLOAD_KEYS = {"api_key_digest", "route", "app", "team", "environment", "cost_center", "tags"}
STAGE_KEYS = {"route_id", "task_id", "step_id", "signals", "context_tokens"}


def decision(**overrides):
    body = json.loads(json.dumps(GOLDEN["vectors"][1]["response"]))
    body.update(overrides)
    return body


class MockBowline:
    """A loopback HTTP server that records each request and returns a configured reply."""

    def __init__(self):
        self.requests = []
        self.status = 200
        self.payload = json.dumps(decision()).encode()
        self.extra_headers = {}
        self.delay_s = 0.0
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                mock.requests.append(
                    {
                        "path": self.path,
                        "headers": [(name.lower(), value) for name, value in self.headers.items()],
                        "body": self.rfile.read(length),
                    }
                )
                self.send_response(mock.status)
                for name, value in mock.extra_headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(mock.payload)))
                self.end_headers()
                try:
                    # A slow reply sends one byte, then stalls, so only a total deadline ends it.
                    if mock.delay_s:
                        self.wfile.write(mock.payload[:1])
                        self.wfile.flush()
                        time.sleep(mock.delay_s)
                    self.wfile.write(mock.payload)
                except OSError:
                    pass

            def log_message(self, *_args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d/v1/placement/decision" % self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def wire(self):
        """Every byte the last request put on the wire, as text."""
        request = self.requests[-1]
        headers = "".join("%s: %s\n" % pair for pair in request["headers"])
        return request["path"] + "\n" + headers + request["body"].decode()


class RawServer:
    """A loopback socket server. `reply(connection, stop)` writes the raw response bytes."""

    def __init__(self, reply):
        self.reply = reply
        self.stop = threading.Event()
        self.connections = 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.05)
        self.url = "http://127.0.0.1:%d/v1/placement/decision" % self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            self.connections += 1
            with connection:
                try:
                    connection.settimeout(2)
                    request = b""
                    while b"\r\n\r\n" not in request:
                        request += connection.recv(65536)
                    self.reply(connection, self.stop)
                except OSError:
                    pass

    def close(self):
        self.stop.set()
        self.thread.join()
        self.listener.close()


def assert_schema_shaped(test, request):
    """The request uses only the fields that the placement request schema permits."""
    test.assertLessEqual(set(request), REQUEST_KEYS)
    test.assertLessEqual(set(request["workload"]), WORKLOAD_KEYS)
    test.assertEqual(request["schema_version"], 1)
    if "stage" in request:
        test.assertLessEqual(set(request["stage"]), STAGE_KEYS)


class PlacementHookTest(unittest.TestCase):
    def setUp(self):
        os.environ[AUTH_ENV] = AUTH
        self.mock = MockBowline()
        self.addCleanup(self.mock.close)
        self.addCleanup(os.environ.pop, AUTH_ENV, None)
        self.hook = BowlinePlacementHook(
            self.mock.url, stage_route_id="chat-stage", authorization_env=AUTH_ENV
        )

    def decide(self, hook=None, **overrides):
        arguments = {
            "metadata": {"bowline": {"app": "billing-agent", "team": "payments"}},
            "protocol": "chat-completions",
            "est_input_tokens": 12000,
            "est_output_tokens": 800,
        }
        arguments.update(overrides)
        metadata = arguments.pop("metadata")
        return (hook or self.hook).decide(metadata, **arguments)

    def test_golden_vectors_build_the_exact_wire_request(self):
        for vector in GOLDEN["vectors"]:
            source = vector["litellm"]
            bowline = source["metadata"]["bowline"]
            request = build_placement_request(
                source["metadata"],
                protocol=placement_hook.CALL_TYPE_PROTOCOLS[source["call_type"]],
                est_input_tokens=bowline["est_input_tokens"],
                est_output_tokens=bowline["est_output_tokens"],
                headers=source["headers"],
                stage_route_id=GOLDEN["stage_route_id"],
            )
            self.assertEqual(request, vector["request"], vector["name"])
            assert_schema_shaped(self, request)

    def test_roundtrip_sends_a_schema_shaped_request_and_one_authorization_header(self):
        advisory = self.decide()

        self.assertTrue(advisory.available)
        self.assertIsNone(advisory.error)
        self.assertEqual(advisory.decision, decision())
        request = self.mock.requests[-1]
        self.assertEqual(request["path"], "/v1/placement/decision")
        authorization = [value for name, value in request["headers"] if name == "authorization"]
        self.assertEqual(authorization, [AUTH])
        body = json.loads(request["body"])
        assert_schema_shaped(self, body)
        self.assertEqual(
            body,
            {
                "schema_version": 1,
                "workload": {"app": "billing-agent", "team": "payments"},
                "protocol": "chat-completions",
                "est_input_tokens": 12000,
                "est_output_tokens": 800,
            },
        )

    def test_raw_key_is_hashed_and_never_on_the_wire(self):
        self.assertTrue(self.decide(api_key=RAW_KEY).available)

        body = json.loads(self.mock.requests[-1]["body"])
        self.assertEqual(
            body["workload"]["api_key_digest"],
            "sha256:" + hashlib.sha256(RAW_KEY.encode("utf-8")).hexdigest(),
        )
        self.assertNotIn(RAW_KEY, self.mock.wire())

    def test_prompt_and_messages_are_never_on_the_wire(self):
        metadata = {
            "bowline": {"app": "billing-agent", "prompt": CONTENT, "messages": [CONTENT]},
            "prompt": CONTENT,
            "authorization": CONTENT,
        }
        headers = {"x-user-content": CONTENT, "cookie": CONTENT}

        self.assertTrue(self.decide(metadata=metadata, headers=headers).available)

        wire = self.mock.wire()
        for forbidden in (CONTENT, "prompt", "messages", "input", "cookie"):
            self.assertNotIn(forbidden, wire.replace("est_input_tokens", ""))

    def test_client_refuses_a_request_with_a_field_outside_the_schema(self):
        client = BowlinePlacementClient(self.mock.url, authorization_env=AUTH_ENV)
        valid = GOLDEN["vectors"][1]["request"]
        self.assertTrue(client.decide(valid).available)
        for pointer, field in (
            ((), "prompt"),
            ((), "messages"),
            (("workload",), "api_key"),
            (("stage",), "messages"),
        ):
            request = json.loads(json.dumps(valid))
            target = request
            for key in pointer:
                target = target[key]
            target[field] = CONTENT
            advisory = client.decide(request)
            self.assertEqual((advisory.available, advisory.error), (False, "invalid-input"))
        self.assertEqual(client.decide([CONTENT]).error, "invalid-input")
        self.assertEqual(len(self.mock.requests), 1)

    def test_pre_call_hook_attaches_the_advisory_and_leaves_the_call_unchanged(self):
        class Key:
            api_key = RAW_KEY

        data = {
            "model": "operator-model",
            "messages": [{"role": "user", "content": CONTENT}],
            "input": CONTENT,
            "metadata": {
                "bowline": {
                    "app": "billing-agent",
                    "est_input_tokens": 12000,
                    "est_output_tokens": 800,
                    "task_class": "judgment",
                }
            },
            "proxy_server_request": {
                "headers": {
                    "X-Bowline-Task-Id": "ci-triage-42",
                    "x-bowline-step-id": "1",
                    "x-bowline-agent-signals": '["test-failed"]',
                    "x-bowline-context-tokens": "12000",
                    "authorization": "Bearer " + RAW_KEY,
                },
                "body": {"messages": [CONTENT]},
            },
        }
        before = json.loads(json.dumps(data))

        result = asyncio.run(self.hook.async_pre_call_hook(Key(), None, data, "acompletion"))

        self.assertIs(result, data)
        placement = result["metadata"].pop("bowline_placement")
        self.assertEqual(result, before)
        self.assertTrue(placement["available"])
        self.assertEqual(placement["decision"]["authority"], "advisory-only")
        body = json.loads(self.mock.requests[-1]["body"])
        assert_schema_shaped(self, body)
        self.assertEqual(body["declared_task_class"], "judgment")
        self.assertEqual(body["stage"]["task_id"], "ci-triage-42")
        self.assertNotIn(CONTENT, self.mock.wire())
        self.assertNotIn(RAW_KEY, self.mock.wire())

    def test_pre_call_hook_degrades_for_an_unsupported_call_or_missing_metadata(self):
        for data, call_type, error in (
            ({"metadata": {"bowline": {}}}, "image_generation", "unsupported-call-type"),
            ({"model": "operator-model"}, "completion", "invalid-input"),
            ({"metadata": {"bowline": {"app": "a"}}}, "completion", "invalid-input"),
        ):
            result = asyncio.run(self.hook.async_pre_call_hook(None, None, data, call_type))
            placement = result["metadata"]["bowline_placement"]
            self.assertEqual((placement["available"], placement["error"]), (False, error))
        self.assertEqual(self.mock.requests, [])

    def test_tack_stage_signal_headers_become_the_stage_object(self):
        headers = {
            "X-Bowline-Route-Id": "other-stage",
            "x-bowline-task-id": "ci-triage-42",
            "x-bowline-step-id": "3",
            "x-bowline-signals": '["critical-error", "tool-error"]',
            "x-bowline-context-tokens": "64000",
        }

        self.assertTrue(self.decide(headers=headers).available)

        self.assertEqual(
            json.loads(self.mock.requests[-1]["body"])["stage"],
            {
                "route_id": "other-stage",
                "task_id": "ci-triage-42",
                "step_id": 3,
                "signals": ["critical-error", "tool-error"],
                "context_tokens": 64000,
            },
        )

    def test_invalid_stage_headers_are_rejected_before_any_request(self):
        valid = {
            "x-bowline-task-id": "task-1",
            "x-bowline-step-id": "1",
            "x-bowline-agent-signals": '["write"]',
        }
        for change in (
            {"x-bowline-agent-signals": '["deploy"]'},
            {"x-bowline-agent-signals": '["write"'},
            {"x-bowline-agent-signals": '"write"'},
            {"x-bowline-agent-signals": json.dumps(["write"] * 33)},
            {"x-bowline-agent-signals": '[["write"]]'},
            {"x-bowline-signals": '["write"]'},
            {"X-BOWLINE-TASK-ID": "task-2"},
            {"x-bowline-task-id": "task 1"},
            {"x-bowline-task-id": "t" * 129},
            {"x-bowline-task-id": "task-1\r\nx-injected: 1"},
            {"x-bowline-task-id": ["task-1", "task-2"]},
            {"x-bowline-step-id": "0"},
            {"x-bowline-step-id": "-1"},
            {"x-bowline-step-id": "1.0"},
            {"x-bowline-step-id": str(2**64)},
            {"x-bowline-step-id": None},
            {"x-bowline-context-tokens": "many"},
            {"x-bowline-route-id": "stage/one"},
        ):
            headers = dict(valid)
            headers.update(change)
            headers = {name: value for name, value in headers.items() if value is not None}
            advisory = self.decide(headers=headers)
            self.assertEqual((advisory.available, advisory.error), (False, "invalid-input"), change)
        no_route = BowlinePlacementHook(self.mock.url, authorization_env=AUTH_ENV)
        self.assertEqual(self.decide(no_route, headers=valid).error, "invalid-input")
        self.assertEqual(self.mock.requests, [])

    def test_invalid_or_oversized_identity_values_are_rejected_before_any_request(self):
        for overrides in (
            {"metadata": {"bowline": {"app": "billing agent"}}},
            {"metadata": {"bowline": {"app": "a" * 129}}},
            {"metadata": {"bowline": {"team": "team:forged"}}},
            {"metadata": {"bowline": {"environment": 7}}},
            {"metadata": {"bowline": {"cost_center": "cc\n1042"}}},
            {"metadata": {"bowline": {"route": "v1/chat"}}},
            {"metadata": {"bowline": {"route": "/v1/chat?key=1"}}},
            {"metadata": {"bowline": {"tags": ["t"] * 17}}},
            {"metadata": {"bowline": {"tags": ["team:forged"]}}},
            {"metadata": {"bowline": {"tags": "batch"}}},
            {"metadata": {"bowline": "billing-agent"}},
            {"metadata": "billing-agent"},
            {"protocol": "completions"},
            {"declared_task_class": "creative"},
            {"est_input_tokens": -1},
            {"est_input_tokens": True},
            {"est_output_tokens": 1.5},
            {"est_output_tokens": 2**64},
            {"api_key": ""},
            {"api_key": 12345},
        ):
            advisory = self.decide(**overrides)
            self.assertEqual(
                (advisory.available, advisory.error), (False, "invalid-input"), overrides
            )
        self.assertEqual(self.mock.requests, [])
        with self.assertRaises(PlacementInputError):
            build_placement_request(
                {"bowline": {"app": "a b"}},
                protocol="responses",
                est_input_tokens=1,
                est_output_tokens=1,
            )

    def test_non_loopback_http_and_malformed_endpoints_are_rejected(self):
        for endpoint in (
            "http://192.0.2.10:8080/v1/placement/decision",
            "http://bowline.internal:8080/v1/placement/decision",
            "http://[2001:db8::1]:8080/v1/placement/decision",
            "http://127.0.0.1.example.test:8080/v1/placement/decision",
            "http://user:secret@127.0.0.1:8080/v1/placement/decision",
            "http://127.0.0.1:8080/v1/routing/decision",
            "http://127.0.0.1:8080/v1/placement/decision?next=1",
            "http://127.0.0.1:port/v1/placement/decision",
            "ftp://127.0.0.1/v1/placement/decision",
            "127.0.0.1:8080",
            None,
        ):
            with self.assertRaises(PlacementConfigError, msg=endpoint):
                BowlinePlacementHook(endpoint)
        for endpoint in (
            "http://127.0.0.1:8080/v1/placement/decision",
            "http://localhost:8080/v1/placement/decision",
            "http://[::1]:8080/v1/placement/decision",
            "https://bowline.internal/v1/placement/decision",
        ):
            BowlinePlacementHook(endpoint)

    def test_timeout_and_stage_route_configuration_is_bounded(self):
        for timeout in (0, -1, 5.01, "1", True, None):
            with self.assertRaises(PlacementConfigError, msg=timeout):
                BowlinePlacementClient(self.mock.url, timeout_s=timeout)
        BowlinePlacementClient(self.mock.url, timeout_s=5.0)
        with self.assertRaises(PlacementConfigError):
            BowlinePlacementHook(self.mock.url, stage_route_id="stage one")

    def test_oversized_response_is_rejected(self):
        self.mock.payload = json.dumps(decision(), separators=(",", ":")).encode().ljust(
            placement_hook.MAX_RESPONSE_BYTES + 1
        )
        advisory = self.decide()
        self.assertEqual((advisory.available, advisory.error), (False, "response-too-large"))
        self.assertIsNone(advisory.decision)

        self.mock.payload = self.mock.payload[: placement_hook.MAX_RESPONSE_BYTES]
        self.assertTrue(self.decide().available)

    def test_wrong_authority_and_schema_version_are_rejected(self):
        for overrides, error in (
            ({"authority": "enforced"}, "wrong-authority"),
            ({"authority": None}, "wrong-authority"),
            ({"schema_version": 2}, "unsupported-schema-version"),
            ({"schema_version": True}, "unsupported-schema-version"),
            ({"schema_version": "1"}, "unsupported-schema-version"),
        ):
            self.mock.payload = json.dumps(decision(**overrides)).encode()
            advisory = self.decide()
            self.assertEqual((advisory.available, advisory.error), (False, error), overrides)
            self.assertIsNone(advisory.decision)

    def test_invalid_json_and_schema_invalid_responses_are_rejected(self):
        stage = decision()["stage_decision"]
        payloads = [
            b"not json",
            b"[]",
            b"\xff\xfe",
            b"[" * 30000,
            b'{"schema_version": 1, "authority": "advisory-only"}',
            json.dumps(decision(floor=float("nan"))).encode(),
        ]
        for overrides in (
            {"decision_id": "sha256:abc"},
            {"task_class": "creative"},
            {"floor": 1.5},
            {"feasible_supply_ids": ["local/qwen", "local/qwen"]},
            {"feasible_supply_ids": "local/qwen"},
            {"recommended_supply_id": None},
            {"recommended_supply_id": ["local/qwen"]},
            {"unplaceable_reason": "no-supply-clears-floor"},
            {"prompt": "redacted"},
            {"stage_decision": dict(stage, target="efficient")},
            {"stage_decision": dict(stage, policy_feasible="true")},
            {"stage_decision": dict(stage, task_ref="task-1")},
            {"stage_decision": dict(stage, replayed=False)},
            {"stage_decision": ["capable"]},
        ):
            payloads.append(json.dumps(decision(**overrides)).encode())
        for payload in payloads:
            self.mock.payload = payload
            advisory = self.decide()
            self.assertEqual(
                (advisory.available, advisory.error), (False, "invalid-response"), payload[:80]
            )

    def test_every_golden_response_is_accepted(self):
        for vector in GOLDEN["vectors"]:
            advisory = parse_decision(json.dumps(vector["response"]).encode())
            self.assertTrue(advisory.available, vector["name"])
            self.assertEqual(advisory.decision, vector["response"])

    def test_non_200_and_redirect_responses_are_not_followed(self):
        for status in (301, 302, 307, 400, 401, 409, 413, 503):
            self.mock.status = status
            self.mock.extra_headers = {"Location": self.mock.url}
            count = len(self.mock.requests)
            advisory = self.decide()
            self.assertEqual(
                (advisory.available, advisory.error, advisory.http_status),
                (False, "http-status", status),
            )
            self.assertEqual(len(self.mock.requests), count + 1)

    def test_a_stalled_response_ends_at_the_total_deadline(self):
        self.mock.delay_s = 1.5
        hook = BowlinePlacementHook(self.mock.url, authorization_env=AUTH_ENV, timeout_s=0.2)

        started = time.monotonic()
        advisory = self.decide(hook)
        elapsed = time.monotonic() - started

        self.assertEqual((advisory.available, advisory.error), (False, "timeout"))
        self.assertLess(elapsed, 1.0)

    def test_a_stalled_close_delimited_response_ends_at_the_total_deadline(self):
        def drip(connection, stop):
            # No Content-Length: the body ends only when the server closes. Each byte arrives
            # inside the per-operation timeout, so only a total deadline ends the call.
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n")
            while not stop.wait(0.05):
                connection.sendall(b" ")

        server = RawServer(drip)
        self.addCleanup(server.close)
        client = BowlinePlacementClient(server.url, authorization_env=AUTH_ENV, timeout_s=0.4)

        started = time.monotonic()
        advisory = client.decide(GOLDEN["vectors"][1]["request"])
        elapsed = time.monotonic() - started

        self.assertEqual((advisory.available, advisory.error), (False, "timeout"))
        self.assertGreaterEqual(elapsed, 0.4)
        self.assertLess(elapsed, 1.2)

    def test_a_complete_close_delimited_response_is_accepted(self):
        payload = json.dumps(decision()).encode()

        def reply(connection, _stop):
            connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + payload)

        server = RawServer(reply)
        self.addCleanup(server.close)
        client = BowlinePlacementClient(server.url, authorization_env=AUTH_ENV)

        self.assertTrue(client.decide(GOLDEN["vectors"][1]["request"]).available)

    def test_a_non_ascii_or_malformed_content_length_fails_closed_without_raising(self):
        payload = json.dumps(decision()).encode()
        for value in ("\u00b2", "\u0663", "+5", "-1", "1e2", "0x10", "", "5, 5", "1" * 11):
            def reply(connection, _stop, value=value):
                connection.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + value.encode("utf-8")
                    + b"\r\nConnection: close\r\n\r\n"
                    + payload
                )

            server = RawServer(reply)
            self.addCleanup(server.close)
            client = BowlinePlacementClient(server.url, authorization_env=AUTH_ENV)

            advisory = client.decide(GOLDEN["vectors"][1]["request"])

            self.assertEqual(
                (advisory.available, advisory.error, advisory.decision),
                (False, "invalid-response", None),
                repr(value),
            )

    def test_client_validates_every_request_value_before_it_opens_a_socket(self):
        opened = []
        client = BowlinePlacementClient(self.mock.url, authorization_env=AUTH_ENV)
        connect = client._connection

        def recording_connection():
            opened.append(True)
            return connect()

        client._connection = recording_connection
        valid = GOLDEN["vectors"][1]["request"]
        self.assertIn("stage", valid)
        long_text = "summarize this confidential contract " * 4
        cases = [
            (("workload", "api_key_digest"), RAW_KEY),
            (("workload", "api_key_digest"), "sk-live-0123456789abcdef"),
            (("workload", "api_key_digest"), "sha256:" + "A" * 64),
            (("workload", "api_key_digest"), "sha256:" + "a" * 63),
            (("workload", "api_key_digest"), "sha256:" + "a" * 64 + "\n"),
            (("workload", "route"), CONTENT + " with spaces"),
            (("workload", "route"), "v1/chat/completions"),
            (("workload", "route"), "/" + "r" * 128),
            (("workload", "tags"), [CONTENT + " text"]),
            (("workload", "tags"), CONTENT),
            (("workload", "tags"), None),
            (("workload", "tags"), ["t"] * 17),
            (("workload", "tags"), [1]),
            (("workload",), [CONTENT]),
            (("schema_version",), 2),
            (("schema_version",), True),
            (("schema_version",), 1.0),
            (("schema_version",), "1"),
            (("protocol",), "completions"),
            (("protocol",), CONTENT),
            (("protocol",), ["chat-completions"]),
            (("declared_task_class",), "creative"),
            (("declared_task_class",), long_text),
            (("est_input_tokens",), -1),
            (("est_input_tokens",), True),
            (("est_input_tokens",), 1.5),
            (("est_input_tokens",), "12000"),
            (("est_input_tokens",), CONTENT),
            (("est_output_tokens",), -1),
            (("est_output_tokens",), False),
            (("est_output_tokens",), None),
            (("est_output_tokens",), 2**64),
            (("stage",), CONTENT),
            (("stage", "route_id"), long_text),
            (("stage", "route_id"), None),
            (("stage", "task_id"), long_text),
            (("stage", "task_id"), 7),
            (("stage", "step_id"), long_text),
            (("stage", "step_id"), 0),
            (("stage", "step_id"), True),
            (("stage", "step_id"), 1.0),
            (("stage", "signals"), [long_text]),
            (("stage", "signals"), ["deploy"]),
            (("stage", "signals"), "write"),
            (("stage", "signals"), ["write"] * 33),
            (("stage", "signals"), [["write"]]),
            (("stage", "context_tokens"), long_text),
            (("stage", "context_tokens"), -1),
            (("stage", "context_tokens"), True),
        ]
        for name in ("app", "team", "environment", "cost_center"):
            cases += [
                (("workload", name), long_text),
                (("workload", name), "a" * 129),
                (("workload", name), ""),
                (("workload", name), 7),
            ]
        for pointer, value in cases:
            request = json.loads(json.dumps(valid))
            target = request
            for key in pointer[:-1]:
                target = target[key]
            target[pointer[-1]] = value
            with self.assertRaises(PlacementInputError, msg=(pointer, value)):
                placement_hook.validate_placement_request(request)
            advisory = client.decide(request)
            self.assertEqual(
                (advisory.available, advisory.error), (False, "invalid-input"), (pointer, value)
            )
        for required in ("schema_version", "workload", "protocol", "est_input_tokens"):
            request = json.loads(json.dumps(valid))
            del request[required]
            self.assertEqual(client.decide(request).error, "invalid-input", required)
        for required in ("route_id", "task_id", "step_id", "signals"):
            request = json.loads(json.dumps(valid))
            del request["stage"][required]
            self.assertEqual(client.decide(request).error, "invalid-input", required)
        self.assertEqual(opened, [])
        self.assertEqual(self.mock.requests, [])

        # The schema permits a null optional value, an absent stage, and an empty signal list.
        request = json.loads(json.dumps(valid))
        request["workload"].update(api_key_digest=None, route=None, app=None)
        request["declared_task_class"] = None
        request["stage"]["signals"] = []
        request["stage"]["context_tokens"] = None
        self.assertTrue(client.decide(request).available)
        request["stage"] = None
        self.assertTrue(client.decide(request).available)
        for vector in GOLDEN["vectors"]:
            self.assertTrue(client.decide(vector["request"]).available, vector["name"])
        self.assertEqual(len(opened), 2 + len(GOLDEN["vectors"]))

    def test_missing_or_unsafe_authorization_sends_nothing(self):
        for value in (None, "", "Bearer a\r\nx-injected: 1", "Bearer a\nb", "Bearer é", "x" * 4097):
            if value is None:
                os.environ.pop(AUTH_ENV, None)
            else:
                os.environ[AUTH_ENV] = value
            advisory = self.decide()
            self.assertEqual(
                (advisory.available, advisory.error), (False, "authorization-unavailable")
            )
        self.assertEqual(self.mock.requests, [])

    def test_unreachable_bowline_degrades_without_raising(self):
        closed = MockBowline()
        closed.close()
        hook = BowlinePlacementHook(closed.url, authorization_env=AUTH_ENV)

        advisory = self.decide(hook)

        self.assertEqual((advisory.available, advisory.error), (False, "unreachable"))
        self.assertEqual(
            advisory.to_dict(),
            {"available": False, "error": "unreachable", "http_status": None, "decision": None},
        )
        data = {
            "model": "operator-model",
            "metadata": {"bowline": {"est_input_tokens": 1, "est_output_tokens": 1}},
        }
        result = asyncio.run(hook.async_pre_call_hook(None, None, data, "completion"))
        self.assertEqual(result["model"], "operator-model")
        self.assertEqual(result["metadata"]["bowline_placement"]["error"], "unreachable")


if __name__ == "__main__":
    unittest.main()
