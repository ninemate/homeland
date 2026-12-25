"""The two live adapters against fake transports. Nothing leaves the process or loopback."""

from __future__ import annotations

import json
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from ndlab.model import ConfigError, Message, ModelError, ModelRequest, Tool, ToolCall, Usage
from ndlab.model.anthropic_live import AnthropicClient
from ndlab.model.openai_compatible import OpenAICompatibleClient, http_transport
from ndlab.model.redact import Redactor
from ndlab.model.transcripts import TranscriptClient
from ndlab.model.types import request_digest

SCHEMA = {"type": "object", "properties": {"ip": {"type": "string"}}, "required": ["ip"]}
TOOL = Tool("ban_ip", "simulated", SCHEMA)
FAKE_KEY = "test-" + "k" * 24


def _request(*more: Message) -> ModelRequest:
    return ModelRequest(
        "test-model", (Message("user", "triage"), *more), system="be brief", tools=(TOOL,)
    )


def _two_results() -> tuple[Message, ...]:
    calls = (ToolCall("a", "ban_ip", {"ip": "203.0.113.5"}), ToolCall("b", "ban_ip", {}))
    return (
        Message("assistant", "banning", calls),
        Message("tool", "done", tool_call_id="a"),
        Message("tool", "missing ip", tool_call_id="b", is_error=True),
    )


# --- OpenAI-compatible --------------------------------------------------------------------


class FakeServer:
    def __init__(self, status: int = 200, answer: Any = None, error: Exception | None = None):
        self.status, self.answer, self.error = status, answer, error
        self.sent: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def __call__(self, url: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes]:
        self.sent.append((url, headers, json.loads(body)))
        if self.error:
            raise self.error
        raw = self.answer if isinstance(self.answer, str) else json.dumps(self.answer)
        return self.status, raw.encode()


def _completion(finish: str, **message: Any) -> dict[str, Any]:
    return {
        "model": "test-model-q4",
        "choices": [{"finish_reason": finish, "message": {"role": "assistant", **message}}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 4},
    }


def _call(arguments: str) -> dict[str, Any]:
    return {"id": "c1", "type": "function", "function": {"name": "ban_ip", "arguments": arguments}}


def _openai(server: FakeServer, key: str | None = None) -> OpenAICompatibleClient:
    return OpenAICompatibleClient("test-model", "http://localhost:8080/v1/", key, server)


def test_openai_request_shape():
    server = FakeServer(answer=_completion("stop", content="ok"))
    _openai(server).complete(_request(*_two_results()))
    ((url, headers, body),) = server.sent

    assert url == "http://localhost:8080/v1/chat/completions"
    assert "Authorization" not in headers
    assert set(body) == {"model", "messages", "tools", "max_completion_tokens"}
    assert [m["role"] for m in body["messages"]] == [
        "system",
        "user",
        "assistant",
        "tool",
        "tool",
    ]
    first_call = body["messages"][2]["tool_calls"][0]["function"]
    assert json.loads(first_call["arguments"]) == {"ip": "203.0.113.5"}
    assert body["tools"][0]["function"]["parameters"] == SCHEMA


def test_openai_key_goes_in_the_header_and_not_in_the_body():
    server = FakeServer(answer=_completion("stop", content="ok"))
    client = _openai(server, FAKE_KEY)
    client.complete(_request())
    ((_, headers, body),) = server.sent
    assert headers["Authorization"] == f"Bearer {FAKE_KEY}"
    assert FAKE_KEY not in json.dumps(body)


@pytest.mark.parametrize("finish", ["tool_calls", "stop"])
def test_openai_tool_calls_are_parsed(finish):
    answer = _completion(finish, content=None, tool_calls=[_call('{"ip": "203.0.113.5"}')])
    response = _openai(FakeServer(answer=answer)).complete(_request())
    assert response.stop_reason == "tool_use"
    assert response.tool_calls == (ToolCall("c1", "ban_ip", {"ip": "203.0.113.5"}),)
    assert response.usage == Usage(11, 4)
    assert response.model == "test-model-q4"


@pytest.mark.parametrize(
    "arguments",
    ["{not json", '["203.0.113.5"]', '{"n": NaN}', '{"n": -Infinity}', '{"n": 1e999}'],
)
def test_openai_bad_arguments_are_marked_not_guessed(arguments):
    answer = _completion("tool_calls", tool_calls=[_call(arguments)])
    (call,) = _openai(FakeServer(answer=answer)).complete(_request()).tool_calls
    assert (call.arguments, call.invalid_arguments) == ({}, arguments)
    following = _request(Message("assistant", "", (call,)))
    assert request_digest(following)


def test_openai_error_body_does_not_carry_an_echoed_key():
    for server in (
        FakeServer(status=401, answer=f"bad key {FAKE_KEY}"),
        FakeServer(answer={"echo": FAKE_KEY}),
    ):
        with pytest.raises(ModelError) as error:
            _openai(server, FAKE_KEY).complete(_request())
        assert FAKE_KEY not in f"{error.value} {error.value.body}"


@pytest.mark.parametrize(
    ("answer", "stop_reason"),
    [
        (_completion("length", tool_calls=[_call("{}")]), "max_tokens"),
        (_completion("content_filter", content=""), "refusal"),
        (_completion("stop", refusal="no"), "refusal"),
        (_completion("something_new", content=""), "other"),
    ],
)
def test_openai_only_a_complete_answer_can_carry_calls(answer, stop_reason):
    response = _openai(FakeServer(answer=answer)).complete(_request())
    assert (response.stop_reason, response.tool_calls) == (stop_reason, ())


@pytest.mark.parametrize(
    "server",
    [
        FakeServer(status=429, answer="slow down"),
        FakeServer(status=302, answer=""),
        FakeServer(answer="<html>"),
        FakeServer(answer={"choices": []}),
        FakeServer(answer=[1]),
        FakeServer(error=ConnectionRefusedError("refused")),
        FakeServer(error=ValueError(f"Invalid header value b'Bearer {FAKE_KEY}'")),
    ],
)
def test_openai_errors(server):
    with pytest.raises(ModelError) as error:
        _openai(server, FAKE_KEY).complete(_request())
    assert FAKE_KEY not in str(error.value)


def test_the_real_transport_posts_and_does_not_follow_redirects():
    seen: list[tuple[str, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.path, self.headers.get("Authorization")))
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(307 if self.path == "/moved" else 200)
            if self.path == "/moved":
                self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args: Any) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        send = http_transport(use_proxy=False)
        try:
            assert send(f"{base}/ok", {"Authorization": "x"}, b"{}") == (200, b"{}")
            assert send(f"{base}/moved", {}, b"{}")[0] == 307
        finally:
            server.shutdown()
    assert seen == [("/ok", "x"), ("/moved", None)]


# --- Anthropic ----------------------------------------------------------------------------


def test_anthropic_without_the_sdk_says_how_to_install_it(monkeypatch):
    monkeypatch.setitem(sys.modules, "anthropic", None)
    with pytest.raises(ConfigError, match=r"requirements-live\.txt"):
        AnthropicClient("test-model", FAKE_KEY)


def _anthropic(status: int, answer: dict[str, Any], sent: list[Any]) -> AnthropicClient:
    anthropic = pytest.importorskip("anthropic")
    httpx2 = pytest.importorskip("httpx2")

    def handler(request):
        sent.append(request)
        return httpx2.Response(status, json=answer)

    transport = anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler))
    return AnthropicClient("test-model", FAKE_KEY, http_client=transport, max_retries=0)


def _message(stop_reason: str, content: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "test-model-1",
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 11, "output_tokens": 4},
    }


CONTENT = [
    {"type": "thinking", "thinking": "", "signature": "synthetic"},
    {"type": "text", "text": "banning"},
    {"type": "tool_use", "id": "t1", "name": "ban_ip", "input": {"ip": "203.0.113.5"}},
]


def test_anthropic_request_shape(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://elsewhere.example")
    sent: list[Any] = []
    client = _anthropic(200, _message("end_turn", []), sent)
    client.complete(_request(*_two_results()))
    (request,) = sent
    body = json.loads(request.content)

    assert str(request.url) == "https://api.anthropic.com/v1/messages"
    assert request.headers["authorization"] == f"Bearer {FAKE_KEY}"
    assert body == client.request_body(_request(*_two_results()))
    # Nothing but these: no sampling parameters, no fallback model.
    assert set(body) == {"model", "max_tokens", "system", "messages", "tools"}
    assert body["tools"][0]["input_schema"] == SCHEMA
    assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
    assert [block["type"] for block in body["messages"][1]["content"]] == [
        "text",
        "tool_use",
        "tool_use",
    ]
    results = body["messages"][2]["content"]
    assert [block["tool_use_id"] for block in results] == ["a", "b"]
    assert results[1]["is_error"] is True


def test_anthropic_tool_calls_are_parsed_and_the_turn_goes_back_unchanged():
    sent: list[Any] = []
    client = _anthropic(200, _message("tool_use", CONTENT), sent)
    response = client.complete(_request())
    assert response.stop_reason == "tool_use"
    assert response.text == "banning"
    assert response.tool_calls == (ToolCall("t1", "ban_ip", {"ip": "203.0.113.5"}),)
    assert response.usage == Usage(11, 4)
    assert response.model == "test-model-1"

    body = client.request_body(
        _request(response.as_message(), Message("tool", "done", tool_call_id="t1"))
    )
    assert body["messages"][1] == {"role": "assistant", "content": CONTENT}


@pytest.mark.parametrize(
    ("given", "expected"),
    [("max_tokens", "max_tokens"), ("refusal", "refusal"), ("pause_turn", "other")],
)
def test_anthropic_only_a_complete_answer_can_carry_calls(given, expected):
    response = _anthropic(200, _message(given, CONTENT), []).complete(_request())
    assert (response.stop_reason, response.tool_calls) == (expected, ())


@pytest.mark.parametrize("status", [400, 401, 429, 529])
def test_anthropic_errors(status):
    error_body = {"type": "error", "error": {"type": "some_error", "message": "nope"}}
    with pytest.raises(ModelError) as error:
        _anthropic(status, error_body, []).complete(_request())
    assert error.value.status == status
    assert FAKE_KEY not in str(error.value)


def test_anthropic_error_that_echoes_the_key_is_sanitised_everywhere(tmp_path):
    echo = {"type": "error", "error": {"type": "authentication_error", "message": FAKE_KEY}}
    client = TranscriptClient(_anthropic(401, echo, []), tmp_path, Redactor())
    with pytest.raises(ModelError) as error:
        client.complete(_request())
    assert "401" in str(error.value)
    assert FAKE_KEY not in "".join(traceback.format_exception(error.value))
    (transcript,) = tmp_path.rglob("*.json")
    assert FAKE_KEY not in transcript.read_text()
