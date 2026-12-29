"""`live` for any server that speaks the OpenAI-compatible chat API, such as a local one.

Only the standard library: the adapter needs one POST and no streaming, so the default,
local path needs nothing to be installed. Redirects are refused, because following one
would carry the request, and the key, to a server nobody configured.
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from ndlab.model.redact import Redactor
from ndlab.model.types import (
    PARSE_ERRORS,
    Message,
    ModelClient,
    ModelError,
    ModelRequest,
    ModelResponse,
    ToolCall,
    Usage,
    is_canonical_json,
)

#: Generous: a local model on a CPU can take minutes.
TIMEOUT_SECONDS = 600

#: `(url, headers, body) -> (status, body)`; the tests pass a fake one.
Transport = Callable[[str, dict[str, str], bytes], tuple[int, bytes]]

_BAD_ANSWER = (*PARSE_ERRORS, KeyError, IndexError, AttributeError)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def http_transport(*, use_proxy: bool) -> Transport:
    handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
    if not use_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)

    def send(url: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes]:
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read()

    return send


def _message(message: Message) -> dict[str, Any]:
    if message.role == "tool":
        return {"role": "tool", "tool_call_id": message.tool_call_id, "content": message.text}
    body: dict[str, Any] = {"role": message.role, "content": message.text}
    if message.tool_calls:
        body["tool_calls"] = [
            {
                "id": call.id,
                "type": "function",
                "function": {
                    "name": call.name,
                    "arguments": call.invalid_arguments
                    if call.invalid_arguments is not None
                    else json.dumps(call.arguments),
                },
            }
            for call in message.tool_calls
        ]
    return body


def _tool_call(data: dict[str, Any], index: int) -> ToolCall:
    function = data["function"]
    raw = function["arguments"]
    call_id = data.get("id") or f"call_{index}"
    try:
        arguments = json.loads(raw)
    except PARSE_ERRORS:
        arguments = None
    # `json.loads` takes NaN and turns 1e999 into infinity; the next request could not be hashed.
    if isinstance(arguments, dict) and is_canonical_json(arguments):
        return ToolCall(call_id, function["name"], arguments)
    return ToolCall(call_id, function["name"], {}, invalid_arguments=str(raw))


def _parse(data: dict[str, Any]) -> ModelResponse:
    choice = data["choices"][0]
    message = choice["message"]
    finish = choice.get("finish_reason")
    raw_calls = message.get("tool_calls") or []
    calls: tuple[ToolCall, ...] = ()
    if message.get("refusal") or finish == "content_filter":
        stop_reason = "refusal"
    elif finish == "length":
        stop_reason = "max_tokens"
    elif raw_calls and finish in ("tool_calls", "stop"):  # some servers say "stop"
        stop_reason = "tool_use"
        calls = tuple(_tool_call(call, index) for index, call in enumerate(raw_calls))
    elif finish == "stop":
        stop_reason = "end_turn"
    else:
        stop_reason = "other"
    usage = data.get("usage") or {}
    counts = (usage.get("prompt_tokens"), usage.get("completion_tokens"))
    return ModelResponse(
        stop_reason,
        text=message.get("content") or message.get("refusal") or "",
        tool_calls=calls,
        usage=None if None in counts else Usage(*counts),
        model=data.get("model"),
    )


class OpenAICompatibleClient(ModelClient):
    mode = "live"
    provider = "openai-compatible"

    def __init__(self, model: str, base_url: str, api_key: str | None, transport: Transport):
        self.model = model
        self.url = base_url.rstrip("/") + "/chat/completions"
        self._api_key = api_key
        self.redactor = Redactor([api_key])
        self._transport = transport

    def request_body(self, request: ModelRequest) -> dict[str, Any]:
        messages = [_message(message) for message in request.messages]
        if request.system:
            messages.insert(0, {"role": "system", "content": request.system})
        body: dict[str, Any] = {
            "model": request.model,
            "messages": messages,
            "max_completion_tokens": request.max_tokens,
        }
        if request.tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                }
                for tool in request.tools
            ]
        return body

    def complete(self, request: ModelRequest) -> ModelResponse:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        payload = json.dumps(self.request_body(request)).encode("utf-8")
        try:
            status, answer = self._transport(self.url, headers, payload)
        except (OSError, http.client.HTTPException, ValueError) as error:
            # ValueError: http.client names a header value it rejects, which may be the key.
            reason = type(error).__name__ if isinstance(error, ValueError) else str(error)
            raise ModelError(f"model server call failed: {reason}") from None
        text = answer.decode("utf-8", errors="replace")
        # An error answer may echo the key, and the caller may log the exception.
        redact = self.redactor.text
        if status != 200:
            raise ModelError(f"model server answered {status}", status=status, body=redact(text))
        try:
            return _parse(json.loads(text))
        except _BAD_ANSWER:
            raise ModelError(
                "model server sent an answer that is not a chat completion",
                status=status,
                body=redact(text),
            ) from None
