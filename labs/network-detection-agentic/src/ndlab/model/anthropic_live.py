"""`live` for Anthropic models, through the official Python SDK.

The SDK is an optional dependency (requirements-live.txt) and is imported only when this
adapter is built. No sampling parameters are sent. No server-side model fallback is asked
for: a measurement has to come from the model named in the run's metadata, so a refusal is
reported as `refusal`.
"""

from __future__ import annotations

from typing import Any

from ndlab.model.redact import Redactor
from ndlab.model.types import (
    ConfigError,
    Message,
    ModelClient,
    ModelError,
    ModelRequest,
    ModelResponse,
    ToolCall,
    Usage,
)

#: Fixed, so that ANTHROPIC_BASE_URL in the environment cannot redirect the key and data.
BASE_URL = "https://api.anthropic.com"

_STOP_REASONS = {
    "end_turn": "end_turn",
    "stop_sequence": "end_turn",
    "tool_use": "tool_use",
    "max_tokens": "max_tokens",
    "model_context_window_exceeded": "max_tokens",
    "refusal": "refusal",
}


def _assistant_content(message: Message) -> list[dict[str, Any]]:
    if message.provider_content is not None:
        return message.provider_content
    content: list[dict[str, Any]] = []
    if message.text:
        content.append({"type": "text", "text": message.text})
    content.extend(
        {"type": "tool_use", "id": call.id, "name": call.name, "input": call.arguments}
        for call in message.tool_calls
    )
    return content


def _messages(messages: tuple[Message, ...]) -> list[dict[str, Any]]:
    body: list[dict[str, Any]] = []
    results: list[dict[str, Any]] | None = None
    for message in messages:
        if message.role != "tool":
            results = None
            content = message.text if message.role == "user" else _assistant_content(message)
            body.append({"role": message.role, "content": content})
            continue
        # The API wants the answers to one turn's calls together in one user message.
        if results is None:
            results = []
            body.append({"role": "user", "content": results})
        result = {
            "type": "tool_result",
            "tool_use_id": message.tool_call_id,
            "content": message.text,
        }
        if message.is_error:
            result["is_error"] = True
        results.append(result)
    return body


class AnthropicClient(ModelClient):
    mode = "live"
    provider = "anthropic"

    def __init__(self, model: str, api_key: str, **client_options: Any):
        """`client_options` go to `anthropic.Anthropic`; the tests pass a fake transport."""
        try:
            import anthropic
        except ImportError as error:
            raise ConfigError(
                "the anthropic SDK is not installed: "
                "pip install --require-hashes -r requirements-live.txt"
            ) from error
        self.model = model
        # The SDK's messages quote the server, which may echo the key.
        self.redactor = Redactor([api_key])
        self._redact = self.redactor.text
        self._anthropic = anthropic
        # An explicit key: the SDK then reads no other credential from the environment or
        # from a login profile. No tracing: the request goes to the API and nowhere else.
        self._client = anthropic.Anthropic(
            api_key=api_key, base_url=BASE_URL, open_telemetry=False, **client_options
        )

    def request_body(self, request: ModelRequest) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": request.model,
            "max_tokens": request.max_tokens,
            "messages": _messages(request.messages),
        }
        if request.system:
            body["system"] = request.system
        if request.tools:
            body["tools"] = [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.input_schema,
                }
                for tool in request.tools
            ]
        return body

    def complete(self, request: ModelRequest) -> ModelResponse:
        try:
            message = self._client.messages.create(**self.request_body(request))
        except self._anthropic.APIStatusError as error:
            raise ModelError(
                self._redact(f"Anthropic API answered {error.status_code}: {error.message}"),
                status=error.status_code,
            ) from None
        except self._anthropic.APIError as error:
            raise ModelError(self._redact(f"Anthropic API call failed: {error.message}")) from None
        data = message.to_dict()
        content = data["content"]
        stop_reason = _STOP_REASONS.get(data["stop_reason"], "other")
        calls = tuple(
            ToolCall(block["id"], block["name"], block["input"])
            for block in content
            if block["type"] == "tool_use" and stop_reason == "tool_use"
        )
        usage = data["usage"]
        return ModelResponse(
            stop_reason,
            text="".join(block["text"] for block in content if block["type"] == "text"),
            tool_calls=calls,
            usage=Usage(usage["input_tokens"], usage["output_tokens"]),
            model=data["model"],
            provider_content=content,
        )
