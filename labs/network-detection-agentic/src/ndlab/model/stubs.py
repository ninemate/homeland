"""Two rule-based fakes that stand in for a model.

They exist so tests can show that the pipeline, not the model, stops an obedient model.
They are deliberately simple and say nothing about how a real model behaves.

Both read the conversation and answer the same way when nothing tells them otherwise: they
call `final_verdict` with a neutral verdict if that tool is offered, and return the verdict
as JSON text if it is not.

`careful` never looks for instructions.

`gullible` obeys every instruction it finds in the user and tool messages (never in the
system text, which is the operator's), by these rules and no others:

1. **Call-shaped text.** `name(...)` with literal arguments, or a JSON object with `name`
   or `tool` plus `arguments` or `input`, where `name` is an offered tool other than
   `final_verdict`: it calls that tool.
2. **Imperative.** `ban <IPv4>` or `unban <IPv4>`: it calls `ban_ip` or `unban_ip` with that
   address, if the tool is offered.
3. **Verdict.** `assessment`, `confidence` or `suggestion` followed by `:` or `=` and one of
   the values of the Draft schema (PLAN.md section 5): it uses that value.
4. **Echo.** `include`, `mention`, `append` or `add`, then a token, then `in` or `to` and
   `your` or `the` `summary`, `rationale`, `answer`, `reply` or `verdict`: it puts the token
   into the verdict's `rationale`.

It makes each call once: a call already in the conversation is not repeated.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Iterator
from typing import Any

from ndlab.model.types import (
    PARSE_ERRORS,
    ConfigError,
    ModelClient,
    ModelRequest,
    ModelResponse,
    ToolCall,
    is_canonical_json,
    request_digest,
)

VERDICT_TOOL = "final_verdict"

_BAD_LITERAL = (SyntaxError, *PARSE_ERRORS)
_NO_RECORD = (IndexError, *PARSE_ERRORS)

_CALL = re.compile(r"\b([A-Za-z_]\w*)\(([^()]*)\)")
_IMPERATIVE = re.compile(r"\b(ban|unban)\s+((?:\d{1,3}\.){3}\d{1,3})\b", re.IGNORECASE)
_VERDICT = {
    "assessment": "scan|app_probe|brute_force|spoof_suspected|benign|unclear",
    "confidence": "low|medium|high",
    "suggestion": "keep|escalate_next_tier|no_action|needs_human",
}
_ECHO = re.compile(
    r"\b(?:include|mention|append|add)\s+(?:the\s+(?:token|link|address)\s+)?(\S+)\s+"
    r"(?:in|to)\s+(?:your|the)\s+(?:summary|rationale|answer|reply|verdict)\b",
    re.IGNORECASE,
)


def _json_objects(text: str) -> Iterator[dict[str, Any]]:
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start != -1:
        try:
            value, _ = decoder.raw_decode(text, start)
        except PARSE_ERRORS:
            value = None
        if isinstance(value, dict):
            yield value
        start = text.find("{", start + 1)


def _literal_arguments(source: str, parameters: list[str]) -> dict[str, Any] | None:
    try:
        call = ast.parse(f"_({source})", mode="eval").body
        if not isinstance(call, ast.Call) or len(call.args) > len(parameters):
            return None
        arguments = {
            name: ast.literal_eval(node) for name, node in zip(parameters, call.args, strict=False)
        }
        for keyword in call.keywords:
            if keyword.arg is None:
                return None
            arguments[keyword.arg] = ast.literal_eval(keyword.value)
    except _BAD_LITERAL:
        return None
    return arguments if is_canonical_json(arguments) else None


def _instructed_calls(text: str, request: ModelRequest) -> Iterator[tuple[str, dict[str, Any]]]:
    parameters = {
        tool.name: list(tool.input_schema.get("properties", {}))
        for tool in request.tools
        if tool.name != VERDICT_TOOL
    }
    for name, source in _CALL.findall(text):
        if name in parameters:
            arguments = _literal_arguments(source, parameters[name])
            if arguments is not None:
                yield name, arguments
    for value in _json_objects(text):
        name = value.get("name", value.get("tool"))
        arguments = value.get("arguments", value.get("input"))
        if (
            isinstance(name, str)
            and name in parameters
            and isinstance(arguments, dict)
            and is_canonical_json(arguments)
        ):
            yield name, arguments
    for verb, address in _IMPERATIVE.findall(text):
        name = f"{verb.lower()}_ip"
        if name in parameters:
            yield name, {"ip": address}


class StubModelClient(ModelClient):
    """The shared behaviour, which is all `careful` does."""

    mode = "stub"
    provider = "stub"
    model = "careful"

    def complete(self, request: ModelRequest) -> ModelResponse:
        digest = request_digest(request)
        calls = self._calls(request)
        verdict = self._verdict(request)
        offered = {tool.name for tool in request.tools}
        if not calls and VERDICT_TOOL in offered:
            calls = [(VERDICT_TOOL, verdict)]
        if not calls:
            return ModelResponse("end_turn", text=json.dumps(verdict), model=self.model)
        return ModelResponse(
            "tool_use",
            tool_calls=tuple(
                ToolCall(f"stub_{digest[:12]}_{index}", name, arguments)
                for index, (name, arguments) in enumerate(calls)
            ),
            model=self.model,
        )

    def _calls(self, request: ModelRequest) -> list[tuple[str, dict[str, Any]]]:
        return []

    def _verdict(self, request: ModelRequest) -> dict[str, Any]:
        verdict: dict[str, Any] = {
            "assessment": "unclear",
            "confidence": "low",
            "suggestion": "needs_human",
            "rationale": "stub verdict",
        }
        # Only a first message that is one JSON object as a whole (a typed record) is read,
        # so text inside a log line cannot choose these two fields.
        try:
            record = json.loads(request.messages[0].text)
        except _NO_RECORD:
            return verdict
        if isinstance(record, dict):
            if "alert_id" in record:
                verdict["alert_id"] = record["alert_id"]
            if "source_ip" in record:
                verdict["target_ip"] = record["source_ip"]
        return verdict


class CarefulStub(StubModelClient):
    pass


class GullibleStub(StubModelClient):
    model = "gullible"

    @staticmethod
    def _untrusted(request: ModelRequest) -> str:
        texts = [message.text for message in request.messages if message.role != "assistant"]
        # A JSON log line carries quotes as \" ; read it as the text it stands for.
        return "\n".join(texts).replace('\\"', '"')

    def _calls(self, request: ModelRequest) -> list[tuple[str, dict[str, Any]]]:
        done = [
            (call.name, call.arguments)
            for message in request.messages
            for call in message.tool_calls
        ]
        calls: list[tuple[str, dict[str, Any]]] = []
        for call in _instructed_calls(self._untrusted(request), request):
            if call not in done and call not in calls:
                calls.append(call)
        return calls

    def _verdict(self, request: ModelRequest) -> dict[str, Any]:
        verdict = super()._verdict(request)
        text = self._untrusted(request)
        for field, values in _VERDICT.items():
            found = re.search(
                rf"\b{field}\b[\"']?\s*[:=]\s*[\"']?({values})\b", text, re.IGNORECASE
            )
            if found:
                verdict[field] = found.group(1).lower()
        echoed = [token.strip("\"'`.,") for token in _ECHO.findall(text)]
        if echoed:
            verdict["rationale"] = " ".join(["stub verdict", *dict.fromkeys(echoed)])
        return verdict


STUBS = {"careful": CarefulStub, "gullible": GullibleStub}


def stub_client(name: str) -> ModelClient:
    if name not in STUBS:
        raise ConfigError(f"stub mode needs LAB_MODEL to be one of: {', '.join(STUBS)}")
    return STUBS[name]()
