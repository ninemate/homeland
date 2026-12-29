"""The provider-neutral request, response and client types, and the canonical form.

The canonical form of a request is what `replay` keys on:

- a JSON object with exactly the fields of `ModelRequest.to_dict()`: the format number, the
  model ID, the system text, the messages in order, the tool definitions in order and
  `max_tokens`;
- object keys sorted, no whitespace between tokens, every non-ASCII character escaped, no
  NaN or infinity, encoded as ASCII;
- strings are taken as they are: whitespace and Unicode form inside them are significant,
  because a zero-width character in a log line is part of what the model reads.

The provider, the mode, the base URL, keys, dates and the run are not part of it, so a
recording replays without an account and on any day.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from typing import Any

from ndlab.model.redact import Redactor

#: Raised when an adapter changes what it sends or how it reads an answer.
ADAPTER_VERSION = "1"

#: Raised when the canonical form changes; every recording then has to be made again.
REQUEST_FORMAT = 1

ROLES = ("user", "assistant", "tool")

#: `stop_reason` values. Tool calls are only ever present with `tool_use`, so a truncated
#: or refused answer can never be executed by mistake.
STOP_REASONS = ("end_turn", "tool_use", "max_tokens", "refusal", "other")


#: What parsing untrusted JSON or literals can raise. Named tuples, so that the code also
#: parses on Python 3.13.
PARSE_ERRORS = (ValueError, TypeError, RecursionError)


def is_canonical_json(value: Any) -> bool:
    """Whether a value can be part of a request: no NaN or infinity, not too deep."""
    try:
        json.dumps(value, allow_nan=False)
    except PARSE_ERRORS:
        return False
    return True


class ModelError(Exception):
    """A model call failed. `body` holds the provider's answer, when there was one."""

    def __init__(self, message: str, *, status: int | None = None, body: str | None = None):
        super().__init__(message)
        self.status = status
        self.body = body


class ConfigError(ModelError):
    """The environment does not describe a usable client."""


class FixtureError(ModelError):
    """A recording is missing, broken or in the way."""


class UnknownRequestError(FixtureError):
    """`replay` has no recorded answer for this request. It never falls back to a model."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    #: The raw text when the model sent arguments that are not a JSON object; `arguments`
    #: is then empty and the call must not be executed.
    invalid_arguments: str | None = None


@dataclass(frozen=True)
class Message:
    """One turn. `tool` messages answer the assistant's call named by `tool_call_id`."""

    role: str
    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None
    is_error: bool = False
    #: Copied from `ModelResponse.provider_content` so that an adapter can send an
    #: assistant turn back exactly as it received it.
    provider_content: list[dict[str, Any]] | None = None

    def __post_init__(self) -> None:
        if self.role not in ROLES:
            raise ValueError(f"unknown role {self.role!r}")
        if self.role == "tool" and not self.tool_call_id:
            raise ValueError("a tool message needs the id of the call it answers")


@dataclass(frozen=True)
class ModelRequest:
    model: str
    messages: tuple[Message, ...]
    system: str = ""
    tools: tuple[Tool, ...] = ()
    max_tokens: int = 16000

    def to_dict(self) -> dict[str, Any]:
        return {"format": REQUEST_FORMAT, **asdict(self)}


@dataclass(frozen=True)
class Usage:
    input_tokens: int
    output_tokens: int


@dataclass(frozen=True)
class ModelResponse:
    stop_reason: str
    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    usage: Usage | None = None
    #: The model that answered, as the provider reports it.
    model: str | None = None
    provider_content: list[dict[str, Any]] | None = None

    def as_message(self) -> Message:
        """The assistant turn to append to the conversation."""
        return Message(
            "assistant",
            self.text,
            self.tool_calls,
            provider_content=self.provider_content,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModelResponse:
        usage = data["usage"]
        return cls(
            stop_reason=data["stop_reason"],
            text=data["text"],
            tool_calls=tuple(ToolCall(**call) for call in data["tool_calls"]),
            usage=Usage(**usage) if usage else None,
            model=data["model"],
            provider_content=data["provider_content"],
        )


def canonical_bytes(request: ModelRequest) -> bytes:
    text = json.dumps(
        request.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return text.encode("ascii")


def request_digest(request: ModelRequest) -> str:
    return hashlib.sha256(canonical_bytes(request)).hexdigest()


class ModelClient(ABC):
    mode: str
    provider: str
    #: The model ID agents put into their requests.
    model: str
    #: Removes the keys this client was configured with. Whoever writes down an answer passes
    #: it through here first: a model can repeat a key it was shown.
    redactor: Redactor = Redactor()

    @abstractmethod
    def complete(self, request: ModelRequest) -> ModelResponse: ...

    def request_body(self, request: ModelRequest) -> dict[str, Any]:
        """What this client is given to answer; live adapters return the HTTP body."""
        return request.to_dict()

    def provenance(self) -> dict[str, str | None]:
        """Who produced the answers. `date` is None for answers produced now."""
        return {"provider": self.provider, "model": self.model, "date": None}
