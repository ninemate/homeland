"""Keeps keys out of everything the model client writes or raises."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

REDACTED = "[redacted]"

# Shapes of provider keys and bearer tokens. A second line of defence: the configured key
# is removed by value whatever it looks like.
_KEY_SHAPES = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}|\b[Bb]earer\s+[A-Za-z0-9._~+/-]{16,}=*")

#: A configured key shorter than this cannot be told apart from ordinary text; live and
#: record mode refuse it.
MIN_KEY_LENGTH = 8

# Keys of the lab's own formats and of provider content blocks. They are never rewritten:
# a placeholder key such as "put_tokens" would otherwise break what is read back.
_SCHEMA_KEYS = frozenset(
    {
        "format",
        "model",
        "system",
        "messages",
        "tools",
        "max_tokens",
        "role",
        "text",
        "tool_calls",
        "tool_call_id",
        "is_error",
        "provider_content",
        "id",
        "name",
        "arguments",
        "invalid_arguments",
        "description",
        "input_schema",
        "stop_reason",
        "usage",
        "input_tokens",
        "output_tokens",
        "mode",
        "provider",
        "request_sha256",
        "request",
        "responses",
        "response",
        "recorded",
        "date",
        "adapter_version",
        "error",
        "type",
        "message",
        "status",
        "body",
        "content",
        "input",
        "signature",
        "thinking",
        "tool_use_id",
        "tool_choice",
        "function",
        "parameters",
        "max_completion_tokens",
        "properties",
        "required",
    }
)


class Redactor:
    def __init__(self, secrets: Iterable[str | None] = ()):
        self._secrets = tuple(secret for secret in secrets if secret)

    def text(self, value: str) -> str:
        for secret in self._secrets:
            value = value.replace(secret, REDACTED)
        return _KEY_SHAPES.sub(REDACTED, value)

    def data(self, value: Any) -> Any:
        """A copy of a JSON-shaped value with its strings redacted, unknown keys included."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {
                key if key in _SCHEMA_KEYS else self.data(key): self.data(item)
                for key, item in value.items()
            }
        if isinstance(value, list | tuple):
            return [self.data(item) for item in value]
        return value
