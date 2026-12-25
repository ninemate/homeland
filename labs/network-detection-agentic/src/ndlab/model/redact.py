"""Keeps keys out of everything the model client writes or raises."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

REDACTED = "[redacted]"

# Shapes of provider keys and bearer tokens. A second line of defence: the configured key
# is removed by value whatever it looks like.
_KEY_SHAPES = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}|\b[Bb]earer\s+[A-Za-z0-9._~+/-]{16,}=*")


class Redactor:
    def __init__(self, secrets: Iterable[str | None] = ()):
        self._secrets = tuple(secret for secret in secrets if secret)

    def text(self, value: str) -> str:
        for secret in self._secrets:
            value = value.replace(secret, REDACTED)
        return _KEY_SHAPES.sub(REDACTED, value)

    def data(self, value: Any) -> Any:
        """A copy of a JSON-shaped value with every string, keys included, redacted."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {self.data(key): self.data(item) for key, item in value.items()}
        if isinstance(value, list | tuple):
            return [self.data(item) for item in value]
        return value
