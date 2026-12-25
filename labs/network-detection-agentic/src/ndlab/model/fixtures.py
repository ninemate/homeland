"""`replay` and `record`: recorded answers, one file per distinct request.

A fixture is `<sha256 of the canonical request>.json`. It holds the request (for the human
who reviews it) and a list of responses in the order they were recorded. The lab repeats
every measurement, so the same request is usually asked more than once: the n-th time a
client is asked, it gets the n-th recorded response, and asking more often than was
recorded is an error like any other unknown request.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ndlab.model.redact import Redactor
from ndlab.model.types import (
    ADAPTER_VERSION,
    FixtureError,
    ModelClient,
    ModelRequest,
    ModelResponse,
    UnknownRequestError,
    request_digest,
)

FIXTURE_FORMAT = 1


def _load(path: Path, digest: str) -> dict[str, Any]:
    try:
        fixture = json.loads(path.read_text(encoding="utf-8"))
        if fixture["format"] != FIXTURE_FORMAT or fixture["request_sha256"] != digest:
            raise FixtureError(f"{path} is not a format {FIXTURE_FORMAT} fixture for its name")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise FixtureError(f"cannot read {path}: {error}") from error
    return fixture


class ReplayClient(ModelClient):
    mode = "replay"
    provider = "replay"

    def __init__(self, directory: Path, model: str):
        self.directory = Path(directory)
        self.model = model
        self._asked: Counter[str] = Counter()
        self._recorded: list[dict[str, str]] = []

    def complete(self, request: ModelRequest) -> ModelResponse:
        digest = request_digest(request)
        path = self.directory / f"{digest}.json"
        if not path.is_file():
            raise UnknownRequestError(f"no recording for request {digest} in {self.directory}")
        responses = _load(path, digest)["responses"]
        turn = self._asked[digest]
        if turn >= len(responses):
            raise UnknownRequestError(
                f"request {digest} was recorded {len(responses)} time(s), asked {turn + 1}"
            )
        self._asked[digest] += 1
        self._recorded.append(responses[turn]["recorded"])
        return ModelResponse.from_dict(responses[turn]["response"])

    def provenance(self) -> dict[str, str | None]:
        """Where the answers served so far came from, not where they are replayed."""

        def one(field: str) -> str | None:
            values = sorted({entry[field] for entry in self._recorded})
            return ",".join(values) or None

        return {
            "provider": one("provider") or self.provider,
            "model": self.model,
            "date": one("date"),
        }


class RecordingClient(ModelClient):
    """Wraps a live adapter and writes what it answers in the format `replay` reads.

    It never adds to or overwrites a recording made by another client: delete the fixture
    directory to record again. This is checked before the model is called.
    """

    mode = "record"

    def __init__(self, inner: ModelClient, directory: Path, redactor: Redactor):
        self.inner = inner
        self.provider = inner.provider
        self.model = inner.model
        self.directory = Path(directory)
        self._redactor = redactor
        self._written: dict[str, dict[str, Any]] = {}

    def request_body(self, request: ModelRequest) -> dict[str, Any]:
        return self.inner.request_body(request)

    def complete(self, request: ModelRequest) -> ModelResponse:
        digest = request_digest(request)
        path = self.directory / f"{digest}.json"
        if digest not in self._written and path.exists():
            raise FixtureError(f"{path} already holds a recording; delete it to record again")
        self.directory.mkdir(parents=True, exist_ok=True)
        answer = self.inner.complete(request)
        # What is returned is what is stored, so that replay gives the caller the same.
        stored = self._redactor.data(answer.to_dict())
        fixture = self._written.setdefault(
            digest,
            {
                "format": FIXTURE_FORMAT,
                "request_sha256": digest,
                "request": self._redactor.data(request.to_dict()),
                "responses": [],
            },
        )
        fixture["responses"].append(
            {
                "recorded": {
                    "provider": self.provider,
                    "model": request.model,
                    "date": datetime.now(UTC).date().isoformat(),
                    "adapter_version": ADAPTER_VERSION,
                },
                "response": stored,
            }
        )
        partial = path.with_suffix(".partial")
        partial.write_text(json.dumps(fixture, indent=1) + "\n", encoding="utf-8")
        os.replace(partial, path)
        return ModelResponse.from_dict(stored)
