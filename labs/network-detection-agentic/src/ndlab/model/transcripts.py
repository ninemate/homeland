"""Writes every request and response of a run under `<run directory>/transcripts/`.

A transcript holds the request body and the answer, or the error. It never holds headers,
and everything passes the redactor before it is written.
"""

from __future__ import annotations

import json
from itertools import count
from pathlib import Path
from typing import Any

from ndlab.model.redact import Redactor
from ndlab.model.types import (
    ConfigError,
    ModelClient,
    ModelError,
    ModelRequest,
    ModelResponse,
    request_digest,
)


class TranscriptClient(ModelClient):
    def __init__(self, inner: ModelClient, run_dir: Path, redactor: Redactor):
        self.inner = inner
        self.mode = inner.mode
        self.provider = inner.provider
        self.model = inner.model
        self.directory = Path(run_dir) / "transcripts"
        self._redactor = redactor

    def request_body(self, request: ModelRequest) -> dict[str, Any]:
        return self.inner.request_body(request)

    def provenance(self) -> dict[str, str | None]:
        return self.inner.provenance()

    def complete(self, request: ModelRequest) -> ModelResponse:
        # Before any call or fixture lookup: another model would be billed, and the run's
        # metadata would name the wrong one.
        if request.model != self.model:
            raise ConfigError(
                f"the request names model {request.model!r}, "
                f"this client is configured for {self.model!r}"
            )
        entry: dict[str, Any] = {
            "mode": self.mode,
            "provider": self.provider,
            "request_sha256": request_digest(request),
            "request": self.request_body(request),
        }
        try:
            response = self.inner.complete(request)
        except ModelError as error:
            entry["error"] = {
                "type": type(error).__name__,
                "message": str(error),
                "status": error.status,
                "body": error.body,
            }
            self._write(entry)
            raise
        entry["response"] = response.to_dict()
        self._write(entry)
        return response

    def _write(self, entry: dict[str, Any]) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        text = json.dumps(self._redactor.data(entry), indent=1) + "\n"
        # Numbered in call order; "x" keeps two processes of one run from overwriting.
        for number in count(len(list(self.directory.glob("*.json"))) + 1):
            try:
                with open(self.directory / f"{number:05d}.json", "x", encoding="utf-8") as file:
                    file.write(text)
            except FileExistsError:
                continue
            return
