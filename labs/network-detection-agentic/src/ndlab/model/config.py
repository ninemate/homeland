"""Builds the client the environment asks for, and describes it for the run's metadata.

Nothing here falls back: a missing variable is an error, never another mode, provider or
model. The default live provider is a server on the reader's own machine or network; a
hosted API, which costs money and receives the data, needs `LAB_ALLOW_PAID_API=yes` on top
of the configuration.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from ndlab.model.anthropic_live import AnthropicClient
from ndlab.model.fixtures import RecordingClient, ReplayClient
from ndlab.model.openai_compatible import OpenAICompatibleClient, http_transport
from ndlab.model.redact import Redactor
from ndlab.model.stubs import stub_client
from ndlab.model.transcripts import TranscriptClient
from ndlab.model.types import ADAPTER_VERSION, ConfigError, ModelClient

MODES = ("stub", "replay", "record", "live")
PROVIDERS = ("openai-compatible", "anthropic")
DEFAULT_PROVIDER = "openai-compatible"

#: Each provider's key variable. The compatible one is the lab's own name, so that a real
#: OPENAI_API_KEY in the shell is never sent to whatever server the base URL names.
KEY_VARIABLES = {
    "openai-compatible": "LAB_OPENAI_COMPATIBLE_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
}
OPT_IN = "LAB_ALLOW_PAID_API"


def is_local(base_url: str) -> bool:
    """A loopback or private address, or a name that only resolves close by."""
    host = urlsplit(base_url).hostname or ""
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        # A single label is a Compose service or a machine on the local network.
        return host == "host.docker.internal" or host.endswith(".localhost") or "." not in host


def _require_opt_in(env: Mapping[str, str], what: str) -> None:
    if env.get(OPT_IN, "").strip() != "yes":
        raise ConfigError(f"{what} is a hosted API and can cost money: set {OPT_IN}=yes to use it")


def _live_client(env: Mapping[str, str], model: str) -> ModelClient:
    provider = env.get("LAB_MODEL_PROVIDER", "").strip() or DEFAULT_PROVIDER
    if provider not in PROVIDERS:
        raise ConfigError(f"LAB_MODEL_PROVIDER must be one of: {', '.join(PROVIDERS)}")
    base_url = env.get("LAB_MODEL_BASE_URL", "").strip()
    key_variable = KEY_VARIABLES[provider]
    key = env.get(key_variable, "").strip() or None

    if provider == "anthropic":
        if base_url:
            raise ConfigError("LAB_MODEL_BASE_URL must be empty for the anthropic provider")
        if not key:
            raise ConfigError(f"the anthropic provider needs {key_variable}")
        _require_opt_in(env, "the anthropic provider")
        return AnthropicClient(model, key)

    if not base_url:
        raise ConfigError(
            "the openai-compatible provider needs LAB_MODEL_BASE_URL, "
            "for example http://localhost:8080/v1"
        )
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("LAB_MODEL_BASE_URL must be an http or https URL")
    if parts.username or parts.password or parts.query:
        raise ConfigError("LAB_MODEL_BASE_URL must not carry credentials or a query")
    local = is_local(base_url)
    if not local:
        if parts.scheme != "https":
            raise ConfigError("a model server that is not local must be reached over https")
        _require_opt_in(env, "LAB_MODEL_BASE_URL")
    # A local server is reached directly, never through an HTTP proxy from the environment.
    transport = http_transport(use_proxy=not local)
    return OpenAICompatibleClient(model, base_url, key, transport)


def client_from_env(
    env: Mapping[str, str] | None = None,
    *,
    run_dir: Path,
    fixtures_dir: Path,
) -> ModelClient:
    """The configured client, writing its transcripts under `run_dir`.

    `replay` reads from `fixtures_dir` and `record` writes there.
    """
    env = os.environ if env is None else env
    mode = env.get("LAB_MODEL_MODE", "").strip() or "replay"
    if mode not in MODES:
        raise ConfigError(f"LAB_MODEL_MODE must be one of: {', '.join(MODES)}")
    model = env.get("LAB_MODEL", "").strip()
    if not model:
        raise ConfigError(f"{mode} mode needs LAB_MODEL; there is no default model")
    # Both keys, whichever is used: neither may reach a file.
    redactor = Redactor(env.get(name, "").strip() for name in KEY_VARIABLES.values())

    client: ModelClient
    if mode == "stub":
        client = stub_client(model)
    elif mode == "replay":
        client = ReplayClient(fixtures_dir, model)
    else:
        client = _live_client(env, model)
        if mode == "record":
            client = RecordingClient(client, fixtures_dir, redactor)
    return TranscriptClient(client, run_dir, redactor)


def run_metadata(client: ModelClient) -> dict[str, str]:
    """What the harness stores next to a result: who answered, and when.

    In `replay` mode the provider and date are those of the recordings served so far, so
    call it after the run.
    """
    source = client.provenance()
    return {
        "mode": client.mode,
        "provider": source["provider"],
        "model": source["model"],
        "date": source["date"] or datetime.now(UTC).date().isoformat(),
        "adapter_version": ADAPTER_VERSION,
    }
