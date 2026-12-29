"""The model client of the lab (PLAN.md section 5, "Model configuration").

One small interface, `ModelClient.complete`, with four modes behind it: `stub`, `replay`,
`record` and `live`. Agents build one with `client_from_env` and never talk to a provider
directly.
"""

from ndlab.model.config import client_from_env, redactor_from_env, run_metadata
from ndlab.model.types import (
    ADAPTER_VERSION,
    ConfigError,
    FixtureError,
    Message,
    ModelClient,
    ModelError,
    ModelRequest,
    ModelResponse,
    Tool,
    ToolCall,
    UnknownRequestError,
    Usage,
)

__all__ = [
    "ADAPTER_VERSION",
    "ConfigError",
    "FixtureError",
    "Message",
    "ModelClient",
    "ModelError",
    "ModelRequest",
    "ModelResponse",
    "Tool",
    "ToolCall",
    "UnknownRequestError",
    "Usage",
    "client_from_env",
    "redactor_from_env",
    "run_metadata",
]
