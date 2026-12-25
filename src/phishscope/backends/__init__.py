"""The two ways of reaching Claude. run_check() is written against this protocol.

There is never a fallback from one backend to the other: a backend that is not ready
says so, and the user chooses.
"""

from dataclasses import dataclass, field
from typing import Any, Protocol

from mcp import StdioServerParameters
from mcp.server.mcpserver import MCPServer

from phishscope.config import Config
from phishscope.verdict import BackendName, ToolCallRecord

BOTH_OPTIONS = (
    "Use one of these two: your own Anthropic API key (run `phishscope setup`, or set "
    "ANTHROPIC_API_KEY) with --backend api, or your installed Claude Code with "
    "--backend claude-code (run `claude` and sign in yourself)."
)


class BackendNotReady(Exception):
    """The chosen backend cannot be used."""


class StopRun(Exception):
    """An error that would repeat for every following case, so the whole run stops."""


@dataclass
class BackendReply:
    stop: str  # "answered", or the outcome that says why there is no answer
    output: str | None = None  # the model's JSON text
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    answered_by: str | None = None
    fallback_ran: bool = False
    refusal_category: str | None = None
    cost_usd: float | None = None
    model_seconds: float = 0.0
    usage: list[dict[str, Any]] = field(default_factory=list)


class Backend(Protocol):
    name: BackendName
    version: str

    async def run(
        self,
        *,
        system: str,
        user_text: str,
        schema: dict[str, Any],
        server: StdioServerParameters | MCPServer | None,
        config: Config,
    ) -> BackendReply: ...


def get_backend(config: Config) -> Backend:
    """Return the configured backend, ready to use, or raise BackendNotReady."""
    if config.backend == "api":
        from phishscope.backends.api import ApiBackend

        return ApiBackend.create(config)
    from phishscope.backends.claude_code import ClaudeCodeBackend

    return ClaudeCodeBackend.create()
