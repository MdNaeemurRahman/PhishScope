"""Claude through the Anthropic SDK and the user's own API key.

The tool loop is the SDK's tool runner over the MCP server's tools, so this agent and
Claude Code use the same server.
"""

import time
from typing import Any

import anthropic
from anthropic.lib.tools.mcp import async_mcp_tool
from anthropic.types.beta import BetaMessage
from mcp import Client

from phishscope.backends import BOTH_OPTIONS, BackendNotReady, BackendReply, StopRun
from phishscope.config import MAX_TOKENS, MAX_TURNS, Config
from phishscope.costs import total_cost
from phishscope.verdict import ToolCallRecord

FALLBACK_BETA = "server-side-fallback-2026-07-01"
SUBSCRIPTION_TOKEN_PREFIX = "sk-ant-oat"

_STOPS = {
    "end_turn": "answered",
    "refusal": "refusal",
    "schema_enforcement_failed": "schema_failed",
    "max_tokens": "truncated",
    "model_context_window_exceeded": "truncated",
    "tool_use": "loop_limit",  # the last reply still wanted a tool: the turn limit was reached
    "pause_turn": "loop_limit",
}


class ApiBackend:
    name = "api"
    version = anthropic.__version__

    def __init__(self, client: anthropic.AsyncAnthropic) -> None:
        self.client = client

    @classmethod
    def create(cls, config: Config) -> "ApiBackend":
        try:
            # With no key, the SDK looks for an `ant auth login` profile.
            client = anthropic.AsyncAnthropic(api_key=config.api_key)
        except anthropic.AnthropicError:
            raise BackendNotReady(
                f"The Anthropic sign-in could not be loaded. {BOTH_OPTIONS}"
            ) from None
        if not (client.api_key or client.auth_token or client.credentials):
            raise BackendNotReady(f"No Anthropic API key or sign-in was found. {BOTH_OPTIONS}")
        if (client.api_key or client.auth_token or "").startswith(SUBSCRIPTION_TOKEN_PREFIX):
            raise BackendNotReady(
                f"That is a subscription token, which PhishScope does not use. {BOTH_OPTIONS}"
            )
        return cls(client)

    async def run(self, *, system, user_text, schema, server, config) -> BackendReply:
        request: dict[str, Any] = {
            "model": config.model,
            "max_tokens": MAX_TOKENS,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "cache_control": {"type": "ephemeral"},
            "messages": [{"role": "user", "content": user_text}],
            "output_config": {
                "effort": config.effort,
                "format": {"type": "json_schema", "schema": schema},
            },
        }
        if not config.model.startswith("claude-haiku"):  # Haiku has no server-side fallback
            request |= {"fallbacks": "default", "betas": [FALLBACK_BETA]}
        reply = BackendReply(stop="api_error")
        try:
            if server is None:
                await self._ask_once(request, reply)
            else:
                await self._tool_loop(request, server, reply)
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as error:
            raise StopRun(
                f"The API rejected the credentials (HTTP {error.status_code}). {BOTH_OPTIONS}"
            ) from None
        except anthropic.NotFoundError:
            raise StopRun(
                "The API did not find the model (HTTP 404). Check --model or PHISHSCOPE_MODEL."
            ) from None
        except anthropic.BadRequestError:
            raise StopRun(
                "The API rejected the request (HTTP 400). Check --model, PHISHSCOPE_MODEL and "
                "PHISHSCOPE_EFFORT; the next request would be rejected too."
            ) from None
        except anthropic.APIError:
            reply.stop, reply.output = "api_error", None
        except anthropic.AnthropicError:
            raise StopRun(f"The Anthropic sign-in failed. {BOTH_OPTIONS}") from None
        reply.cost_usd = total_cost(reply.usage)
        return reply

    async def _ask_once(self, request: dict[str, Any], reply: BackendReply) -> None:
        """Version A has no tools, so there is no loop."""
        started = time.monotonic()
        try:
            _record(reply, await self.client.beta.messages.create(**request))
        finally:
            reply.model_seconds = time.monotonic() - started

    async def _tool_loop(self, request: dict[str, Any], server, reply: BackendReply) -> None:
        failure, started_up = None, False
        try:
            async with Client(server) as mcp:
                tools = (await mcp.list_tools()).tools
                started_up = True
                # An error that left this block would arrive wrapped in an exception group.
                try:
                    await self._run_tools(request, mcp, tools, reply)
                except Exception as error:
                    failure = error
        except Exception as error:
            if started_up:
                raise
            raise StopRun(
                f"The evidence server did not start ({type(error).__name__}). Check the "
                "installation with `uv sync`."
            ) from None
        if failure:
            raise failure

    async def _run_tools(self, request, mcp: Client, tools: list, reply: BackendReply) -> None:
        runner = self.client.beta.messages.tool_runner(
            **request,
            max_iterations=MAX_TURNS,
            tools=[async_mcp_tool(tool, mcp) for tool in tools],
            thread=False,
        )
        started, tool_seconds = time.monotonic(), 0.0
        try:
            async for message in runner:
                _record(reply, message)
                # After any other stop reason, a tool call in the reply must not run.
                if message.stop_reason == "tool_use":
                    tools_started = time.monotonic()
                    results = await runner.generate_tool_call_response()  # cached
                    tool_seconds += time.monotonic() - tools_started
                    reply.tool_calls += _tool_records(message, results)
        finally:
            reply.model_seconds = time.monotonic() - started - tool_seconds


def _record(reply: BackendReply, message: BetaMessage) -> None:
    """Add one API reply: its usage, who answered, and why it stopped."""
    usage = message.usage.model_dump(mode="json")
    usage["model"] = message.model
    reply.usage.append(usage)
    iterations = usage.get("iterations") or []
    if any(entry.get("type") == "fallback_message" for entry in iterations):
        reply.fallback_ran = True
    reply.answered_by = message.model
    reply.stop = _STOPS.get(message.stop_reason, "api_error")
    reply.output = None
    if message.stop_reason == "refusal" and message.stop_details:
        reply.refusal_category = message.stop_details.category
    if message.stop_reason == "end_turn":
        texts = [block.text for block in message.content if block.type == "text"]
        reply.output = texts[-1] if texts else None


def _tool_records(message: BetaMessage, results: dict | None) -> list[ToolCallRecord]:
    by_id = {block["tool_use_id"]: block for block in (results or {}).get("content", [])}
    records = []
    for block in message.content:
        if block.type == "tool_use" and block.id in by_id:
            result = by_id[block.id]
            content = result.get("content") or ""
            if not isinstance(content, str):
                content = "".join(part.get("text", "") for part in content)
            records.append(
                ToolCallRecord(
                    tool=block.name,
                    input=block.input,
                    is_error=bool(result.get("is_error")),
                    text=content,
                )
            )
    return records
