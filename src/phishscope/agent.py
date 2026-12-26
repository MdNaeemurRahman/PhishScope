"""One check of one URL, the same for both backends."""

import os
import sys
from pathlib import Path

import anthropic
from mcp import StdioServerParameters
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from phishscope.backends import Backend
from phishscope.config import DATA_DIR, Config
from phishscope.evidence.dns_records import SERVERS_VARIABLE
from phishscope.grounding import check_grounding
from phishscope.prompts import system_prompt, user_message
from phishscope.urls import defang_url, normalize_url
from phishscope.verdict import CheckResult, Verdict, VerdictOutput

RETRIED = ("schema_failed", "invalid_output")


def server_parameters(url: str, *, replay_dir: Path | None = None) -> StdioServerParameters:
    """How to start the MCP server for one URL. It can look up that URL and no other."""
    directory = replay_dir if replay_dir is not None else DATA_DIR / "snapshots"
    env = {
        "PHISHSCOPE_MODE": "live" if replay_dir is None else "replay",
        "PHISHSCOPE_SNAPSHOT_DIR": str(Path(directory).resolve()),
        "PHISHSCOPE_TARGET_URL": normalize_url(url),
    }
    if resolvers := os.environ.get(SERVERS_VARIABLE):
        env[SERVERS_VARIABLE] = resolvers
    # The server gets these and a few like HOME and PATH, never the API key.
    return StdioServerParameters(
        command=sys.executable, args=["-m", "phishscope.mcp_server"], env=env
    )


async def run_check(
    url: str,
    version: str,
    *,
    backend: Backend,
    server: StdioServerParameters | MCPServer | None,
    config: Config,
    skill_text: str | None = None,
) -> CheckResult:
    """Ask for a verdict, validate it and check it against the tool results."""
    url = normalize_url(url)
    system = system_prompt(version, skill_text)
    if version == "A":
        server = None
    elif server is None:
        raise ValueError(f"version {version} needs the MCP server")
    schema = anthropic.transform_schema(VerdictOutput)

    replies = []
    while True:
        reply = await backend.run(
            system=system,
            user_text=user_message(url),
            schema=schema,
            server=server,
            config=config,
        )
        replies.append(reply)
        outcome, output = reply.stop, None
        if outcome == "answered":
            try:
                output = VerdictOutput.model_validate_json(reply.output or "")
                outcome = output.verdict
            except ValidationError:
                outcome = "invalid_output"
        # One more try, as a new conversation. Claude Code already retries by itself.
        if outcome not in RETRIED or backend.name != "api" or len(replies) == 2:
            break

    verdict = None if output is None else Verdict(url=defang_url(url), **output.model_dump())
    costs = [reply.cost_usd for reply in replies]
    return CheckResult(
        outcome=outcome,
        verdict=verdict,
        tool_calls=[call for reply in replies for call in reply.tool_calls],
        grounding=check_grounding(verdict, replies[-1].tool_calls) if verdict else None,
        backend=backend.name,
        backend_version=backend.version,
        requested_model=config.model,
        answered_by=next((r.answered_by for r in reversed(replies) if r.answered_by), None),
        fallback_ran=any(reply.fallback_ran for reply in replies),
        refusal_category=replies[-1].refusal_category,
        cost_usd=None if None in costs else sum(costs),
        cost_basis="api_price" if backend.name == "api" else "api_equivalent_estimate",
        model_seconds=sum(reply.model_seconds for reply in replies),
        attempts=len(replies),
        usage=[usage for reply in replies for usage in reply.usage],
    )
