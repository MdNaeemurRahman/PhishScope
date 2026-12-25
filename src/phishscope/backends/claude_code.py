"""Claude through the user's own installed Claude Code (`claude -p`), for local testing.

PhishScope runs the program as installed, under the user's own sign-in. It never reads,
stores or forwards Claude Code's credentials, and never starts its login.

Claude Code adds its own context to the prompt and handles refusals itself, so results
from this backend are not the same experiment as the `api` backend.
"""

import asyncio
import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, get_args

from phishscope.backends import BOTH_OPTIONS, BackendNotReady, BackendReply, StopRun
from phishscope.config import MAX_BUDGET_USD, MAX_TURNS, TIMEOUT_SECONDS, Config
from phishscope.contracts import ToolName
from phishscope.verdict import ToolCallRecord

MIN_VERSION = (2, 1, 259)
SERVER_NAME = "phishscope"
TOOL_PREFIX = f"mcp__{SERVER_NAME}__"
ANSWER_TOOL = "StructuredOutput"
TOLERATED_TOOL = "EndConversation"
CHECK_TIMEOUT_SECONDS = 60
MAX_LINE_BYTES = 16 * 1024 * 1024

# The child gets only these variables. Everything else, including ANTHROPIC_API_KEY
# (which would be billed instead of the sign-in) and the CLAUDE* variables set when
# PhishScope itself runs inside Claude Code, is left out.
PASSED_VARIABLES = frozenset(
    {"HOME", "USER", "LOGNAME", "PATH", "LANG", "TERM", "TMPDIR", "CLAUDE_CONFIG_DIR"}
    | {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"}
    | {"http_proxy", "https_proxy", "no_proxy", "all_proxy"}
    | {"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"}
    | {"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"}
)
SET_VARIABLES = {
    "CLAUDE_CODE_MCP_ALLOWLIST_ENV": "1",
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_ARTIFACT": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
    "ENABLE_TOOL_SEARCH": "false",
    "MAX_STRUCTURED_OUTPUT_RETRIES": "2",
    "CLAUDE_CODE_MAX_RETRIES": "2",
}
# Errors that would hit the next case too.
STOPPING_ERRORS = frozenset(
    {
        "authentication_failed",
        "oauth_org_not_allowed",
        "account_on_hold",
        "billing_error",
        "model_not_found",
        "rate_limit",
    }
)


def child_environment(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    environ = os.environ if environ is None else environ
    passed = {
        name: value
        for name, value in environ.items()
        if name in PASSED_VARIABLES or name.startswith("LC_")
    }
    return passed | SET_VARIABLES


def find_claude() -> str:
    executable = shutil.which("claude")
    if executable is None:
        raise BackendNotReady(f"Claude Code is not installed. {BOTH_OPTIONS}")
    return executable


def _check_call(executable: str, *arguments: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            [executable, *arguments],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            env=child_environment(),
            timeout=CHECK_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise BackendNotReady(f"Claude Code could not be run. {BOTH_OPTIONS}") from None


def claude_version(executable: str) -> str:
    """The installed version. Raises BackendNotReady if it is too old or unreadable."""
    match = re.match(r"\s*(\d+)\.(\d+)\.(\d+)", _check_call(executable, "--version").stdout)
    needed = ".".join(map(str, MIN_VERSION))
    if not match:
        raise BackendNotReady(f"The Claude Code version could not be read. {BOTH_OPTIONS}")
    version = ".".join(match.groups())
    if tuple(map(int, match.groups())) < MIN_VERSION:
        raise BackendNotReady(f"Claude Code {version} is too old; {needed} or later is needed.")
    return version


def is_signed_in(executable: str) -> bool:
    # Only the exit code is used: the output holds account details.
    return _check_call(executable, "auth", "status").returncode == 0


def build_command(
    executable: str, config: Config, schema: dict, mcp_config_file: Path, prompt_file: Path, server
) -> list[str]:
    command = [
        executable,
        "-p",
        "--model",
        config.model,
        "--effort",
        config.effort,
        "--output-format",
        "stream-json",
        "--verbose",
        "--restricted",
        "--setting-sources",
        "",
        "--tools",
        "",
        "--disable-slash-commands",
        "--no-chrome",
        "--strict-mcp-config",
        "--mcp-config",
        str(mcp_config_file),
    ]
    if server is not None:
        command += ["--allowedTools", ",".join(TOOL_PREFIX + name for name in get_args(ToolName))]
    command += [
        "--permission-mode",
        "dontAsk",
        "--permission-prompts",
        "none",
        "--no-session-persistence",
        "--max-turns",
        str(MAX_TURNS),
        "--max-budget-usd",
        str(MAX_BUDGET_USD),
        "--system-prompt-file",
        str(prompt_file),
        "--json-schema",
        json.dumps(schema),
    ]
    return command


def _mcp_config(server) -> dict[str, Any]:
    if server is None:
        return {"mcpServers": {}}
    entry = {
        "type": "stdio",
        "command": server.command,
        "args": list(server.args),
        "env": server.env or {},
    }
    return {"mcpServers": {SERVER_NAME: entry}}


class ClaudeCodeBackend:
    name = "claude-code"

    def __init__(self, executable: str, version: str, *, timeout: float = TIMEOUT_SECONDS):
        self.executable = executable
        self.version = version
        self.timeout = timeout

    @classmethod
    def create(cls) -> "ClaudeCodeBackend":
        executable = find_claude()
        version = claude_version(executable)
        if not is_signed_in(executable):
            raise BackendNotReady(
                f"Claude Code is not signed in: run `claude` and sign in yourself. {BOTH_OPTIONS}"
            )
        return cls(executable, version)

    async def run(self, *, system, user_text, schema, server, config) -> BackendReply:
        stream = _Stream(use_tools=server is not None)
        # Two new directories: Claude Code works in an empty one, and our files sit outside it.
        with tempfile.TemporaryDirectory() as files, tempfile.TemporaryDirectory() as workdir:
            prompt_file = Path(files) / "system.txt"
            prompt_file.write_text(system, encoding="utf-8")
            # A file, not an argument: it holds the URL, which must stay out of the process list.
            mcp_file = Path(files) / "mcp.json"
            mcp_file.write_text(json.dumps(_mcp_config(server)), encoding="utf-8")
            command = build_command(self.executable, config, schema, mcp_file, prompt_file, server)
            started = time.monotonic()
            timed_out = await self._stream_run(command, user_text, workdir, stream)
            elapsed = time.monotonic() - started
        reply = stream.reply(elapsed)
        if timed_out:
            reply.stop, reply.output = "api_error", None
        return reply

    async def _stream_run(self, command, user_text: str, workdir: str, stream: "_Stream") -> bool:
        """Run Claude Code and read its events. Returns True if it was stopped by the timeout."""
        process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            cwd=workdir,
            env=child_environment(),
            start_new_session=True,  # its own process group, so that all of it can be stopped
            limit=MAX_LINE_BYTES,
        )
        try:
            async with asyncio.timeout(self.timeout):
                # A program that exits early closes the pipe; its output still says why.
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    process.stdin.write(user_text.encode("utf-8"))
                    await process.stdin.drain()
                    process.stdin.close()
                async for line in process.stdout:
                    stream.read(line)
                await process.wait()
        except TimeoutError:
            return True
        finally:
            _kill(process)
            await process.wait()
        return False


def _kill(process: asyncio.subprocess.Process) -> None:
    """Stop the program and everything it started."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        if hasattr(os, "killpg"):
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()


class _Stream:
    """The events of one `claude -p --output-format stream-json` run."""

    def __init__(self, use_tools: bool) -> None:
        names = get_args(ToolName) if use_tools else ()
        self.expected_tools = {ANSWER_TOOL, *(TOOL_PREFIX + name for name in names)}
        self.expected_servers = [(SERVER_NAME, "connected")] if use_tools else []
        self.locked = False  # the start-up event showed the restrictions we asked for
        self.pending: dict[str, tuple[str, dict]] = {}  # tool_use id to (name, input)
        self.records: list[ToolCallRecord] = []
        self.answered_by: str | None = None
        self.fallback_ran = False
        self.refusal_category: str | None = None
        self.result: dict[str, Any] | None = None

    def read(self, line: bytes) -> None:
        try:
            event = json.loads(line)
        except ValueError:
            return
        if not isinstance(event, dict):
            return
        kind, subtype = event.get("type"), event.get("subtype")
        if kind == "system" and subtype == "init":
            self._check_lock(event)
        elif kind == "system" and subtype == "model_refusal_fallback":
            self.fallback_ran = True
            self.refusal_category = event.get("api_refusal_category")
        elif kind == "assistant":
            self._assistant(event)
        elif kind == "user":
            self._require_lock()
            self._tool_results(event)
        elif kind == "result":
            if not event.get("is_error"):
                self._require_lock()
            self.result = event

    def _check_lock(self, event: dict[str, Any]) -> None:
        tools = set(event.get("tools") or []) - {TOLERATED_TOOL}
        servers = [(s.get("name"), s.get("status")) for s in event.get("mcp_servers") or []]
        problems = []
        if tools != self.expected_tools:
            problems.append(f"tools {sorted(tools)}")
        if servers != self.expected_servers:
            problems.append(f"MCP servers {servers}")
        if event.get("mcp_server_errors"):
            problems.append("MCP server errors")
        if event.get("apiKeySource") != "none":
            problems.append("an API key is in use")
        if problems:
            raise StopRun(
                "Claude Code did not start with the restrictions PhishScope asked for, so the "
                f"result was discarded: {'; '.join(problems)}."
            )
        self.locked = True

    def _require_lock(self) -> None:
        if not self.locked:
            raise StopRun(
                "Claude Code sent no start-up event to check, so the result was discarded."
            )

    def _assistant(self, event: dict[str, Any]) -> None:
        error = event.get("error")
        if error in STOPPING_ERRORS:
            raise StopRun(f"Claude Code reported {error}, so the run was stopped. {BOTH_OPTIONS}")
        self._require_lock()
        message = event.get("message") or {}
        model = message.get("model")
        if model and model != "<synthetic>":
            self.answered_by = model
        for block in message.get("content") or []:
            if block.get("type") == "tool_use":
                name = block.get("name", "")
                if name not in (ANSWER_TOOL, TOLERATED_TOOL):
                    short = name.removeprefix(TOOL_PREFIX)
                    self.pending[block.get("id")] = (short, block.get("input") or {})

    def _tool_results(self, event: dict[str, Any]) -> None:
        content = (event.get("message") or {}).get("content")
        for block in content if isinstance(content, list) else []:
            if block.get("type") != "tool_result" or block.get("tool_use_id") not in self.pending:
                continue
            name, arguments = self.pending.pop(block["tool_use_id"])
            text = block.get("content") or ""
            if not isinstance(text, str):
                text = "".join(part.get("text", "") for part in text)
            self.records.append(
                ToolCallRecord(
                    tool=name, input=arguments, is_error=bool(block.get("is_error")), text=text
                )
            )

    def reply(self, elapsed: float) -> BackendReply:
        reply = BackendReply(
            stop="api_error",
            tool_calls=self.records,
            answered_by=self.answered_by,
            fallback_ran=self.fallback_ran,
            refusal_category=self.refusal_category,
            model_seconds=elapsed,
        )
        result = self.result
        if result is None:
            return reply
        # Claude Code's own estimate at API prices, not a bill.
        reply.cost_usd = result.get("total_cost_usd")
        reply.usage = [
            {"model": model, **usage} for model, usage in (result.get("modelUsage") or {}).items()
        ]
        if result.get("duration_api_ms") is not None:
            reply.model_seconds = result["duration_api_ms"] / 1000
        output = result.get("structured_output")
        subtype = result.get("subtype")
        if result.get("stop_reason") == "refusal":
            reply.stop = "refusal"
        elif subtype == "error_max_structured_output_retries":
            reply.stop = "schema_failed"
        elif subtype in ("error_max_turns", "error_max_budget_usd"):
            reply.stop = "loop_limit"
        elif result.get("is_error"):
            reply.stop = "api_error"
        elif output is None:
            reply.stop = "invalid_output"
        else:
            reply.stop, reply.output = "answered", json.dumps(output)
        return reply
