"""The `claude-code` backend against a fake `claude` executable."""

import json
import os
import sys
import time
from pathlib import Path

import anthropic
import pytest

from phishscope import cli
from phishscope.agent import run_check, server_parameters
from phishscope.backends import BackendNotReady, StopRun, get_backend
from phishscope.backends.claude_code import ClaudeCodeBackend
from phishscope.config import Config
from phishscope.prompts import system_prompt, user_message
from phishscope.verdict import VerdictOutput

URL = "http://login.account-check.example/verify"
NAMES = ["inspect_url", "lookup_domain_registration", "lookup_dns", "lookup_certificates"]
OUR_TOOLS = [f"mcp__phishscope__{name}" for name in NAMES]
SETTINGS = Config(backend="claude-code", model="claude-opus-5-6", effort="medium")
CONNECTED = [{"name": "phishscope", "status": "connected"}]

pytestmark = pytest.mark.anyio


def init(tools=None, servers=None, key="none", **extra) -> dict:
    return {
        "type": "system",
        "subtype": "init",
        "tools": ["StructuredOutput", *OUR_TOOLS] if tools is None else tools,
        "mcp_servers": CONNECTED if servers is None else servers,
        "apiKeySource": key,
        **extra,
    }


def assistant(*content, model="claude-opus-5-6", message_id="msg_1", **extra) -> dict:
    message = {"id": message_id, "model": model, "content": list(content)}
    return {"type": "assistant", "message": message, **extra}


def use(call_id: str, tool: str) -> dict:
    name = tool if tool == "StructuredOutput" else f"mcp__phishscope__{tool}"
    return {"type": "tool_use", "id": call_id, "name": name, "input": {"url": URL}}


def returned(call_id: str, content, is_error: bool = False) -> dict:
    return {"type": "tool_result", "tool_use_id": call_id, "content": content, "is_error": is_error}


def user(*content) -> dict:
    return {"type": "user", "message": {"role": "user", "content": list(content)}}


OUTPUT = {
    "verdict": "phishing",
    "confidence": "high",
    "evidence": [
        {
            "tool": "lookup_domain_registration",
            "field": "age_days",
            "value": "3",
            "fact": "Registered 3 days ago",
            "supports": "phishing",
        }
    ],
    "missing_evidence": [],
    "recommended_action": "Block it.",
}
MODEL_USAGE = {"claude-opus-5-6": {"inputTokens": 1000, "outputTokens": 100, "costUSD": 0.02}}


def result(subtype="success", is_error=False, output=OUTPUT, **extra) -> dict:
    event = {
        "type": "result",
        "subtype": subtype,
        "is_error": is_error,
        "stop_reason": "end_turn",
        "total_cost_usd": 0.02,
        "duration_api_ms": 4200,
        "modelUsage": MODEL_USAGE,
        **extra,
    }
    if output is not None:
        event["structured_output"] = output
    return event


GOOD_RUN = [
    init(),
    assistant(use("t1", "lookup_domain_registration")),
    user(returned("t1", [{"type": "text", "text": '{"age_days":3}'}])),
    assistant(use("t2", "StructuredOutput")),
    user(returned("t2", "accepted")),
    result(),
]


async def check(tmp_path, version="B", timeout=30):
    backend = get_backend(SETTINGS)
    backend.timeout = timeout
    server = server_parameters(URL, replay_dir=tmp_path)
    return await run_check(URL, version, backend=backend, server=server, config=SETTINGS)


async def test_a_good_run(fake_claude, tmp_path):
    fake_claude.play(events=GOOD_RUN)
    checked = await check(tmp_path)

    assert checked.outcome == "phishing"
    assert checked.backend == "claude-code"
    assert checked.backend_version == "2.1.358"
    assert checked.answered_by == "claude-opus-5-6"
    assert checked.cost_usd == 0.02
    assert checked.cost_basis == "api_equivalent_estimate"
    assert checked.model_seconds == pytest.approx(4.2)
    assert checked.usage == [
        {"model": "claude-opus-5-6", "inputTokens": 1000, "outputTokens": 100, "costUSD": 0.02}
    ]
    assert [(c.tool, c.is_error, c.text) for c in checked.tool_calls] == [
        ("lookup_domain_registration", False, '{"age_days":3}')
    ]
    assert checked.grounding.items == ["verified"]


def flags(record: dict) -> list[str]:
    """The arguments with the two temporary file paths replaced."""
    arguments = list(record["arguments"])
    for flag, placeholder in (("--mcp-config", "MCP"), ("--system-prompt-file", "PROMPT")):
        arguments[arguments.index(flag) + 1] = placeholder
    return arguments


def expected_flags(tools: bool) -> list[str]:
    start = ["-p", "--model", "claude-opus-5-6", "--effort", "medium"]
    start += ["--output-format", "stream-json", "--verbose", "--restricted"]
    start += ["--setting-sources", "", "--tools", "", "--disable-slash-commands", "--no-chrome"]
    start += ["--strict-mcp-config", "--mcp-config", "MCP"]
    allowed = ["--allowedTools", ",".join(OUR_TOOLS)] if tools else []
    end = ["--permission-mode", "dontAsk", "--permission-prompts", "none"]
    end += ["--no-session-persistence", "--max-turns", "8", "--max-budget-usd", "1"]
    end += ["--system-prompt-file", "PROMPT"]
    end += ["--json-schema", json.dumps(anthropic.transform_schema(VerdictOutput))]
    return start + allowed + end


async def test_flags_and_files_with_tools(fake_claude, tmp_path):
    fake_claude.play(events=GOOD_RUN)
    await check(tmp_path, "B")
    record = fake_claude.record()

    assert flags(record) == expected_flags(tools=True)
    assert "--bare" not in record["arguments"]
    assert not any("dangerously" in argument for argument in record["arguments"])
    assert record["system_prompt"] == system_prompt("B")
    server = record["mcp_config"]["mcpServers"]["phishscope"]
    assert server["command"] == sys.executable
    assert server["args"] == ["-m", "phishscope.mcp_server"]
    assert server["env"] == {
        "PHISHSCOPE_MODE": "replay",
        "PHISHSCOPE_SNAPSHOT_DIR": str(tmp_path.resolve()),
        "PHISHSCOPE_TARGET_URL": URL,
    }


async def test_flags_without_tools(fake_claude, tmp_path):
    fake_claude.play(events=[init(["StructuredOutput"], []), assistant(), result()])
    checked = await check(tmp_path, "A")
    record = fake_claude.record()

    assert checked.outcome == "phishing"
    assert flags(record) == expected_flags(tools=False)
    assert record["mcp_config"] == {"mcpServers": {}}


async def test_the_url_goes_in_on_stdin_only(fake_claude, tmp_path):
    fake_claude.play(events=GOOD_RUN)
    await check(tmp_path)
    record = fake_claude.record()

    assert record["stdin"] == user_message(URL)
    assert not any("account-check" in argument for argument in record["arguments"])


async def test_environment_is_an_allowlist(fake_claude, tmp_path, monkeypatch):
    dropped = ("CLAUDECODE", "CLAUDE_EFFORT", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL")
    dropped += ("CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_SESSION_ID", "INVENTED_SECRET")
    for name in dropped:
        monkeypatch.setenv(name, "invented")
    monkeypatch.setenv("LC_TIME", "C")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    fake_claude.play(events=GOOD_RUN)
    await check(tmp_path)
    environment = fake_claude.record()["environment"]

    for name in dropped:
        assert name not in environment
    assert environment["HOME"] == os.environ["HOME"]
    assert environment["PATH"] == os.environ["PATH"]
    assert environment["LC_TIME"] == "C"
    assert environment["HTTPS_PROXY"] == "http://proxy.example:3128"
    assert environment["CLAUDE_CODE_MCP_ALLOWLIST_ENV"] == "1"
    assert environment["CLAUDE_CODE_DISABLE_CLAUDE_MDS"] == "1"
    assert environment["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"
    assert environment["CLAUDE_CODE_DISABLE_ARTIFACT"] == "1"
    assert environment["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] == "1"
    assert environment["ENABLE_CLAUDEAI_MCP_SERVERS"] == "false"
    assert environment["ENABLE_TOOL_SEARCH"] == "false"
    assert environment["MAX_STRUCTURED_OUTPUT_RETRIES"] == "2"
    assert environment["CLAUDE_CODE_MAX_RETRIES"] == "2"


async def test_works_in_an_empty_directory_and_removes_it(fake_claude, tmp_path):
    fake_claude.play(events=GOOD_RUN)
    await check(tmp_path)
    record = fake_claude.record()

    assert record["cwd_files"] == []
    assert "phish" not in record["cwd"].lower()
    assert not Path(record["cwd"]).exists()
    prompt = record["arguments"][record["arguments"].index("--system-prompt-file") + 1]
    assert not prompt.startswith(record["cwd"] + os.sep)
    assert not Path(prompt).parent.exists()


@pytest.mark.parametrize(
    ("event", "outcome"),
    [
        (result(), "phishing"),
        (result(output=None), "invalid_output"),
        (result(output={"verdict": "maybe"}), "invalid_output"),
        (result(output=None, stop_reason="refusal"), "refusal"),
        (result("error_max_structured_output_retries", True, None), "schema_failed"),
        (result("error_max_turns", True, None), "loop_limit"),
        (result("error_max_budget_usd", True, None), "loop_limit"),
        (result("error_during_execution", True, None), "api_error"),
    ],
)
async def test_result_events(fake_claude, tmp_path, event, outcome):
    exit_code = 1 if event["is_error"] else 0
    fake_claude.play(events=[init(), assistant(), event], exit_code=exit_code)
    checked = await check(tmp_path)

    assert checked.outcome == outcome
    # Claude Code retries by itself, so there is one attempt whatever happens.
    assert checked.attempts == 1
    assert checked.cost_usd == 0.02


async def test_no_result_event_is_an_api_error(fake_claude, tmp_path):
    fake_claude.play(events=[init(), assistant()], exit_code=1)
    checked = await check(tmp_path)

    assert checked.outcome == "api_error"
    assert checked.cost_usd is None


async def test_parallel_calls_and_a_failed_one_are_matched_by_id(fake_claude, tmp_path):
    events = [
        init(tools=["EndConversation", "StructuredOutput", *OUR_TOOLS]),
        {"type": "stream_event", "event": {}},
        # One reply split over two events with the same message id.
        assistant(use("t1", "lookup_dns")),
        assistant(use("t2", "lookup_certificates")),
        user(returned("t2", "Error executing tool: timeout", True)),
        user(returned("t1", [{"type": "text", "text": '{"a":'}, {"type": "text", "text": "[]}"}])),
        result(),
    ]
    fake_claude.play(events=events)
    checked = await check(tmp_path)

    assert [(c.tool, c.is_error, c.text) for c in checked.tool_calls] == [
        ("lookup_certificates", True, "Error executing tool: timeout"),
        ("lookup_dns", False, '{"a":[]}'),
    ]


async def test_fallback_is_recorded(fake_claude, tmp_path):
    events = [
        init(),
        {"type": "system", "subtype": "model_refusal_fallback", "api_refusal_category": "cyber"},
        assistant(model="claude-opus-4-8"),
        assistant(model="<synthetic>"),
        result(),
    ]
    fake_claude.play(events=events)
    checked = await check(tmp_path)

    assert checked.fallback_ran
    assert checked.refusal_category == "cyber"
    assert checked.answered_by == "claude-opus-4-8"


@pytest.mark.parametrize(
    "start",
    [
        init(tools=["StructuredOutput", "Bash", *OUR_TOOLS]),
        init(tools=["StructuredOutput"]),
        init(servers=[*CONNECTED, {"name": "extra", "status": "connected"}]),
        init(servers=[{"name": "phishscope", "status": "failed"}]),
        init(servers=[]),
        init(key="ANTHROPIC_API_KEY"),
        init(mcp_server_errors=[{"name": "phishscope"}]),
        None,  # no start-up event at all
    ],
)
async def test_the_run_stops_unless_the_lock_holds(fake_claude, tmp_path, start):
    events = [start, assistant(), result()] if start else [assistant(), result()]
    fake_claude.play(events=events)

    with pytest.raises(StopRun):
        await check(tmp_path)


@pytest.mark.parametrize(
    "error",
    [
        "authentication_failed",
        "oauth_org_not_allowed",
        "account_on_hold",
        "billing_error",
        "model_not_found",
        "rate_limit",
    ],
)
async def test_errors_that_stop_the_run(fake_claude, tmp_path, error):
    events = [init(), assistant(model="<synthetic>", error=error), result("success", True, None)]
    fake_claude.play(events=events, exit_code=1)

    with pytest.raises(StopRun, match=error):
        await check(tmp_path)


def running(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return False
    return state != "Z"


@pytest.mark.skipif(not Path("/proc").exists(), reason="needs /proc to see the processes")
async def test_timeout_kills_the_whole_group(fake_claude, tmp_path):
    fake_claude.play(events=[init()], hang=True)
    started = time.monotonic()
    checked = await check(tmp_path, timeout=2)

    assert checked.outcome == "api_error"
    assert time.monotonic() - started < 30
    pids = fake_claude.record()["pids"]
    for _ in range(50):
        if not any(running(pid) for pid in pids):
            break
        time.sleep(0.1)
    assert not any(running(pid) for pid in pids)


async def test_old_version_is_refused(fake_claude, capsys):
    fake_claude.play(version="2.1.258")
    with pytest.raises(BackendNotReady, match="too old"):
        ClaudeCodeBackend.create()
    fake_claude.play(version="2.1.259")
    assert ClaudeCodeBackend.create().version == "2.1.259"


def test_old_version_exits_4(fake_claude, capsys):
    fake_claude.play(version="2.0.0")

    assert cli.main(["check", URL, "--backend", "claude-code"]) == 4
    assert "too old" in capsys.readouterr().err


def test_missing_program_exits_4(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PATH", str(tmp_path))

    assert cli.main(["check", URL, "--backend", "claude-code"]) == 4
    assert "not installed" in capsys.readouterr().err


def test_not_signed_in_exits_4_and_shows_no_account_details(fake_claude, capsys):
    fake_claude.play(signed_in=False)

    assert cli.main(["check", URL, "--backend", "claude-code"]) == 4
    shown = capsys.readouterr()
    assert "sign in yourself" in shown.err
    assert "someone@" not in shown.out + shown.err
    assert fake_claude.record() is None
