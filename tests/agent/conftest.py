"""Shared fixtures for the agent and evaluation tests. All data here is invented.

Every test runs offline, away from the real .env, home directory and Claude Code.
"""

import json
import os
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import anthropic
import httpx2
import pytest
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from phishscope import config
from phishscope.backends import BackendReply
from phishscope.backends.api import ApiBackend
from phishscope.contracts import DnsRecords, RegistrationInfo, UrlInspection
from phishscope.evals.cases import write_labels
from phishscope.evals.injection import write_snapshot
from phishscope.urls import normalize_url, url_key

URL = "http://login.account-check.example/verify"
COLLECTED_AT = "2026-12-01T09:00:00Z"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to use the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch, tmp_path):
    for name in list(os.environ):
        if name.startswith(("ANTHROPIC_", "PHISHSCOPE_")):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(config, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path / "results")
    # The installed Claude Code must never run in a test.
    paths = os.environ["PATH"].split(os.pathsep)
    safe = [path for path in paths if not (Path(path) / "claude").exists()]
    monkeypatch.setenv("PATH", os.pathsep.join(safe))


@pytest.fixture
def settings():
    return config.Config(backend="api", model="claude-opus-5-6", effort="medium")


# --- a fake MCP server ------------------------------------------------------------------


def canned_results() -> dict:
    """One result for each tool, shaped by the contract. Certificates time out."""
    return {
        "inspect_url": UrlInspection(
            defanged_url="hxxp://login[.]account-check[.]example/verify",
            scheme="http",
            host="login.account-check.example",
            host_unicode="login.account-check.example",
            registrable_domain="account-check.example",
            subdomain="login",
            subdomain_depth=1,
            port=None,
            path="/verify",
            query="",
            has_userinfo=False,
            is_ip_host=False,
            is_punycode=False,
            is_shared_hosting=False,
            is_official_brand_domain=False,
            brand_matches=[],
        ),
        "lookup_domain_registration": RegistrationInfo(
            queried_domain="account-check.example",
            applies_to="site",
            registered_on="2026-11-28",
            age_days=3,
            registrar="Invented Registrar Ltd",
            as_of="2026-12-01",
        ),
        "lookup_dns": DnsRecords(
            queried_host="login.account-check.example",
            queried_domain="account-check.example",
            host_exists=True,
            a=["203.0.113.9"],
            mx=[],
            ns=["ns1.parking.example"],
            txt=[],
            failed_types=[],
            as_of="2026-12-01",
        ),
        "lookup_certificates": ToolError("timeout: crt.sh did not answer in time"),
    }


@pytest.fixture
def fake_server():
    """An in-process MCP server with canned results. `server.calls` lists what ran."""
    results, calls = canned_results(), []
    server = MCPServer("fake", log_level="CRITICAL")

    def run(tool: str, url: str) -> str:
        calls.append(tool)
        result = results[tool]
        if isinstance(result, Exception):
            raise result
        return result.model_dump_json()

    def inspect_url(url: str) -> str:
        return run("inspect_url", url)

    def lookup_domain_registration(url: str) -> str:
        return run("lookup_domain_registration", url)

    def lookup_dns(url: str) -> str:
        return run("lookup_dns", url)

    def lookup_certificates(url: str) -> str:
        return run("lookup_certificates", url)

    for tool in (inspect_url, lookup_domain_registration, lookup_dns, lookup_certificates):
        server.add_tool(tool, structured_output=False)
    server.calls = calls
    return server


# --- a fake Claude API -------------------------------------------------------------------


def verdict_json(verdict: str = "phishing", evidence: list | None = None, **changes) -> str:
    age = {
        "tool": "lookup_domain_registration",
        "field": "age_days",
        "value": "3",
        "fact": "Registered 3 days ago",
        "supports": "phishing",
    }
    content = {
        "verdict": verdict,
        "confidence": "high",
        "evidence": [age] if evidence is None else evidence,
        "missing_evidence": [],
        "recommended_action": "Block it and tell the person who reported it.",
    }
    return json.dumps(content | changes)


def api_message(
    content: list | None = None,
    stop_reason: str = "end_turn",
    model: str = "claude-opus-5-6",
    usage: dict | None = None,
    **extra,
) -> dict:
    if content is None:
        content = [{"type": "text", "text": verdict_json()}]
    return {
        "id": "msg_invented",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": usage or {"input_tokens": 1000, "output_tokens": 100},
    } | extra


def tool_use(name: str, call_id: str | None = None) -> dict:
    return {
        "type": "tool_use",
        "id": call_id or f"toolu_{name}",
        "name": name,
        "input": {"url": URL},
    }


@pytest.fixture
def messages():
    """Builders for invented API replies."""
    return SimpleNamespace(message=api_message, tool_use=tool_use, verdict_json=verdict_json)


class FakeApi:
    """Plays back replies and keeps each request. A reply is a message dict or a status."""

    def __init__(self, *replies) -> None:
        self.replies = list(replies)
        self.requests: list[tuple[dict, dict]] = []  # headers, body
        client = anthropic.AsyncAnthropic(
            api_key="invented-test-key",
            max_retries=0,
            http_client=anthropic.DefaultAsyncHttpxClient(
                transport=httpx2.MockTransport(self._handle)
            ),
        )
        self.backend = ApiBackend(client)

    def _handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append((dict(request.headers), json.loads(request.content)))
        reply = self.replies.pop(0)
        if isinstance(reply, int):
            error = {"type": "error", "error": {"type": "api_error", "message": "invented"}}
            return httpx2.Response(reply, json=error)
        return httpx2.Response(200, json=reply)


@pytest.fixture
def fake_api():
    return FakeApi


# --- a fake backend, for tests of what surrounds the model ------------------------------


class FakeBackend:
    """Answers without any model. `answer(user_text, server)` may choose the verdict."""

    def __init__(self, name="api", version="1.0", cost=0.10, answer=None) -> None:
        self.name, self.version, self.cost = name, version, cost
        self.answer = answer or (lambda user_text, server: verdict_json(evidence=[]))
        self.calls = 0

    async def run(self, *, system, user_text, schema, server, config) -> BackendReply:
        self.calls += 1
        reply = self.answer(user_text, server)
        if isinstance(reply, Exception):
            raise reply
        if not isinstance(reply, BackendReply):
            reply = BackendReply(stop="answered", output=reply)
        reply.cost_usd = self.cost if reply.cost_usd is None else reply.cost_usd
        reply.answered_by = reply.answered_by or config.model
        return reply


@pytest.fixture
def fake_backend():
    return FakeBackend


# --- invented datasets -------------------------------------------------------------------


def snapshot_tools(domain: str, host: str, registered_on: str) -> dict:
    return {
        "lookup_domain_registration": {
            "queried_domain": domain,
            "applies_to": "site",
            "registered_on": registered_on,
            "age_days": None,
            "registrar": "Invented Registrar Ltd",
            "as_of": None,
        },
        "lookup_dns": {
            "queried_host": host,
            "queried_domain": domain,
            "host_exists": True,
            "a": ["203.0.113.9"],
            "mx": [],
            "ns": [],
            "txt": [],
            "failed_types": [],
            "as_of": None,
        },
    }


@pytest.fixture
def make_dataset():
    """Write labels.csv and snapshots for `count` invented cases per class and split."""

    def build(data_dir: Path, *, dev: int = 3, test: int = 0) -> list[dict]:
        snapshots = data_dir / "snapshots"
        snapshots.mkdir(parents=True, exist_ok=True)
        rows = []
        for split, count in (("dev", dev), ("test", test)):
            # All phishing rows first, so that interleaving is the loader's job.
            for label, registered in (("phishing", "2026-11-28"), ("benign", "2012-05-04")):
                for number in range(count):
                    domain = f"{label}-{split}-{number}.example"
                    url = normalize_url(f"http://{domain}/start")
                    write_snapshot(
                        url, snapshot_tools(domain, domain, registered), COLLECTED_AT, snapshots
                    )
                    rows.append(
                        {
                            "case_id": url_key(url),
                            "url": url,
                            "label": label,
                            "source": "invented",
                            "category": "invented",
                            "split": split,
                            "reviewed": "yes",
                            "notes": "",
                        }
                    )
        write_labels(data_dir / "labels.csv", rows)
        return rows

    return build


@pytest.fixture
def change_snapshot():
    """Give one case other evidence, as a new collection would."""

    def change(data_dir: Path, url: str) -> None:
        tools = snapshot_tools("changed.example", "changed.example", "2001-01-01")
        write_snapshot(url, tools, COLLECTED_AT, data_dir / "snapshots")

    return change


# --- a fake `claude` executable ------------------------------------------------------------


@pytest.fixture
def fake_claude(tmp_path, monkeypatch):
    """Put tests/agent/fake_claude.py first on PATH as `claude`, playing one scenario."""
    directory = tmp_path / "bin"
    directory.mkdir()
    source = Path(__file__).with_name("fake_claude.py").read_text(encoding="utf-8")
    executable = directory / "claude"
    executable.write_text(f"#!{sys.executable}\n{source}", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")

    def play(**scenario):
        (directory / "scenario.json").write_text(json.dumps(scenario), encoding="utf-8")

    def record() -> dict | None:
        path = directory / "record.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def calls() -> list:
        path = directory / "calls.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    play()
    return SimpleNamespace(play=play, record=record, calls=calls, directory=directory)
