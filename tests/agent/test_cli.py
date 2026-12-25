"""The command line: exit codes and what it prints."""

import json
import shutil
import subprocess
import sys

import pytest
from mcp import StdioServerParameters

from phishscope import cli, config
from phishscope.backends import BackendReply, StopRun

URL = "http://login.account-check.example/verify"
TEMPLATE = "<!-- PHISHSCOPE-TEMPLATE: not written -->\n"
NASTY = "\x1b[31mRed\x1b[0m alert\nsee http://evil.example/x and 203.0.113.9\x07"


@pytest.fixture(autouse=True)
def unwritten_skill(tmp_path, monkeypatch):
    path = tmp_path / "SKILL.md"
    path.write_text(TEMPLATE)
    monkeypatch.setenv("PHISHSCOPE_SKILL_PATH", str(path))


@pytest.fixture
def use_backend(monkeypatch, fake_backend):
    def install(**options):
        backend = fake_backend(**options)
        monkeypatch.setattr(cli, "get_backend", lambda config: backend)
        return backend

    return install


def nasty_verdict(text, server):
    item = {
        "tool": "none",
        "field": "",
        "value": "",
        "fact": NASTY,
        "supports": "phishing",
    }
    return json.dumps(
        {
            "verdict": "phishing",
            "confidence": "high",
            "evidence": [item],
            "missing_evidence": [NASTY],
            "recommended_action": NASTY,
        }
    )


def assert_safe(text: str) -> None:
    assert "http://" not in text
    assert "evil.example" not in text and "account-check.example" not in text
    assert "203.0.113.9" not in text
    assert "\x1b" not in text and "\x07" not in text


def test_a_verdict_exits_0_with_defanged_output(use_backend, capsys):
    use_backend(answer=nasty_verdict)

    assert cli.main(["check", URL]) == 0

    out = capsys.readouterr().out
    assert_safe(out)
    assert "hxxp://login[.]account-check[.]example/verify" in out
    assert "Version:  B" in out and "SKILL.md is not written yet" in out
    assert "api (SDK 1.0)" in out
    assert "answered by claude-opus-5-6" in out
    assert "Verdict:  phishing, confidence high" in out
    assert "[no tool]" in out
    assert "Red alert see hxxp://evil[.]example/x and 203[.]0[.]113[.]9" in out


def test_json_output_is_defanged_too(use_backend, capsys):
    use_backend(answer=nasty_verdict)

    assert cli.main(["check", URL, "--json"]) == 0

    out = capsys.readouterr().out
    assert_safe(out)
    assert json.loads(out)["verdict"]["verdict"] == "phishing"
    assert_safe(json.dumps(json.loads(out), ensure_ascii=False))


def test_no_verdict_exits_1_and_says_why(use_backend, capsys):
    use_backend(
        answer=lambda text, server: BackendReply(stop="refusal", refusal_category="cyber"),
    )

    assert cli.main(["check", URL, "--version", "A"]) == 1

    assert "No verdict: refusal (cyber)" in capsys.readouterr().out


def test_replay_pins_the_server_to_the_directory(use_backend, tmp_path):
    seen = []

    def answer(text, server):
        seen.append(server.env)
        return BackendReply(stop="truncated")

    use_backend(answer=answer)

    assert cli.main(["check", "hxxp://login[.]account-check[.]example/verify"]) == 1
    assert cli.main(["check", URL, "--replay", str(tmp_path)]) == 1
    assert seen[0]["PHISHSCOPE_MODE"] == "live"
    assert seen[0]["PHISHSCOPE_TARGET_URL"] == URL
    assert seen[1]["PHISHSCOPE_MODE"] == "replay"
    assert seen[1]["PHISHSCOPE_SNAPSHOT_DIR"] == str(tmp_path.resolve())


@pytest.mark.parametrize(
    "arguments",
    [
        ["check", "ftp://files.account-check.example/"],
        ["check", "not a url"],
        ["check", URL, "--version", "C"],
        ["check", URL, "--replay", "/no/such/directory"],
        ["eval", "run", "--version", "B", "--split", "dev"],
        ["eval", "run", "--version", "C", "--split", "test"],
        ["eval", "run", "--version", "rule", "--split", "dev"],
    ],
)
def test_bad_input_exits_2(arguments, use_backend, capsys):
    backend = use_backend()

    assert cli.main(arguments) == 2

    assert backend.calls == 0
    assert capsys.readouterr().err.startswith("phishscope:")


def test_argument_errors_are_defanged(capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["check", URL, "http://second.example/y"])

    assert stopped.value.code == 2
    error = capsys.readouterr().err
    assert "second[.]example" in error
    assert "http://" not in error


def test_no_credentials_exits_4_with_both_options(capsys):
    assert cli.main(["check", URL]) == 4

    error = capsys.readouterr().err
    assert "phishscope setup" in error and "--backend claude-code" in error


def test_a_stopped_run_exits_4(use_backend, capsys):
    use_backend(answer=lambda text, server: StopRun("Claude Code reported rate_limit."))

    assert cli.main(["check", URL]) == 4
    assert "rate_limit" in capsys.readouterr().err


def test_eval_commands(make_dataset, use_backend, capsys):
    make_dataset(config.DATA_DIR, dev=2)
    backend = use_backend()

    assert cli.main(["eval", "run", "--version", "A", "--split", "dev"]) == 0
    assert backend.calls == 4
    assert cli.main(["eval", "injection", "--limit", "3"]) == 0
    assert backend.calls == 7
    assert cli.main(["eval", "injection"]) == 3
    assert cli.main(["eval", "report"]) == 0
    assert (config.RESULTS_DIR / "summary.md").exists()
    assert "Version B (tools)" in capsys.readouterr().out


@pytest.mark.skipif(
    shutil.which("git") is None or not (config.PROJECT_ROOT / ".git").exists(),
    reason="needs a git checkout",
)
def test_git_tracks_no_private_data():
    tracked = subprocess.run(
        ["git", "ls-files", "data", "results/raw", ".env"],
        cwd=config.PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )

    assert tracked.stdout == ""


def test_a_server_that_does_not_start_exits_4(fake_api, monkeypatch, capsys):
    broken = StdioServerParameters(command=sys.executable, args=["-c", "raise SystemExit(1)"])
    monkeypatch.setattr(cli, "server_parameters", lambda url, replay_dir=None: broken)
    monkeypatch.setattr(cli, "get_backend", lambda config: fake_api().backend)

    assert cli.main(["check", URL]) == 4

    error = capsys.readouterr().err
    assert "evidence server did not start" in error
    assert "Traceback" not in error


def test_a_wrong_model_name_exits_4_not_0(make_dataset, fake_api, monkeypatch, capsys):
    make_dataset(config.DATA_DIR, dev=1)
    monkeypatch.setenv("PHISHSCOPE_MODEL", "claude-invented-9")
    monkeypatch.setattr(cli, "get_backend", lambda config: fake_api(404).backend)

    assert cli.main(["eval", "run", "--version", "A", "--split", "dev"]) == 4

    assert "PHISHSCOPE_MODEL" in capsys.readouterr().err


def test_an_env_file_that_is_not_utf8_exits_2(capsys):
    config.ENV_FILE.write_bytes(b"PHISHSCOPE_EFFORT=low\n# caf\xe9\n")

    assert cli.main(["check", URL]) == 2

    error = capsys.readouterr().err
    assert "not UTF-8" in error and "Traceback" not in error
