"""`phishscope setup` and the settings, with invented keys and a temporary .env."""

import getpass
import os
import warnings

import pytest

from phishscope import cli, config
from phishscope.backends import BackendNotReady, get_backend
from phishscope.setup_cmd import run_setup

KEY = "sk-ant-api03-invented-test-key"
URL = "http://login.account-check.example/verify"


def forbidden(prompt):
    raise AssertionError("the key must not be asked for")


def setup(answer="1", key=KEY, interactive=True):
    shown = []
    asked = []

    def ask_secret(prompt):
        asked.append(prompt)
        return key

    code = run_setup(
        config.ENV_FILE,
        ask=lambda prompt: answer,
        ask_secret=ask_secret if interactive else forbidden,
        interactive=interactive,
        out=shown.append,
    )
    return code, "\n".join(shown), asked


def test_the_key_is_saved_for_its_owner_only(capsys):
    config.ENV_FILE.write_text("# a comment\nOTHER=1\nANTHROPIC_API_KEY=\nOTHER_TWO=2\n")
    os.chmod(config.ENV_FILE, 0o644)

    code, shown, asked = setup()

    assert code == 0
    assert len(asked) == 1
    assert config.ENV_FILE.read_text() == (
        f"# a comment\nOTHER=1\nANTHROPIC_API_KEY={KEY}\nOTHER_TWO=2\nPHISHSCOPE_BACKEND=api\n"
    )
    assert config.ENV_FILE.stat().st_mode & 0o777 == 0o600
    assert not config.ENV_FILE.with_name(".env.tmp").exists()
    printed = capsys.readouterr()
    assert KEY not in shown + printed.out + printed.err


def test_without_a_terminal_it_refuses():
    code, shown, _ = setup(interactive=False)

    assert code == 2
    assert ".env" in shown
    assert not config.ENV_FILE.exists()


def test_input_that_cannot_be_hidden_is_refused():
    def echoing(prompt):
        warnings.warn("echo", getpass.GetPassWarning, stacklevel=1)
        return KEY

    code = run_setup(
        config.ENV_FILE,
        ask=lambda prompt: "api",
        ask_secret=echoing,
        interactive=True,
        out=lambda text: None,
    )

    assert code == 2
    assert not config.ENV_FILE.exists()


@pytest.mark.parametrize("key", ["", "   ", "two words", "sk-ant-oat01-invented"])
def test_bad_keys_are_not_stored(key):
    code, shown, _ = setup(key=key)

    assert code == 2
    assert not config.ENV_FILE.exists()
    assert "invented" not in shown


def test_a_symlink_is_not_written_through(tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("keep\n")
    config.ENV_FILE.symlink_to(target)

    code, shown, _ = setup()

    assert code == 2
    assert target.read_text() == "keep\n"
    assert config.ENV_FILE.is_symlink()
    assert KEY not in shown


def test_a_failed_write_leaves_no_temporary_file(monkeypatch):
    config.ENV_FILE.write_text("KEEP=1\n")

    def fail(*args):
        raise OSError("invented failure")

    monkeypatch.setattr(os, "replace", fail)
    code, shown, _ = setup()

    assert code == 2
    assert config.ENV_FILE.read_text() == "KEEP=1\n"
    assert not config.ENV_FILE.with_name(".env.tmp").exists()
    assert KEY not in shown


def test_claude_code_stores_only_the_choice(fake_claude):
    code, shown, _ = setup(answer="2", interactive=False)

    assert code == 0
    assert "signed in" in shown
    assert "someone@" not in shown
    assert config.ENV_FILE.read_text() == "PHISHSCOPE_BACKEND=claude-code\n"
    assert fake_claude.calls() == ["--version", "auth status"]


def test_claude_code_not_signed_in(fake_claude):
    fake_claude.play(signed_in=False)

    code, shown, _ = setup(answer="claude-code")

    assert code == 4
    assert "run `claude` and sign in yourself" in shown
    assert "someone@" not in shown


def test_precedence(monkeypatch):
    assert config.load_config().backend == "api"
    config.ENV_FILE.write_text(
        "PHISHSCOPE_BACKEND=claude-code\nPHISHSCOPE_MODEL=from-file\nPHISHSCOPE_EFFORT=low\n"
    )
    loaded = config.load_config()
    assert (loaded.backend, loaded.model, loaded.effort) == ("claude-code", "from-file", "low")
    monkeypatch.setenv("PHISHSCOPE_BACKEND", "api")
    monkeypatch.setenv("PHISHSCOPE_MODEL", "from-environment")
    loaded = config.load_config()
    assert (loaded.backend, loaded.model) == ("api", "from-environment")
    assert config.load_config("claude-code").backend == "claude-code"


@pytest.mark.parametrize(
    "line", ["PHISHSCOPE_BACKEND=other", "PHISHSCOPE_EFFORT=extreme"], ids=["backend", "effort"]
)
def test_bad_settings_exit_2(line, capsys):
    config.ENV_FILE.write_text(line + "\n")

    assert cli.main(["check", URL]) == 2


def test_loading_env_does_not_change_the_environment():
    config.ENV_FILE.write_text(f'export ANTHROPIC_API_KEY="{KEY}"\nPHISHSCOPE_EFFORT=high\n')
    before = dict(os.environ)

    loaded = config.load_config()

    assert loaded.api_key == KEY
    assert loaded.effort == "high"
    assert dict(os.environ) == before
    assert KEY not in repr(loaded)


def test_the_key_from_env_file_reaches_the_client():
    config.ENV_FILE.write_text(f"ANTHROPIC_API_KEY={KEY}\n")

    assert get_backend(config.load_config()).client.api_key == KEY


def test_a_subscription_token_is_not_used(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-oat01-invented")

    with pytest.raises(BackendNotReady, match="subscription"):
        get_backend(config.load_config())


def test_api_without_a_key_does_not_fall_back_to_claude_code(fake_claude, capsys):
    assert cli.main(["check", URL]) == 4

    message = capsys.readouterr().err
    assert "ANTHROPIC_API_KEY" in message
    assert "--backend claude-code" in message
    assert fake_claude.calls() == []


def test_claude_code_not_ready_does_not_fall_back_to_the_api(fake_claude, monkeypatch, capsys):
    fake_claude.play(signed_in=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)

    def forbidden_client(*args, **kwargs):
        raise AssertionError("the API must not be used")

    monkeypatch.setattr("anthropic.AsyncAnthropic", forbidden_client)

    assert cli.main(["check", URL, "--backend", "claude-code"]) == 4
    message = capsys.readouterr().err
    assert "--backend api" in message
    assert KEY not in message


def test_setup_leaves_an_env_file_that_is_not_utf8_alone():
    before = b"# caf\xe9\nOTHER=1\n"
    config.ENV_FILE.write_bytes(before)

    code, shown, _ = setup()

    assert code == 2
    assert "not UTF-8" in shown and KEY not in shown
    assert config.ENV_FILE.read_bytes() == before


def test_a_byte_order_mark_in_env_is_accepted():
    config.ENV_FILE.write_text(f"ANTHROPIC_API_KEY={KEY}\n", encoding="utf-8-sig")

    assert config.load_config().api_key == KEY


def test_default_model_depends_on_the_backend(tmp_path):
    def model(backend, **options):
        return config.load_config(backend, environ={}, env_file=tmp_path / "none", **options).model

    assert model("api") == "claude-opus-5-6"
    assert model("claude-code") == "claude-sonnet-5-6"
    assert model("claude-code", model="opus") == "claude-opus-5-6"
    assert model("api", model="Sonnet") == "claude-sonnet-5-6"
    assert model("api", model="claude-invented-9") == "claude-invented-9"


def test_model_flag_beats_environment_beats_file(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("PHISHSCOPE_MODEL=from-file\n")
    load = lambda **options: config.load_config("api", env_file=env_file, **options).model  # noqa: E731
    assert load(environ={}) == "from-file"
    assert load(environ={"PHISHSCOPE_MODEL": "haiku"}) == "claude-haiku-5-5"
    assert load(environ={"PHISHSCOPE_MODEL": "haiku"}, model="flag-model") == "flag-model"
