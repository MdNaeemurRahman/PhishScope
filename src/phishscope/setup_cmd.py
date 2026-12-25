"""`phishscope setup`: choose a backend and, for the API, save the user's key to .env.

The key is typed hidden, written to a file only its owner can read, and never printed.
"""

import getpass
import os
import sys
import warnings
from collections.abc import Callable
from pathlib import Path

from phishscope import config
from phishscope.backends import BackendNotReady
from phishscope.backends.api import SUBSCRIPTION_TOKEN_PREFIX
from phishscope.backends.claude_code import claude_version, find_claude, is_signed_in

CHOICES = {"": "api", "1": "api", "api": "api", "2": "claude-code", "claude-code": "claude-code"}


def run_setup(
    env_file: Path | None = None,
    *,
    ask: Callable[[str], str] = input,
    ask_secret: Callable[[str], str] = getpass.getpass,
    interactive: bool | None = None,
    out: Callable[[str], None] = print,
) -> int:
    """Returns the exit code."""
    env_file = env_file or config.ENV_FILE
    interactive = sys.stdin.isatty() if interactive is None else interactive
    out("Which backend should PhishScope use?")
    out("  1) api          your own Anthropic API key (default)")
    out("  2) claude-code  your installed Claude Code and your own sign-in, for local testing")
    try:
        choice = CHOICES.get(ask("Choice [1]: ").strip().lower())
        if choice is None:
            out("Please answer 1 or 2. Nothing was saved.")
            return 2
        if choice == "api":
            code = _set_up_api(env_file, ask_secret, interactive, out)
        else:
            code = _set_up_claude_code(env_file, out)
    except (EOFError, KeyboardInterrupt):
        out("\nStopped. Nothing was saved.")
        return 2
    except OSError as error:
        out(f"Could not save the settings: {error}")
        return 2
    except UnicodeDecodeError:
        out(f"Could not save the settings: {env_file} is not UTF-8 text. It was left as it is.")
        return 2
    for name in ("PHISHSCOPE_BACKEND", "ANTHROPIC_API_KEY"):
        if os.environ.get(name):
            out(f"Note: {name} is set in your environment, and that takes precedence over .env.")
    return code


def _set_up_api(env_file: Path, ask_secret, interactive: bool, out) -> int:
    by_hand = f"Add ANTHROPIC_API_KEY and PHISHSCOPE_BACKEND=api to {env_file} yourself."
    if not interactive:
        out(f"This is not a terminal, so a key typed here could be shown. {by_hand}")
        return 2
    try:
        with warnings.catch_warnings():
            # getpass falls back to visible input with only a warning; refuse instead.
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = ask_secret("Anthropic API key (input is hidden): ").strip()
    except getpass.GetPassWarning:
        out(f"Input cannot be hidden in this terminal. {by_hand}")
        return 2
    if not key or len(key.split()) != 1:
        out("That is not an API key. Nothing was saved.")
        return 2
    if key.startswith(SUBSCRIPTION_TOKEN_PREFIX):
        out(
            "That is a Claude subscription token, not an API key. PhishScope does not accept or "
            "store it. Create an API key in the Claude Console, or choose claude-code."
        )
        return 2
    write_env(env_file, {"PHISHSCOPE_BACKEND": "api", "ANTHROPIC_API_KEY": key})
    out(f"Saved to {env_file}. Keep that file private; git ignores it.")
    return 0


def _set_up_claude_code(env_file: Path, out) -> int:
    write_env(env_file, {"PHISHSCOPE_BACKEND": "claude-code"})
    out(f"Saved the backend choice to {env_file}.")
    try:
        executable = find_claude()
        version = claude_version(executable)
        signed_in = is_signed_in(executable)
    except BackendNotReady as error:
        out(str(error))
        return 4
    if not signed_in:
        out(f"Claude Code {version}: run `claude` and sign in yourself.")
        return 4
    out(f"Claude Code {version}: signed in.")
    return 0


def write_env(path: Path, values: dict[str, str]) -> None:
    """Set these names in a .env file, keeping its other lines. Only the owner can read it."""
    if path.is_symlink():
        raise OSError(f"{path} is a symbolic link; refusing to write through it")
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        lines = []
    missing = dict(values)
    updated = []
    for line in lines:
        name = line.strip().removeprefix("export ").partition("=")[0].strip()
        if name not in values:
            updated.append(line)
        elif name in missing:  # a later duplicate is dropped
            updated.append(f"{name}={missing.pop(name)}")
    updated += [f"{name}={value}" for name, value in missing.items()]

    temporary = path.with_name(f"{path.name}.tmp")
    temporary.unlink(missing_ok=True)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            os.chmod(temporary, 0o600)  # whatever the umask is
            file.write("\n".join(updated) + "\n")
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
