"""Settings, paths and limits for the agent and the evaluation.

`.env` is read here and nowhere exported: os.environ is never changed, so the API key
cannot reach a child process through it.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = PROJECT_ROOT / ".env"
DATA_DIR = PROJECT_ROOT / "data"
RESULTS_DIR = PROJECT_ROOT / "results"
DEFAULT_SKILL_PATH = PROJECT_ROOT / ".claude" / "skills" / "url-triage" / "SKILL.md"

BACKENDS = ("api", "claude-code")
EFFORTS = ("low", "medium", "high", "xhigh", "max")
DEFAULTS = {"PHISHSCOPE_BACKEND": "api", "PHISHSCOPE_EFFORT": "medium"}
# Claude Code runs count against the user's own plan, so they default to the cheaper model.
DEFAULT_MODELS = {"api": "claude-opus-5-6", "claude-code": "claude-sonnet-5-6"}
MODEL_ALIASES = {
    "opus": "claude-opus-5-6",
    "sonnet": "claude-sonnet-5-6",
    "haiku": "claude-haiku-5-5",
}
DOTENV_NAMES = frozenset({"ANTHROPIC_API_KEY", "PHISHSCOPE_MODEL", *DEFAULTS})

MAX_TOKENS = 16_000
MAX_TURNS = 8  # model replies in one check
MAX_BUDGET_USD = 1  # one check on the claude-code backend
TIMEOUT_SECONDS = 600  # one check on the claude-code backend


class ConfigError(ValueError):
    """A setting has a value we cannot use."""


@dataclass(frozen=True)
class Config:
    backend: str
    model: str
    effort: str
    api_key: str | None = field(default=None, repr=False)
    skill_path: Path = DEFAULT_SKILL_PATH


def read_env_file(path: Path) -> dict[str, str]:
    """Read our own settings from a .env file. Every other line is ignored."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return {}
    except UnicodeDecodeError:
        raise ConfigError(f"{path} is not UTF-8 text. Save it as UTF-8.") from None
    values = {}
    for line in text.splitlines():
        name, separator, value = line.strip().removeprefix("export ").partition("=")
        if separator and name.strip() in DOTENV_NAMES:
            values[name.strip()] = value.strip().strip("\"'")
    return values


def load_config(
    backend: str | None = None,
    *,
    model: str | None = None,
    environ: Mapping[str, str] | None = None,
    env_file: Path | None = None,
) -> Config:
    """Precedence: the argument, then the environment, then .env, then the default."""
    environ = os.environ if environ is None else environ
    saved = read_env_file(env_file or ENV_FILE)

    def setting(name: str) -> str | None:
        return environ.get(name) or saved.get(name) or DEFAULTS.get(name)

    backend = backend or setting("PHISHSCOPE_BACKEND")
    if backend not in BACKENDS:
        raise ConfigError("PHISHSCOPE_BACKEND must be api or claude-code")
    effort = setting("PHISHSCOPE_EFFORT")
    if effort not in EFFORTS:
        raise ConfigError(f"PHISHSCOPE_EFFORT must be one of {', '.join(EFFORTS)}")
    model = model or setting("PHISHSCOPE_MODEL") or DEFAULT_MODELS[backend]
    skill_path = environ.get("PHISHSCOPE_SKILL_PATH")
    return Config(
        backend=backend,
        model=MODEL_ALIASES.get(model.lower(), model),
        effort=effort,
        api_key=setting("ANTHROPIC_API_KEY"),
        skill_path=Path(skill_path) if skill_path else DEFAULT_SKILL_PATH,
    )
