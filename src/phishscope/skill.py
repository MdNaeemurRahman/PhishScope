"""Load the triage method from SKILL.md, and refuse the unwritten template."""

import re
from pathlib import Path

TEMPLATE_MARKER = "PHISHSCOPE-TEMPLATE"
MIN_WORDS = 150

_FRONT_MATTER = re.compile(r"\A---\r?\n.*?\r?\n---\r?\n", re.DOTALL)
_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


class SkillNotReady(Exception):
    """SKILL.md is missing, still the template, or too short to be a method."""


def load_skill(path: Path) -> str:
    """Return the body of SKILL.md, without its front matter and comments."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")  # some editors add a mark
    except (OSError, UnicodeDecodeError):
        raise SkillNotReady(f"SKILL.md could not be read at {path}") from None
    if TEMPLATE_MARKER in text:
        raise SkillNotReady(
            "SKILL.md is still the template. Write it, then delete the PHISHSCOPE-TEMPLATE line."
        )
    body = _COMMENT.sub("", _FRONT_MATTER.sub("", text)).strip()
    # Headings and questions are prompts for the writer, not the method itself.
    words = sum(
        len(line.split())
        for line in body.splitlines()
        if not line.lstrip().startswith("#") and not line.rstrip().endswith("?")
    )
    if words < MIN_WORDS:
        raise SkillNotReady(f"SKILL.md has {words} words of method; at least {MIN_WORDS} needed.")
    return body
