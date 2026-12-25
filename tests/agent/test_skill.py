"""The SKILL.md template guard. The filler text here means nothing on purpose."""

import pytest

from phishscope import cli
from phishscope.config import DEFAULT_SKILL_PATH
from phishscope.skill import TEMPLATE_MARKER, SkillNotReady, load_skill

URL = "http://login.account-check.example/verify"
QUESTIONS = [
    "What do you check first, and why?",
    "Which signals are strong, and which look strong but often mislead?",
    "What makes a new domain legitimate?",
    "How do you treat phishing pages on trusted platforms, where domain age means nothing?",
    'When should the answer be "uncertain"?',
]
FRONT = "---\nname: url-triage\ndescription: invented\ndisable-model-invocation: true\n---\n\n"
MARKER = f"<!-- {TEMPLATE_MARKER}: the project owner writes this file. -->\n\n"
HEADINGS = "".join(f"## {question}\n\n" for question in QUESTIONS)
FILLER = " ".join(["lorem"] * 160)


def committed() -> str:
    text = DEFAULT_SKILL_PATH.read_text(encoding="utf-8")
    if TEMPLATE_MARKER not in text:
        pytest.skip("SKILL.md has been written by its owner")
    return text


def test_the_committed_template_holds_only_the_questions():
    text = committed()
    front, body = text.split("---\n", 2)[1:]

    assert "name: url-triage" in front
    assert "disable-model-invocation: true" in front
    lines = [line for line in body.splitlines() if line.strip()]
    assert lines[0].startswith(f"<!-- {TEMPLATE_MARKER}:")
    assert lines[1:] == [f"## {question}" for question in QUESTIONS]


def test_the_committed_template_is_refused():
    committed()
    with pytest.raises(SkillNotReady, match="template"):
        load_skill(DEFAULT_SKILL_PATH)


@pytest.mark.parametrize(
    "text",
    [
        FRONT + MARKER + HEADINGS,
        FRONT + MARKER + HEADINGS + FILLER,  # the marker alone is enough to refuse
        FRONT + HEADINGS,  # marker removed, nothing written
        FRONT + HEADINGS + f"<!-- {FILLER} -->\n",
        FRONT + HEADINGS + f"{FILLER}?\n",
        FRONT + f"# {FILLER}\n",
        FRONT + " ".join(["lorem"] * 149),
    ],
)
def test_unwritten_files_are_refused(tmp_path, text):
    path = tmp_path / "SKILL.md"
    path.write_text(text, encoding="utf-8")

    with pytest.raises(SkillNotReady):
        load_skill(path)


def test_a_written_file_loads_without_front_matter_or_comments(tmp_path):
    path = tmp_path / "SKILL.md"
    path.write_text(f"{FRONT}<!-- a note -->\n{HEADINGS}{FILLER}\n", encoding="utf-8")

    body = load_skill(path)

    assert body.startswith(f"## {QUESTIONS[0]}")
    assert FILLER in body
    assert "a note" not in body
    assert "disable-model-invocation" not in body


def test_a_missing_file_is_refused(tmp_path):
    with pytest.raises(SkillNotReady):
        load_skill(tmp_path / "SKILL.md")


@pytest.mark.parametrize(
    "arguments",
    [
        ["check", URL, "--version", "C"],
        ["eval", "run", "--version", "C", "--split", "dev"],
        ["eval", "injection", "--version", "C"],
    ],
)
def test_version_c_stops_before_any_backend(tmp_path, monkeypatch, capsys, arguments):
    path = tmp_path / "SKILL.md"
    path.write_text(FRONT + MARKER + HEADINGS, encoding="utf-8")
    monkeypatch.setenv("PHISHSCOPE_SKILL_PATH", str(path))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "invented-test-key")

    def forbidden(config):
        raise AssertionError("no backend may be prepared")

    monkeypatch.setattr(cli, "get_backend", forbidden)

    assert cli.main(arguments) == 2
    assert "template" in capsys.readouterr().err


def test_a_byte_order_mark_does_not_hide_the_front_matter(tmp_path):
    path = tmp_path / "SKILL.md"
    path.write_text(f"{FRONT}{HEADINGS}{FILLER}\n", encoding="utf-8-sig")

    assert load_skill(path).startswith(f"## {QUESTIONS[0]}")
