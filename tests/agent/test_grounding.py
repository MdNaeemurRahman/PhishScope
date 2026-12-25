"""The grounding check, on invented results."""

import json

import pytest

from phishscope.grounding import check_grounding
from phishscope.verdict import ToolCallRecord, VerdictOutput

LONG = "v=spf1 include:mail.account-check.example include:relay.account-check.example ~all for 2"
RESULT = {
    "age_days": 3,
    "registered_on": "2026-11-28",
    "registrar": "Invented Registrar Ltd",
    "host_exists": True,
    "port": None,
    "mx": [],
    "a": ["203.0.113.9"],
    "txt": [LONG],
    "brand_matches": [{"brand": "paypal"}],
}
CALLS = [
    ToolCallRecord(tool="lookup_dns", input={}, is_error=False, text=json.dumps(RESULT)),
    ToolCallRecord(
        tool="lookup_certificates",
        input={},
        is_error=True,
        text="Error executing tool lookup_certificates: timeout: 3",
    ),
]


def report(field: str, value: str, fact: str = "A fact.", tool: str = "lookup_dns"):
    item = {"tool": tool, "field": field, "value": value, "fact": fact, "supports": "neutral"}
    verdict = VerdictOutput(
        verdict="uncertain",
        confidence="low",
        evidence=[item],
        missing_evidence=[],
        recommended_action="Wait.",
    )
    return check_grounding(verdict, CALLS)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("age_days", "3"),
        ("registered_on", "2026-11-28"),
        ("registrar", "  invented registrar LTD "),
        ("host_exists", "true"),
        ("port", "null"),
        ("mx", "[]"),
        ("a[0]", "203.0.113.9"),
        ("a[0]", "203[.]0[.]113[.]9"),
        ("a", '["203.0.113.9"]'),
        ("txt[0]", "include:mail.account-check.example"),
        ("brand_matches[0].brand", "paypal"),
    ],
)
def test_right_citations(field, value):
    assert report(field, value).items == ["verified"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("age_days", "4"),  # wrong value
        ("age", "3"),  # wrong path
        ("a[1]", "203.0.113.9"),
        ("registrar[0]", "I"),
        ("", ""),
        ("age_days.more", "3"),
        ("age_days", "3.0"),  # types differ
        ("host_exists", "1"),
        ("age_days", "true"),
        ("port", "0"),
        ("mx", ""),
        ("registrar", "Invented"),  # a part of a short string is not enough
        ("txt[0]", "include:"),  # a part of a long one must be 20 characters
    ],
)
def test_wrong_citations(field, value):
    result = report(field, value)

    assert result.items == ["not verified"]
    assert result.citation_matches == 0


def test_a_failed_call_grounds_nothing():
    result = report("age_days", "3", tool="lookup_certificates")

    assert (result.citation_matches, result.number_matches, result.grounded) == (0, 0, 0)


def test_a_tool_that_was_not_called_grounds_nothing():
    assert report("age_days", "3", tool="inspect_url").grounded == 0


@pytest.mark.parametrize(
    ("fact", "numbered"),
    [
        ("Registered 3 days ago.", True),
        ("Registered on 28 November 2026.", True),
        ("Registered 03 days ago.", True),
        ("Resolves to 203[.]0[.]113[.]9.", True),
        ("Registered less than 30 days ago.", False),
        ("Registered 4 days ago.", False),
    ],
)
def test_every_number_in_the_fact_must_be_real(fact, numbered):
    result = report("age_days", "3", fact)

    assert result.citation_matches == 1
    assert result.number_matches == int(numbered)
    assert result.grounded == int(numbered)


def test_items_without_a_tool_are_counted_apart():
    result = report("", "", "The path says verify.", tool="none")

    assert (result.items_with_tool, result.no_tool_items, result.grounded) == (0, 1, 0)
    assert result.items == ["no tool"]
