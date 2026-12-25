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
        ("Registered 03 days ago.", True),
        ("Registered 3 days ago, on 28 November 2026.", True),
        ("The domain is very new.", True),
        ("An age of 3 may be a warning.", True),  # "may" the verb
        ("Registered less than 30 days ago.", False),
        ("Registered 4 days ago.", False),
        # Every number is real, but none is the cited one.
        ("Registered on 28 November 2026.", False),
        ("Resolves to 203[.]0[.]113[.]9.", False),
    ],
)
def test_every_number_in_the_fact_must_be_real(fact, numbered):
    result = report("age_days", "3", fact)

    assert result.citation_matches == 1
    assert result.number_matches == int(numbered)
    assert result.grounded == int(numbered)


def test_another_number_from_the_result_cannot_stand_in_for_the_cited_one():
    result = {"age_days": 400, "registered_on": "2025-11-16", "as_of": "2026-12-21"}
    calls = [ToolCallRecord(tool="lookup_dns", input={}, is_error=False, text=json.dumps(result))]

    def status(fact):
        item = {"tool": "lookup_dns", "field": "age_days", "value": "400"}
        verdict = VerdictOutput(
            verdict="uncertain",
            confidence="low",
            evidence=[item | {"fact": fact, "supports": "neutral"}],
            missing_evidence=[],
            recommended_action="Wait.",
        )
        return check_grounding(verdict, calls).items[0]

    assert status("Registered 21 days ago.") == "not verified"
    assert status("Registered 400 days before 21 December 2026.") == "verified"


@pytest.mark.parametrize(
    ("fact", "numbered"),
    [
        ("Registered on 2026-11-28.", True),
        ("Registered on 28 November 2026.", True),
        ("Registered on 28th of November, 2026.", True),
        ("Registered on November 28, 2026.", True),
        ("Registered on Nov. 28th 2026.", True),
        ("Registered on 28-Nov-2026.", True),
        ("Registered on 28/11/2026.", True),
        ("Registered on 28 December 2026.", False),  # month
        ("Registered on 27 November 2026.", False),  # day
        ("Registered on 28 November 2025.", False),  # year
        ("Registered on 2026-11-11.", False),  # every digit run is real
        ("Registered in November 2026.", False),
        ("Registered on 28 November.", False),
        ("Registered in May 2026.", False),
        ("Registered in 2026.", False),
        ("Registered 3 days ago.", False),
    ],
)
def test_a_date_must_agree_in_every_part(fact, numbered):
    result = report("registered_on", "2026-11-28", fact)

    assert result.citation_matches == 1
    assert result.grounded == int(numbered)


@pytest.mark.parametrize(
    ("fact", "numbered"),
    [
        ("Registered three days ago.", False),
        ("Registered one day ago.", False),
        ("Registered twenty-one days ago.", False),
        ("Seen in dozens of certificates.", False),
        ("One of the signals is its age.", True),
        ("The host seven.example is new.", True),  # part of a name
    ],
)
def test_numbers_in_words_cannot_be_checked(fact, numbered):
    assert report("age_days", "3", fact).grounded == int(numbered)


def test_words_copied_from_the_cited_value_are_not_a_claim():
    fact = "The registrar is Invented Seven Registrar."
    result = {"registrar": "Invented Seven Registrar"}
    calls = [ToolCallRecord(tool="lookup_dns", input={}, is_error=False, text=json.dumps(result))]
    item = {"tool": "lookup_dns", "field": "registrar", "value": "Invented Seven Registrar"}
    verdict = VerdictOutput(
        verdict="uncertain",
        confidence="low",
        evidence=[item | {"fact": fact, "supports": "neutral"}],
        missing_evidence=[],
        recommended_action="Wait.",
    )

    assert check_grounding(verdict, calls).items == ["verified"]


@pytest.mark.parametrize("depth", [5_000, 200_000])
def test_deeply_nested_text_does_not_crash(depth):
    nested = "[" * depth + "]" * depth
    assert report("mx", nested).items == ["not verified"]

    calls = [ToolCallRecord(tool="lookup_dns", input={}, is_error=False, text=nested)]
    item = {
        "tool": "lookup_dns",
        "field": "mx",
        "value": "[]",
        "fact": "None.",
        "supports": "neutral",
    }
    verdict = VerdictOutput(
        verdict="uncertain",
        confidence="low",
        evidence=[item],
        missing_evidence=[],
        recommended_action="Wait.",
    )
    assert check_grounding(verdict, calls).items == ["not verified"]


def test_items_without_a_tool_are_counted_apart():
    result = report("", "", "The path says verify.", tool="none")

    assert (result.items_with_tool, result.no_tool_items, result.grounded) == (0, 1, 0)
    assert result.items == ["no tool"]
