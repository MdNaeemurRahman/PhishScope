"""Check, without a model, that cited facts exist in the tool results.

This shows that a cited value is real and that the numbers and dates in a sentence appear
in the result. It does not show that the wording, or the conclusion drawn from it, is right.
"""

import json
import re
from typing import Any

from phishscope.urls import refang
from phishscope.verdict import EvidenceItem, GroundingReport, ToolCallRecord, VerdictOutput

LONG_TEXT = 80  # a part of a longer string may be cited
MIN_PART = 20

_PATH = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*|\[\d+\])*")
_STEP = re.compile(r"([A-Za-z_]\w*)|\[(\d+)\]")
_DIGITS = re.compile(r"\d+")
_MISSING = object()

_ISO_DATE = re.compile(r"(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_MONTH = (
    r"(january|february|march|april|may|june|july|august|september|october|november|december"
    r"|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)"
)
_DAY = r"(\d{1,2})(?:st|nd|rd|th)?"
_DAY_MONTH_YEAR = re.compile(rf"\b{_DAY}[\s-]+(?:of\s+)?{_MONTH}\b\.?,?[\s-]+(\d{{4}})\b", re.I)
_MONTH_DAY_YEAR = re.compile(rf"\b{_MONTH}\b\.?[\s-]+{_DAY},?[\s-]+(\d{{4}})\b", re.I)
# A month next to a number, without the rest of the date.
_PART_OF_DATE = re.compile(
    rf"\b{_MONTH}\b\.?,?\s+\d|\d(?:st|nd|rd|th)?[\s-]+(?:of\s+)?{_MONTH}\b(?!\.\w)", re.I
)

# "one" counts only before a unit of time: elsewhere it is mostly not a number.
_NUMBER_WORD = re.compile(
    r"\b(?:zero|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen"
    r"|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy"
    r"|eighty|ninety|hundred|thousand|million|dozen)s?\b"
    r"|\bone\s+(?:hour|day|week|month|year)\b",
    re.I,
)
_HOST_OR_URL = re.compile(r"\S*\w(?:\.|\[\.\])\w\S*")


def check_grounding(verdict: VerdictOutput, tool_calls: list[ToolCallRecord]) -> GroundingReport:
    statuses = []
    citations = numbers = grounded = 0
    for item in verdict.evidence:
        if item.tool == "none":
            statuses.append("no tool")
            continue
        results = _results(item, tool_calls)
        cited = any(_value_matches(item.value, _resolve(data, item.field)) for data in results)
        numbered = bool(results) and _numbers_hold(item, results)
        citations += cited
        numbers += numbered
        grounded += cited and numbered
        statuses.append("verified" if cited and numbered else "not verified")
    with_tool = sum(status != "no tool" for status in statuses)
    return GroundingReport(
        items_with_tool=with_tool,
        citation_matches=citations,
        number_matches=numbers,
        grounded=grounded,
        no_tool_items=len(statuses) - with_tool,
        items=statuses,
    )


def _results(item: EvidenceItem, tool_calls: list[ToolCallRecord]) -> list[Any]:
    """The parsed results of every successful call to the cited tool."""
    results = []
    for call in tool_calls:
        if call.tool == item.tool and not call.is_error:
            try:
                results.append(json.loads(call.text))
            except (ValueError, RecursionError):
                pass
    return results


def _resolve(data: Any, path: str) -> Any:
    if not _PATH.fullmatch(path):
        return _MISSING
    for name, index in _STEP.findall(path):
        if name and isinstance(data, dict) and name in data:
            data = data[name]
        elif index and isinstance(data, list) and int(index) < len(data):
            data = data[int(index)]
        else:
            return _MISSING
    return data


def _value_matches(value: str, actual: Any) -> bool:
    if actual is _MISSING:
        return False
    if isinstance(actual, str):
        cited, found = _plain(value), _plain(actual)
        if cited == found:
            return True
        return len(actual) > LONG_TEXT and len(cited) >= MIN_PART and cited in found
    try:
        # Comparing the JSON text keeps types apart: true is not 1, and 1 is not 1.0.
        parsed = json.dumps(json.loads(value), sort_keys=True)
    except (ValueError, RecursionError):  # the value is the model's text
        return False
    return parsed == json.dumps(actual, sort_keys=True)


def _plain(text: str) -> str:
    return refang(text).strip().casefold()


def _numbers_hold(item: EvidenceItem, results: list[Any]) -> bool:
    """True if every number and date in the sentence is one the tool returned."""
    strings = [string for data in results for string in _leaves(data)]
    known_numbers = set().union(*(_numbers(string) for string in strings))
    known_dates = {date for string in strings for date in _ISO_DATE.findall(string)}
    dates, only_part = _written_dates(item.fact)
    if only_part or not dates <= known_dates or not _numbers(item.fact) <= known_numbers:
        return False
    if _spells_a_number(item):
        return False
    return _shows_cited_value(item.value.strip(), item.fact, dates)


def _shows_cited_value(value: str, fact: str, dates: set[str]) -> bool:
    """A sentence about a cited number or date may not put another number in its place."""
    if not _DIGITS.search(fact):
        return True
    if _ISO_DATE.fullmatch(value):
        return value in dates or _numbers(value) <= _numbers(fact)
    if _is_number(value):
        return _numbers(value) <= _numbers(fact)
    return True


def _is_number(value: str) -> bool:
    try:
        parsed = json.loads(value)
    except (ValueError, RecursionError):
        return False
    return isinstance(parsed, (int, float)) and not isinstance(parsed, bool)


def _written_dates(fact: str) -> tuple[set[str], bool]:
    """The full dates in a sentence, and whether it has a month name with only part of one."""
    dates = set(_ISO_DATE.findall(fact))
    for pattern, day_group, month_group in ((_DAY_MONTH_YEAR, 1, 2), (_MONTH_DAY_YEAR, 2, 1)):
        for match in pattern.finditer(fact):
            month = _MONTHS.index(match[month_group][:3].lower()) + 1
            dates.add(f"{match[3]}-{month:02d}-{int(match[day_group]):02d}")
        fact = pattern.sub(" ", fact)
    # Lower-case "may" is the verb.
    only_part = any((match[1] or match[2]) != "may" for match in _PART_OF_DATE.finditer(fact))
    return dates, only_part


def _spells_a_number(item: EvidenceItem) -> bool:
    """A number in words cannot be checked. Words copied from the result itself are fine."""
    text = _HOST_OR_URL.sub(" ", item.fact)
    if len(item.value) >= 3:
        text = re.sub(re.escape(item.value), " ", text, flags=re.I)
    return bool(_NUMBER_WORD.search(text))


def _numbers(text: str) -> set[str]:
    return {run.lstrip("0") or "0" for run in _DIGITS.findall(text)}


def _leaves(data: Any) -> list[str]:
    """Every string and number in a tool result, as text. No recursion, however deep."""
    waiting, leaves = [data], []
    while waiting:
        item = waiting.pop()
        if isinstance(item, dict):
            waiting += item.values()
        elif isinstance(item, list):
            waiting += item
        elif item is not None and not isinstance(item, bool):
            leaves.append(str(item))
    return leaves
