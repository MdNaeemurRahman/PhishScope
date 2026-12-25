"""Check, without a model, that cited facts exist in the tool results.

This shows that a cited value is real and that the numbers in a sentence appear in the
result. It does not show that the wording, or the conclusion drawn from it, is right.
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


def check_grounding(verdict: VerdictOutput, tool_calls: list[ToolCallRecord]) -> GroundingReport:
    statuses = []
    citations = numbers = grounded = 0
    for item in verdict.evidence:
        if item.tool == "none":
            statuses.append("no tool")
            continue
        results = _results(item, tool_calls)
        cited = any(_value_matches(item.value, _resolve(data, item.field)) for data in results)
        known = set().union(*(_numbers_in(data) for data in results))
        numbered = bool(results) and _numbers(item.fact) <= known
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
            except ValueError:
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
        parsed = json.loads(value)
    except ValueError:
        return False
    # Comparing the JSON text keeps types apart: true is not 1, and 1 is not 1.0.
    return json.dumps(parsed, sort_keys=True) == json.dumps(actual, sort_keys=True)


def _plain(text: str) -> str:
    return refang(text).strip().casefold()


def _numbers(text: str) -> set[str]:
    return {run.lstrip("0") or "0" for run in _DIGITS.findall(text)}


def _numbers_in(data: Any) -> set[str]:
    if isinstance(data, dict):
        data = list(data.values())
    if isinstance(data, list):
        return set().union(*(_numbers_in(value) for value in data))
    if data is None or isinstance(data, bool):
        return set()
    return _numbers(str(data))
