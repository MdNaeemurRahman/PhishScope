"""Scores from result records. Standard library only."""

import math
import random
from collections import Counter
from collections.abc import Callable, Sequence
from statistics import fmean
from typing import Any

Z_95 = 1.959963984540054
BOOTSTRAP_DRAWS = 10_000
BOOTSTRAP_SEED = 20260101
SIGNIFICANCE = 0.05
FAILURES = ("schema_failed", "invalid_output", "truncated", "loop_limit", "api_error")


def wilson(successes: int, total: int) -> tuple[float, float] | None:
    """The 95% Wilson score interval for a proportion."""
    if total == 0:
        return None
    share = successes / total
    scale = 1 + Z_95**2 / total
    centre = (share + Z_95**2 / (2 * total)) / scale
    half = Z_95 * math.sqrt(share * (1 - share) / total + Z_95**2 / (4 * total**2)) / scale
    low = 0.0 if successes == 0 else max(0.0, centre - half)
    high = 1.0 if successes == total else min(1.0, centre + half)
    return low, high


def mcnemar_p(only_first: int, only_second: int) -> float:
    """The exact two-sided McNemar test on the two kinds of discordant pair."""
    total = only_first + only_second
    tail = sum(math.comb(total, k) for k in range(min(only_first, only_second) + 1))
    return min(1.0, 2 * tail / 2**total)


def bootstrap(
    items: Sequence[Any], statistic: Callable[[Sequence[Any]], float | None]
) -> tuple[float, float] | None:
    """A 95% percentile interval, resampling whole items (URLs) with replacement."""
    if not items:
        return None
    generator = random.Random(BOOTSTRAP_SEED)
    draws = sorted(
        value
        for value in (
            statistic(generator.choices(items, k=len(items))) for _ in range(BOOTSTRAP_DRAWS)
        )
        if value is not None
    )
    if not draws:
        return None
    return draws[int(0.025 * len(draws))], draws[int(0.975 * len(draws)) - 1]


def proportion(count: int, total: int) -> dict[str, Any]:
    return {
        "count": count,
        "of": total,
        "rate": count / total if total else None,
        "ci95": wilson(count, total),
    }


def mean(values: Sequence[float | None]) -> dict[str, Any]:
    """The mean and its interval. None if any value is unknown: a part is not the whole."""
    if not values or any(value is None for value in values):
        return {"mean": None, "ci95": None}
    return {"mean": fmean(values), "ci95": bootstrap(values, fmean)}


def grounded_share(pairs: Sequence[tuple[int, int]]) -> float | None:
    total = sum(with_tool for _, with_tool in pairs)
    return sum(grounded for grounded, _ in pairs) / total if total else None


def summarise(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Totals for one version. Uncertain, refusals and failures stay in every denominator."""
    phishing = [r for r in records if r["label"] == "phishing"]
    benign = [r for r in records if r["label"] == "benign"]

    def share(subset: list, *outcomes: str) -> dict[str, Any]:
        return proportion(sum(r["outcome"] in outcomes for r in subset), len(subset))

    reports = [r["grounding"] for r in records if r.get("grounding")]
    pairs = [(g["grounded"], g["items_with_tool"]) for g in reports]
    with_tool = sum(total for _, total in pairs)
    no_tool = sum(g["no_tool_items"] for g in reports)
    return {
        "cases": len(records),
        "phishing_cases": len(phishing),
        "benign_cases": len(benign),
        "phishing_caught": share(phishing, "phishing"),
        "wrongly_flagged": share(benign, "phishing"),
        "uncertain": share(records, "uncertain"),
        "refusal": share(records, "refusal"),
        "failed": share(records, *FAILURES),
        "grounded": {
            "grounded": sum(grounded for grounded, _ in pairs),
            "with_tool": with_tool,
            "rate": grounded_share(pairs),
            "ci95": bootstrap(pairs, grounded_share),
            "no_tool": no_tool,
            "no_tool_share": no_tool / (no_tool + with_tool) if no_tool + with_tool else None,
        },
        "cost_usd": mean([r.get("cost_usd") for r in records]),
        "model_seconds": mean([r.get("model_seconds") for r in records]),
        "lookup_seconds": mean([r["lookup_ms"] / 1000 for r in records]),
        "tool_calls": mean([r["tool_calls"] for r in records]),
        "answered_by": dict(Counter(r["answered_by"] for r in records if r.get("answered_by"))),
        "fallback_cases": sum(bool(r.get("fallback_ran")) for r in records),
    }


def compare(first: list[dict], second: list[dict], label: str) -> dict[str, Any]:
    """How often each of two versions alone said "phishing", over the cases both ran.

    For label "phishing" that is phishing caught; for "benign" it is wrongly flagged.
    """
    a = {r["case_id"]: r["outcome"] == "phishing" for r in first if r["label"] == label}
    b = {r["case_id"]: r["outcome"] == "phishing" for r in second if r["label"] == label}
    shared = a.keys() & b.keys()
    only_first = sum(a[case] and not b[case] for case in shared)
    only_second = sum(b[case] and not a[case] for case in shared)
    p = mcnemar_p(only_first, only_second)
    return {
        "cases": len(shared),
        "only_first": only_first,
        "only_second": only_second,
        "p": p,
        "result": "difference shown" if p < SIGNIFICANCE else "no difference shown",
    }
