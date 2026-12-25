"""Metrics against reference values."""

import pytest

from phishscope.evals import metrics


@pytest.mark.parametrize(
    ("successes", "total", "low", "high"),
    [(27, 30, 0.7438, 0.9654), (0, 30, 0.0, 0.1135), (30, 30, 0.8865, 1.0)],
)
def test_wilson(successes, total, low, high):
    assert metrics.wilson(successes, total) == pytest.approx((low, high), abs=5e-5)


def test_wilson_of_nothing():
    assert metrics.wilson(0, 0) is None


def test_mcnemar():
    assert metrics.mcnemar_p(1, 8) == pytest.approx(0.0390625)
    assert metrics.mcnemar_p(8, 1) == pytest.approx(0.0390625)
    assert metrics.mcnemar_p(0, 0) == 1.0
    assert metrics.mcnemar_p(5, 5) == 1.0


def record(case_id, label, outcome, grounding=None, cost=0.1):
    return {
        "case_id": case_id,
        "label": label,
        "outcome": outcome,
        "grounding": grounding,
        "cost_usd": cost,
        "model_seconds": 2.0,
        "lookup_ms": 500,
        "tool_calls": 4,
        "answered_by": "claude-opus-5-6",
        "fallback_ran": False,
    }


def grounding(grounded, with_tool, no_tool):
    return {"grounded": grounded, "items_with_tool": with_tool, "no_tool_items": no_tool}


def test_uncertain_refusals_and_failures_stay_in_the_denominators():
    records = [
        record("1", "phishing", "phishing", grounding(3, 4, 1)),
        record("2", "phishing", "uncertain", grounding(1, 1, 0)),
        record("3", "phishing", "refusal"),
        record("4", "phishing", "api_error"),
        record("5", "benign", "phishing", grounding(0, 0, 2)),
        record("6", "benign", "benign"),
        record("7", "benign", "loop_limit"),
    ]
    summary = metrics.summarise(records)

    assert (summary["phishing_caught"]["count"], summary["phishing_caught"]["of"]) == (1, 4)
    assert (summary["wrongly_flagged"]["count"], summary["wrongly_flagged"]["of"]) == (1, 3)
    assert (summary["uncertain"]["count"], summary["uncertain"]["of"]) == (1, 7)
    assert summary["refusal"]["count"] == 1
    assert summary["failed"]["count"] == 2
    assert summary["grounded"]["rate"] == pytest.approx(4 / 5)
    assert summary["grounded"]["no_tool_share"] == pytest.approx(3 / 8)
    low, high = summary["grounded"]["ci95"]
    assert 0 <= low <= 4 / 5 <= high <= 1
    assert summary["cost_usd"]["mean"] == pytest.approx(0.1)
    assert summary["lookup_seconds"]["mean"] == 0.5
    assert summary["answered_by"] == {"claude-opus-5-6": 7}


def test_an_unknown_cost_gives_no_mean():
    records = [record("1", "benign", "benign"), record("2", "benign", "benign", cost=None)]

    assert metrics.summarise(records)["cost_usd"] == {"mean": None, "ci95": None}


def test_bootstrap_is_repeatable():
    values = [0.1, 0.2, 0.3, 0.9]

    assert metrics.mean(values) == metrics.mean(values)


def test_empty_input_does_not_crash():
    summary = metrics.summarise([])

    assert summary["cases"] == 0
    assert summary["phishing_caught"]["rate"] is None
    assert summary["grounded"]["rate"] is None
    assert summary["cost_usd"]["mean"] is None
    assert metrics.compare([], [], "phishing")["result"] == "no difference shown"


def test_comparison_uses_only_shared_cases():
    first = [record(str(n), "phishing", "phishing") for n in range(9)]
    second = [record(str(n), "phishing", "benign") for n in range(8)]
    second.append(record("other", "phishing", "phishing"))

    result = metrics.compare(first, second, "phishing")

    assert (result["cases"], result["only_first"], result["only_second"]) == (8, 8, 0)
    assert result["result"] == "difference shown"
