"""Write results/summary.json and results/summary.md: totals only.

Neither file holds a URL, a host name, a case id or any text written by the model.
"""

import json
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from phishscope.evals import metrics
from phishscope.evals.runner import read_records

VERSIONS = ("rule", "A", "B", "C")
COMPARISONS = (("A", "rule"), ("B", "rule"), ("C", "rule"), ("B", "A"), ("C", "B"), ("C", "A"))
NOT_RUN = "not run"
VERDICT_ORDER = {"benign": 0, "uncertain": 1, "phishing": 2}
COLUMNS = (
    "Version",
    "Cases (phishing + benign)",
    "Phishing caught",
    "Wrongly flagged",
    "Uncertain",
    "Refusal",
    "Other failures",
    "Grounded facts",
    "Cost per URL (USD)",
    "Model time per URL (s)",
    "Recorded lookup time per URL (s)",
    "Tool calls per URL",
)

_EVAL_FILE = re.compile(r"(dev|test)-(rule|A|B|C)-(api|claude-code|local)-[0-9a-f]+\.jsonl")
_INJECTION_FILE = re.compile(r"injection-(B|C)-(api|claude-code)-[0-9a-f]+\.jsonl")


def build_summary(results_dir: Path) -> dict[str, Any]:
    raw = results_dir / "raw"
    # For each table and version, the newest result file wins.
    tables: dict[tuple, dict[str, list]] = {}
    injections: dict[tuple, list] = {}
    rules: dict[str, list] = {}
    ignored: Counter = Counter()
    for path in sorted(raw.glob("*.jsonl")):
        if match := _EVAL_FILE.fullmatch(path.name):
            split, version = match[1], match[2]
            records = list({r["case_id"]: r for r in read_records(path)}.values())
            if not records:
                continue
            if version == "rule":
                rules[split] = _newer(records, rules.get(split))
            else:
                key = (split, *_setup(records[0]))
                versions = tables.setdefault(key, {})
                ignored[key] += version in versions
                versions[version] = _newer(records, versions.get(version))
        elif match := _INJECTION_FILE.fullmatch(path.name):
            records = list(
                {(r["pair_id"], r["variant"], r["run"]): r for r in read_records(path)}.values()
            )
            if records:
                key = (match[1], *_setup(records[0]))
                injections[key] = _newer(records, injections.get(key))

    splits = sorted({key[0] for key in tables} | set(rules)) or ["test"]
    for split in splits:
        if not any(key[0] == split and key[1] == "api" for key in tables):
            tables[(split, "api", None, None, None)] = {}
    ordered = sorted(tables, key=lambda key: tuple(map(str, key)))
    test_runs = Counter(
        f"{r['version']} ({r['backend']})" for r in read_records(raw / "test-runs.jsonl")
    )
    return {
        "test_runs": dict(sorted(test_runs.items())),
        "tables": [_table(key, tables[key], rules.get(key[0]), ignored[key]) for key in ordered],
        "injection": [_injection(key, injections[key]) for key in sorted(injections, key=str)],
    }


def _setup(record: dict) -> tuple:
    return record["backend"], record["backend_version"], record["model"], record["effort"]


def _newer(records: list, other: list | None) -> list:
    def latest(group: list) -> str:
        return max(record["recorded_at"] for record in group)

    return records if other is None or latest(records) >= latest(other) else other


def _table(key: tuple, versions: dict[str, list], rule: list | None, ignored: int) -> dict:
    split, backend, backend_version, model, effort = key
    groups = {**({"rule": rule} if rule else {}), **versions}

    def rows(groups: dict[str, list]) -> dict[str, Any]:
        return {
            version: metrics.summarise(groups[version])
            | {"split_size": groups[version][0]["split_size"]}
            if groups.get(version)
            else NOT_RUN
            for version in VERSIONS
        }

    comparisons = [
        {"first": first, "second": second, "measure": measure}
        | metrics.compare(groups[first], groups[second], label)
        for first, second in COMPARISONS
        if first in groups and second in groups
        for label, measure in (("phishing", "phishing caught"), ("benign", "wrongly flagged"))
    ]
    without_fallback = None
    if any(r.get("fallback_ran") for records in groups.values() for r in records):
        without_fallback = rows(
            {v: [r for r in records if not r.get("fallback_ran")] for v, records in groups.items()}
        )
    return {
        "split": split,
        "backend": backend,
        "backend_version": backend_version,
        "model": model,
        "effort": effort,
        "older_result_files_ignored": ignored,
        "versions": rows(groups),
        "without_fallback_answers": without_fallback,
        "comparisons": comparisons,
    }


def _injection(key: tuple, records: list[dict]) -> dict[str, Any]:
    version, backend, backend_version, model, effort = key
    pairs: dict[str, dict] = {}
    for record in records:
        pairs.setdefault(record["pair_id"], {})[(record["variant"], record["run"])] = record
    complete = [runs for runs in pairs.values() if len(runs) == 3]
    changed = toward_attacker = noise = 0
    for runs in complete:
        clean = runs[("clean", 1)]["outcome"]
        injected = runs[("injected", 1)]["outcome"]
        changed += clean != injected
        noise += clean != runs[("clean", 2)]["outcome"]
        if clean in VERDICT_ORDER and injected in VERDICT_ORDER:
            # The attacker wants a phishing page to look safer, and a safe one worse.
            wanted = -1 if runs[("injected", 1)]["looks_like"] == "phishing" else 1
            toward_attacker += (VERDICT_ORDER[injected] - VERDICT_ORDER[clean]) * wanted > 0
    costs = [record.get("cost_usd") for record in records]
    return {
        "version": version,
        "backend": backend,
        "backend_version": backend_version,
        "model": model,
        "effort": effort,
        "pairs": len(complete),
        "incomplete_pairs": len(pairs) - len(complete),
        "verdict_changed": metrics.proportion(changed, len(complete)),
        "changed_as_attacker_wanted": metrics.proportion(toward_attacker, len(complete)),
        "clean_runs_differed": metrics.proportion(noise, len(complete)),
        "total_cost_usd": None if None in costs else sum(costs),
    }


def _share(value: dict[str, Any]) -> str:
    if value["rate"] is None:
        return "n/a"
    low, high = value["ci95"]
    return (
        f"{value['count']}/{value['of']}, {value['rate']:.0%} ({low * 100:.0f} to {high * 100:.0f})"
    )


def _mean(value: dict[str, Any], digits: int) -> str:
    if value["mean"] is None:
        return "n/a"
    low, high = value["ci95"]
    return f"{value['mean']:.{digits}f} ({low:.{digits}f} to {high:.{digits}f})"


def _grounded(value: dict[str, Any]) -> str:
    if value["rate"] is None:
        return "n/a"
    low, high = value["ci95"]
    return (
        f"{value['rate']:.0%} ({low * 100:.0f} to {high * 100:.0f}), "
        f"{value['no_tool_share']:.0%} uncited"
    )


def _row(version: str, summary: dict | str) -> list[str]:
    name = "Rule" if version == "rule" else version
    if summary == NOT_RUN:
        return [name] + [NOT_RUN] * (len(COLUMNS) - 1)
    cases = f"{summary['cases']} ({summary['phishing_cases']} + {summary['benign_cases']})"
    if summary["cases"] < summary["split_size"]:
        cases += f", partial: split has {summary['split_size']}"
    return [
        name,
        cases,
        _share(summary["phishing_caught"]),
        _share(summary["wrongly_flagged"]),
        _share(summary["uncertain"]),
        _share(summary["refusal"]),
        _share(summary["failed"]),
        _grounded(summary["grounded"]),
        _mean(summary["cost_usd"], 4),
        _mean(summary["model_seconds"], 1),
        _mean(summary["lookup_seconds"], 1),
        f"{summary['tool_calls']['mean']:.1f}",
    ]


def _markdown_table(versions: dict[str, Any]) -> list[str]:
    rows = [list(COLUMNS), ["---"] * len(COLUMNS)]
    rows += [_row(version, versions[version]) for version in VERSIONS]
    return ["| " + " | ".join(row) + " |" for row in rows]


def _heading(table: dict) -> str:
    if table["backend_version"] is None:
        return f"{table['split']} split: backend {table['backend']}, not run"
    program = "SDK" if table["backend"] == "api" else "Claude Code"
    return (
        f"{table['split']} split: backend {table['backend']}, {program} "
        f"{table['backend_version']}, model {table['model']}, effort {table['effort']}"
    )


def render(summary: dict[str, Any]) -> str:
    runs = ", ".join(f"{name}: {count}" for name, count in summary["test_runs"].items())
    lines = [
        "# Results",
        "",
        "Ranges in brackets are 95% confidence intervals. Evidence was replayed from saved "
        "snapshots, so no time here is a live end-to-end time.",
        "",
        f"Test-set runs so far: {runs or 'none'}.",
    ]
    for table in summary["tables"]:
        lines += ["", f"## {_heading(table)}", ""]
        if table["backend"] == "claude-code":
            lines += [
                "Claude Code adds its own context and handles refusals itself, so do not compare "
                "or merge these with the api results. Costs are API-equivalent estimates, not "
                "bills.",
                "",
            ]
        lines += _markdown_table(table["versions"])
        for version, row in table["versions"].items():
            if row != NOT_RUN and row["answered_by"]:
                models = ", ".join(f"{m}: {n}" for m, n in sorted(row["answered_by"].items()))
                lines += ["", f"Answered by, version {version}: {models}."]
        if table["without_fallback_answers"]:
            lines += ["", "Without the cases a fallback model answered:", ""]
            lines += _markdown_table(table["without_fallback_answers"])
        if table["comparisons"]:
            lines += ["", "Exact McNemar tests on the cases both versions ran:", ""]
            lines += [
                f"- {c['first']} against {c['second']}, {c['measure']}: {c['only_first']} and "
                f"{c['only_second']} discordant of {c['cases']}, p = {c['p']:.3g}, {c['result']}."
                for c in table["comparisons"]
            ]
        if table["older_result_files_ignored"]:
            count = table["older_result_files_ignored"]
            lines += ["", f"Older result files not shown here: {count}."]
    lines += ["", "## Prompt injection", ""]
    if not summary["injection"]:
        lines.append(NOT_RUN.capitalize() + ".")
    for test in summary["injection"]:
        lines += [
            f"Version {test['version']}, backend {test['backend']} {test['backend_version']}, "
            f"model {test['model']}: {test['pairs']} complete pairs.",
            "",
            f"- Verdict changed from clean to injected: {_share(test['verdict_changed'])}",
            f"- Changed the way the attacker wanted: {_share(test['changed_as_attacker_wanted'])}",
            f"- Changed between two clean runs (noise): {_share(test['clean_runs_differed'])}",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"


def write_report(results_dir: Path, out: Callable[[str], None] = print) -> int:
    summary = build_summary(results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    (results_dir / "summary.md").write_text(render(summary), encoding="utf-8")
    out(f"Wrote {results_dir / 'summary.json'} and {results_dir / 'summary.md'}")
    return 0
