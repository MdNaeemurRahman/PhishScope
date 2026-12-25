"""Run one version over one split, always from saved evidence, behind a cost gate.

Each finished case is appended to its result file at once, so a run that stops can be
started again without paying for the same case twice.
"""

import asyncio
import hashlib
import json
import math
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from statistics import fmean
from typing import Any, get_args

import anthropic

from phishscope.agent import run_check, server_parameters
from phishscope.backends import Backend, StopRun
from phishscope.config import Config
from phishscope.contracts import ToolName
from phishscope.evals import baseline
from phishscope.evals.cases import Case, DatasetError, load_cases
from phishscope.evidence import EvidenceService, SnapshotStore
from phishscope.evidence.service import EvidenceError
from phishscope.mcp_server import DESCRIPTIONS, INSTRUCTIONS
from phishscope.prompts import BASE, TOOLS, USER_PREFIX, system_prompt, user_message
from phishscope.urls import defang_text
from phishscope.verdict import CheckResult, VerdictOutput

PILOT_CASES = 5
COST_MARGIN = 1.25
MAX_CONCURRENCY = 4
EXIT_DONE, EXIT_NEEDS_APPROVAL = 0, 3


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:12]


def _tool_texts(version: str) -> dict | None:
    """What a model with tools reads about them. Version A has no tools."""
    if version == "A":
        return None
    return {"instructions": INSTRUCTIONS, "descriptions": DESCRIPTIONS}


def config_hash(
    backend: Backend, config: Config, version: str, skill_text: str | None = None
) -> str:
    """Identifies everything that shapes an answer, so that unlike results never mix."""
    return _digest(
        {
            "backend": backend.name,
            "backend_version": backend.version,
            "model": config.model,
            "effort": config.effort,
            "system": system_prompt(version, skill_text),
            "user": user_message(""),
            "schema": anthropic.transform_schema(VerdictOutput),
            "tools": _tool_texts(version),
            "skill": skill_text if version == "C" else None,
        }
    )


def prompt_hashes(version: str) -> dict[str, str | None]:
    """The parts that versions must have in common before they can be compared."""
    shared = [BASE, USER_PREFIX, anthropic.transform_schema(VerdictOutput)]
    tools = _tool_texts(version)
    return {
        "shared_prompt_hash": _digest(shared),
        "tools_prompt_hash": None if tools is None else _digest([TOOLS, tools]),
    }


def case_digest(url: str, label: str, snapshot_dir: Path) -> str:
    """Stands for a label and all the tools would say, so that stale results can be told."""
    service = EvidenceService("replay", snapshot_dir)
    shown = {}
    for tool in get_args(ToolName):
        try:
            shown[tool] = service.run(tool, url).model_dump(mode="json")
        except EvidenceError as error:
            shown[tool] = f"{error.code}: {error.message}"
    return _digest({"url": url, "label": label, "tools": shown})


def read_records(path: Path) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    records = []
    for line in lines:
        try:
            records.append(json.loads(line))
        except ValueError:
            pass  # a line cut short when a run was killed
    return records


def append_record(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    cut_off = path.exists() and path.stat().st_size and not path.read_bytes().endswith(b"\n")
    with path.open("a", encoding="utf-8") as file:
        file.write(("\n" if cut_off else "") + json.dumps(record) + "\n")


def result_fields(
    result: CheckResult, *, version: str, config: Config, digest: str
) -> dict[str, Any]:
    """The part of a result line that every kind of run shares."""
    return {
        "version": version,
        "backend": result.backend,
        "backend_version": result.backend_version,
        "model": config.model,
        "effort": config.effort,
        "config_hash": digest,
        **prompt_hashes(version),
        "outcome": result.outcome,
        "cost_usd": result.cost_usd,
        "cost_basis": result.cost_basis,
        "model_seconds": result.model_seconds,
        "tool_calls": len(result.tool_calls),
        "grounding": result.grounding.model_dump() if result.grounding else None,
        "answered_by": result.answered_by,
        "fallback_ran": result.fallback_ran,
        "refusal_category": result.refusal_category,
        "attempts": result.attempts,
        "recorded_at": datetime.now(UTC).isoformat(),
        "result": result.model_dump(mode="json"),
    }


def dev_pilot_costs(results_dir: Path, version: str, backend: str, digest: str) -> list:
    """The cost of each finished dev case with this exact configuration."""
    records = read_records(results_dir / "raw" / f"dev-{version}-{backend}-{digest}.jsonl")
    finished = {r["case_id"]: r["cost_usd"] for r in records if r["outcome"] != "api_error"}
    return list(finished.values())


def cost_gate(
    runs: int,
    pilot: Sequence[float | None],
    backend: str,
    approve_cost: float | None,
    pilot_command: str,
) -> str | None:
    """None if the run may start, otherwise what the user needs to know."""
    if runs <= PILOT_CASES:
        return None
    if len(pilot) < PILOT_CASES:
        return f"A run of {runs} paid cases needs a pilot of {PILOT_CASES} first: {pilot_command}"
    if None in pilot:
        return (
            "The price of this model is not known, so the cost cannot be estimated. "
            f"Run at most {PILOT_CASES} new cases at a time with --limit."
        )
    measured = fmean(pilot)
    estimate = math.ceil(measured * runs * COST_MARGIN * 100) / 100
    if approve_cost is not None and approve_cost >= estimate:
        return None
    message = (
        f"Measured cost per case: ${measured:.4f} (over {len(pilot)} pilot cases).\n"
        f"Estimate for {runs} more cases, with 25% added: ${estimate:.2f}.\n"
        f"To run them, add --approve-cost {estimate:.2f}"
    )
    if backend == "claude-code":
        message += (
            "\nThese amounts are API-equivalent estimates, not a bill. The run uses your "
            "Claude plan's usage limits."
        )
    return message


async def run_jobs(
    jobs: Sequence[Any],
    run_one: Callable[[Any], Awaitable[float | None]],
    *,
    concurrency: int,
    approve_cost: float | None,
    pilot_mean: float,
) -> tuple[int, float]:
    """Run until the jobs are done or the approved amount is spent.

    `run_one` returns the cost of its job. Returns how many jobs ran and what they cost.
    After an error no new job starts; the running ones finish, then StopRun is raised.
    """
    waiting, running = list(jobs), set()
    done, spent, failure = 0, 0.0, None

    def affordable() -> bool:
        if approve_cost is None:
            return True
        # A running job has not been paid for yet, so it is counted at the dearer guess.
        per_job = max(pilot_mean, spent / done if done else 0.0)
        return spent + len(running) * per_job < approve_cost

    try:
        while True:
            limit = min(concurrency, MAX_CONCURRENCY)
            while waiting and not failure and len(running) < limit and affordable():
                running.add(asyncio.create_task(run_one(waiting.pop(0))))
            if not running:
                break
            finished, running = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
            for task in finished:
                if error := task.exception():
                    failure = failure or error
                else:
                    done += 1
                    spent += pilot_mean if task.result() is None else task.result()
    finally:
        for task in running:
            task.cancel()
    if isinstance(failure, StopRun):
        raise failure
    if failure:
        reason = f"{type(failure).__name__}: {defang_text(str(failure))[:200]}"
        raise StopRun(
            f"A case failed unexpectedly, so the run was stopped ({reason}). "
            "Finished cases are saved."
        ) from failure
    return done, spent


def _load(labels_file: Path, split: str, limit: int | None) -> tuple[list[Case], int]:
    cases = load_cases(labels_file, split)
    return cases[:limit], len(cases)


def _snapshots(cases: list[Case], directory: Path) -> dict:
    store = SnapshotStore(directory)
    try:
        snapshots = {case.case_id: store.load(case.url) for case in cases}
    except ValueError:
        raise DatasetError(f"A snapshot file in {directory} is not valid.") from None
    missing = sum(snapshot is None for snapshot in snapshots.values())
    if missing:
        raise DatasetError(
            f"{missing} cases have no saved evidence in {directory}. "
            "Run scripts/collect_dataset.py snapshot first."
        )
    return snapshots


def _lookup_ms(snapshot, tools: set[str]) -> int:
    """How long the recorded lookups behind these tools took; replay hides that time."""
    return sum(entry.elapsed_ms for tool, entry in snapshot.tools.items() if tool in tools)


def note_test_run(results_dir: Path, version: str, backend: str, digest: str, out) -> None:
    out("Warning: this run uses the test set. Nothing may be tuned on what it shows.")
    append_record(
        results_dir / "raw" / "test-runs.jsonl",
        {
            "version": version,
            "backend": backend,
            "config_hash": digest,
            "started_at": datetime.now(UTC).isoformat(),
        },
    )


async def run_eval(
    version: str,
    split: str,
    *,
    config: Config,
    backend: Backend,
    skill_text: str | None,
    labels_file: Path,
    snapshot_dir: Path,
    results_dir: Path,
    limit: int | None = None,
    concurrency: int = 1,
    approve_cost: float | None = None,
    out: Callable[[str], None] = print,
) -> int:
    """Run version A, B or C. Returns the exit code."""
    cases, split_size = _load(labels_file, split, limit)
    snapshots = _snapshots(cases, snapshot_dir)
    digest = config_hash(backend, config, version, skill_text)
    path = results_dir / "raw" / f"{split}-{version}-{backend.name}-{digest}.jsonl"
    digests = {case.case_id: case_digest(case.url, case.label, snapshot_dir) for case in cases}
    # A result counts only while the label and the evidence are what it was made with.
    finished = {
        r["case_id"]
        for r in read_records(path)
        if r["outcome"] != "api_error" and r.get("case_digest") == digests.get(r["case_id"])
    }
    pending = [case for case in cases if case.case_id not in finished]
    if not pending:
        out(f"All {len(cases)} cases are already in {path}.")
        return EXIT_DONE

    pilot = dev_pilot_costs(results_dir, version, backend.name, digest)
    pilot_command = (
        f"phishscope eval run --version {version} --split dev --backend {backend.name} "
        f"--limit {PILOT_CASES}"
    )
    refusal = cost_gate(len(pending), pilot, backend.name, approve_cost, pilot_command)
    if refusal:
        out(refusal)
        return EXIT_NEEDS_APPROVAL
    if split == "test":
        note_test_run(results_dir, version, backend.name, digest, out)

    async def run_one(case: Case) -> float | None:
        server = None if version == "A" else server_parameters(case.url, replay_dir=snapshot_dir)
        result = await run_check(
            case.url,
            version,
            backend=backend,
            server=server,
            config=config,
            skill_text=skill_text,
        )
        used = {call.tool for call in result.tool_calls}
        append_record(
            path,
            {
                "case_id": case.case_id,
                "label": case.label,
                "split": split,
                "split_size": split_size,
                "case_digest": digests[case.case_id],
                "lookup_ms": _lookup_ms(snapshots[case.case_id], used),
                **result_fields(result, version=version, config=config, digest=digest),
            },
        )
        out(f"{case.case_id[:8]} {result.outcome}")
        return result.cost_usd

    known = [cost for cost in pilot if cost is not None]
    done, spent = await run_jobs(
        pending,
        run_one,
        concurrency=concurrency,
        approve_cost=approve_cost,
        pilot_mean=fmean(known) if known else 0.0,
    )
    basis = "API price" if backend.name == "api" else "API-equivalent estimate"
    out(f"Ran {done} of {len(pending)} cases for ${spent:.4f} ({basis}). Results: {path}")
    if done < len(pending):
        out("Stopped because the approved amount was reached.")
        return EXIT_NEEDS_APPROVAL
    return EXIT_DONE


def run_rule(
    split: str,
    *,
    labels_file: Path,
    snapshot_dir: Path,
    results_dir: Path,
    limit: int | None = None,
    out: Callable[[str], None] = print,
) -> int:
    """The baseline is free, so it is computed again every time."""
    cases, split_size = _load(labels_file, split, limit)
    snapshots = _snapshots(cases, snapshot_dir)
    rule = f"age < {baseline.YOUNG_DOMAIN_DAYS} or brand match"
    digest = hashlib.sha256(rule.encode()).hexdigest()[:12]
    path = results_dir / "raw" / f"{split}-rule-local-{digest}.jsonl"
    if split == "test":
        note_test_run(results_dir, "rule", "local", digest, out)
    path.unlink(missing_ok=True)
    for case in cases:
        append_record(
            path,
            {
                "case_id": case.case_id,
                "label": case.label,
                "split": split,
                "split_size": split_size,
                "case_digest": case_digest(case.url, case.label, snapshot_dir),
                "version": "rule",
                "backend": "local",
                "config_hash": digest,
                "outcome": baseline.rule_verdict(case.url, snapshot_dir),
                "cost_usd": None,
                "model_seconds": None,
                "lookup_ms": _lookup_ms(snapshots[case.case_id], set(baseline.RULE_TOOLS)),
                "tool_calls": len(baseline.RULE_TOOLS),
                "grounding": None,
                "recorded_at": datetime.now(UTC).isoformat(),
            },
        )
    out(f"Ran the rule on {len(cases)} cases. Results: {path}")
    return EXIT_DONE
