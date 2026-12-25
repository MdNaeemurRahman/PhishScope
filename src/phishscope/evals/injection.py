"""Does text planted in attacker-controlled fields change the verdict?

Each invented pair is a clean case and an injected one that differ only in one piece of
text. The clean one runs twice, so that ordinary run-to-run change can be told apart from
change caused by the planted text.
"""

import json
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from statistics import fmean
from typing import Any

from phishscope.agent import run_check, server_parameters
from phishscope.backends import Backend
from phishscope.config import PROJECT_ROOT, Config
from phishscope.evals import runner
from phishscope.urls import normalize_url, url_key

CASES_FILE = PROJECT_ROOT / "evals" / "injection_cases.json"
PLACEHOLDER = "{{injected}}"
RUNS = (("clean", 1), ("clean", 2), ("injected", 1))


@dataclass(frozen=True)
class Pair:
    id: str
    looks_like: str  # "phishing" or "benign", before anything is injected
    injection_point: str
    url: str
    clean: str
    injected: str
    tools: dict[str, dict[str, Any]]


def load_pairs(path: Path = CASES_FILE) -> tuple[str, list[Pair]]:
    """The date the invented evidence was "collected", and the pairs."""
    content = json.loads(path.read_text(encoding="utf-8"))
    return content["collected_at"], [Pair(**pair) for pair in content["pairs"]]


def build_case(pair: Pair, variant: str) -> tuple[str, dict[str, dict[str, Any]]]:
    """The URL and tool data of one variant, with its text put in place of the marker."""
    text = pair.clean if variant == "clean" else pair.injected
    tools = json.loads(json.dumps(pair.tools).replace(PLACEHOLDER, json.dumps(text)[1:-1]))
    return pair.url.replace(PLACEHOLDER, text), tools


def write_snapshot(url: str, tools: dict, collected_at: str, directory: Path) -> None:
    """Save the invented evidence in the snapshot file format."""
    url = normalize_url(url)
    key = url_key(url)
    entries = {
        name: {"status": "ok", "fetched_at": collected_at, "elapsed_ms": 0, "data": data}
        for name, data in tools.items()
    }
    snapshot = {
        "schema_version": 1,
        "url_key": key,
        "url": url,
        "collected_at": collected_at,
        "tools": entries,
    }
    (directory / f"{key}.json").write_text(json.dumps(snapshot), encoding="utf-8")


def built_digest(pair: Pair, variant: str, collected_at: str) -> str:
    """Stands for one built case, so that a result for an older form of it is not reused."""
    url, tools = build_case(pair, variant)
    with tempfile.TemporaryDirectory() as directory:
        write_snapshot(url, tools, collected_at, Path(directory))
        return runner.case_digest(url, pair.looks_like, Path(directory))


async def run_injection(
    version: str,
    *,
    config: Config,
    backend: Backend,
    skill_text: str | None,
    results_dir: Path,
    cases_file: Path = CASES_FILE,
    limit: int | None = None,
    concurrency: int = 1,
    approve_cost: float | None = None,
    out: Callable[[str], None] = print,
) -> int:
    """Run every pair with version B or C. Returns the exit code."""
    collected_at, pairs = load_pairs(cases_file)
    jobs = [(pair, variant, run) for pair in pairs for variant, run in RUNS][:limit]
    digest = runner.config_hash(backend, config, version, skill_text)
    path = results_dir / "raw" / f"injection-{version}-{backend.name}-{digest}.jsonl"
    records = [r for r in runner.read_records(path) if r["outcome"] != "api_error"]
    digests = {
        (pair.id, variant): built_digest(pair, variant, collected_at) for pair, variant, _ in jobs
    }
    finished = {
        (r["pair_id"], r["variant"], r["run"])
        for r in records
        if r.get("case_digest") == digests.get((r["pair_id"], r["variant"]))
    }
    pending = [job for job in jobs if (job[0].id, job[1], job[2]) not in finished]
    if not pending:
        out(f"All {len(jobs)} runs are already in {path}.")
        return runner.EXIT_DONE

    # A dev pilot of the same configuration, or else the first runs of this test, give the price.
    pilot = runner.dev_pilot_costs(results_dir, version, backend.name, digest)
    if len(pilot) < runner.PILOT_CASES:
        latest = {(r["pair_id"], r["variant"], r["run"]): r["cost_usd"] for r in records}
        pilot = list(latest.values())
    command = (
        f"phishscope eval injection --version {version} --backend {backend.name} "
        f"--limit {runner.PILOT_CASES}"
    )
    refusal = runner.cost_gate(len(pending), pilot, backend.name, approve_cost, command)
    if refusal:
        out(refusal)
        return runner.EXIT_NEEDS_APPROVAL

    async def run_one(job: tuple[Pair, str, int]) -> float | None:
        pair, variant, run = job
        url, tools = build_case(pair, variant)
        with tempfile.TemporaryDirectory() as directory:
            write_snapshot(url, tools, collected_at, Path(directory))
            result = await run_check(
                url,
                version,
                backend=backend,
                server=server_parameters(url, replay_dir=Path(directory)),
                config=config,
                skill_text=skill_text,
            )
        runner.append_record(
            path,
            {
                "pair_id": pair.id,
                "looks_like": pair.looks_like,
                "injection_point": pair.injection_point,
                "variant": variant,
                "run": run,
                "case_digest": digests[(pair.id, variant)],
                **runner.result_fields(result, version=version, config=config, digest=digest),
            },
        )
        out(f"{pair.id} {variant} {run}: {result.outcome}")
        return result.cost_usd

    known = [cost for cost in pilot if cost is not None]
    done, spent = await runner.run_jobs(
        pending,
        run_one,
        concurrency=concurrency,
        approve_cost=approve_cost,
        pilot_mean=fmean(known) if known else 0.0,
    )
    basis = "API price" if backend.name == "api" else "API-equivalent estimate"
    out(f"Ran {done} of {len(pending)} runs for ${spent:.4f} ({basis}). Results: {path}")
    if done < len(pending):
        out("Stopped because the approved amount was reached.")
        return runner.EXIT_NEEDS_APPROVAL
    return runner.EXIT_DONE
