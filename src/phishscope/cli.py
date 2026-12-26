"""The `phishscope` command: setup, check and eval.

Exit codes: 0 done, 1 no verdict, 2 bad input or SKILL.md not ready, 3 cost approval
needed, 4 backend not ready or the run had to stop (for example a rejected key or model,
or an evidence server that did not start). Every URL and host name printed is defanged.
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from phishscope import config as settings
from phishscope.agent import run_check, server_parameters
from phishscope.backends import BackendNotReady, StopRun, get_backend
from phishscope.evals.cases import SPLITS, DatasetError, load_cases
from phishscope.evals.injection import run_injection
from phishscope.evals.report import write_report
from phishscope.evals.runner import MAX_CONCURRENCY, run_eval, run_rule
from phishscope.setup_cmd import run_setup
from phishscope.skill import SkillNotReady, load_skill
from phishscope.urls import InvalidUrl, defang_text, defang_url, normalize_url
from phishscope.verdict import CheckResult

VERSION_NAMES = {"A": "URL only", "B": "tools", "C": "tools and SKILL.md"}
MODEL_HELP = (
    "model ID, or opus, sonnet, haiku (default: claude-opus-5-6 on api, "
    "claude-sonnet-5-6 on claude-code)"
)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # argparse repeats arguments, which may hold a URL
        super().error(defang_text(message))


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.handler(args)
    except (settings.ConfigError, InvalidUrl, SkillNotReady, DatasetError) as error:
        code, message = 2, str(error)
    except (BackendNotReady, StopRun) as error:
        code, message = 4, str(error)
    except KeyboardInterrupt:
        return 130
    # These messages are our own words. A path in one is printed as it is.
    print(f"phishscope: {message}", file=sys.stderr)
    return code


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _concurrency(text: str) -> int:
    value = _positive(text)
    if value > MAX_CONCURRENCY:
        raise argparse.ArgumentTypeError(f"must be at most {MAX_CONCURRENCY}")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="phishscope",
        description="Triage one reported URL from evidence about it. It never opens the URL.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    setup = commands.add_parser("setup", help="choose a backend and save your API key")
    setup.set_defaults(handler=lambda args: run_setup())

    check = commands.add_parser("check", help="assess one URL")
    check.add_argument("url", help="the URL, plain or defanged")
    check.add_argument("--version", choices=["A", "B", "C"], help="default: C if ready, else B")
    check.add_argument("--backend", choices=settings.BACKENDS)
    check.add_argument("--model", help=MODEL_HELP)
    check.add_argument("--replay", type=Path, metavar="DIR", help="use saved evidence only")
    check.add_argument("--json", action="store_true", help="print the full result as JSON")
    check.set_defaults(handler=_check)

    evaluation = commands.add_parser("eval", help="run and report the evaluation")
    steps = evaluation.add_subparsers(dest="step", required=True)
    run = steps.add_parser("run", help="run one version over one split")
    run.add_argument("--version", required=True, choices=["rule", "A", "B", "C"])
    run.add_argument("--split", required=True, choices=SPLITS)
    run.set_defaults(handler=_eval_run)
    injection = steps.add_parser("injection", help="run the prompt injection test")
    injection.add_argument("--version", choices=["B", "C"], help="default: C if ready, else B")
    injection.set_defaults(handler=_eval_injection)
    for paid in (run, injection):
        paid.add_argument("--backend", choices=settings.BACKENDS)
        paid.add_argument("--model", help=MODEL_HELP)
        paid.add_argument("--limit", type=_positive, metavar="N")
        paid.add_argument(
            "--concurrency",
            type=_concurrency,
            default=1,
            metavar="N",
            help=f"cases at once, at most {MAX_CONCURRENCY}",
        )
        paid.add_argument("--approve-cost", type=float, metavar="USD")
    report = steps.add_parser("report", help="write results/summary.md and summary.json")
    report.set_defaults(
        handler=lambda args: write_report(
            settings.RESULTS_DIR,
            labels_file=settings.DATA_DIR / "labels.csv",
            snapshot_dir=settings.DATA_DIR / "snapshots",
        )
    )
    return parser


def _choose_version(requested: str | None, skill_path: Path) -> tuple[str, str | None]:
    """The version to run and the SKILL.md text for it."""
    if requested in ("A", "B"):
        return requested, None
    try:
        return "C", load_skill(skill_path)
    except SkillNotReady:
        if requested == "C":
            raise
        return "B", None


def _check(args: argparse.Namespace) -> int:
    config = settings.load_config(args.backend, model=args.model)
    url = normalize_url(args.url)
    if args.replay is not None and not args.replay.is_dir():
        print("phishscope: the --replay directory does not exist", file=sys.stderr)
        return 2
    version, skill_text = _choose_version(args.version, config.skill_path)
    note = VERSION_NAMES[version]
    if args.version is None and version == "B":
        note += "; SKILL.md is not written yet, so C is not available"
    backend = get_backend(config)
    server = None if version == "A" else server_parameters(url, replay_dir=args.replay)
    result = asyncio.run(
        run_check(
            url,
            version,
            backend=backend,
            server=server,
            config=config,
            skill_text=skill_text,
        )
    )
    if args.json:
        print(f"Version {version} ({note})", file=sys.stderr)
        print(json.dumps(_defanged(result.model_dump(mode="json")), indent=2))
    else:
        print(format_result(result, url, f"{version} ({note})"))
    return 0 if result.verdict else 1


def _defanged(value: Any) -> Any:
    """A copy of JSON data with every string in it defanged."""
    if isinstance(value, str):
        return defang_text(value)
    if isinstance(value, list):
        return [_defanged(item) for item in value]
    if isinstance(value, dict):
        return {_defanged(key): _defanged(item) for key, item in value.items()}
    return value


def format_result(result: CheckResult, url: str, version: str) -> str:
    program = "SDK" if result.backend == "api" else "Claude Code"
    answered = defang_text(result.answered_by) if result.answered_by else "no reply"
    fallback = " (a fallback model answered)" if result.fallback_ran else ""
    lines = [
        f"URL:      {defang_url(url)}",
        f"Version:  {version}",
        f"Backend:  {result.backend} ({program} {result.backend_version})",
        f"Model:    asked for {defang_text(result.requested_model)}, answered by "
        f"{answered}{fallback}",
    ]
    verdict = result.verdict
    if verdict is None:
        category = defang_text(result.refusal_category) if result.refusal_category else None
        lines.append(f"No verdict: {result.outcome}" + (f" ({category})" if category else ""))
    else:
        lines.append(f"Verdict:  {verdict.verdict}, confidence {verdict.confidence}")
        lines += ["", "Evidence:"]
        for item, status in zip(verdict.evidence, result.grounding.items, strict=True):
            source = f"{item.tool} {defang_text(item.field)}".strip()
            if item.value:
                # Shown from the cited value, so it is visible however the fact is worded.
                value = defang_text(item.value)
                source += f" = {value}" if len(value) <= 60 else f" = {value[:57]}..."
            source = "" if item.tool == "none" else f"{source}: "
            label = f"[{status}]"
            lines.append(f"  {label:<14} {item.supports:<8} {source}{defang_text(item.fact)}")
        if verdict.missing_evidence:
            lines.append("Missing evidence:")
            lines += [f"  - {defang_text(text)}" for text in verdict.missing_evidence]
        lines.append(f"Recommended action: {defang_text(verdict.recommended_action)}")
    failed = [call for call in result.tool_calls if call.is_error]
    if failed:
        lines.append("Failed lookups:")
        lines += [f"  - {defang_text(call.text)}" for call in failed]
    cost = "unknown" if result.cost_usd is None else f"${result.cost_usd:.4f}"
    basis = "API price" if result.cost_basis == "api_price" else "API-equivalent estimate"
    lines.append("")
    if result.grounding:
        report = result.grounding
        lines.append(
            f"Grounding: {report.grounded} of {report.items_with_tool} cited facts verified, "
            f"{report.no_tool_items} with no tool."
        )
    lines.append(
        f"Tool calls: {len(result.tool_calls)}. Model time: {result.model_seconds:.1f} s. "
        f"Cost: {cost} ({basis}). This is a research tool: the analyst decides."
    )
    return "\n".join(lines)


def _eval_run(args: argparse.Namespace) -> int:
    paths = {
        "labels_file": settings.DATA_DIR / "labels.csv",
        "snapshot_dir": settings.DATA_DIR / "snapshots",
        "results_dir": settings.RESULTS_DIR,
    }
    if args.version == "rule":
        return run_rule(args.split, limit=args.limit, **paths)
    config = settings.load_config(args.backend, model=args.model)
    skill_text = load_skill(config.skill_path) if args.version == "C" else None
    load_cases(paths["labels_file"], args.split)  # fail on a missing dataset before anything else
    return asyncio.run(
        run_eval(
            args.version,
            args.split,
            config=config,
            backend=get_backend(config),
            skill_text=skill_text,
            limit=args.limit,
            concurrency=args.concurrency,
            approve_cost=args.approve_cost,
            **paths,
        )
    )


def _eval_injection(args: argparse.Namespace) -> int:
    config = settings.load_config(args.backend, model=args.model)
    version, skill_text = _choose_version(args.version, config.skill_path)
    print(f"Version {version} ({VERSION_NAMES[version]})")
    return asyncio.run(
        run_injection(
            version,
            config=config,
            backend=get_backend(config),
            skill_text=skill_text,
            results_dir=settings.RESULTS_DIR,
            limit=args.limit,
            concurrency=args.concurrency,
            approve_cost=args.approve_cost,
        )
    )
