"""The evaluation runner, its cost gate, the rule baseline and the report."""

import json

import pytest

from phishscope import cli, config
from phishscope.backends import BackendReply, StopRun
from phishscope.evals import baseline, report, runner
from phishscope.evals.cases import DatasetError, load_cases

pytestmark = pytest.mark.anyio


@pytest.fixture
def evaluate(tmp_path, settings):
    """Run version B with a fake backend. Returns the exit code and what was printed."""

    async def run(backend, split="dev", version="B", **options):
        shown = []
        code = await runner.run_eval(
            version,
            split,
            config=settings,
            backend=backend,
            skill_text=None,
            labels_file=config.DATA_DIR / "labels.csv",
            snapshot_dir=config.DATA_DIR / "snapshots",
            results_dir=config.RESULTS_DIR,
            out=shown.append,
            **options,
        )
        return code, "\n".join(shown)

    return run


def result_files() -> list[str]:
    return sorted(path.name for path in (config.RESULTS_DIR / "raw").glob("*-B-*.jsonl"))


def records(split="dev") -> list[dict]:
    paths = (config.RESULTS_DIR / "raw").glob(f"{split}-B-*.jsonl")
    return [record for path in sorted(paths) for record in runner.read_records(path)]


def test_cases_take_turns_between_the_classes(make_dataset):
    make_dataset(config.DATA_DIR, dev=4)

    labels = [case.label for case in load_cases(config.DATA_DIR / "labels.csv", "dev")]

    assert labels == ["phishing", "benign"] * 4


async def test_resume_skips_finished_cases_and_repeats_api_errors(
    make_dataset, evaluate, fake_backend
):
    make_dataset(config.DATA_DIR, dev=2)
    failing = fake_backend(
        answer=lambda text, server: (
            BackendReply(stop="api_error")
            if "benign-dev-0" in text
            else BackendReply(stop="refusal")
        )
    )
    assert (await evaluate(failing))[0] == 0
    assert failing.calls == 4

    again = fake_backend()
    assert (await evaluate(again))[0] == 0
    assert again.calls == 1  # only the api_error case

    nothing = fake_backend()
    code, shown = await evaluate(nothing)
    assert (code, nothing.calls) == (0, 0)
    assert "already" in shown


async def test_a_broken_line_does_not_lose_the_next_one(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=1)
    await evaluate(fake_backend(), limit=1)
    path = config.RESULTS_DIR / "raw" / result_files()[0]
    with path.open("a") as file:
        file.write('{"case_id": "cut off')

    await evaluate(fake_backend())

    assert len(runner.read_records(path)) == 2


async def test_more_than_five_cases_need_a_pilot_and_approval(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=10)
    backend = fake_backend(cost=0.10)

    code, shown = await evaluate(backend)
    assert (code, backend.calls) == (3, 0)
    assert "pilot" in shown and "--limit 5" in shown

    assert (await evaluate(backend, limit=5))[0] == 0
    assert backend.calls == 5

    code, shown = await evaluate(backend)
    assert (code, backend.calls) == (3, 5)
    assert "$0.1000" in shown
    assert "$1.88" in shown  # 15 cases at 0.10, plus 25%

    assert (await evaluate(backend, approve_cost=1.87))[0] == 3
    assert backend.calls == 5
    assert (await evaluate(backend, approve_cost=1.88))[0] == 0
    assert backend.calls == 20


async def test_the_run_stops_at_the_approved_amount(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=10)
    backend = fake_backend(cost=0.10)
    await evaluate(backend, limit=5)
    backend.cost = 1.00  # the rest turn out dearer than the pilot

    code, shown = await evaluate(backend, approve_cost=2.00)

    assert code == 3
    assert backend.calls == 7
    assert "approved amount" in shown
    assert len(records()) == 7


async def test_an_unknown_price_cannot_be_approved(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=10)

    def unpriced(text, server):
        return BackendReply(stop="refusal", cost_usd=None)

    backend = fake_backend(cost=None, answer=unpriced)
    await evaluate(backend, limit=5)

    code, shown = await evaluate(backend, approve_cost=1000)

    assert (code, backend.calls) == (3, 5)
    assert "not known" in shown


async def test_a_stopping_error_ends_the_run(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=2)
    backend = fake_backend(answer=lambda text, server: StopRun("invented: rate_limit"))

    with pytest.raises(StopRun):
        await evaluate(backend)

    assert backend.calls == 1
    assert records() == []


async def test_backends_never_share_a_file_or_a_pilot(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=10)
    api = fake_backend("api", "1.0")
    await evaluate(api, limit=5)
    claude_code = fake_backend("claude-code", "2.1.358")

    code, shown = await evaluate(claude_code)
    assert (code, claude_code.calls) == (3, 0)
    assert "pilot" in shown

    await evaluate(claude_code, limit=5)
    newer = fake_backend("claude-code", "2.1.999")
    assert (await evaluate(newer))[0] == 3  # another version needs its own pilot

    names = result_files()
    assert len(names) == 2
    assert names[0].startswith("dev-B-api-")
    assert names[1].startswith("dev-B-claude-code-")

    code, shown = await evaluate(claude_code)
    assert "API-equivalent" in shown
    tables = report.build_summary(config.RESULTS_DIR)["tables"]
    assert [(t["backend"], t["backend_version"]) for t in tables] == [
        ("api", "1.0"),
        ("claude-code", "2.1.358"),
    ]


async def test_the_server_is_pinned_to_the_case(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=1)
    seen = []

    def answer(text, server):
        seen.append((text, server.env))
        return BackendReply(stop="refusal")

    await evaluate(fake_backend(answer=answer))

    for text, env in seen:
        assert env["PHISHSCOPE_TARGET_URL"] in text
        assert env["PHISHSCOPE_MODE"] == "replay"
        assert set(env) == {"PHISHSCOPE_MODE", "PHISHSCOPE_SNAPSHOT_DIR", "PHISHSCOPE_TARGET_URL"}


async def test_missing_evidence_stops_the_run(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=1)
    next((config.DATA_DIR / "snapshots").glob("*.json")).unlink()
    backend = fake_backend()

    with pytest.raises(DatasetError, match="snapshot"):
        await evaluate(backend)
    assert backend.calls == 0


def test_rule_baseline(make_dataset, tmp_path):
    rows = make_dataset(config.DATA_DIR, dev=1)
    snapshots = config.DATA_DIR / "snapshots"

    verdicts = {row["label"]: baseline.rule_verdict(row["url"], snapshots) for row in rows}

    assert verdicts == {"phishing": "phishing", "benign": "benign"}


def test_rule_without_evidence_counts_as_no_signal(tmp_path):
    assert baseline.rule_verdict("http://no-evidence.example/", tmp_path) == "benign"
    assert baseline.rule_verdict("http://paypal.account.example/", tmp_path) == "phishing"


async def test_rule_end_to_end_and_summary_holds_totals_only(
    make_dataset, evaluate, fake_backend, capsys
):
    make_dataset(config.DATA_DIR, dev=2, test=2)
    assert cli.main(["eval", "run", "--version", "rule", "--split", "test"]) == 0
    assert "test set" in capsys.readouterr().out
    model_text = "see http://planted.example/x for free text"

    def answer(text, server):
        verdict = {
            "verdict": "phishing",
            "confidence": "low",
            "evidence": [],
            "missing_evidence": [model_text],
            "recommended_action": model_text,
        }
        return BackendReply(stop="answered", output=json.dumps(verdict), fallback_ran=True)

    code, shown = await evaluate(fake_backend(answer=answer), "test")
    assert code == 0
    assert "test set" in shown
    assert cli.main(["eval", "report"]) == 0

    summary = json.loads((config.RESULTS_DIR / "summary.json").read_text())
    markdown = (config.RESULTS_DIR / "summary.md").read_text()
    (table,) = summary["tables"]
    assert table["split"] == "test"
    assert table["versions"]["A"] == "not run" and table["versions"]["C"] == "not run"
    assert table["versions"]["rule"]["phishing_caught"]["rate"] == 1.0
    assert table["versions"]["rule"]["wrongly_flagged"]["rate"] == 0.0
    assert table["versions"]["B"]["wrongly_flagged"]["rate"] == 1.0
    assert table["without_fallback_answers"]["B"] == "not run"
    assert table["comparisons"][0]["result"] == "no difference shown"
    assert summary["test_runs"] == {"B (api)": 1, "rule (local)": 1}
    assert "not run" in markdown and "no difference shown" in markdown
    assert "Without the cases a fallback model answered" in markdown

    both = markdown + json.dumps(summary)
    assert ".example" not in both and "http" not in both and "hxxp" not in both
    for case in load_cases(config.DATA_DIR / "labels.csv", "test"):
        assert case.case_id not in both and case.case_id[:8] not in both


def test_report_with_nothing_run():
    assert report.write_report(config.RESULTS_DIR, out=lambda text: None) == 0

    markdown = (config.RESULTS_DIR / "summary.md").read_text()
    assert "test split: backend api, not run" in markdown
    assert markdown.count("not run") > 10


def test_partial_runs_are_labelled(make_dataset):
    make_dataset(config.DATA_DIR, dev=4)
    assert cli.main(["eval", "run", "--version", "rule", "--split", "dev", "--limit", "3"]) == 0
    cli.main(["eval", "report"])

    assert "partial: split has 8" in (config.RESULTS_DIR / "summary.md").read_text()
