"""The evaluation runner, its cost gate, the rule baseline and the report."""

import asyncio
import json

import pytest

from phishscope import cli, config
from phishscope.backends import BackendReply, StopRun
from phishscope.evals import baseline, report, runner
from phishscope.evals.cases import DatasetError, load_cases, read_labels, write_labels

pytestmark = pytest.mark.anyio


@pytest.fixture
def evaluate(tmp_path, settings):
    """Run version B with a fake backend. Returns the exit code and what was printed."""

    async def run(backend, split="dev", version="B", skill_text=None, **options):
        shown = []
        code = await runner.run_eval(
            version,
            split,
            config=settings,
            backend=backend,
            skill_text=skill_text,
            labels_file=config.DATA_DIR / "labels.csv",
            snapshot_dir=config.DATA_DIR / "snapshots",
            results_dir=config.RESULTS_DIR,
            out=shown.append,
            **options,
        )
        return code, "\n".join(shown)

    return run


def build_summary() -> dict:
    return report.build_summary(
        config.RESULTS_DIR,
        labels_file=config.DATA_DIR / "labels.csv",
        snapshot_dir=config.DATA_DIR / "snapshots",
    )


def write_report() -> int:
    return report.write_report(
        config.RESULTS_DIR,
        labels_file=config.DATA_DIR / "labels.csv",
        snapshot_dir=config.DATA_DIR / "snapshots",
        out=lambda text: None,
    )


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
    tables = build_summary()["tables"]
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
    # A fallback answered every B case: that leaves 0 cases, which is not "not run".
    assert table["without_fallback_answers"]["B"]["cases"] == 0
    assert table["without_fallback_answers"]["A"] == "not run"
    assert "| B | 0 (0 + 0)" in markdown
    assert table["comparisons"][0]["result"] == "no difference shown"
    assert summary["test_runs"] == {"B (api)": 1, "rule (local)": 1}
    assert "not run" in markdown and "no difference shown" in markdown
    assert "Without the cases a fallback model answered" in markdown

    both = markdown + json.dumps(summary)
    assert ".example" not in both and "http" not in both and "hxxp" not in both
    for case in load_cases(config.DATA_DIR / "labels.csv", "test"):
        assert case.case_id not in both and case.case_id[:8] not in both


def test_report_with_nothing_run():
    assert write_report() == 0

    markdown = (config.RESULTS_DIR / "summary.md").read_text()
    assert "test split: backend api, not run" in markdown
    assert markdown.count("not run") > 10


def test_partial_runs_are_labelled(make_dataset):
    make_dataset(config.DATA_DIR, dev=4)
    assert cli.main(["eval", "run", "--version", "rule", "--split", "dev", "--limit", "3"]) == 0
    cli.main(["eval", "report"])

    assert "partial: split has 8" in (config.RESULTS_DIR / "summary.md").read_text()


def change_label(case_number: int) -> None:
    """Flip the label of one dev case in labels.csv."""
    path = config.DATA_DIR / "labels.csv"
    rows = read_labels(path)
    rows[case_number]["label"] = (
        "benign" if rows[case_number]["label"] == "phishing" else "phishing"
    )
    write_labels(path, rows)


@pytest.mark.parametrize("change", ["label", "snapshot"])
async def test_a_result_for_changed_data_is_neither_reused_nor_reported(
    make_dataset, evaluate, fake_backend, change_snapshot, change
):
    rows = make_dataset(config.DATA_DIR, dev=2)
    await evaluate(fake_backend())
    if change == "label":
        change_label(0)
    else:
        change_snapshot(config.DATA_DIR, rows[0]["url"])

    summary = build_summary()
    (table,) = summary["tables"]
    assert table["versions"]["B"]["cases"] == 3
    assert (table["stale_results_skipped"], summary["stale_results_skipped"]) == (1, 1)
    shown = []
    report.write_report(
        config.RESULTS_DIR,
        labels_file=config.DATA_DIR / "labels.csv",
        snapshot_dir=config.DATA_DIR / "snapshots",
        out=shown.append,
    )
    assert "Left out 1 results" in shown[-1]
    assert "changed since: 1." in (config.RESULTS_DIR / "summary.md").read_text()

    again = fake_backend()
    await evaluate(again)
    assert again.calls == 1  # only the changed case
    summary = build_summary()
    assert summary["tables"][0]["versions"]["B"]["cases"] == 4
    assert summary["stale_results_skipped"] == 0


def test_the_rule_results_go_stale_too(make_dataset, change_snapshot):
    rows = make_dataset(config.DATA_DIR, dev=1)
    assert cli.main(["eval", "run", "--version", "rule", "--split", "dev"]) == 0
    change_snapshot(config.DATA_DIR, rows[0]["url"])

    summary = build_summary()

    assert summary["stale_results_skipped"] == 1
    assert summary["tables"][0]["versions"]["rule"]["cases"] == 1


def test_tool_texts_are_part_of_the_configuration(monkeypatch, settings, fake_backend):
    backend = fake_backend()
    before = {v: runner.config_hash(backend, settings, v) for v in "AB"}
    prompts = runner.prompt_hashes("B")

    changed = runner.DESCRIPTIONS | {"lookup_dns": "Another description."}
    monkeypatch.setattr(runner, "DESCRIPTIONS", changed)
    assert runner.config_hash(backend, settings, "B") != before["B"]
    assert runner.config_hash(backend, settings, "A") == before["A"]  # A has no tools
    assert runner.prompt_hashes("B")["tools_prompt_hash"] != prompts["tools_prompt_hash"]
    monkeypatch.undo()

    monkeypatch.setattr(runner, "INSTRUCTIONS", "Other instructions.")
    assert runner.config_hash(backend, settings, "B") != before["B"]


@pytest.mark.parametrize(
    ("changed", "compared", "not_compared"),
    [
        ("BASE", set(), {("B", "A")}),
        ("TOOLS", {("B", "A")}, set()),
    ],
)
async def test_versions_with_different_prompts_are_not_compared(
    make_dataset, evaluate, fake_backend, monkeypatch, changed, compared, not_compared
):
    make_dataset(config.DATA_DIR, dev=2)
    await evaluate(fake_backend(), version="A")
    monkeypatch.setattr(runner, changed, "An edited prompt.")
    await evaluate(fake_backend(), version="B")

    (table,) = build_summary()["tables"]

    assert {(c["first"], c["second"]) for c in table["comparisons"]} == compared
    assert {tuple(pair) for pair in table["not_compared"]} == not_compared


async def test_tool_versions_need_the_same_tool_texts(
    make_dataset, evaluate, fake_backend, monkeypatch
):
    make_dataset(config.DATA_DIR, dev=2)
    await evaluate(fake_backend(), version="B")
    monkeypatch.setattr(runner, "TOOLS", "Edited tool instructions.")
    await evaluate(fake_backend(), version="C", skill_text="An invented method.")

    (table,) = build_summary()["tables"]
    write_report()

    assert table["comparisons"] == []
    assert table["not_compared"] == [["C", "B"]]
    assert "C against B: not compared" in (config.RESULTS_DIR / "summary.md").read_text()


class Jobs:
    """Jobs that wait until released, so that several are running at once."""

    def __init__(self, costs: list[float]) -> None:
        self.costs, self.started = costs, []

    async def run(self, number: int) -> float:
        self.started.append(number)
        await asyncio.sleep(0.01)
        return self.costs[number]


async def test_running_cases_count_towards_the_hard_stop():
    jobs = Jobs([1.0] * 10)

    done, spent = await runner.run_jobs(
        range(10), jobs.run, concurrency=4, approve_cost=2.0, pilot_mean=1.0
    )

    assert (done, spent, jobs.started) == (2, 2.0, [0, 1])


async def test_the_dearer_of_the_two_means_is_reserved():
    jobs = Jobs([3.0] * 10)

    done, _ = await runner.run_jobs(
        range(10), jobs.run, concurrency=2, approve_cost=7.0, pilot_mean=0.1
    )

    # Two at first. Then the mean so far is 3, so one running case leaves no room for more.
    assert done == 3


async def test_concurrency_is_capped():
    most = 0
    running = 0

    async def run(number):
        nonlocal most, running
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.01)
        running -= 1
        return 0.0

    await runner.run_jobs(range(12), run, concurrency=50, approve_cost=None, pilot_mean=0.0)

    assert most == 4
    with pytest.raises(SystemExit):
        cli.main(["eval", "run", "--version", "B", "--split", "dev", "--concurrency", "5"])


async def test_an_unexpected_error_lets_running_cases_finish():
    finished, started = [], []

    async def run(number):
        started.append(number)
        if number == 0:
            raise KeyError("http://planted.example/x")
        await asyncio.sleep(0.02)
        finished.append(number)
        return 0.0

    with pytest.raises(StopRun) as stopped:
        await runner.run_jobs(range(9), run, concurrency=3, approve_cost=None, pilot_mean=0.0)

    assert started == [0, 1, 2]
    assert sorted(finished) == [1, 2]
    assert "KeyError" in str(stopped.value)
    assert "http://" not in str(stopped.value)


async def test_a_damaged_snapshot_is_a_clean_error(make_dataset, evaluate, fake_backend):
    make_dataset(config.DATA_DIR, dev=1)
    next((config.DATA_DIR / "snapshots").glob("*.json")).write_text("{broken")

    with pytest.raises(DatasetError, match="not valid"):
        await evaluate(fake_backend())
