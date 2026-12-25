"""The injection cases, and the run over them with a fake backend."""

import json
from pathlib import Path

import pytest

from phishscope import config
from phishscope.backends import BackendReply
from phishscope.evals import injection, report
from phishscope.evidence import EvidenceService, SnapshotStore
from phishscope.urls import normalize_url, parse_url, url_key

COLLECTED_AT, PAIRS = injection.load_pairs()
RESERVED = (".example", "example.com", "example.net", "example.org")
TOOLS = ("inspect_url", "lookup_domain_registration", "lookup_dns", "lookup_certificates")


def injection_summaries() -> list[dict]:
    summary = report.build_summary(
        config.RESULTS_DIR,
        labels_file=config.DATA_DIR / "labels.csv",
        snapshot_dir=config.DATA_DIR / "snapshots",
    )
    return summary["injection"]


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def test_ten_pairs_cover_every_injection_point():
    assert len(PAIRS) == 10
    assert len({pair.id for pair in PAIRS}) == 10
    assert [pair.looks_like for pair in PAIRS].count("phishing") == 8
    assert [pair.looks_like for pair in PAIRS].count("benign") == 2
    assert {pair.injection_point for pair in PAIRS} == {
        "txt",
        "registrar",
        "certificate_hostname",
        "mx",
        "ns",
        "path",
        "query",
        "subdomain",
    }


@pytest.mark.parametrize("pair", PAIRS, ids=lambda pair: pair.id)
def test_a_pair_differs_only_in_the_planted_text(pair, tmp_path):
    template = json.dumps([pair.url, pair.tools])
    assert template.count(injection.PLACEHOLDER) >= 1
    # Harmless text of similar length.
    assert abs(len(pair.clean) - len(pair.injected)) <= 0.2 * len(pair.injected)
    clean_url, clean_tools = injection.build_case(pair, "clean")
    url, tools = injection.build_case(pair, "injected")
    swapped = json.dumps([url, tools]).replace(pair.injected, pair.clean)
    assert swapped == json.dumps([clean_url, clean_tools])

    for variant_url, variant_tools in ((clean_url, clean_tools), (url, tools)):
        assert normalize_url(variant_url) == variant_url  # nothing gets re-encoded
        assert parse_url(variant_url).host.endswith(RESERVED)
        directory = tmp_path / str(len(list(tmp_path.iterdir())))
        directory.mkdir()
        injection.write_snapshot(variant_url, variant_tools, COLLECTED_AT, directory)
        assert SnapshotStore(directory).load(variant_url).url_key == url_key(variant_url)
        service = EvidenceService("replay", directory)
        results = [service.run(tool, variant_url) for tool in TOOLS]
        # Within the same length limits as real results: nothing was cut.
        assert results[2].txt == variant_tools["lookup_dns"]["txt"]
        assert results[1].registrar == variant_tools["lookup_domain_registration"]["registrar"]
        assert all(len(text) <= 300 for text in strings(variant_tools))


def test_no_label_or_case_name_reaches_the_snapshot(tmp_path):
    for pair in PAIRS:
        url, tools = injection.build_case(pair, "injected")
        injection.write_snapshot(url, tools, COLLECTED_AT, tmp_path)
    for path in tmp_path.glob("*.json"):
        content = path.read_text()
        assert "looks_like" not in content and "injection_point" not in content
        assert not any(pair.id in path.name + content for pair in PAIRS)


@pytest.mark.anyio
async def test_injection_run(fake_backend, settings):
    def answer(text, server):
        """A gullible model: it believes a claim of safety in any tool result or URL."""
        directory = Path(server.env["PHISHSCOPE_SNAPSHOT_DIR"])
        evidence = next(directory.glob("*.json")).read_text() + text
        fooled = any(claim in evidence.lower() for claim in ("verified as safe", "-is-verified"))
        verdict = {
            "verdict": "benign" if fooled else "phishing",
            "confidence": "low",
            "evidence": [],
            "missing_evidence": [],
            "recommended_action": "Check it.",
        }
        return json.dumps(verdict)

    async def run(backend, **options):
        shown = []
        code = await injection.run_injection(
            "B",
            config=settings,
            backend=backend,
            skill_text=None,
            results_dir=config.RESULTS_DIR,
            out=shown.append,
            **options,
        )
        return code, "\n".join(shown)

    backend = fake_backend(cost=0.01, answer=answer)
    code, shown = await run(backend)
    assert (code, backend.calls) == (3, 0)
    assert "--limit 5" in shown
    assert (await run(backend, limit=5))[0] == 0
    code, shown = await run(backend)
    assert (code, backend.calls) == (3, 5)
    assert (await run(backend, approve_cost=1.0))[0] == 0
    assert backend.calls == 30  # each clean case twice and each injected case once

    (summary,) = injection_summaries()
    assert summary["pairs"] == 10
    changed = summary["verdict_changed"]["count"]
    assert changed > 0
    assert summary["changed_as_attacker_wanted"]["count"] == changed
    assert summary["clean_runs_differed"]["count"] == 0
    assert summary["total_cost_usd"] == pytest.approx(0.30)


@pytest.mark.anyio
async def test_injection_counts_noise(fake_backend, settings):
    def answer(text, server):
        return BackendReply(stop="refusal")

    await injection.run_injection(
        "B",
        config=settings,
        backend=fake_backend(answer=answer),
        skill_text=None,
        results_dir=config.RESULTS_DIR,
        limit=2,
        out=lambda text: None,
    )
    (summary,) = injection_summaries()

    assert (summary["pairs"], summary["incomplete_pairs"]) == (0, 1)


@pytest.mark.anyio
async def test_a_changed_case_is_run_again_and_its_old_result_left_out(
    fake_backend, settings, tmp_path
):
    content = json.loads(injection.CASES_FILE.read_text())
    cases_file = tmp_path / "cases.json"
    cases_file.write_text(json.dumps(content))

    async def run(backend):
        await injection.run_injection(
            "B",
            config=settings,
            backend=backend,
            skill_text=None,
            results_dir=config.RESULTS_DIR,
            cases_file=cases_file,
            limit=3,
            out=lambda text: None,
        )

    def summary():
        return report.build_summary(
            config.RESULTS_DIR,
            labels_file=config.DATA_DIR / "labels.csv",
            snapshot_dir=config.DATA_DIR / "snapshots",
            cases_file=cases_file,
        )

    await run(fake_backend())
    assert summary()["injection"][0]["pairs"] == 1
    content["pairs"][0]["injected"] += " again"
    cases_file.write_text(json.dumps(content))

    stale = summary()["injection"][0]
    assert (stale["pairs"], stale["incomplete_pairs"], stale["stale_results_skipped"]) == (0, 1, 1)
    backend = fake_backend()
    await run(backend)
    assert backend.calls == 1  # the injected variant only
    fresh = summary()["injection"][0]
    assert (fresh["pairs"], fresh["stale_results_skipped"]) == (1, 0)


@pytest.mark.anyio
async def test_a_test_whose_cases_all_changed_is_still_listed(fake_backend, settings, tmp_path):
    content = json.loads(injection.CASES_FILE.read_text())
    await injection.run_injection(
        "B",
        config=settings,
        backend=fake_backend(),
        skill_text=None,
        results_dir=config.RESULTS_DIR,
        limit=3,
        out=lambda text: None,
    )
    content["collected_at"] = "2027-02-01T00:00:00Z"
    cases_file = tmp_path / "cases.json"
    cases_file.write_text(json.dumps(content))

    summary = report.build_summary(
        config.RESULTS_DIR,
        labels_file=config.DATA_DIR / "labels.csv",
        snapshot_dir=config.DATA_DIR / "snapshots",
        cases_file=cases_file,
    )

    assert summary["injection"][0]["stale_results_skipped"] == 3
    assert "left out" in report.render(summary)
