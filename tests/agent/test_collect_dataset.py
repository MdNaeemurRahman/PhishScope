"""The collection script with invented feed text and a mocked download."""

import base64
import importlib.util
from collections import Counter

import httpx2
import pytest

from phishscope import config
from phishscope.evals.cases import read_labels, write_labels
from phishscope.urls import site_key, url_key

spec = importlib.util.spec_from_file_location(
    "collect_dataset", config.PROJECT_ROOT / "scripts" / "collect_dataset.py"
)
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)

RAW_FEED = "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt"
TRANCO_DOWNLOAD = "https://tranco-list.eu/download/INVENTED/1000000"
EMAIL_URLS = [
    "http://mail-a.example/login?user=someone@victim.example",
    "http://mail-b.example/login?user=someone%40victim.example",
    "http://mail-c.example/#" + base64.b64encode(b"someone@victim.example").decode(),
]
FEED = [
    "http://login-alpha.example/a",
    "http://login-alpha.example/another-page-of-the-same-site",
    "http://www.login-alpha.example/",
    *EMAIL_URLS,
    "not a url",
    "http://login-beta.example/b",
    "http://login-gamma.example/c",
    "http://login-delta.example/d",
]
RANKS = "1,famous.example\r\n50000,shop-one.example\r\n999999,shop-two.example\r\n"
RANKS += "1000001,beyond.example\r\n75000,shop-three.example\r\n"


class Web:
    def __init__(self, routes):
        self.routes, self.requested = routes, []
        self.client = httpx2.Client(transport=httpx2.MockTransport(self.handle))

    def handle(self, request):
        url = str(request.url)
        self.requested.append(url)
        status, value = self.routes[url]
        if status == 302:
            return httpx2.Response(302, headers={"location": value})
        return httpx2.Response(status, text=value)


def routes(**changes):
    return {
        script.OPENPHISH_FEED: (302, RAW_FEED),
        RAW_FEED: (200, "\n".join(FEED)),
        script.TRANCO_LIST: (200, f'{{"download": "{TRANCO_DOWNLOAD}"}}'),
        TRANCO_DOWNLOAD: (200, RANKS),
    } | changes


def run(*arguments, web=None, ask=input):
    shown = []
    code = script.main(
        list(arguments),
        data_dir=config.DATA_DIR,
        client=web.client if web else None,
        ask=ask,
        out=shown.append,
    )
    return code, "\n".join(shown)


def labels() -> list[dict]:
    return read_labels(config.DATA_DIR / "labels.csv")


def row(url, label, **fields):
    blank = {"source": "invented", "category": "", "split": "", "reviewed": "", "notes": ""}
    return {"case_id": url_key(url), "url": url, "label": label} | blank | fields


@pytest.mark.parametrize(
    "arguments",
    [["candidates"], ["candidates", "--accept-openphish-terms", "--phishing-file", "x"]],
    ids=["no terms", "both sources"],
)
def test_the_feed_needs_the_terms_flag(arguments):
    with pytest.raises(SystemExit):
        script.main(arguments, data_dir=config.DATA_DIR)


def test_candidates_from_the_feed():
    config.DATA_DIR.mkdir()
    (config.DATA_DIR / "benign_candidates.csv").write_text(
        "url,category\nhttps://bakery.example/login,login page\n"
        "https://login-beta.example/,same site as a phishing URL\n"
    )
    web = Web(routes())

    code, shown = run("candidates", "--accept-openphish-terms", "--per-class", "3", web=web)

    assert code == 0, shown
    rows = labels()
    phishing = [r["url"] for r in rows if r["label"] == "phishing"]
    assert phishing == [
        "http://login-alpha.example/a",
        "http://login-beta.example/b",
        "http://login-gamma.example/c",
    ]
    benign = {r["url"]: (r["source"], r["category"]) for r in rows if r["label"] == "benign"}
    assert benign["https://bakery.example/login"] == ("owner", "login page")
    tranco = [url for url, (source, _) in benign.items() if source == "tranco"]
    assert len(benign) == 3 and len(tranco) == 2
    assert all(url.startswith("https://shop-") for url in tranco)
    assert all(r["case_id"] == url_key(r["url"]) and not r["split"] for r in rows)
    assert "victim" not in str(rows)
    assert len({site_key(r["url"]) for r in rows}) == len(rows)
    assert web.requested == [script.OPENPHISH_FEED, RAW_FEED, script.TRANCO_LIST, TRANCO_DOWNLOAD]


def test_email_addresses_are_recognised():
    assert all(script.holds_email(url) for url in EMAIL_URLS)
    assert not script.holds_email("http://login-alpha.example/path/abcdefabcdefabcdef?x=1")


def test_only_the_two_feed_hosts_are_allowed():
    web = Web(routes(**{script.OPENPHISH_FEED: (302, "https://elsewhere.example/feed.txt")}))

    code, shown = run("candidates", "--accept-openphish-terms", web=web)

    assert code == 2
    assert "Refusing" in shown
    assert web.requested == [script.OPENPHISH_FEED]
    assert labels() == []


@pytest.mark.parametrize("target", ["http://raw.githubusercontent.com/x", "https://evil.example/"])
def test_redirects_must_stay_https_on_allowed_hosts(target):
    web = Web(routes(**{script.OPENPHISH_FEED: (302, target)}))

    assert run("candidates", "--accept-openphish-terms", web=web)[0] == 2
    assert web.requested == [script.OPENPHISH_FEED]


@pytest.mark.parametrize(
    "content",
    ["http://from-file.example/a\nhxxp://defanged[.]example/b\n", None],
    ids=["lines", "csv"],
)
def test_own_phishing_file_never_contacts_openphish(tmp_path, content):
    path = tmp_path / "mine.csv"
    path.write_text(
        content or "id,url\n1,http://from-file.example/a\n2,http://defanged.example/b\n"
    )
    web = Web(routes())

    code, _ = run("candidates", "--phishing-file", str(path), "--source-name", "my list", web=web)

    assert code == 0
    assert [r["source"] for r in labels() if r["label"] == "phishing"] == ["my list"] * 2
    assert not any("openphish" in url or "githubusercontent" in url for url in web.requested)


def test_a_file_needs_a_source_name(tmp_path):
    path = tmp_path / "mine.txt"
    path.write_text("http://from-file.example/a\n")

    assert run("candidates", "--phishing-file", str(path), web=Web(routes()))[0] == 2


def reviewed_rows(per_class=45) -> list[dict]:
    rows = [
        row(f"http://{label}-{number}.example/", label, reviewed="yes")
        for label in ("phishing", "benign")
        for number in range(per_class)
    ]
    # Two more pages of the first phishing site: they must land together.
    rows[1] = row("http://a.phishing-0.example/", "phishing", reviewed="yes")
    rows[2] = row("http://b.phishing-0.example/", "phishing", reviewed="yes")
    return rows


def test_split_is_balanced_grouped_and_happens_once():
    write_labels(config.DATA_DIR / "labels.csv", reviewed_rows())

    code, shown = run("split", "--seed", "7")

    assert code == 0, shown
    rows = labels()
    sizes = Counter((r["split"], r["label"]) for r in rows)
    assert sizes[("dev", "phishing")] == sizes[("dev", "benign")] == 10
    assert sizes[("test", "phishing")] == sizes[("test", "benign")] == 30
    assert len({r["split"] for r in rows if site_key(r["url"]) == "phishing-0.example"}) == 1

    code, shown = run("split", "--seed", "8")
    assert code == 2
    assert "already split" in shown
    assert labels() == rows
    assert run("candidates", "--accept-openphish-terms", web=Web(routes()))[0] == 2


@pytest.mark.parametrize(
    ("label", "how_many"), [("benign", 1), ("phishing", 26)], ids=["a benign", "phishing"]
)
def test_split_needs_the_review(label, how_many):
    rows = reviewed_rows()
    for unreviewed in [r for r in rows if r["label"] == label][:how_many]:
        unreviewed["reviewed"] = ""
    write_labels(config.DATA_DIR / "labels.csv", rows)

    code, shown = run("split", "--seed", "1")

    assert code == 2
    assert "Review first" in shown


def test_split_needs_enough_of_each_class():
    write_labels(config.DATA_DIR / "labels.csv", reviewed_rows(per_class=30))

    assert run("split", "--seed", "1")[0] == 2
    assert not any(r["split"] for r in labels())


def test_snapshot_review_and_status():
    # Reserved names are never looked up, so this stays offline.
    write_labels(
        config.DATA_DIR / "labels.csv",
        [
            row("http://login-alpha.example/a", "phishing"),
            row("http://login-beta.example/", "phishing"),
            row("https://bakery.example/", "benign"),
        ],
    )

    code, shown = run("snapshot")
    assert code == 0
    assert "hxxp://login-alpha[.]example/a" in shown
    assert "http://" not in shown
    assert len(list((config.DATA_DIR / "snapshots").glob("*.json"))) == 3
    assert run("snapshot", "--retry-errors")[0] == 0

    answers = iter(["?", "y", "looks right", "f", "", "d"])
    code, shown = run("review", ask=lambda prompt: next(answers))
    assert code == 0
    assert "not_applicable" in shown
    assert "http://" not in shown and "login-alpha.example" not in shown
    rows = labels()
    assert [(r["url"], r["label"], r["reviewed"], r["notes"]) for r in rows] == [
        ("http://login-alpha.example/a", "phishing", "yes", "looks right"),
        ("https://bakery.example/", "phishing", "yes", ""),
    ]

    code, shown = run("status")
    assert code == 0
    assert "phishing: 2 URLs, 2 reviewed" in shown
    assert "benign: 0 URLs" in shown
    assert "50% with a path" in shown


def encoded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


ADDRESS = b"someone@victim.example"


@pytest.mark.parametrize("prefix", ["x", "xy", "xyz", "wxyz", "session99"])
def test_base64_with_letters_joined_in_front(prefix):
    assert script.holds_email(f"http://mail.example/a/{prefix}{encoded(ADDRESS)}")


@pytest.mark.parametrize(
    "url",
    [
        f"http://mail.example/?e={ADDRESS.hex()}",
        f"http://mail.example/?e={ADDRESS.hex().upper()}",
        f"http://mail.example/?e=f{ADDRESS.hex()}",
        "http://mail.example/?u=someone%2540victim.example",
        "http://mail.example/?u=someone%25252540victim.example",
        f"http://mail.example/#{base64.b64encode(b'ab?someone@victim.example').decode()}",
    ],
    ids=["hex", "upper hex", "hex with a prefix", "twice", "four times", "base64 with a slash"],
)
def test_other_ways_of_hiding_an_address(url):
    assert script.holds_email(url)


def test_review_cannot_change_labels_or_members_after_the_split():
    write_labels(
        config.DATA_DIR / "labels.csv",
        [
            row("http://login-alpha.example/a", "phishing", split="dev"),
            row("https://bakery.example/", "benign", split="test"),
        ],
    )
    asked = []
    answers = iter(["f", "d", "y", "a note", "d", "s"])

    def ask(prompt):
        asked.append(prompt)
        return next(answers)

    code, shown = run("review", ask=ask)

    assert code == 0
    assert shown.count("already split") == 3
    assert "[d]" not in "".join(asked) and "[f]" not in "".join(asked)
    assert [(r["label"], r["split"], r["reviewed"], r["notes"]) for r in labels()] == [
        ("phishing", "dev", "yes", "a note"),
        ("benign", "test", "", ""),
    ]


@pytest.mark.parametrize(
    "reply",
    ["<html>busy</html>", "[]", '{"other": 1}', '{"download": 7}', "[" * 200_000],
    ids=["not JSON", "a list", "no download", "not text", "too deep"],
)
def test_a_strange_tranco_reply_is_a_clean_error(reply):
    web = Web(routes(**{script.TRANCO_LIST: (200, reply)}))

    code, shown = run("candidates", "--accept-openphish-terms", web=web)

    assert code == 2
    assert "Tranco did not answer" in shown
    assert labels() == []
