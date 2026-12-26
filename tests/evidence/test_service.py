"""Modes, ages, snapshots, target pinning, and what leaves the machine."""

import json
from datetime import UTC, date, datetime, timedelta

import httpx2
import pytest
from pydantic import ValidationError

from phishscope.contracts import DnsRecords
from phishscope.evidence import EvidenceService, SnapshotStore, collect_snapshot, service
from phishscope.evidence.certificates import CertificateSummary, CrtShLookup
from phishscope.evidence.dns_records import DnsLookup
from phishscope.evidence.errors import EvidenceError
from phishscope.evidence.registration import RdapLookup, RegistrationRecord
from phishscope.evidence.service import Fetchers
from phishscope.urls import InvalidUrl, url_key

URL = "http://login.example.com/verify"
LOOKUPS = ("lookup_domain_registration", "lookup_dns", "lookup_certificates")
COLLECTED = datetime(2026, 3, 11, 9, 0, tzinfo=UTC)


class Clock:
    def __init__(self, moment=COLLECTED):
        self.moment = moment

    def __call__(self):
        return self.moment


class Fake:
    """Canned lookups that count their calls. Set `errors[name]` to make one fail."""

    def __init__(self):
        self.calls = []
        self.errors = {}

    def _call(self, name, result):
        self.calls.append(name)
        if name in self.errors:
            raise EvidenceError(self.errors[name], f"{name} failed")
        return result

    def fetchers(self):
        return Fetchers(
            registration=lambda domain: self._call(
                "registration", RegistrationRecord(date(2026, 3, 1), "Invented Registrar")
            ),
            dns=lambda host, domain: self._call("dns", dns_result(host, domain)),
            certificates=lambda domain: self._call(
                "certificates",
                CertificateSummary(1, date(2026, 3, 6), "CN=Invented CA", [], 0),
            ),
        )


def dns_result(host, domain):
    return DnsRecords(
        queried_host=host,
        queried_domain=domain,
        host_exists=True,
        a=["192.0.2.1"],
        mx=[],
        ns=[],
        txt=[],
        failed_types=[],
        as_of=None,
    )


def code_of(evidence, tool, url=URL):
    with pytest.raises(EvidenceError) as raised:
        evidence.run(tool, url)
    return raised.value.code


def record(tmp_path, fake, **options):
    return EvidenceService("record", tmp_path, fetchers=fake.fetchers(), **options)


def test_live_stores_nothing_and_counts_ages_from_today(tmp_path):
    fake = Fake()
    live = EvidenceService("live", tmp_path, fetchers=fake.fetchers(), now=Clock())
    registration = live.run("lookup_domain_registration", URL)
    assert (registration.age_days, registration.as_of) == (10, date(2026, 3, 11))
    assert registration.queried_domain == "example.com"
    assert registration.applies_to == "site"
    assert live.run("lookup_certificates", URL).first_seen_days == 5
    assert live.run("lookup_dns", URL).queried_host == "login.example.com"
    assert list(tmp_path.iterdir()) == []


def test_shared_hosting_is_marked_as_platform():
    live = EvidenceService("live", fetchers=Fake().fetchers())
    url = "https://someone.github.io/page"
    for tool in ("lookup_domain_registration", "lookup_certificates"):
        result = live.run(tool, url)
        assert (result.applies_to, result.queried_domain) == ("platform", "github.io")
    records = live.run("lookup_dns", url)
    assert (records.queried_host, records.queried_domain) == ("someone.github.io", "github.io")


def test_record_then_replay_gives_equal_results(tmp_path):
    fake = Fake()
    clock = Clock()
    recorder = record(tmp_path, fake, now=clock)
    recorded = {tool: recorder.run(tool, URL) for tool in LOOKUPS}
    assert [recorder.run(tool, URL) for tool in LOOKUPS] == list(recorded.values())
    assert fake.calls == ["registration", "dns", "certificates"]

    clock.moment += timedelta(days=365)
    replay = EvidenceService("replay", tmp_path, now=clock)
    for tool in LOOKUPS:
        assert replay.run(tool, URL) == recorded[tool]
    # A year later, ages still count from the collection date.
    assert replay.run("lookup_domain_registration", URL).age_days == 10
    assert replay.run("lookup_certificates", URL).first_seen_days == 5
    assert replay.run("lookup_certificates", URL).as_of == date(2026, 3, 11)


def test_snapshot_file_format(tmp_path):
    record(tmp_path, Fake(), now=Clock()).run("lookup_domain_registration", URL)
    [path] = tmp_path.iterdir()
    assert path.name == f"{url_key(URL)}.json"
    saved = json.loads(path.read_text())
    assert set(saved) == {"schema_version", "url_key", "url", "collected_at", "tools"}
    assert (saved["schema_version"], saved["url"]) == (1, URL)
    assert saved["collected_at"] == "2026-03-11T09:00:00Z"
    entry = saved["tools"]["lookup_domain_registration"]
    assert set(entry) == {"status", "fetched_at", "elapsed_ms", "data"}
    assert entry["data"]["age_days"] is None
    assert entry["data"]["as_of"] is None
    assert entry["data"]["registered_on"] == "2026-03-01"


def test_replay_builds_no_fetchers(tmp_path, monkeypatch):
    def refuse():
        raise AssertionError("replay built a fetcher")

    monkeypatch.setattr(service, "default_fetchers", refuse)
    replay = EvidenceService("replay", tmp_path)
    assert code_of(replay, "lookup_dns") == "no_snapshot"
    assert replay.run("inspect_url", URL).host == "login.example.com"


def test_replay_of_a_missing_entry(tmp_path):
    record(tmp_path, Fake()).run("lookup_dns", URL)
    replay = EvidenceService("replay", tmp_path)
    assert code_of(replay, "lookup_certificates") == "no_snapshot"


def test_stored_errors_replay_and_can_be_retried(tmp_path):
    fake = Fake()
    fake.errors = {"certificates": "timeout", "registration": "not_found"}
    clock = Clock()
    store = SnapshotStore(tmp_path)
    collect_snapshot(URL, store, fetchers=fake.fetchers(), now=clock)

    replay = EvidenceService("replay", tmp_path)
    with pytest.raises(EvidenceError) as raised:
        replay.run("lookup_certificates", URL)
    assert (raised.value.code, raised.value.message) == ("timeout", "certificates failed")
    assert code_of(replay, "lookup_domain_registration") == "not_found"

    fake.errors, fake.calls = {}, []
    clock.moment += timedelta(days=2)
    collect_snapshot(URL, store, fetchers=fake.fetchers(), now=clock)
    assert fake.calls == []  # errors are kept unless a retry is asked for

    snapshot = collect_snapshot(URL, store, retry_errors=True, fetchers=fake.fetchers(), now=clock)
    assert fake.calls == ["certificates"]  # "not_found" is an answer, not a passing failure
    assert snapshot.collected_at == COLLECTED
    assert snapshot.tools["lookup_certificates"].fetched_at == clock.moment
    # Fetched two days after the others, so dated and aged from then.
    certificates = replay.run("lookup_certificates", URL)
    assert (certificates.first_seen_days, certificates.as_of) == (7, date(2026, 3, 13))


def test_collect_snapshot_normalises_and_rejects_bad_urls(tmp_path):
    store = SnapshotStore(tmp_path)
    snapshot = collect_snapshot(
        "hxxp://login[.]example[.]com/verify", store, fetchers=Fake().fetchers()
    )
    assert snapshot.url == URL
    assert sorted(snapshot.tools) == sorted(LOOKUPS)
    assert store.load(URL) == snapshot
    with pytest.raises(InvalidUrl):
        collect_snapshot("not a url", store, fetchers=Fake().fetchers())


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": 2},
        {"url_key": "0" * 32},
        {"url": "http://other.example.com/"},
        {"label": "phishing"},
        {"source": "somewhere"},
        {"split": "test"},
        {"tools": {"label": {}}},
    ],
)
def test_wrong_or_labelled_snapshots_are_rejected(tmp_path, change):
    store = SnapshotStore(tmp_path)
    collect_snapshot(URL, store, fetchers=Fake().fetchers())
    path = tmp_path / f"{url_key(URL)}.json"
    path.write_text(json.dumps(json.loads(path.read_text()) | change))
    with pytest.raises(ValueError):
        store.load(URL)


@pytest.mark.parametrize("where", ["entry", "data"])
def test_label_inside_an_entry_is_rejected(tmp_path, where):
    store = SnapshotStore(tmp_path)
    collect_snapshot(URL, store, fetchers=Fake().fetchers())
    path = tmp_path / f"{url_key(URL)}.json"
    saved = json.loads(path.read_text())
    entry = saved["tools"]["lookup_dns"]
    (entry if where == "entry" else entry["data"])["label"] = "phishing"
    path.write_text(json.dumps(saved))
    with pytest.raises(ValidationError):
        store.load(URL)


def test_saving_leaves_no_temporary_file(tmp_path):
    collect_snapshot(URL, SnapshotStore(tmp_path), fetchers=Fake().fetchers())
    assert [path.suffix for path in tmp_path.iterdir()] == [".json"]


@pytest.mark.parametrize(
    "url",
    [
        "http://192.0.2.7/",
        "http://2130706433/",
        "http://[::1]/",
        "http://app.localhost/",
        "http://printer.local/",
        "http://db.internal/",
        "http://a.test/",
        "http://a.invalid/",
        "http://a.example/",
        "http://abc.onion/",
        "http://router.home.arpa/",
    ],
)
@pytest.mark.parametrize("tool", LOOKUPS)
def test_local_names_and_addresses_are_never_looked_up(tool, url):
    fake = Fake()
    live = EvidenceService("live", fetchers=fake.fetchers())
    assert code_of(live, tool, url) == "not_applicable"
    assert fake.calls == []
    assert live.run("inspect_url", url).host


def test_public_suffix_as_host_has_no_registration():
    fake = Fake()
    live = EvidenceService("live", fetchers=fake.fetchers())
    assert code_of(live, "lookup_domain_registration", "http://co.uk/") == "not_applicable"
    assert fake.calls == []


def test_invalid_url(tmp_path):
    for mode in ("live", "record", "replay"):
        evidence = EvidenceService(mode, tmp_path, fetchers=Fake().fetchers())
        for tool in ("inspect_url", "lookup_dns"):
            assert code_of(evidence, tool, "file:///etc/passwd") == "invalid_url"


def test_bad_settings(tmp_path):
    with pytest.raises(ValueError):
        EvidenceService("offline", tmp_path)
    with pytest.raises(ValueError):
        EvidenceService("replay")


def test_target_pinning():
    fake = Fake()
    pinned = EvidenceService(
        "live", target_url="hxxp://login[.]example[.]com/verify", fetchers=fake.fetchers()
    )
    assert pinned.run("inspect_url", "HTTP://LOGIN.example.com:80/verify")
    assert pinned.run("lookup_dns", URL)
    fake.calls = []
    for tool in ("inspect_url", *LOOKUPS):
        for other in (
            "http://attacker.example.net/",
            "http://login.example.com/other",
            "https://login.example.com/verify",
        ):
            assert code_of(pinned, tool, other) == "outside_target"
    assert fake.calls == []


def test_only_lookup_services_are_contacted_and_only_with_the_domain():
    """The path, query, fragment and userinfo of the URL never leave the machine."""
    requests = []
    names = []

    def handle(request):
        requests.append(request)
        if request.url.host == "data.iana.org":
            bootstrap = {"services": [[["com"], ["https://rdap.example/"]]]}
            return httpx2.Response(200, json=bootstrap)
        return httpx2.Response(200, json=[] if request.url.host == "crt.sh" else {})

    class Resolver:
        def resolve(self, name, record_type, **options):
            names.append(name.to_text())
            return []

    transport = httpx2.MockTransport(handle)
    fetchers = Fetchers(
        registration=RdapLookup(transport),
        dns=DnsLookup(Resolver()),
        certificates=CrtShLookup(transport, sleep=lambda _: None),
    )
    url = "https://SECRETUSER:SECRETPASS@www.example.com:8443/SECRETPATH?q=SECRETQUERY#SECRETFRAG"
    live = EvidenceService("live", fetchers=fetchers)
    for tool in LOOKUPS:
        live.run(tool, url)

    assert [str(request.url) for request in requests] == [
        "https://data.iana.org/rdap/dns.json",
        "https://rdap.example/domain/example.com",
        "https://crt.sh/?q=example.com&output=json",
        "https://crt.sh/?q=example.com&output=json",  # asked again after an empty list
    ]
    for request in requests:
        assert request.method == "GET"
        assert "secret" not in str(request.url).lower()
        assert "secret" not in str(request.headers).lower()
        assert "authorization" not in request.headers
    assert names == ["www.example.com.", "example.com.", "example.com.", "example.com."]


@pytest.mark.parametrize(
    ("target", "asked"),
    [
        ("https://example.com", "https://example.com/"),
        ("https://example.com/", "https://example.com"),
    ],
)
def test_pin_ignores_the_slash_of_an_empty_path(target, asked):
    pinned = EvidenceService("live", target_url=target, fetchers=Fake().fetchers())
    assert pinned.run("lookup_dns", asked)


def test_a_retried_result_never_has_a_negative_age(tmp_path):
    fake = Fake()
    fake.errors = {"registration": "timeout"}
    clock = Clock(datetime(2026, 2, 1, 9, 0, tzinfo=UTC))
    store = SnapshotStore(tmp_path)
    collect_snapshot(URL, store, fetchers=fake.fetchers(), now=clock)

    # The domain (registered 1 March) did not exist yet when the snapshot was started.
    fake.errors, clock.moment = {}, COLLECTED
    collect_snapshot(URL, store, retry_errors=True, fetchers=fake.fetchers(), now=clock)

    replay = EvidenceService("replay", tmp_path)
    registration = replay.run("lookup_domain_registration", URL)
    assert (registration.age_days, registration.as_of) == (10, date(2026, 3, 11))
    assert replay.run("lookup_dns", URL).as_of == date(2026, 2, 1)


@pytest.mark.parametrize("field", ["collected_at", "fetched_at"])
def test_snapshot_times_need_a_timezone(tmp_path, field):
    store = SnapshotStore(tmp_path)
    collect_snapshot(URL, store, fetchers=Fake().fetchers(), now=Clock())
    path = tmp_path / f"{url_key(URL)}.json"
    saved = json.loads(path.read_text())
    holder = saved if field == "collected_at" else saved["tools"]["lookup_dns"]
    holder[field] = "2026-03-11T09:00:00"
    path.write_text(json.dumps(saved))
    with pytest.raises(ValidationError):
        store.load(URL)
