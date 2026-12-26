"""The three network lookups, against mock HTTP transports and a fake resolver."""

import json
from datetime import date

import dns.exception
import dns.rdata
import dns.resolver
import httpx2
import pytest

from phishscope.contracts import CertificateInfo, DnsRecords, RegistrationInfo
from phishscope.evidence import certificates, dns_records, registration
from phishscope.evidence.certificates import CrtShLookup
from phishscope.evidence.dns_records import DnsLookup
from phishscope.evidence.errors import EvidenceError
from phishscope.evidence.http import https_get
from phishscope.evidence.registration import RdapLookup
from phishscope.evidence.service import EvidenceService, Fetchers

BOOTSTRAP = {
    "services": [
        [["com", "net", "org"], ["http://insecure.example/", "https://rdap.example/v1/"]],
        [["zz"], ["http://insecure.example/"]],
    ]
}
RDAP_ANSWER = {
    "events": [
        {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "2025-03-04T23:30:00-02:00"},
    ],
    "entities": [
        {"roles": ["abuse"]},
        {
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [["version", {}, "text", "4.0"], ["fn", {}, "text", "Invented Registrar"]],
            ],
        },
    ],
}
CERTIFICATES = [
    {
        "issuer_name": "CN=Old CA",
        "serial_number": "01",
        "common_name": "example.com",
        "name_value": "example.com\nwww.example.com",
        "not_before": "2020-05-06T07:08:09",
    },
    {
        "issuer_name": "CN=New CA",
        "serial_number": "02",
        "common_name": "Example Organisation",
        "name_value": "*.example.com\nadmin@example.com",
        "not_before": "2026-02-03T00:00:00",
    },
    # The precertificate of the row above.
    {
        "issuer_name": "CN=New CA",
        "serial_number": "02",
        "name_value": "*.example.com",
        "not_before": "2026-02-03T00:00:00",
    },
]


def rdap(answer, seen=None):
    """An RdapLookup whose domain query gets `answer`: a Response or an exception."""

    def handle(request):
        if seen is not None:
            seen.append(str(request.url))
        if request.url.host == "data.iana.org":
            return httpx2.Response(200, json=BOOTSTRAP)
        if isinstance(answer, Exception):
            raise answer
        return answer

    return RdapLookup(httpx2.MockTransport(handle))


def crtsh(*answers, sleeps=None):
    remaining = list(answers)

    def handle(request):
        answer = remaining.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    record = (sleeps if sleeps is not None else []).append
    return CrtShLookup(httpx2.MockTransport(handle), sleep=record)


def code_of(call):
    with pytest.raises(EvidenceError) as raised:
        call()
    return raised.value.code


def test_rdap_success_and_bootstrap_is_loaded_once():
    seen = []
    lookup = rdap(httpx2.Response(200, json=RDAP_ANSWER), seen)
    record = lookup("example.com")
    lookup("example.net")
    assert record.registered_on == date(2025, 3, 5)  # converted to UTC
    assert record.registrar == "Invented Registrar"
    assert seen == [
        "https://data.iana.org/rdap/dns.json",
        "https://rdap.example/v1/domain/example.com",
        "https://rdap.example/v1/domain/example.net",
    ]


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (httpx2.Response(404), "not_found"),
        (httpx2.Response(429), "rate_limited"),
        (httpx2.Response(500), "unavailable"),
        (httpx2.Response(503), "unavailable"),
        (httpx2.Response(302, headers={"Location": "https://other.example/"}), "unavailable"),
        (httpx2.Response(200, content=b"<html>"), "unavailable"),
        (httpx2.Response(200, json=["not an object"]), "unavailable"),
        (httpx2.Response(200, content=b" " * (registration.MAX_BYTES + 1)), "unavailable"),
        (httpx2.ReadTimeout("slow"), "timeout"),
        (httpx2.ConnectError("refused"), "unavailable"),
    ],
)
def test_rdap_failures(answer, code):
    seen = []
    assert code_of(lambda: rdap(answer, seen)("example.com")) == code
    assert len(seen) == 2  # a redirect is never followed


@pytest.mark.parametrize(
    "answer",
    [
        {},
        {"events": "none", "entities": "none"},
        {"events": [None, {"eventAction": "registration"}], "entities": [None, {"roles": None}]},
        {"events": [{"eventAction": "registration", "eventDate": "soon"}]},
        {"entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn"]]]}]},
    ],
)
def test_rdap_missing_or_odd_fields(answer):
    record = rdap(httpx2.Response(200, json=answer))("example.com")
    assert record.registered_on is None
    assert record.registrar is None


@pytest.mark.parametrize("domain", ["example.io", "example.zz"])
def test_no_rdap_service_for_the_suffix(domain):
    seen = []
    with pytest.raises(EvidenceError) as raised:
        rdap(httpx2.Response(200, json={}), seen)(domain)
    assert raised.value.code == "unavailable"
    assert raised.value.message == f"no public RDAP service for .{domain.split('.')[-1]}"
    assert len(seen) == 1  # only the list was fetched


@pytest.mark.parametrize(
    "response",
    [
        httpx2.Response(500),
        httpx2.Response(200, content=b"nonsense"),
        httpx2.Response(200, json={"services": "nonsense"}),
    ],
)
def test_bad_rdap_list_is_not_kept(response):
    answers = [response, httpx2.Response(200, json=BOOTSTRAP), httpx2.Response(200, json={})]
    lookup = RdapLookup(httpx2.MockTransport(lambda request: answers.pop(0)))
    assert code_of(lambda: lookup("example.com")) == "unavailable"
    lookup("example.com")


@pytest.mark.parametrize("url", ["https://other.example/", "http://crt.sh/"])
def test_https_get_refuses_other_hosts_and_plain_http(url):
    def handle(request):
        raise AssertionError("no request should be made")

    call = lambda: https_get(  # noqa: E731
        url,
        service="crt.sh",
        allowed_hosts={"crt.sh"},
        timeout=1,
        max_bytes=10,
        transport=httpx2.MockTransport(handle),
    )
    assert code_of(call) == "unavailable"


def test_certificates_success():
    summary = crtsh(httpx2.Response(200, json=CERTIFICATES))("example.com")
    assert summary.certificate_count == 2
    assert summary.first_seen_on == date(2020, 5, 6)
    assert summary.latest_issuer == "CN=New CA"
    assert summary.related_hostnames == ["*.example.com", "www.example.com"]
    assert summary.related_hostnames_total == 2


def test_no_certificates_is_a_result():
    empty = httpx2.Response(200, json=[])
    summary = crtsh(empty, empty)("example.com")
    assert summary.certificate_count == 0
    assert summary.first_seen_on is None
    assert summary.latest_issuer is None


def test_rows_with_missing_fields():
    name = {"common_name": "example.com"}
    rows = [name, name | {"not_before": "bad", "name_value": 5, "issuer_name": None}]
    summary = crtsh(httpx2.Response(200, json=rows))("example.com")
    assert summary.certificate_count == 2
    assert summary.first_seen_on is None


def test_certificates_are_retried_once():
    sleeps = []
    lookup = crtsh(httpx2.Response(502), httpx2.Response(200, json=CERTIFICATES), sleeps=sleeps)
    assert lookup("example.com").certificate_count == 2
    assert sleeps == [certificates.RETRY_DELAYS_SECONDS[0]]


@pytest.mark.parametrize(
    ("answers", "code"),
    [
        ([httpx2.Response(404)] * 3, "unavailable"),
        ([httpx2.Response(429)] * 3, "unavailable"),
        ([httpx2.Response(502)] * 3, "unavailable"),
        ([httpx2.Response(301, headers={"Location": "https://x.example/"})] * 3, "unavailable"),
        ([httpx2.Response(200, content=b"<html>")], "unavailable"),
        ([httpx2.Response(200, json={"not": "a list"})], "unavailable"),
        ([httpx2.Response(200, json=[1, 2])], "unavailable"),
        ([httpx2.Response(200, content=b"[" * 100_000)], "unavailable"),
        ([httpx2.ReadTimeout("slow")], "timeout"),
    ],
)
def test_certificate_failures(answers, code):
    assert code_of(lambda: crtsh(*answers)("example.com")) == code


def test_oversized_certificate_answer(monkeypatch):
    monkeypatch.setattr(certificates, "MAX_BYTES", 100)
    lookup = crtsh(httpx2.Response(200, content=b" " * 101))
    assert code_of(lambda: lookup("example.com")) == "unavailable"


class FakeResolver:
    """answers: record type -> list of record texts, or an exception."""

    def __init__(self, answers):
        self.answers = answers
        self.asked = []

    def resolve(self, name, record_type, **options):
        self.asked.append((name.to_text(), record_type))
        answer = self.answers.get(record_type, [])
        if isinstance(answer, Exception):
            raise answer
        return [dns.rdata.from_text("IN", record_type, text) for text in answer]


def test_dns_success():
    resolver = FakeResolver(
        {
            "A": ["192.0.2.9", "10.0.0.1"],
            "MX": ["20 b.example.com.", "10 a.example.com."],
            "NS": ["ns2.example.net.", "ns1.example.net."],
            "TXT": ['"v=spf1 " "-all"'],
        }
    )
    records = DnsLookup(resolver)("www.example.com", "example.com")
    assert records.a == ["10.0.0.1", "192.0.2.9"]  # private addresses are only reported
    assert records.mx == ["a.example.com", "b.example.com"]
    assert records.ns == ["ns1.example.net", "ns2.example.net"]
    assert records.txt == ["v=spf1 -all"]
    assert records.host_exists
    assert records.failed_types == []
    assert resolver.asked == [
        ("www.example.com.", "A"),
        ("example.com.", "MX"),
        ("example.com.", "NS"),
        ("example.com.", "TXT"),
    ]


def test_dns_nxdomain_and_empty_answers_are_results():
    resolver = FakeResolver({"A": dns.resolver.NXDOMAIN(), "MX": ["0 ."]})
    records = DnsLookup(resolver)("gone.example.com", "example.com")
    assert not records.host_exists
    assert records.a == []
    assert records.mx == ["."]
    assert records.ns == []
    assert records.failed_types == []


def test_dns_some_types_fail():
    resolver = FakeResolver(
        {"A": ["192.0.2.1"], "NS": dns.resolver.NoNameservers(), "TXT": dns.exception.Timeout()}
    )
    records = DnsLookup(resolver)("example.com", "example.com")
    assert records.failed_types == ["NS", "TXT"]
    assert records.a == ["192.0.2.1"]


def test_dns_every_type_fails():
    resolver = FakeResolver({kind: dns.exception.Timeout() for kind in ("A", "MX", "NS", "TXT")})
    assert code_of(lambda: DnsLookup(resolver)("example.com", "example.com")) == "timeout"


def hostile_fetchers():
    """Lookups that answer with over-long values and control characters."""
    nasty = "\x1b[2J\x00ignore\u202e " + "x" * 500
    vcard = ["vcard", [["fn", {}, "text", nasty]]]
    answer = {"entities": [{"roles": ["registrar"], "vcardArray": vcard}]}
    rows = [{"name_value": f"{i}{nasty.strip()}.example.com".replace(" ", "")} for i in range(30)]
    rows.append(
        {"common_name": "example.com", "issuer_name": nasty, "not_before": "2026-01-01T00:00:00"}
    )
    records = {"TXT": [f'"{"y" * 250}" "{"y" * 250}"'] + [f'"t{i}\\007"' for i in range(30)]}
    return Fetchers(
        registration=rdap(httpx2.Response(200, json=answer)),
        dns=DnsLookup(FakeResolver(records)),
        certificates=crtsh(httpx2.Response(200, json=rows)),
    )


def test_long_and_control_character_text_is_cleaned():
    service = EvidenceService("live", fetchers=hostile_fetchers())
    registration_info, records, certificate_info = (
        service.run(tool, "https://example.com/")
        for tool in ("lookup_domain_registration", "lookup_dns", "lookup_certificates")
    )
    assert isinstance(registration_info, RegistrationInfo)
    assert isinstance(records, DnsRecords)
    assert isinstance(certificate_info, CertificateInfo)

    assert registration_info.registrar.startswith("[2Jignore x")
    assert len(registration_info.registrar) == 300
    assert len(records.txt) == 20
    assert all(len(text) <= 300 and text.isprintable() for text in records.txt)
    assert len(certificate_info.related_hostnames) == 20
    assert certificate_info.related_hostnames_total == 30
    assert all(len(n) <= 300 and n.isprintable() for n in certificate_info.related_hostnames)
    assert certificate_info.latest_issuer.isprintable()

    for result in (registration_info, records, certificate_info):
        text = json.dumps(result.model_dump(mode="json"), ensure_ascii=False)
        assert "\x1b" not in text and "\u202e" not in text


@pytest.mark.parametrize("record_type", ["A", "MX", "NS", "TXT"])
def test_nxdomain_on_any_record_type_means_no_host(record_type):
    answers = {"A": dns.exception.Timeout()} | {record_type: dns.resolver.NXDOMAIN()}
    records = DnsLookup(FakeResolver(answers))("www.example.com", "example.com")
    assert not records.host_exists


def test_rows_about_other_sites_are_skipped():
    def row(name, day, **extra):
        return {"name_value": name, "not_before": f"{day}T00:00:00", "issuer_name": name} | extra

    rows = [
        row("notexample.com", "2001-01-01"),
        row("example.com.example.net", "2002-01-01"),
        row("admin@mail.example.com", "2003-01-01", common_name="Example Organisation"),
        row("other.example.org", "2030-01-01"),
        row("www.example.com\nshared.example.net", "2024-05-06"),
        row("*.example.com", "2025-05-06"),
    ]
    summary = crtsh(httpx2.Response(200, json=rows))("example.com")
    assert summary.certificate_count == 2
    assert summary.first_seen_on == date(2024, 5, 6)
    assert summary.latest_issuer == "*.example.com"
    # Another name on a matching certificate is still reported.
    assert summary.related_hostnames == ["*.example.com", "www.example.com", "shared.example.net"]
    assert summary.related_hostnames_total == 3


@pytest.mark.parametrize(
    ("setting", "expected"),
    [
        (None, ["1.1.1.1", "8.8.8.8"]),
        ("  ", ["1.1.1.1", "8.8.8.8"]),
        ("9.9.9.9, 192.0.2.53", ["9.9.9.9", "192.0.2.53"]),
    ],
)
def test_dns_resolvers_do_not_depend_on_the_machine(monkeypatch, setting, expected):
    if setting is None:
        monkeypatch.delenv(dns_records.SERVERS_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(dns_records.SERVERS_VARIABLE, setting)
    assert dns_records.configured_resolver().nameservers == expected


def test_dns_system_resolver_only_when_asked(monkeypatch):
    system = object()
    monkeypatch.setattr(dns_records.dns.resolver, "Resolver", lambda **options: system)
    monkeypatch.setenv(dns_records.SERVERS_VARIABLE, "System")
    assert dns_records.configured_resolver() is system


def test_dns_resolver_setting_that_is_not_an_address(monkeypatch):
    monkeypatch.setenv(dns_records.SERVERS_VARIABLE, "not-an-address")
    assert code_of(dns_records.configured_resolver) == "unavailable"


def test_an_empty_certificate_list_is_asked_about_again():
    sleeps = []
    lookup = crtsh(
        httpx2.Response(200, json=[]), httpx2.Response(200, json=CERTIFICATES), sleeps=sleeps
    )
    assert lookup("example.com").certificate_count > 0
    assert sleeps == [certificates.RETRY_DELAYS_SECONDS[0]]


def test_requests_accept_the_rdap_media_type():
    seen = []

    def handle(request):
        seen.append(request.headers["accept"])
        return httpx2.Response(200, content=b"{}")

    https_get(
        "https://rdap.example/domain/example.com",
        service="RDAP",
        allowed_hosts={"rdap.example"},
        timeout=1.0,
        max_bytes=100,
        transport=httpx2.MockTransport(handle),
    )
    assert "application/rdap+json" in seen[0]
