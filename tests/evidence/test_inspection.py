import pytest

from phishscope.brands import BRANDS
from phishscope.evidence.inspection import inspect_url
from phishscope.urls import public_suffix


def matches(url):
    return [(m.brand, m.reason, m.matched_text) for m in inspect_url(url).brand_matches]


def test_parts():
    result = inspect_url("http://a.b.example.co.uk:8080/p%20q?x=1")
    assert result.defanged_url == "hxxp://a[.]b[.]example[.]co[.]uk:8080/p%20q?x=1"
    assert (result.scheme, result.host, result.port) == ("http", "a.b.example.co.uk", 8080)
    assert result.registrable_domain == "example.co.uk"
    assert (result.subdomain, result.subdomain_depth) == ("a.b", 2)
    assert (result.path, result.query) == ("/p%20q", "x=1")
    assert not result.has_userinfo
    assert not result.is_ip_host
    assert not result.is_punycode
    assert not result.is_shared_hosting


def test_userinfo_ip_and_punycode():
    ip = inspect_url("http://paypal.com@192.0.2.7/")
    assert ip.has_userinfo and ip.is_ip_host
    assert ip.registrable_domain is None
    assert ip.subdomain_depth == 0
    assert ip.brand_matches == []

    puny = inspect_url("https://bücher.example.com/")
    assert puny.is_punycode
    assert puny.host == "xn--bcher-kva.example.com"
    assert puny.host_unicode == "bücher.example.com"


@pytest.mark.parametrize(
    ("url", "domain"),
    [
        ("https://someone.github.io/", "github.io"),
        ("https://x.blogspot.com/", "blogspot.com"),
        ("https://x.pages.dev/", "pages.dev"),
        ("https://github.io/", "github.io"),
        ("https://sites.google.com/view/x", "google.com"),
        ("https://docs.google.com/forms/x", "google.com"),
        ("https://tenant.sharepoint.com/", "sharepoint.com"),
    ],
)
def test_shared_hosting(url, domain):
    result = inspect_url(url)
    assert result.is_shared_hosting
    assert result.registrable_domain == domain


@pytest.mark.parametrize(
    "url", ["https://example.com/", "https://www.google.com/", "https://a.example.co.uk/"]
)
def test_not_shared_hosting(url):
    assert not inspect_url(url).is_shared_hosting


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://paypal-secure.example.com/", ("paypal", "brand_token", "paypal")),
        ("http://paypal.example.net/", ("paypal", "brand_token", "paypal")),
        ("http://icloud.verify.example/", ("apple", "brand_token", "icloud")),
        ("http://paypa1.example.com/", ("paypal", "lookalike", "paypa1")),
        ("http://arnazon-billing.example/", ("amazon", "lookalike", "arnazon")),
        ("http://g00gle.example.com/", ("google", "lookalike", "g00gle")),
        ("http://gmai1.example.com/", ("google", "lookalike", "gmai1")),
        ("http://netflx.example.com/", ("netflix", "lookalike", "netflx")),
        ("http://paypall.example.com/", ("paypal", "lookalike", "paypall")),
        # Cyrillic "а" and Greek "ο" in place of Latin letters.
        ("http://p\u0430ypal.example.com/", ("paypal", "lookalike", "p\u0430ypal")),
        ("http://g\u03bfogle.example.com/", ("google", "lookalike", "g\u03bfogle")),
        ("http://pàypal.example.com/", ("paypal", "lookalike", "pàypal")),
        (
            "http://paypal.com.verify.example/",
            ("paypal", "official_domain_in_host", "paypal.com"),
        ),
        (
            "http://paypal.com.someone.github.io/",
            ("paypal", "official_domain_in_host", "paypal.com"),
        ),
        ("http://paypal-login.github.io/", ("paypal", "brand_token", "paypal")),
    ],
)
def test_brand_matches(url, expected):
    assert matches(url) == [expected]
    assert not inspect_url(url).is_official_brand_domain


@pytest.mark.parametrize(
    "url",
    [
        "https://www.paypal.com/signin",
        "https://login.microsoftonline.com/",
        "https://google.co.uk/",
        "https://sites.google.com/view/paypal",
        "https://github.com/",
    ],
)
def test_official_domain_gives_no_matches(url):
    result = inspect_url(url)
    assert result.is_official_brand_domain
    assert result.brand_matches == []


@pytest.mark.parametrize(
    "url",
    [
        "https://www.example.com/",
        "https://team.example.com/",
        "https://stream.example.com/",
        "https://apply.example.com/",
        "https://sign-ups.example.com/",
        "https://phase-one.example.com/",
        "https://someone.github.io/",
        "https://bookshop.example.org/",
        "https://mail.example.com/",
        "https://email.example.com/",
        "https://cloud.example.com/",
        "https://case.example.com/",
        "https://finance.example.com/",
        "https://paypay.example.com/",
    ],
)
def test_ordinary_words_give_no_matches(url):
    assert matches(url) == []


def test_user_content_on_a_brand_platform_is_not_official():
    result = inspect_url("https://paypal-help.s3.amazonaws.com/")
    assert not result.is_official_brand_domain
    assert result.is_shared_hosting
    assert [m.brand for m in result.brand_matches] == ["paypal"]


def test_long_values_are_cut():
    result = inspect_url("https://example.com/" + "a" * 1000)
    assert len(result.path) == 300


@pytest.mark.parametrize(
    "url",
    [
        "https://script.google.com/macros/s/x/exec",
        "https://onedrive.live.com/x",
        "https://1drv.ms/x",
        "https://forms.gle/x",
        "https://dl.dropboxusercontent.com/x",
        "https://www.dropbox.com/s/x",
        "https://dropbox.com/s/x",
        "https://googleusercontent.com/x",
        "https://lh3.googleusercontent.com/x",
        "https://customervoice.microsoft.com/x",
        "https://lnkd.in/x",
        "https://aka.ms/x",
        "https://t.me/x",
    ],
)
def test_user_content_and_redirect_hosts_are_shared(url):
    assert inspect_url(url).is_shared_hosting


@pytest.mark.parametrize(
    "url",
    ["https://help.dropbox.com/", "https://account.live.com/", "https://www.microsoft.com/"],
)
def test_company_pages_on_the_same_domains_are_not_shared(url):
    assert not inspect_url(url).is_shared_hosting


@pytest.mark.parametrize(
    "domain",
    [
        "ebay.fr",
        "ebay.com.au",
        "google.pl",
        "google.com.mx",
        "amazon.se",
        "amazon.pl",
        "yahoo.co.uk",
        "dhl.co.uk",
        "amazon.com.be",  # com.be is not on the public suffix list
    ],
)
def test_country_sites_are_official(domain):
    result = inspect_url(f"https://www.{domain}/")
    assert result.is_official_brand_domain
    assert result.brand_matches == []


def test_every_listed_domain_is_official():
    for brand in BRANDS:
        for domain in brand.domains:
            # github.io and the like are public suffixes: their subdomains are users' pages.
            if public_suffix(f"www.{domain}") == domain:
                continue
            result = inspect_url(f"https://www.{domain}/")
            assert result.is_official_brand_domain, domain
            assert result.brand_matches == [], domain


@pytest.mark.parametrize(
    "host",
    ["someone.github.io", "bucket.s3.amazonaws.com", "github.io.example.net", "notpaypal.com"],
)
def test_platform_users_and_neighbouring_names_are_not_official(host):
    assert not inspect_url(f"https://{host}/").is_official_brand_domain
