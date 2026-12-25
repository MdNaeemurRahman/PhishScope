import pytest

from phishscope.urls import (
    InvalidUrl,
    defang_text,
    defang_url,
    normalize_url,
    parse_url,
    refang,
    site_key,
    url_key,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTP://Login.Example.COM/Verify?A=B#Top", "http://login.example.com/Verify?A=B#Top"),
        ("  https://example.com  ", "https://example.com/"),
        ("http://example.com:80/x", "http://example.com/x"),
        ("https://example.com:443/x", "https://example.com/x"),
        ("https://example.com:80/x", "https://example.com:80/x"),
        ("https://example.com:/x", "https://example.com/x"),
        ("https://example.com./x", "https://example.com/x"),
        ("https://example.com/a b?q=c d", "https://example.com/a%20b?q=c%20d"),
        ("https://example.com/pää?q=ö", "https://example.com/p%C3%A4%C3%A4?q=%C3%B6"),
        ("https://example.com/%2F..//x", "https://example.com/%2F..//x"),
        ("https://bücher.example.com/", "https://xn--bcher-kva.example.com/"),
        ("https://ＥＸＡＭＰＬＥ。ｃｏｍ/", "https://example.com/"),
        ("https://my_host.ab--cd.example.com/", "https://my_host.ab--cd.example.com/"),
        ("http://user:pw@Example.com/", "http://user:pw@example.com/"),
        ("http://@example.com/", "http://example.com/"),
        ("hxxps://secure-login-example[.]com/verify", "https://secure-login-example.com/verify"),
        ("hXXp[:]//www(.)example(.)com", "http://www.example.com/"),
        ("hxxps[://]example[.]com/a", "https://example.com/a"),
    ],
)
def test_normalize(raw, expected):
    assert normalize_url(raw) == expected
    assert normalize_url(expected) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "http://2130706433/",
        "http://0x7f.1/",
        "http://0x7f000001/",
        "http://017700000001/",
        "http://127.1/",
        "http://127.0.0.1./",
        "http://１２７.0.0.1/",
    ],
)
def test_odd_ipv4_forms_are_addresses(raw):
    parsed = parse_url(raw)
    assert parsed.is_ip
    assert parsed.geturl() == "http://127.0.0.1/"


def test_ipv6():
    parsed = parse_url("https://[2001:DB8:0:0:0:0:0:1]:8443/x")
    assert parsed.is_ip
    assert parsed.host == "2001:db8::1"
    assert parsed.geturl() == "https://[2001:db8::1]:8443/x"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "example.com/path",
        "ftp://example.com/",
        "javascript:alert(1)",
        "http:example.com",
        "http:///path",
        "http://localhost/",
        "http://intranet/",
        "http://exa mple.com/",
        "http://exa\u3000mple.com/",
        "http://example.com/\x07",
        "http://exam\tple.com/",
        "http://example.com\\@example.net/",
        "http://a..example.com/",
        "http://example.com../",
        "http://exa%6dple.com/",
        "http://-bad-.münchen-.com/",
        "http://xn--a.example.com/",
        f"http://{'a' * 64}.com/",
        "http://example.com:0/",
        "http://example.com:65536/",
        "http://example.com:abc/",
        "http://example.com:８０/",
        "http://256.0.0.1/",
        "http://1.2.3.4.5/",
        "http://09.1.1.1/",
        "http://foo.123/",
        "http://[::1/",
        "http://[::1]x/",
        "http://[fe80::1%25eth0]/",
        "http://[example.com]/",
        "http://example.com/" + "a" * 2030,
        "http://example.com/" + "ä" * 500,  # too long once percent-encoded
    ],
)
def test_rejected(raw):
    with pytest.raises(InvalidUrl):
        normalize_url(raw)


def test_error_message_does_not_repeat_the_input():
    with pytest.raises(InvalidUrl) as raised:
        normalize_url("http://SECRET TEXT.example.com/")
    assert "SECRET" not in str(raised.value)


def test_url_key():
    assert url_key("hxxp://Example[.]com/a") == url_key("http://example.com/a")
    assert url_key("http://example.com/a") != url_key("http://example.com/b")
    assert len(url_key("http://example.com/a")) == 32


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://a.b.example.com/x", "example.com"),
        ("https://a.example.co.uk/x", "example.co.uk"),
        ("https://someone.github.io/x", "someone.github.io"),
        ("https://github.io/", "github.io"),
        ("http://192.0.2.7/x", "192.0.2.7"),
        ("http://[2001:db8::1]/x", "2001:db8::1"),
    ],
)
def test_site_key(url, expected):
    assert site_key(url) == expected


def test_defang_url():
    assert defang_url("http://a.example/x") == "hxxp://a[.]example/x"
    assert defang_url("https://a.b.example:8443/x.php?y=1.2") == (
        "hxxps://a[.]b[.]example:8443/x.php?y=1.2"
    )
    assert defang_url("hxxp://a[.]example/x") == "hxxp://a[.]example/x"
    assert defang_url("http://a.example/r?u=https://b.example/") == (
        "hxxp://a[.]example/r?u=hxxps://b[.]example/"
    )
    # No scheme://host to go by: every host-like name is defanged.
    assert defang_url("a.example/x.html") == "a[.]example/x[.]html"
    assert defang_url("ftp://a.example/x") == "ftp://a[.]example/x"
    assert defang_url("\x1b[31mhttp://a.example/\x07") == "hxxp://a[.]example/"


@pytest.mark.parametrize(
    "url",
    ["http://a.example/x", "https://u@a.b.example:81/p?q=1#f", "http://192.0.2.7/"],
)
def test_defang_and_refang_round_trip(url):
    assert refang(defang_url(url)) == url
    assert normalize_url(defang_url(url)) == url


def test_defang_text():
    text = "See http://a.example/x, mail admin@b.example.org or ping 192.0.2.7."
    assert defang_text(text) == (
        "See hxxp://a[.]example/x, mail admin@b[.]example[.]org or ping 192[.]0[.]2[.]7."
    )
    assert defang_text("bücher.example and xn--bcher-kva.example") == (
        "bücher[.]example and xn--bcher-kva[.]example"
    )
    assert defang_text("www[.]a.example。com") == "www[.]a[.]example[.]com"


@pytest.mark.parametrize("text", ["Registered 3.5 days ago.", "e.g. version 1.2.3", "age_days"])
def test_defang_text_leaves_ordinary_prose(text):
    assert defang_text(text) == text


def test_defang_text_removes_escapes_and_control_characters():
    text = "\x1b[31mred\x1b[0m \x1b]8;;http://a.example\x07link\x07\nnext\u202eline\x00"
    assert defang_text(text) == "red link nextline"


def test_empty_path_is_the_root_path():
    assert normalize_url("https://example.com") == "https://example.com/"
    assert normalize_url("https://example.com?q=1") == "https://example.com/?q=1"
    assert url_key("https://example.com") == url_key("https://example.com/")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("हिन्दी.com", "हिन्दी[.]com"),
        ("login.उदाहरण.भारत", "login[.]उदाहरण[.]भारत"),
        ("💩.la", "💩[.]la"),
        ("_evil.example_", "_evil[.]example_"),
        ("paypal.com-x", "paypal[.]com-x"),
        ("paypal.com-x.evil.example", "paypal[.]com-x[.]evil[.]example"),
        ("_192.0.2.7_", "_192[.]0[.]2[.]7_"),
        ("at...192.0.2.7", "at...192[.]0[.]2[.]7"),
    ],
)
def test_defang_text_leaves_nothing_clickable(text, expected):
    assert defang_text(f"see {text} now") == f"see {expected} now"


def test_defang_text_is_fast_on_long_text_without_dots():
    # An overlapping pattern takes exponential time here and would never return.
    for character in ("é", "漢", "a"):
        text = character * 20_000 + "!"
        assert defang_text(text) == text
    # Trying every starting point of a long dotted chain would be quadratic.
    for chain in ("1." * 100_000, "é." * 100_000 + "1"):
        assert defang_text(chain) == chain


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http:/evil.example/x", "hxxp:/evil[.]example/x"),
        ("http:evil.example", "hxxp:evil[.]example"),
        ("http:///evil.example/x", "hxxp:///evil[.]example/x"),
        ("http:\\\\evil.example", "hxxp:\\\\evil[.]example"),
        ("http://a b.evil.example/", "hxxp://a b[.]evil[.]example/"),
        ("  http://a.example/x.html  ", "hxxp://a[.]example/x.html"),
        ("evil.example://x", "evil[.]example://x"),
        ("www.evil.example.http://y", "www[.]evil[.]example[.]hxxp://y"),
    ],
)
def test_defang_url_on_malformed_urls(url, expected):
    assert defang_url(url) == expected
