"""Parse, validate, normalise and defang URLs. Nothing here touches the network."""

import hashlib
import ipaddress
import re
import string
import unicodedata
from dataclasses import dataclass
from urllib.parse import quote, urlsplit, urlunsplit

import idna
from publicsuffixlist import PublicSuffixList

MAX_URL_LENGTH = 2048
DEFAULT_PORTS = {"http": 80, "https": 443}

_ICANN_SUFFIXES = PublicSuffixList(only_icann=True)
_ALL_SUFFIXES = PublicSuffixList()

_ASCII_LABEL = re.compile(r"[a-z0-9_-]{1,63}")
_IPV4_PART = re.compile(r"0x[0-9a-f]*|[0-9]+")


class InvalidUrl(ValueError):
    """The text is not a URL we accept. The message never contains the input."""


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    userinfo: str
    host: str  # A-label form, or the canonical IP address without brackets
    port: int | None  # None when absent or the default for the scheme
    path: str
    query: str
    fragment: str
    is_ip: bool

    def geturl(self) -> str:
        netloc = f"[{self.host}]" if ":" in self.host else self.host
        if self.userinfo:
            netloc = f"{self.userinfo}@{netloc}"
        if self.port is not None:
            netloc = f"{netloc}:{self.port}"
        return urlunsplit((self.scheme, netloc, self.path, self.query, self.fragment))


def parse_url(raw: str) -> ParsedUrl:
    """Refang and validate a URL, and return its normalised parts."""
    text = refang(raw).strip()
    if len(text) > MAX_URL_LENGTH:
        raise InvalidUrl("the URL is longer than 2,048 characters")
    if any(unicodedata.category(c) in ("Cc", "Cs") for c in text):
        raise InvalidUrl("the URL contains control characters")
    if "\\" in text:
        raise InvalidUrl("the URL contains a backslash")
    try:
        parts = urlsplit(text)
    except ValueError:
        raise InvalidUrl("the URL cannot be parsed") from None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise InvalidUrl("only http and https URLs are supported")

    userinfo, _, host_and_port = parts.netloc.rpartition("@")
    if host_and_port.startswith("["):
        literal, bracket, rest = host_and_port[1:].partition("]")
        if not bracket or (rest and not rest.startswith(":")):
            raise InvalidUrl("the IPv6 address is not valid")
        host, is_ip, port_text = _ipv6_host(literal), True, rest[1:]
    else:
        name, _, port_text = host_and_port.partition(":")
        host, is_ip = _name_or_ipv4_host(name)

    parsed = ParsedUrl(
        scheme=scheme,
        userinfo=_percent_encode(userinfo),
        host=host,
        port=_port(port_text, scheme),
        path=_percent_encode(parts.path) or "/",
        query=_percent_encode(parts.query),
        fragment=_percent_encode(parts.fragment),
        is_ip=is_ip,
    )
    if len(parsed.geturl()) > MAX_URL_LENGTH:
        raise InvalidUrl("the URL is longer than 2,048 characters")
    return parsed


def normalize_url(raw: str) -> str:
    return parse_url(raw).geturl()


def url_key(raw: str) -> str:
    """A stable identifier for a URL, safe to use as a file name."""
    return hashlib.sha256(normalize_url(raw).encode()).hexdigest()[:32]


def site_key(raw: str) -> str:
    """The unit that owns a URL: registrable domain (private suffixes included) or IP."""
    parsed = parse_url(raw)
    if parsed.is_ip:
        return parsed.host
    return owner_domain(parsed.host) or parsed.host


def registrable_domain(host: str) -> str | None:
    """The domain registered under an ICANN suffix, such as example.co.uk."""
    return _ICANN_SUFFIXES.privatesuffix(host)


def owner_domain(host: str) -> str | None:
    """Like registrable_domain, but a shared platform's subdomain counts as its own domain."""
    return _ALL_SUFFIXES.privatesuffix(host)


def public_suffix(host: str) -> str | None:
    """The shared ending of a host, such as com or github.io."""
    return _ALL_SUFFIXES.publicsuffix(host)


def unicode_host(host: str) -> str:
    """Decode punycode labels for display and lookalike matching."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = idna.ulabel(label)
            except idna.IDNAError:
                pass
        labels.append(label)
    return ".".join(labels)


def _name_or_ipv4_host(name: str) -> tuple[str, bool]:
    if any(c.isspace() for c in name):
        raise InvalidUrl("the host contains whitespace")
    try:
        # Maps full-width characters and dots the way a browser does.
        name = idna.uts46_remap(name, std3_rules=False, transitional=False)
    except idna.IDNAError:
        raise InvalidUrl("the host name is not valid") from None
    name = name.removesuffix(".")
    if not name:
        raise InvalidUrl("the URL has no host")

    address = _ipv4_address(name)
    if address is not None:
        return address, True

    labels = [_a_label(label) for label in name.split(".")]
    host = ".".join(labels)
    if len(labels) < 2:
        raise InvalidUrl("the host needs at least two labels")
    if len(host) > 253:
        raise InvalidUrl("the host name is too long")
    return host, False


def _a_label(label: str) -> str:
    # idna refuses some ASCII labels that are live in DNS, such as "_x" or "r3---sn",
    # so plain ASCII labels are only checked for their characters.
    if label.isascii() and not label.startswith("xn--"):
        if not _ASCII_LABEL.fullmatch(label):
            raise InvalidUrl("the host name is not valid")
        return label
    try:
        return idna.alabel(label).decode("ascii")
    except idna.IDNAError:
        raise InvalidUrl("the host name is not valid") from None


def _ipv4_address(name: str) -> str | None:
    """Read decimal, hex, octal and short IPv4 forms the way a browser does.

    Returns None for a domain name. A host that ends in a number is always an address.
    """
    parts = name.split(".")
    if not _IPV4_PART.fullmatch(parts[-1]):
        return None
    if len(parts) > 4 or not all(_IPV4_PART.fullmatch(part) for part in parts):
        raise InvalidUrl("the IPv4 address is not valid")
    try:
        numbers = [_ipv4_number(part) for part in parts]
    except ValueError:
        raise InvalidUrl("the IPv4 address is not valid") from None
    *leading, last = numbers
    if any(number > 255 for number in leading) or last >= 256 ** (4 - len(leading)):
        raise InvalidUrl("the IPv4 address is not valid")
    for position, number in enumerate(leading):
        last += number << (8 * (3 - position))
    return str(ipaddress.IPv4Address(last))


def _ipv4_number(part: str) -> int:
    if part.startswith("0x"):
        return int(part[2:] or "0", 16)
    if len(part) > 1 and part.startswith("0"):
        return int(part, 8)
    return int(part)


def _ipv6_host(literal: str) -> str:
    try:
        if "%" in literal:
            raise ValueError("zone identifiers are not allowed")
        return ipaddress.IPv6Address(literal).compressed
    except ValueError:
        raise InvalidUrl("the IPv6 address is not valid") from None


def _port(text: str, scheme: str) -> int | None:
    if not text:
        return None
    if not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= 65535:
        raise InvalidUrl("the port is not valid")
    return None if int(text) == DEFAULT_PORTS[scheme] else int(text)


def _percent_encode(text: str) -> str:
    """Encode spaces and non-ASCII characters; existing escapes and punctuation stay."""
    return quote(text, safe=string.punctuation)


# Defanging ---------------------------------------------------------------------------

_DEFANGED_SCHEME = re.compile(r"hxxp(?=s?(?::|\[:\]|\[://\]))", re.IGNORECASE)
_SCHEME_AND_HOST = re.compile(r"\b([a-z][a-z0-9+.-]*)://([^/?#\s]*)", re.IGNORECASE)
_WELL_FORMED_START = re.compile(r"(?:https?|ftp)://[^/?#\s]+(?=[/?#]|$)", re.IGNORECASE)
_SCHEME = re.compile(r"\bhttp(s?):(?=\S)", re.IGNORECASE)
_ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?)")
_DOT = r"[.\u3002\uff0e\uff61]"  # the full stops that browsers treat as "."
# A host label is made of ASCII letters, digits, "-" and "_", or of any non-ASCII character
# that is not a space or a full stop. The two classes must not overlap: if they did, a long
# run of non-Latin text with no dot would take exponential time to search.
_ASCII = r"[a-zA-Z0-9_-]"
_WIDE = r"[^\x00-\x7f\s\u3002\uff0e\uff61]"
_HOSTNAME = re.compile(
    # Start only at the beginning of a dotted name, which keeps the search linear.
    rf"(?<!{_ASCII})(?<!{_WIDE})(?<!{_ASCII}{_DOT})(?<!{_WIDE}{_DOT})"
    rf"(?:(?:{_ASCII}|{_WIDE})+{_DOT})+"
    rf"(?:xn--{_ASCII}+|(?:[a-zA-Z]|{_WIDE}){{2,}})"
)
_IPV4_IN_TEXT = re.compile(r"(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")


def refang(text: str) -> str:
    """Undo hxxp, [.], (.), [:] and [://]."""
    while True:
        result = _DEFANGED_SCHEME.sub("http", text)
        result = result.replace("[://]", "://").replace("[:]", ":")
        result = result.replace("[.]", ".").replace("(.)", ".")
        if result == text:
            return text
        text = result


def defang_url(raw: str) -> str:
    """Make a URL unclickable: hxxp for the scheme and [.] in the host.

    The path of a well-formed URL stays readable. Text that does not start with http://,
    https:// or ftp:// and a host (a bare host, http:/x, a host with a space in it) has
    no host we can pick out, so it is defanged throughout, like prose.
    """
    text = _strip_control(refang(raw)).strip()
    if not _WELL_FORMED_START.match(text):
        return defang_text(text)
    # Every URL, including one inside the query of another.
    return _SCHEME_AND_HOST.sub(_defang_scheme_and_host, text)


def defang_text(text: str) -> str:
    """Defang URLs, host names and IPv4 addresses in prose, and strip control characters."""
    text = _strip_control(text)
    text = _SCHEME.sub(r"hxxp\1:", text)
    text = _HOSTNAME.sub(lambda m: _defang_dots(m.group()), text)
    return _IPV4_IN_TEXT.sub(lambda m: _defang_dots(m.group()), text)


def _defang_scheme_and_host(match: re.Match) -> str:
    scheme, host = match.groups()
    if scheme.lower() in ("http", "https"):
        scheme = f"hxxp{scheme[4:]}"
    return f"{scheme}://{_defang_dots(host)}"


def _defang_dots(host: str) -> str:
    return re.sub(_DOT, "[.]", host.replace("[.]", "."))


def _strip_control(text: str) -> str:
    """Remove terminal escape sequences and control characters; keep words apart."""
    text = _ANSI_ESCAPE.sub("", text)
    text = re.sub(r"[\t\n\v\f\r]+", " ", text)
    return "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))
