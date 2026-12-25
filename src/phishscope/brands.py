"""A short list of often imitated brands, and lookalike matching on host names."""

import unicodedata
from dataclasses import dataclass

from phishscope.contracts import BrandMatch
from phishscope.urls import owner_domain, public_suffix, unicode_host


@dataclass(frozen=True)
class Brand:
    name: str
    domains: tuple[str, ...]  # official domains
    words: tuple[str, ...] = ()  # host tokens that stand for the brand; default: the name

    @property
    def tokens(self) -> tuple[str, ...]:
        return self.words or (self.name,)


def _google_country_domains() -> tuple[str, ...]:
    endings = "co.uk co.in co.jp com.au com.br ca de es fi fr it nl".split()
    return tuple(f"google.{ending}" for ending in endings)


def _amazon_country_domains() -> tuple[str, ...]:
    endings = "co.uk co.jp com.au com.br ca de es fr in it nl".split()
    return tuple(f"amazon.{ending}" for ending in endings)


BRANDS: tuple[Brand, ...] = (
    Brand("paypal", ("paypal.com", "paypal.me", "paypalobjects.com")),
    Brand(
        "apple",
        ("apple.com", "apple.co", "icloud.com", "me.com", "cdn-apple.com"),
        words=("apple", "icloud"),
    ),
    Brand(
        "microsoft",
        (
            "microsoft.com",
            "microsoftonline.com",
            "microsoft365.com",
            "live.com",
            "office.com",
            "office365.com",
            "office.net",
            "outlook.com",
            "sharepoint.com",
            "onedrive.com",
            "windows.com",
            "windows.net",
            "azure.com",
            "msn.com",
            "aka.ms",
        ),
        words=("microsoft", "office365", "onedrive", "sharepoint", "outlook"),
    ),
    Brand(
        "google",
        (
            "google.com",
            "googleapis.com",
            "googleusercontent.com",
            "gstatic.com",
            "gmail.com",
            "youtube.com",
            "youtu.be",
            "goo.gl",
            "g.co",
            *_google_country_domains(),
        ),
        words=("google", "gmail"),
    ),
    Brand(
        "amazon",
        (
            "amazon.com",
            "amazonaws.com",
            "awsstatic.com",
            "media-amazon.com",
            "ssl-images-amazon.com",
            "amzn.to",
            "a2z.com",
            *_amazon_country_domains(),
        ),
    ),
    Brand(
        "facebook", ("facebook.com", "fb.com", "fb.me", "messenger.com", "fbcdn.net", "meta.com")
    ),
    Brand("instagram", ("instagram.com", "cdninstagram.com")),
    Brand("whatsapp", ("whatsapp.com", "whatsapp.net", "wa.me")),
    Brand("netflix", ("netflix.com", "nflxext.com", "nflximg.net")),
    Brand("linkedin", ("linkedin.com", "lnkd.in", "licdn.com")),
    Brand("dropbox", ("dropbox.com", "dropboxusercontent.com", "dropboxstatic.com", "db.tt")),
    Brand("docusign", ("docusign.com", "docusign.net")),
    Brand("adobe", ("adobe.com", "adobe.io", "adobelogin.com")),
    Brand("chase", ("chase.com",)),
    Brand("wellsfargo", ("wellsfargo.com",)),
    Brand("bankofamerica", ("bankofamerica.com", "bofa.com")),
    Brand("citibank", ("citibank.com", "citi.com", "citibankonline.com")),
    Brand("americanexpress", ("americanexpress.com", "aexp-static.com")),
    Brand("dhl", ("dhl.com", "dhl.de")),
    Brand("fedex", ("fedex.com",)),
    Brand("usps", ("usps.com",)),
    Brand("coinbase", ("coinbase.com",)),
    Brand("binance", ("binance.com", "binance.us")),
    Brand("metamask", ("metamask.io",)),
    Brand(
        "steam",
        ("steampowered.com", "steamcommunity.com"),
        words=("steampowered", "steamcommunity"),
    ),
    Brand("yahoo", ("yahoo.com", "yahoo.co.jp", "yimg.com")),
    Brand("ebay", ("ebay.com", "ebay.co.uk", "ebay.de", "ebaystatic.com")),
    Brand("github", ("github.com", "github.io", "githubusercontent.com")),
    Brand("spotify", ("spotify.com", "scdn.co")),
    Brand("telegram", ("telegram.org", "telegram.me", "t.me")),
)

_OFFICIAL_DOMAINS = frozenset(domain for brand in BRANDS for domain in brand.domains)

# A one-letter difference proves nothing for these names, because everyday host names
# (mail, email, cloud, case) are that close. Folded lookalikes such as gmai1 still match.
_NO_TYPO_MATCH = frozenset({"chase", "gmail", "icloud"})

# Ordinary words that are one letter away from one of the other names.
_ORDINARY_WORDS = frozenset(
    "adobo adore ample appel apples applet apply finance goggle googly goole papal payal".split()
)

# Characters and pairs that are easy to read as another letter.
_LOOKALIKE_CHARS = str.maketrans(
    {
        "0": "o",
        "1": "l",
        # Cyrillic
        "а": "a",
        "с": "c",
        "ԁ": "d",
        "е": "e",
        "һ": "h",
        "і": "i",
        "ј": "j",
        "к": "k",
        "ӏ": "l",
        "о": "o",
        "р": "p",
        "ԛ": "q",
        "ѕ": "s",
        "у": "y",
        "х": "x",
        "ԝ": "w",
        # Greek
        "α": "a",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "υ": "u",
    }
)


def fold(token: str) -> str:
    """Reduce a token to what it looks like: no accents, no lookalike characters."""
    decomposed = unicodedata.normalize("NFKD", token.lower())
    plain = "".join(c for c in decomposed if not unicodedata.combining(c))
    return plain.translate(_LOOKALIKE_CHARS).replace("rn", "m").replace("vv", "w")


def is_official_domain(host: str) -> bool:
    return owner_domain(host) in _OFFICIAL_DOMAINS


def brand_matches(host: str) -> list[BrandMatch]:
    """Brands that an unofficial host name (A-label form, not an IP) appears to imitate."""
    if is_official_domain(host):
        return []
    # Leave out the public suffix, so that github.io is not read as the brand "github".
    suffix = public_suffix(host) or ""
    prefix = unicode_host(host.removesuffix(suffix).rstrip("."))
    tokens = [token for token in prefix.replace("-", ".").split(".") if token]

    matches = []
    for brand in BRANDS:
        match = _official_domain_in(prefix, brand) or _matching_token(tokens, brand)
        if match:
            matches.append(match)
    return matches


def _official_domain_in(prefix: str, brand: Brand) -> BrandMatch | None:
    """Find paypal.com inside a host such as paypal.com.example.net."""
    for domain in brand.domains:
        if f".{domain}." in f".{prefix}.":
            return BrandMatch(
                brand=brand.name, matched_text=domain, reason="official_domain_in_host"
            )
    return None


def _matching_token(tokens: list[str], brand: Brand) -> BrandMatch | None:
    for token in tokens:
        if token in brand.tokens:
            return BrandMatch(brand=brand.name, matched_text=token, reason="brand_token")
    for token in tokens:
        if any(_looks_like(token, word) for word in brand.tokens):
            return BrandMatch(brand=brand.name, matched_text=token, reason="lookalike")
    return None


def _looks_like(token: str, word: str) -> bool:
    folded, target = fold(token), fold(word)
    if folded == target:
        return True
    if len(word) < 5 or word in _NO_TYPO_MATCH or token in _ORDINARY_WORDS:
        return False
    return _one_edit_apart(folded, target)


def _one_edit_apart(a: str, b: str) -> bool:
    """True if one insertion, deletion or substitution turns a into b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    skip_a = 1 if len(a) >= len(b) else 0
    skip_b = 1 if len(b) >= len(a) else 0
    return a[start + skip_a :] == b[start + skip_b :]
