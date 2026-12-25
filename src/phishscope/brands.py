"""A short list of often imitated brands, and lookalike matching on host names."""

import unicodedata
from dataclasses import dataclass

from phishscope.contracts import BrandMatch
from phishscope.urls import public_suffix, unicode_host


@dataclass(frozen=True)
class Brand:
    name: str
    domains: tuple[str, ...]  # official domains
    words: tuple[str, ...] = ()  # host tokens that stand for the brand; default: the name

    @property
    def tokens(self) -> tuple[str, ...]:
        return self.words or (self.name,)


def _country_domains(name: str, endings: str) -> tuple[str, ...]:
    return tuple(f"{name}.{ending}" for ending in endings.split())


# Country sites. Only endings we are confident the company holds: a wrong entry here would
# hide an imitation, while a missing one only raises a false alarm.
_GOOGLE_ENDINGS = """
    ad ae at be bg ca ch ci cl cm cn cz de dk dz ee es fi fr ge gr hr hu ie iq is it jo kz lk
    lt lu lv mn nl no pl pt ro rs ru se si sk sn tn
    co.bw co.cr co.id co.il co.in co.jp co.ke co.kr co.ma co.mz co.nz co.th co.tz co.ug co.uk
    co.uz co.ve co.za co.zm co.zw
    com.ar com.au com.bd com.bh com.bo com.br com.co com.cu com.cy com.do com.ec com.eg com.et
    com.gh com.gt com.hk com.jm com.kh com.kw com.lb com.ly com.mm com.mt com.mx com.my com.ng
    com.ni com.np com.om com.pa com.pe com.ph com.pk com.pr com.py com.qa com.sa com.sg com.sv
    com.tr com.tw com.ua com.uy com.vn
"""
_AMAZON_ENDINGS = """
    ae ca cn de eg es fr ie in it nl pl sa se sg
    co.jp co.uk co.za com.au com.be com.br com.mx com.tr
"""
_EBAY_ENDINGS = "at be ca ch de es fr ie in it nl ph pl co.jp co.uk com.au com.hk com.my com.sg"
_YAHOO_ENDINGS = """
    ca de dk es fi fr gr ie in it no pl ro se
    co.id co.in co.jp co.nz co.th co.uk co.za
    com.ar com.au com.br com.co com.hk com.mx com.my com.ph com.sg com.tw com.vn
"""
_DHL_ENDINGS = "at be ca ch de es fr it nl pl se co.in co.jp co.uk com.au com.br"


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
            *_country_domains("google", _GOOGLE_ENDINGS),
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
            *_country_domains("amazon", _AMAZON_ENDINGS),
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
    Brand("dhl", ("dhl.com", *_country_domains("dhl", _DHL_ENDINGS))),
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
    Brand("yahoo", ("yahoo.com", "yimg.com", *_country_domains("yahoo", _YAHOO_ENDINGS))),
    Brand("ebay", ("ebay.com", "ebaystatic.com", *_country_domains("ebay", _EBAY_ENDINGS))),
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
    """adobo adore ample appel apples applet apply finance goggle googly goole papal payal
    paypay""".split()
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
    """True if the host is an official domain or a name below one.

    A public suffix that reaches as far as the official domain (x.github.io,
    x.s3.amazonaws.com) means the name belongs to a user of the platform instead.
    """
    suffix_length = len(public_suffix(host) or "")
    labels = host.split(".")
    parents = (".".join(labels[start:]) for start in range(len(labels)))
    return any(name in _OFFICIAL_DOMAINS and len(name) > suffix_length for name in parents)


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
