"""What the URL itself says. No network."""

from phishscope.brands import brand_matches, is_official_domain
from phishscope.contracts import UrlInspection
from phishscope.urls import (
    defang_url,
    owner_domain,
    parse_url,
    registrable_domain,
    unicode_host,
)

# Hosts where anyone can publish a page, or that forward to an address anyone chose, and
# that the public suffix list does not cover. Subdomains of an entry count too.
SHARED_HOSTS = (
    # Google
    "sites.google.com",
    "docs.google.com",
    "drive.google.com",
    "script.google.com",
    "googleusercontent.com",
    "forms.gle",
    # Microsoft
    "forms.office.com",
    "customervoice.microsoft.com",
    "onedrive.live.com",
    "1drv.ms",
    "sharepoint.com",
    # Dropbox
    "www.dropbox.com",
    "dl.dropboxusercontent.com",
    # Short links and redirects
    "lnkd.in",
    "aka.ms",
    "t.me",
)
# The exact name only: other subdomains of these are the company's own pages.
SHARED_EXACT_HOSTS = ("dropbox.com",)


def is_shared_hosting(host: str) -> bool:
    """True when the registrable domain belongs to a platform rather than to the page."""
    if host in SHARED_EXACT_HOSTS:
        return True
    if any(host == shared or host.endswith(f".{shared}") for shared in SHARED_HOSTS):
        return True
    domain = registrable_domain(host)
    return domain is not None and owner_domain(host) != domain


def inspect_url(url: str) -> UrlInspection:
    parsed = parse_url(url)
    host = parsed.host
    domain = None if parsed.is_ip else registrable_domain(host)
    subdomain = host.removesuffix(domain).rstrip(".") if domain else ""
    return UrlInspection(
        defanged_url=defang_url(parsed.geturl()),
        scheme=parsed.scheme,
        host=host,
        host_unicode=unicode_host(host),
        registrable_domain=domain,
        subdomain=subdomain,
        subdomain_depth=len(subdomain.split(".")) if subdomain else 0,
        port=parsed.port,
        path=parsed.path,
        query=parsed.query,
        has_userinfo=bool(parsed.userinfo),
        is_ip_host=parsed.is_ip,
        is_punycode=not parsed.is_ip and any(p.startswith("xn--") for p in host.split(".")),
        is_shared_hosting=not parsed.is_ip and is_shared_hosting(host),
        is_official_brand_domain=not parsed.is_ip and is_official_domain(host),
        brand_matches=[] if parsed.is_ip else brand_matches(host),
    )
