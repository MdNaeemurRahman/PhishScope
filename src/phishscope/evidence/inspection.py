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

# Hosts where anyone can publish a page that the public suffix list does not cover.
# Subdomains of an entry count too.
SHARED_HOSTS = (
    "sites.google.com",
    "docs.google.com",
    "drive.google.com",
    "forms.office.com",
    "sharepoint.com",
)


def is_shared_hosting(host: str) -> bool:
    """True when the registrable domain belongs to a platform rather than to the page."""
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
