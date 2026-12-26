"""A, MX, NS and TXT records, by default from public resolvers that do not filter.

A filtering resolver (an ISP, a router or security software may run one) answers "no such
domain" for a blocked phishing site. That is false evidence, and it follows someone's
blocklist, which would leak labels into an evaluation.
"""

import os

import dns.exception
import dns.name
import dns.resolver

from phishscope.contracts import DnsRecords
from phishscope.evidence.errors import EvidenceError

SECONDS_PER_TYPE = 5.0
PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8")
SERVERS_VARIABLE = "PHISHSCOPE_DNS_SERVERS"  # IP addresses with commas, or "system"


class DnsLookup:
    """Ask for A records of the host, and MX, NS and TXT records of the domain.

    Addresses in the answers are only reported; nothing ever connects to them.
    """

    def __init__(self, resolver: dns.resolver.Resolver | None = None) -> None:
        self._resolver = resolver

    def __call__(self, host: str, domain: str) -> DnsRecords:
        resolver = self._resolver or configured_resolver()
        records: dict[str, list] = {}
        failed: list[str] = []
        host_exists = True
        for record_type, name in (("A", host), ("MX", domain), ("NS", domain), ("TXT", domain)):
            try:
                answer = resolver.resolve(
                    dns.name.from_text(name),
                    record_type,
                    lifetime=SECONDS_PER_TYPE,
                    raise_on_no_answer=False,
                    search=False,
                )
                records[record_type] = list(answer)
            except dns.resolver.NXDOMAIN:
                records[record_type] = []
                # Nothing exists below a missing domain, so the host is missing too.
                host_exists = False
            except dns.exception.DNSException:
                records[record_type] = []
                failed.append(record_type)
        if len(failed) == len(records):
            raise EvidenceError("timeout", "no DNS answer for any record type")

        mail = sorted(records["MX"], key=lambda r: (r.preference, r.exchange))
        return DnsRecords(
            queried_host=host,
            queried_domain=domain,
            host_exists=host_exists,
            a=sorted(r.address for r in records["A"]),
            mx=[_name(r.exchange) for r in mail],
            ns=sorted(_name(r.target) for r in records["NS"]),
            txt=sorted(b"".join(r.strings).decode("utf-8", "replace") for r in records["TXT"]),
            failed_types=failed,
            as_of=None,
        )


def configured_resolver() -> dns.resolver.Resolver:
    """The resolver named by PHISHSCOPE_DNS_SERVERS, or the public ones."""
    setting = os.environ.get(SERVERS_VARIABLE, "").strip()
    try:
        if setting.lower() == "system":
            return dns.resolver.Resolver()
        resolver = dns.resolver.Resolver(configure=False)
        servers = [server.strip() for server in setting.split(",") if server.strip()]
        resolver.nameservers = servers or list(PUBLIC_RESOLVERS)
    except (dns.exception.DNSException, ValueError):
        raise EvidenceError("unavailable", "no usable DNS resolver is configured") from None
    return resolver


def _name(name: dns.name.Name) -> str:
    # "." on its own is a real answer: a domain that accepts no mail.
    return name.to_text().rstrip(".") or "."
