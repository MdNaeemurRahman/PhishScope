"""A, MX, NS and TXT records from the system resolver."""

import dns.exception
import dns.name
import dns.resolver

from phishscope.contracts import DnsRecords
from phishscope.evidence.errors import EvidenceError

SECONDS_PER_TYPE = 5.0


class DnsLookup:
    """Ask for A records of the host, and MX, NS and TXT records of the domain.

    Addresses in the answers are only reported; nothing ever connects to them.
    """

    def __init__(self, resolver: dns.resolver.Resolver | None = None) -> None:
        self._resolver = resolver

    def __call__(self, host: str, domain: str) -> DnsRecords:
        resolver = self._resolver or _system_resolver()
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


def _system_resolver() -> dns.resolver.Resolver:
    try:
        return dns.resolver.Resolver()
    except dns.exception.DNSException:
        raise EvidenceError("unavailable", "no DNS resolver is configured") from None


def _name(name: dns.name.Name) -> str:
    # "." on its own is a real answer: a domain that accepts no mail.
    return name.to_text().rstrip(".") or "."
