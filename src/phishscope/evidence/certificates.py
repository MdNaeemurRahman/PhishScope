"""Certificate transparency data from crt.sh."""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime
from urllib.parse import quote

import httpx2

from phishscope.evidence.errors import EvidenceError
from phishscope.evidence.http import https_get

TIMEOUT_SECONDS = 60.0
MAX_BYTES = 10_000_000
RETRY_DELAYS_SECONDS = (3.0, 8.0)


@dataclass(frozen=True)
class CertificateSummary:
    certificate_count: int
    first_seen_on: date | None
    latest_issuer: str | None
    related_hostnames: list[str]
    related_hostnames_total: int


class CrtShLookup:
    def __init__(
        self,
        transport: httpx2.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._transport = transport
        self._sleep = sleep

    def __call__(self, domain: str) -> CertificateSummary:
        url = f"https://crt.sh/?q={quote(domain, safe='')}&output=json"
        rows = self._rows(url)
        if not rows:
            # crt.sh has answered with nothing for a domain that has certificates.
            self._sleep(RETRY_DELAYS_SECONDS[0])
            rows = self._rows(url)
        return summarise(rows, domain)

    def _rows(self, url: str) -> list[dict]:
        status, body = self._get(url)
        for delay in RETRY_DELAYS_SECONDS:
            if status == 200:
                break
            # crt.sh often fails a valid query and answers a later one.
            self._sleep(delay)
            status, body = self._get(url)
        if status != 200:
            raise EvidenceError("unavailable", f"crt.sh answered with status {status}")
        try:
            rows = json.loads(body)
        except (ValueError, RecursionError):
            rows = None
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise EvidenceError("unavailable", "the answer from crt.sh was not valid")
        return rows

    def _get(self, url: str) -> tuple[int, bytes]:
        return https_get(
            url,
            service="crt.sh",
            allowed_hosts={"crt.sh"},
            timeout=TIMEOUT_SECONDS,
            max_bytes=MAX_BYTES,
            transport=self._transport,
        )


def summarise(rows: list[dict], domain: str) -> CertificateSummary:
    """Reduce crt.sh rows to counts, the first date, the newest issuer and other names."""
    # A certificate and its precertificate share a serial number: count them once.
    serials = set()
    dated: list[tuple[date, dict, list[str]]] = []
    undated = []
    for index, row in enumerate(rows):
        names = _host_names(row)
        # A row about some other site must not count, least of all as the first seen.
        if not any(name == domain or name.endswith(f".{domain}") for name in names):
            continue
        serials.add((str(row.get("issuer_name")), str(row.get("serial_number") or index)))
        day = _date(row.get("not_before"))
        if day:
            dated.append((day, row, names))
        else:
            undated.append((row, names))
    dated.sort(key=lambda item: item[0], reverse=True)
    newest_first = [(row, names) for _, row, names in dated] + undated

    hostnames: dict[str, None] = {}  # used as an ordered set
    for _, names in newest_first:
        hostnames.update(dict.fromkeys(name for name in names if name != domain))

    issuers = (row.get("issuer_name") for row, _ in newest_first)
    return CertificateSummary(
        certificate_count=len(serials),
        first_seen_on=dated[-1][0] if dated else None,
        latest_issuer=next((i for i in issuers if isinstance(i, str) and i), None),
        related_hostnames=list(hostnames)[:20],
        related_hostnames_total=len(hostnames),
    )


def _host_names(row: dict) -> list[str]:
    """The host names in a row. E-mail addresses and organisation names are left out."""
    names = []
    for value in (row.get("common_name"), row.get("name_value")):
        if isinstance(value, str):
            for name in value.lower().split("\n"):
                name = name.strip()
                if "." in name and " " not in name and "@" not in name:
                    names.append(name)
    return names


def _date(value: object) -> date | None:
    try:
        return datetime.fromisoformat(value).date()
    except (TypeError, ValueError):
        return None
