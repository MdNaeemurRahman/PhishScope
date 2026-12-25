"""Run a tool in live, record or replay mode, and work out ages."""

import functools
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import get_args

from phishscope.contracts import (
    CertificateInfo,
    DnsRecords,
    Mode,
    RegistrationInfo,
    ToolName,
    UrlInspection,
)
from phishscope.evidence.certificates import CertificateSummary, CrtShLookup
from phishscope.evidence.dns_records import DnsLookup
from phishscope.evidence.errors import EvidenceError
from phishscope.evidence.inspection import inspect_url
from phishscope.evidence.registration import RdapLookup, RegistrationRecord
from phishscope.evidence.snapshots import (
    RESULT_TYPES,
    Entry,
    ErrorEntry,
    LookupTool,
    OkEntry,
    Snapshot,
    SnapshotStore,
)
from phishscope.urls import InvalidUrl, normalize_url, url_key

# Names that are never looked up: they are local or reserved, so no public data exists.
SPECIAL_USE_SUFFIXES = (
    "localhost",
    "local",
    "internal",
    "test",
    "invalid",
    "example",
    "onion",
    "home.arpa",
)
RETRYABLE_CODES = frozenset({"timeout", "unavailable", "rate_limited"})

LookupResult = RegistrationInfo | DnsRecords | CertificateInfo


@dataclass(frozen=True)
class Fetchers:
    """The three functions that use the network. Tests pass fakes."""

    registration: Callable[[str], RegistrationRecord]  # registrable domain
    dns: Callable[[str, str], DnsRecords]  # host, domain
    certificates: Callable[[str], CertificateSummary]  # registrable domain


@functools.cache
def default_fetchers() -> Fetchers:
    """One set per process, so the IANA RDAP list is downloaded once."""
    return Fetchers(registration=RdapLookup(), dns=DnsLookup(), certificates=CrtShLookup())


def utc_now() -> datetime:
    return datetime.now(UTC)


class EvidenceService:
    def __init__(
        self,
        mode: Mode,
        snapshot_dir: Path | None = None,
        *,
        target_url: str | None = None,
        fetchers: Fetchers | None = None,
        now: Callable[[], datetime] = utc_now,
    ) -> None:
        if mode not in get_args(Mode):
            raise ValueError("mode must be live, record or replay")
        if mode != "live" and snapshot_dir is None:
            raise ValueError(f"{mode} mode needs a snapshot directory")
        self.mode = mode
        self._store = None if mode == "live" else SnapshotStore(snapshot_dir)
        self._target = None if target_url is None else normalize_url(target_url)
        # Replay must never reach the network, so it gets no fetchers at all.
        self._fetchers = None if mode == "replay" else fetchers or default_fetchers()
        self._now = now
        self._write_lock = threading.Lock()

    def run(self, tool: ToolName, url: str) -> UrlInspection | LookupResult:
        try:
            url = normalize_url(url)
        except InvalidUrl as error:
            raise EvidenceError("invalid_url", str(error)) from None
        if self._target is not None and url != self._target:
            raise EvidenceError("outside_target", "only the URL under review can be looked up")

        inspection = inspect_url(url)
        if tool == "inspect_url":
            return inspection
        if self.mode == "live":
            return _with_ages(self._look_up(tool, inspection), self._now())

        snapshot = self._store.load(url)
        if snapshot is None or tool not in snapshot.tools:
            if self.mode == "replay":
                raise EvidenceError("no_snapshot", "no saved result for this URL and tool")
            snapshot = self._record(tool, url, inspection)
        return _from_entry(tool, snapshot.tools[tool])

    def _record(self, tool: LookupTool, url: str, inspection: UrlInspection) -> Snapshot:
        """Look up, save the result or the error, and return the updated snapshot."""
        fetched_at = self._now().replace(microsecond=0)
        started = time.monotonic()
        try:
            result = self._look_up(tool, inspection)
        except EvidenceError as error:
            entry = ErrorEntry(
                fetched_at=fetched_at,
                elapsed_ms=_milliseconds_since(started),
                code=error.code,
                message=error.message,
            )
        else:
            entry = OkEntry(
                fetched_at=fetched_at,
                elapsed_ms=_milliseconds_since(started),
                data=result.model_dump(mode="json"),
            )
        # Tools run in parallel threads: read the file again before adding to it.
        with self._write_lock:
            snapshot = self._store.load(url) or Snapshot(
                url_key=url_key(url), url=url, collected_at=fetched_at
            )
            if tool not in snapshot.tools:
                snapshot.tools[tool] = entry
                self._store.save(snapshot)
        return snapshot

    def _look_up(self, tool: LookupTool, inspection: UrlInspection) -> LookupResult:
        """Call one fetcher. The result has no ages yet."""
        _refuse_unsuitable(inspection)
        domain = inspection.registrable_domain
        if tool == "lookup_dns":
            return self._fetchers.dns(inspection.host, domain or inspection.host)
        if domain is None:
            raise EvidenceError("not_applicable", "there is no registrable domain to look up")

        applies_to = "platform" if inspection.is_shared_hosting else "site"
        if tool == "lookup_domain_registration":
            record = self._fetchers.registration(domain)
            return RegistrationInfo(
                queried_domain=domain,
                applies_to=applies_to,
                registered_on=record.registered_on,
                age_days=None,
                registrar=record.registrar,
                as_of=None,
            )
        if tool == "lookup_certificates":
            summary = self._fetchers.certificates(domain)
            return CertificateInfo(
                queried_domain=domain,
                applies_to=applies_to,
                certificate_count=summary.certificate_count,
                first_seen_on=summary.first_seen_on,
                first_seen_days=None,
                latest_issuer=summary.latest_issuer,
                related_hostnames=summary.related_hostnames,
                related_hostnames_total=summary.related_hostnames_total,
                as_of=None,
            )
        raise ValueError(f"unknown tool: {tool}")


def collect_snapshot(
    url: str,
    store: SnapshotStore,
    *,
    retry_errors: bool = False,
    fetchers: Fetchers | None = None,
    now: Callable[[], datetime] = utc_now,
) -> Snapshot:
    """Save the result of every lookup for one URL, keeping what is already there.

    With retry_errors, lookups that failed for a passing reason are run again.
    Raises InvalidUrl for a URL we do not accept.
    """
    url = normalize_url(url)
    if retry_errors and (snapshot := store.load(url)):
        snapshot.tools = {
            tool: entry
            for tool, entry in snapshot.tools.items()
            if not (isinstance(entry, ErrorEntry) and entry.code in RETRYABLE_CODES)
        }
        store.save(snapshot)

    service = EvidenceService("record", store.directory, fetchers=fetchers, now=now)
    for tool in get_args(LookupTool):
        try:
            service.run(tool, url)
        except EvidenceError:
            pass  # saved in the snapshot as an error
    return store.load(url)


def _refuse_unsuitable(inspection: UrlInspection) -> None:
    if inspection.is_ip_host:
        raise EvidenceError("not_applicable", "the host is an IP address, not a domain name")
    host = inspection.host
    if any(host == name or host.endswith(f".{name}") for name in SPECIAL_USE_SUFFIXES):
        raise EvidenceError("not_applicable", "the host is a local or reserved name")


def _from_entry(tool: LookupTool, entry: Entry) -> LookupResult:
    """Replay a saved result. Ages count from when this entry was fetched."""
    if isinstance(entry, ErrorEntry):
        raise EvidenceError(entry.code, entry.message)
    return _with_ages(RESULT_TYPES[tool].model_validate(entry.data), entry.fetched_at)


def _with_ages(result: LookupResult, moment: datetime) -> LookupResult:
    """Fill in the date of the evidence and the ages counted from it."""
    as_of = moment.astimezone(UTC).date()
    update: dict[str, date | int | None] = {"as_of": as_of}
    if isinstance(result, RegistrationInfo):
        update["age_days"] = _days(result.registered_on, as_of)
    elif isinstance(result, CertificateInfo):
        update["first_seen_days"] = _days(result.first_seen_on, as_of)
    return result.model_copy(update=update)


def _days(start: date | None, end: date) -> int | None:
    return None if start is None else (end - start).days


def _milliseconds_since(started: float) -> int:
    return round((time.monotonic() - started) * 1000)
