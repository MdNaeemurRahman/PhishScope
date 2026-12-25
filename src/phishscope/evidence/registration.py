"""Domain registration data over RDAP."""

import json
from dataclasses import dataclass
from datetime import UTC, date, datetime
from urllib.parse import quote

import httpx2

from phishscope.evidence.errors import EvidenceError
from phishscope.evidence.http import https_get

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
TIMEOUT_SECONDS = 10.0
MAX_BYTES = 1_000_000


@dataclass(frozen=True)
class RegistrationRecord:
    registered_on: date | None
    registrar: str | None


class RdapLookup:
    """Look up a registrable domain at the RDAP server IANA lists for its suffix."""

    def __init__(self, transport: httpx2.BaseTransport | None = None) -> None:
        self._transport = transport
        self._servers: dict[str, str] | None = None  # suffix -> base URL, loaded once

    def __call__(self, domain: str) -> RegistrationRecord:
        base = self._server_for(domain)
        url = f"{base.rstrip('/')}/domain/{quote(domain, safe='')}"
        status, body = self._get(url, service="the RDAP service", host=httpx2.URL(base).host)
        if status == 404:
            raise EvidenceError("not_found", "the RDAP service has no record of this domain")
        if status == 429:
            raise EvidenceError("rate_limited", "the RDAP service is rate limiting requests")
        if status != 200:
            raise EvidenceError("unavailable", f"the RDAP service answered with status {status}")
        answer = _json_object(body, "the RDAP service")
        return RegistrationRecord(_registration_date(answer), _registrar_name(answer))

    def _get(self, url: str, *, service: str, host: str) -> tuple[int, bytes]:
        return https_get(
            url,
            service=service,
            allowed_hosts={host},
            timeout=TIMEOUT_SECONDS,
            max_bytes=MAX_BYTES,
            transport=self._transport,
        )

    def _server_for(self, domain: str) -> str:
        if self._servers is None:
            self._servers = self._load_servers()
        labels = domain.split(".")
        for start in range(1, len(labels)):
            server = self._servers.get(".".join(labels[start:]))
            if server:
                return server
        raise EvidenceError("unavailable", f"no public RDAP service for .{labels[-1]}")

    def _load_servers(self) -> dict[str, str]:
        service = "the IANA RDAP list"
        status, body = self._get(BOOTSTRAP_URL, service=service, host="data.iana.org")
        if status != 200:
            raise EvidenceError("unavailable", f"{service} answered with status {status}")
        servers = {}
        try:
            for suffixes, bases in _json_object(body, service)["services"]:
                https_bases = [base for base in bases if base.startswith("https://")]
                if https_bases:
                    servers.update({suffix.lower(): https_bases[0] for suffix in suffixes})
        except (KeyError, TypeError, ValueError, AttributeError):
            raise EvidenceError("unavailable", f"{service} was not in the expected form") from None
        return servers


def _json_object(body: bytes, service: str) -> dict:
    try:
        answer = json.loads(body)
    except (ValueError, RecursionError):
        answer = None
    if not isinstance(answer, dict):
        raise EvidenceError("unavailable", f"the answer from {service} was not valid")
    return answer


def _objects(value: object) -> list[dict]:
    """The dictionaries in a list, ignoring anything a server put there by mistake."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _registration_date(answer: dict) -> date | None:
    for event in _objects(answer.get("events")):
        if event.get("eventAction") == "registration":
            try:
                moment = datetime.fromisoformat(event["eventDate"])
                if moment.tzinfo:
                    moment = moment.astimezone(UTC)
                return moment.date()
            except (KeyError, TypeError, ValueError, OverflowError):
                return None
    return None


def _registrar_name(answer: dict) -> str | None:
    """The "fn" property of the registrar's vCard."""
    for entity in _objects(answer.get("entities")):
        roles = entity.get("roles")
        if not isinstance(roles, list) or "registrar" not in roles:
            continue
        try:
            for name, _, _, value in entity["vcardArray"][1]:
                if name == "fn" and isinstance(value, str) and value:
                    return value
        except (KeyError, IndexError, TypeError, ValueError):
            continue
    return None
