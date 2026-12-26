"""HTTPS GET for the lookup services, with a fixed set of hosts and hard limits."""

import time
from collections.abc import Collection

import httpx2

from phishscope.evidence.errors import EvidenceError

USER_AGENT = "phishscope/0.1 (research prototype)"
ACCEPT = "application/rdap+json, application/json"


def https_get(
    url: str,
    *,
    service: str,
    allowed_hosts: Collection[str],
    timeout: float,
    max_bytes: int,
    transport: httpx2.BaseTransport | None = None,
) -> tuple[int, bytes]:
    """Return the status code and, for a 200 answer only, the body.

    `service` names the lookup service in error messages. Redirects are not followed.
    """
    target = httpx2.URL(url)
    if target.scheme != "https" or target.host not in allowed_hosts:
        raise EvidenceError("unavailable", f"refused to contact an unexpected host for {service}")

    deadline = time.monotonic() + timeout
    try:
        with (
            httpx2.Client(
                transport=transport,
                timeout=timeout,
                follow_redirects=False,
                # Some registries (.fi) answer 406 unless the RDAP type is accepted.
                headers={"User-Agent": USER_AGENT, "Accept": ACCEPT},
            ) as client,
            client.stream("GET", target) as response,
        ):
            if response.status_code != 200:
                return response.status_code, b""
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > max_bytes:
                    raise EvidenceError("unavailable", f"the answer from {service} was too large")
                if time.monotonic() > deadline:
                    raise EvidenceError("timeout", f"{service} did not answer in time")
            return response.status_code, bytes(body)
    except httpx2.TimeoutException:
        raise EvidenceError("timeout", f"{service} did not answer in time") from None
    except httpx2.HTTPError:
        raise EvidenceError("unavailable", f"could not get an answer from {service}") from None
