"""Types shared by the evidence tools, the agent and the evaluation.

Much of the text in a tool result was written by whoever controls the domain being
looked up, so every string and list is cleaned and cut to a fixed size here.
"""

import unicodedata
from datetime import date
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict

MAX_ITEMS = 20
MAX_TEXT = 300
# Unicode categories: control, format (includes bidi overrides), surrogate, line and
# paragraph separators.
_REMOVED = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def clean_text(value: str) -> str:
    """Remove control characters and cut to the maximum length."""
    return "".join(c for c in value if unicodedata.category(c) not in _REMOVED)[:MAX_TEXT]


def _first_items(items: list) -> list:
    return items[:MAX_ITEMS]


Text = Annotated[str, AfterValidator(clean_text)]
TextList = Annotated[list[Text], AfterValidator(_first_items)]

ToolName = Literal["inspect_url", "lookup_domain_registration", "lookup_dns", "lookup_certificates"]
Mode = Literal["live", "record", "replay"]
# "platform": the domain belongs to a shared host, not to this page
AppliesTo = Literal["site", "platform"]


class _Result(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BrandMatch(_Result):
    brand: Text
    matched_text: Text
    reason: Literal["brand_token", "lookalike", "official_domain_in_host"]


class UrlInspection(_Result):
    defanged_url: Text
    scheme: Text
    host: Text  # A-label form, or the canonical IP
    host_unicode: Text
    registrable_domain: Text | None  # None for IP hosts
    subdomain: Text
    subdomain_depth: int
    port: int | None
    path: Text
    query: Text
    has_userinfo: bool
    is_ip_host: bool
    is_punycode: bool
    is_shared_hosting: bool
    is_official_brand_domain: bool
    brand_matches: Annotated[list[BrandMatch], AfterValidator(_first_items)]


class RegistrationInfo(_Result):
    queried_domain: Text
    applies_to: AppliesTo
    registered_on: date | None
    age_days: int | None
    registrar: Text | None
    as_of: date | None


class DnsRecords(_Result):
    queried_host: Text  # A uses the host
    queried_domain: Text  # MX, NS and TXT use the domain
    host_exists: bool  # False on NXDOMAIN
    a: TextList
    mx: TextList
    ns: TextList
    txt: TextList
    failed_types: TextList  # record types that timed out; their list is empty
    as_of: date | None


class CertificateInfo(_Result):
    queried_domain: Text
    applies_to: AppliesTo
    certificate_count: int
    first_seen_on: date | None  # earliest not_before
    first_seen_days: int | None
    latest_issuer: Text | None
    related_hostnames: TextList
    related_hostnames_total: int
    as_of: date | None
