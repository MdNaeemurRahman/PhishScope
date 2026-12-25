"""What the model returns, and what a check reports."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from phishscope.contracts import ToolName

Outcome = Literal[
    "phishing",
    "benign",
    "uncertain",
    "refusal",
    "schema_failed",
    "invalid_output",
    "truncated",
    "loop_limit",
    "api_error",
]
BackendName = Literal["api", "claude-code"]
CostBasis = Literal["api_price", "api_equivalent_estimate"]
EvidenceStatus = Literal["verified", "not verified", "no tool"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EvidenceItem(_Model):
    tool: ToolName | Literal["none"]  # "none": read from the URL text or general knowledge
    field: str  # path in that tool's result, such as "age_days" or "mx[0]"; "" for none
    value: str  # the value at that path, copied; "" for none
    fact: str  # one short sentence for the analyst
    supports: Literal["phishing", "benign", "neutral"]


class VerdictOutput(_Model):
    """What the model returns."""

    verdict: Literal["phishing", "benign", "uncertain"]
    confidence: Literal["low", "medium", "high"]
    evidence: list[EvidenceItem]
    missing_evidence: list[str]
    recommended_action: str


class Verdict(VerdictOutput):
    """What we print."""

    url: str  # defanged, filled in by code, never by the model


class ToolCallRecord(_Model):
    tool: str
    input: dict[str, Any]
    is_error: bool
    text: str


class GroundingReport(_Model):
    items_with_tool: int
    citation_matches: int
    number_matches: int
    grounded: int
    no_tool_items: int
    items: list[EvidenceStatus]  # one for each evidence item, in order


class CheckResult(_Model):
    outcome: Outcome
    verdict: Verdict | None
    tool_calls: list[ToolCallRecord]
    grounding: GroundingReport | None  # None when there is no verdict
    backend: BackendName
    backend_version: str  # SDK or Claude Code version
    requested_model: str
    answered_by: str | None  # model that wrote the last real reply
    fallback_ran: bool
    refusal_category: str | None
    cost_usd: float | None
    cost_basis: CostBasis
    model_seconds: float
    attempts: int
    usage: list[dict[str, Any]]  # raw, one per request
