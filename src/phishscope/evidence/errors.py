"""The one error type the evidence tools report to their caller."""

from typing import Literal

ErrorCode = Literal[
    "invalid_url",
    "not_applicable",
    "not_found",
    "timeout",
    "unavailable",
    "rate_limited",
    "no_snapshot",
    "outside_target",
]


class EvidenceError(Exception):
    """A lookup could not give a result.

    The message is always our own wording. It never includes remote text, because it
    is shown to the model.
    """

    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
