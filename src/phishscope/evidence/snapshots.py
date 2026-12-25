"""Saved tool results, one JSON file per URL, so that an evaluation can be replayed.

A snapshot holds evidence only: never a label, a source or a dataset split.
"""

import os
import tempfile
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from phishscope.contracts import CertificateInfo, DnsRecords, RegistrationInfo
from phishscope.evidence.errors import ErrorCode
from phishscope.urls import url_key

SCHEMA_VERSION = 1

LookupTool = Literal["lookup_domain_registration", "lookup_dns", "lookup_certificates"]

RESULT_TYPES: dict[str, type[RegistrationInfo | DnsRecords | CertificateInfo]] = {
    "lookup_domain_registration": RegistrationInfo,
    "lookup_dns": DnsRecords,
    "lookup_certificates": CertificateInfo,
}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OkEntry(_Strict):
    status: Literal["ok"] = "ok"
    fetched_at: AwareDatetime
    elapsed_ms: int
    data: dict[str, Any]  # the fields of the tool's result type, with ages left empty


class ErrorEntry(_Strict):
    status: Literal["error"] = "error"
    fetched_at: AwareDatetime
    elapsed_ms: int
    code: ErrorCode
    message: str


Entry = Annotated[OkEntry | ErrorEntry, Field(discriminator="status")]


class Snapshot(_Strict):
    schema_version: Literal[1] = SCHEMA_VERSION
    url_key: str
    url: str
    collected_at: AwareDatetime
    tools: dict[LookupTool, Entry] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _data_matches_tool(self) -> "Snapshot":
        for tool, entry in self.tools.items():
            if isinstance(entry, OkEntry):
                RESULT_TYPES[tool].model_validate(entry.data)
        return self


class SnapshotStore:
    def __init__(self, directory: Path | str) -> None:
        self.directory = Path(directory)

    def load(self, url: str) -> Snapshot | None:
        """Return the snapshot for a URL, or None. Raise ValueError for a bad file."""
        key = url_key(url)
        try:
            text = (self.directory / f"{key}.json").read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        snapshot = Snapshot.model_validate_json(text)
        if snapshot.url_key != key or url_key(snapshot.url) != key:
            raise ValueError("the snapshot file does not belong to this URL")
        return snapshot

    def save(self, snapshot: Snapshot) -> None:
        if url_key(snapshot.url) != snapshot.url_key:
            raise ValueError("the snapshot key does not match its URL")
        self.directory.mkdir(parents=True, exist_ok=True)
        # Write to a temporary file first, so a crash never leaves half a snapshot.
        handle, temporary = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                file.write(snapshot.model_dump_json(indent=2) + "\n")
            os.replace(temporary, self.directory / f"{snapshot.url_key}.json")
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
