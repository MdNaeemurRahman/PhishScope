"""Evidence about a URL, gathered without ever visiting it."""

from phishscope.evidence.service import EvidenceService, collect_snapshot
from phishscope.evidence.snapshots import SnapshotStore

__all__ = ["EvidenceService", "SnapshotStore", "collect_snapshot"]
