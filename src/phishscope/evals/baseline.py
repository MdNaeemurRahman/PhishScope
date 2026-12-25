"""The rule with no AI that the agent has to beat.

Phishing if the domain is under 30 days old or the URL resembles a known brand.
A lookup that failed counts as no signal.
"""

from pathlib import Path

from phishscope.evidence import EvidenceService
from phishscope.evidence.service import EvidenceError

YOUNG_DOMAIN_DAYS = 30
RULE_TOOLS = ("inspect_url", "lookup_domain_registration")


def rule_verdict(url: str, snapshot_dir: Path) -> str:
    service = EvidenceService("replay", snapshot_dir)
    brands = service.run("inspect_url", url).brand_matches
    try:
        age = service.run("lookup_domain_registration", url).age_days
    except EvidenceError:
        age = None
    young = age is not None and age < YOUNG_DOMAIN_DAYS
    return "phishing" if young or brands else "benign"
