"""Build the evaluation dataset under data/, which git ignores.

It never opens a URL in the dataset. It downloads only the two public lists below, and
`snapshot` looks up domains through RDAP, DNS and certificate logs.

    uv run python scripts/collect_dataset.py candidates --accept-openphish-terms
    uv run python scripts/collect_dataset.py snapshot
    uv run python scripts/collect_dataset.py review
    uv run python scripts/collect_dataset.py split --seed 1
    uv run python scripts/collect_dataset.py status

Read https://openphish.com/terms.html before using its feed. `candidates --phishing-file`
takes URLs from your own file instead. Benign URLs you chose yourself go in
data/benign_candidates.csv with the columns url,category.
"""

import argparse
import base64
import csv
import json
import random
import re
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from itertools import zip_longest
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

import httpx2

from phishscope.config import DATA_DIR
from phishscope.evals.cases import LABELS, read_labels, write_labels
from phishscope.evidence import EvidenceService, SnapshotStore, collect_snapshot
from phishscope.urls import (
    InvalidUrl,
    defang_text,
    defang_url,
    normalize_url,
    site_key,
    url_key,
)

OPENPHISH_FEED = "https://openphish.com/feed.txt"
OPENPHISH_HOSTS = frozenset({"openphish.com", "raw.githubusercontent.com"})
TRANCO_LIST = "https://tranco-list.eu/api/lists/date/latest"
TRANCO_HOSTS = frozenset({"tranco-list.eu"})
TRANCO_RANKS = range(50_000, 1_000_001)
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_REDIRECTS = 3
PER_CLASS = 40
SPLIT_QUOTA = {"dev": 10, "test": 30}  # per class
MIN_REVIEWED_PHISHING = 20

_EMAIL = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
# "/" is left out: it ends a path part, and in encoded ASCII it can only end a group of
# four, so what follows it is read correctly by itself.
_BASE64 = re.compile(r"[A-Za-z0-9+_-]{8,}")
_HEX = re.compile(r"[0-9A-Fa-f]{12,}")


class CollectError(Exception):
    pass


# --- candidates ---------------------------------------------------------------------


def download(client: httpx2.Client, url: str, allowed_hosts: frozenset[str]) -> str:
    """GET a list over https from an allowed host, checking every redirect."""
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in allowed_hosts:
            raise CollectError(f"Refusing to download from {parts.scheme}://{parts.hostname}")
        with client.stream("GET", url, follow_redirects=False) as response:
            if 300 <= response.status_code < 400:
                url = urljoin(url, response.headers.get("location", ""))
                continue
            if response.status_code != 200:
                raise CollectError(f"{parts.hostname} answered HTTP {response.status_code}")
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_DOWNLOAD_BYTES:
                    raise CollectError(f"The list from {parts.hostname} is larger than expected")
            return body.decode("utf-8", "replace")
    raise CollectError("Too many redirects")


def tranco_domains(client: httpx2.Client, count: int, seed: int) -> list[str]:
    """A random sample of lower-ranked domains from the latest Tranco list."""
    listing = download(client, TRANCO_LIST, TRANCO_HOSTS)
    try:
        address = json.loads(listing)["download"]
    except (ValueError, KeyError, TypeError, RecursionError):
        address = None
    if not isinstance(address, str):
        raise CollectError("Tranco did not answer with the expected JSON. Try again later.")
    ranked = []
    for line in download(client, address, TRANCO_HOSTS).splitlines():
        rank, _, domain = line.strip().partition(",")
        if rank.isdigit() and int(rank) in TRANCO_RANKS and domain:
            ranked.append(domain)
    # A few more than needed, because some are dropped as duplicates or invalid.
    return random.Random(seed).sample(ranked, min(len(ranked), count * 2))


def _decoded(text: str) -> Iterator[bytes]:
    """What the base64 or hex runs in a text could stand for."""
    for run in _BASE64.findall(text):
        # Other letters may be joined in front, so try each of the four alignments.
        for offset in range(4):
            part = run[offset:]
            part = part[: len(part) - (len(part) % 4 == 1)]
            try:
                yield base64.b64decode(part + "=" * (-len(part) % 4), altchars=b"-_")
            except ValueError:
                pass
    for run in _HEX.findall(text):
        for offset in (0, 1):
            part = run[offset:]
            yield bytes.fromhex(part[: len(part) // 2 * 2])


def holds_email(url: str) -> bool:
    """True if the URL seems to hold an email address, which may identify a victim."""
    text = url
    while (plainer := unquote(text)) != text:  # it may be encoded more than once
        text = plainer
    if _EMAIL.search(text):
        return True
    return any(_EMAIL.search(data.decode("ascii", "replace")) for data in _decoded(text))


def read_phishing_file(path: Path) -> list[str]:
    """One URL per line, or a CSV with a url column."""
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    header = next((line for line in lines if line.strip()), "")
    if "url" in [name.strip().strip('"').lower() for name in header.split(",")]:
        rows = csv.DictReader(lines)
        rows.fieldnames = [name.strip().lower() for name in rows.fieldnames]
        return [row["url"].strip() for row in rows if row.get("url")]
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def read_benign_candidates(path: Path) -> list[tuple[str, str]]:
    try:
        with path.open(encoding="utf-8-sig", newline="") as file:
            return [
                (row["url"].strip(), (row.get("category") or "").strip())
                for row in csv.DictReader(file)
                if row.get("url")
            ]
    except FileNotFoundError:
        return []


def add_candidates(
    rows: list[dict[str, str]],
    found: Iterable[tuple[str, str, str]],  # url, source, category
    label: str,
    limit: int | None,
) -> int:
    """Append new rows, one per site, until the class has `limit` rows. Returns how many."""
    sites = {site_key(row["url"]) for row in rows}
    have = sum(row["label"] == label for row in rows)
    added = 0
    for url, source, category in found:
        if limit is not None and have + added >= limit:
            break
        try:
            url = normalize_url(url)
            site = site_key(url)
        except InvalidUrl:
            continue
        if site in sites or holds_email(url):
            continue
        sites.add(site)
        rows.append(
            {
                "case_id": url_key(url),
                "url": url,
                "label": label,
                "source": source,
                "category": category,
                "split": "",
                "reviewed": "",
                "notes": "",
            }
        )
        added += 1
    return added


def candidates(args, data_dir: Path, client: httpx2.Client, out: Callable) -> None:
    labels_file = data_dir / "labels.csv"
    rows = read_labels(labels_file)
    if any(row["split"] for row in rows):
        raise CollectError("The dataset is already split; adding to it would change the splits.")

    if args.phishing_file:
        if not args.source_name:
            raise CollectError("--phishing-file needs --source-name, to record where it is from.")
        urls, source = read_phishing_file(args.phishing_file), args.source_name
    else:
        urls = download(client, OPENPHISH_FEED, OPENPHISH_HOSTS).splitlines()
        source = "openphish"
    phishing = add_candidates(
        rows, ((url, source, "phishing") for url in urls), "phishing", args.per_class
    )

    own = read_benign_candidates(data_dir / "benign_candidates.csv")
    # Everything the owner chose is kept; Tranco only fills the rest.
    benign = add_candidates(rows, ((url, "owner", cat) for url, cat in own), "benign", None)
    missing = args.per_class - sum(row["label"] == "benign" for row in rows)
    if missing > 0:
        sample = tranco_domains(client, missing, args.seed)
        found = ((f"https://{domain}/", "tranco", "tranco") for domain in sample)
        benign += add_candidates(rows, found, "benign", args.per_class)

    write_labels(labels_file, rows)
    out(f"Added {phishing} phishing and {benign} benign URLs to {labels_file}.")


# --- snapshot, review, split, status ------------------------------------------------


def _rows(data_dir: Path) -> list[dict[str, str]]:
    rows = read_labels(data_dir / "labels.csv")
    if not rows:
        raise CollectError(f"No URLs yet in {data_dir / 'labels.csv'}: run `candidates` first.")
    return rows


def _interleaved(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    """Both classes in turn, so that neither is collected at a different time."""
    classes = [[row for row in rows if row["label"] == label] for label in LABELS]
    return [row for pair in zip_longest(*classes) for row in pair if row]


def snapshot(args, data_dir: Path, out: Callable) -> None:
    rows = _interleaved(_rows(data_dir))
    store = SnapshotStore(data_dir / "snapshots")
    for number, row in enumerate(rows, start=1):
        out(f"{number}/{len(rows)} {defang_url(row['url'])}")
        collect_snapshot(row["url"], store, retry_errors=args.retry_errors)


def describe(url: str, store: SnapshotStore) -> list[str]:
    """The URL's parts and saved evidence, defanged. Nothing is opened."""
    inspection = EvidenceService("replay", store.directory).run("inspect_url", url)
    lines = [f"  inspect_url: {defang_text(inspection.model_dump_json())}"]
    saved = store.load(url)
    if saved is None:
        return lines + ["  No saved evidence: run `snapshot` first."]
    for tool, entry in saved.tools.items():
        if entry.status == "ok":
            detail = json.dumps(entry.data, ensure_ascii=False)
        else:
            detail = f"{entry.code}: {entry.message}"
        lines.append(f"  {tool}: {defang_text(detail)}")
    return lines + [f"  Collected {saved.collected_at:%Y-%m-%d}."]


def review(data_dir: Path, ask: Callable[[str], str], out: Callable) -> None:
    """Record the owner's check of each label, one URL at a time."""
    labels_file = data_dir / "labels.csv"
    rows = _rows(data_dir)
    store = SnapshotStore(data_dir / "snapshots")
    # Once split, labels and members are fixed: changing them would change what was measured.
    split = any(row["split"] for row in rows)
    waiting = [row for row in _interleaved(rows) if not row["reviewed"]]
    for number, row in enumerate(waiting, start=1):
        out(f"\n{number}/{len(waiting)} {defang_url(row['url'])}")
        out(f"Labelled {row['label']} (from {defang_text(row['source'])})")
        for line in describe(row["url"], store):
            out(line)
        other = LABELS[1] if row["label"] == LABELS[0] else LABELS[0]
        choices = f"[y] right, [f] it is {other}, [d] drop, [s] skip, [q] quit: "
        if split:
            choices = "[y] right, [s] skip, [q] quit: "
        answer = ""
        while answer not in ("y", "f", "d", "s", "q"):
            answer = ask(choices).strip().lower()
            if split and answer in ("f", "d"):
                out("The dataset is already split: a label cannot change and a URL cannot go.")
                answer = ""
        if answer == "q":
            break
        if answer == "s":
            continue
        if answer == "d":
            rows.remove(row)
        else:
            if answer == "f":
                row["label"] = other
            row["reviewed"] = "yes"
            row["notes"] = ask("Note (optional): ").strip()
        write_labels(labels_file, rows)


def split_dataset(data_dir: Path, seed: int, out: Callable) -> None:
    """20 dev and 60 test, balanced by class. URLs of one site stay in one split."""
    labels_file = data_dir / "labels.csv"
    rows = _rows(data_dir)
    if any(row["split"] for row in rows):
        raise CollectError("The dataset is already split. It is split only once.")
    unreviewed = sum(row["label"] == "benign" and not row["reviewed"] for row in rows)
    reviewed_phishing = sum(row["label"] == "phishing" and bool(row["reviewed"]) for row in rows)
    if unreviewed or reviewed_phishing < MIN_REVIEWED_PHISHING:
        raise CollectError(
            f"Review first: {unreviewed} benign URLs are unreviewed (all must be), and "
            f"{reviewed_phishing} phishing URLs are reviewed (at least {MIN_REVIEWED_PHISHING})."
        )

    groups: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        groups.setdefault(site_key(row["url"]), []).append(row)
    ordered = list(groups.values())
    random.Random(seed).shuffle(ordered)
    room = {name: dict.fromkeys(LABELS, quota) for name, quota in SPLIT_QUOTA.items()}
    assigned = []
    for group in ordered:
        counts = Counter(row["label"] for row in group)
        for name, left in room.items():
            if all(counts[label] <= left[label] for label in counts):
                for label, count in counts.items():
                    left[label] -= count
                assigned.append((name, group))
                break
    if any(count for left in room.values() for count in left.values()):
        needed = sum(SPLIT_QUOTA.values())
        raise CollectError(f"Not enough URLs: {needed} of each class are needed.")
    for name, group in assigned:
        for row in group:
            row["split"] = name
    write_labels(labels_file, rows)
    sizes = Counter(row["split"] or "unused" for row in rows)
    out(f"Split with seed {seed}: " + ", ".join(f"{k} {v}" for k, v in sorted(sizes.items())))


def status(data_dir: Path, out: Callable) -> None:
    """Counts per class, to spot shortcuts such as dead domains or bare domains."""
    rows = _rows(data_dir)
    store = SnapshotStore(data_dir / "snapshots")
    for label in LABELS:
        counts = Counter()
        for row in (row for row in rows if row["label"] == label):
            counts["urls"] += 1
            counts["reviewed"] += bool(row["reviewed"])
            parts = urlsplit(row["url"])
            counts["with a path"] += parts.path not in ("", "/") or bool(parts.query)
            saved = store.load(row["url"])
            if saved is None:
                counts["no snapshot"] += 1
                continue
            counts["with a lookup error"] += any(e.status == "error" for e in saved.tools.values())
            dns = saved.tools.get("lookup_dns")
            counts["host does not exist"] += bool(
                dns and dns.status == "ok" and not dns.data["host_exists"]
            )
        share = counts["with a path"] / counts["urls"] if counts["urls"] else 0
        out(
            f"{label}: {counts['urls']} URLs, {counts['reviewed']} reviewed, "
            f"{counts['no snapshot']} without a snapshot, {counts['with a lookup error']} with a "
            f"lookup error, {counts['host does not exist']} where the host does not exist, "
            f"{share:.0%} with a path"
        )


def main(
    argv: list[str] | None = None,
    *,
    data_dir: Path = DATA_DIR,
    client: httpx2.Client | None = None,
    ask: Callable[[str], str] = input,
    out: Callable[[str], None] = print,
) -> int:
    parser = argparse.ArgumentParser(description="Build the evaluation dataset.")
    commands = parser.add_subparsers(dest="command", required=True)
    new = commands.add_parser("candidates", help="collect URLs to label")
    source = new.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--accept-openphish-terms",
        action="store_true",
        help="you have read https://openphish.com/terms.html and accept it",
    )
    source.add_argument("--phishing-file", type=Path, help="your own list of phishing URLs")
    new.add_argument("--source-name", help="where the file came from, for the report")
    new.add_argument("--per-class", type=int, default=PER_CLASS)
    new.add_argument("--seed", type=int, default=0, help="for the Tranco sample")
    commands.add_parser("snapshot", help="save the evidence for every URL").add_argument(
        "--retry-errors", action="store_true"
    )
    commands.add_parser("review", help="check the labels")
    commands.add_parser("split", help="make the dev and test splits").add_argument(
        "--seed", type=int, required=True
    )
    commands.add_parser("status", help="show counts per class")
    args = parser.parse_args(argv)

    try:
        if args.command == "candidates":
            with client or httpx2.Client(timeout=60) as session:
                candidates(args, data_dir, session, out)
        elif args.command == "snapshot":
            snapshot(args, data_dir, out)
        elif args.command == "review":
            review(data_dir, ask, out)
        elif args.command == "split":
            split_dataset(data_dir, args.seed, out)
        else:
            status(data_dir, out)
    except CollectError as error:
        out(str(error))
        return 2
    except httpx2.HTTPError as error:
        out(f"Download failed: {type(error).__name__}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
