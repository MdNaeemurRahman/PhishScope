"""The labelled dataset in data/labels.csv.

Labels live only there and in the evaluation: no snapshot, prompt or tool sees them.
"""

import csv
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path

from phishscope.urls import url_key

LABELS = ("phishing", "benign")
SPLITS = ("dev", "test")
LABEL_FIELDS = (
    "case_id",
    "url",
    "label",
    "source",
    "category",
    "split",
    "reviewed",
    "notes",
)


class DatasetError(Exception):
    """The dataset is missing or not usable."""


@dataclass(frozen=True)
class Case:
    case_id: str
    url: str
    label: str
    split: str


def read_labels(path: Path) -> list[dict[str, str]]:
    try:
        with path.open(encoding="utf-8", newline="") as file:
            return [
                {name: (row.get(name) or "").strip() for name in LABEL_FIELDS}
                for row in csv.DictReader(file)
            ]
    except FileNotFoundError:
        return []


def write_labels(path: Path, rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.tmp")
    with temporary.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=LABEL_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    temporary.replace(path)


def load_cases(labels_file: Path, split: str) -> list[Case]:
    """The cases of one split, phishing and benign taking turns so any first few hold both."""
    by_label: dict[str, list[Case]] = {label: [] for label in LABELS}
    for number, row in enumerate(read_labels(labels_file), start=2):
        if row["split"] != split:
            continue
        if row["label"] not in LABELS or row["case_id"] != url_key(row["url"]):
            raise DatasetError(f"{labels_file} line {number}: bad label or case_id")
        by_label[row["label"]].append(Case(row["case_id"], row["url"], row["label"], split))
    pairs = zip_longest(*by_label.values())
    cases = [case for pair in pairs for case in pair if case is not None]
    if not cases:
        raise DatasetError(
            f"No {split} cases in {labels_file}. Build the dataset with "
            "scripts/collect_dataset.py first."
        )
    return cases
