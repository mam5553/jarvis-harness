"""Read the reviewed Markdown ledger. No baseline-writing mode."""

from collections import Counter
from hashlib import sha256
from pathlib import Path
import re

DOCUMENT = Path(__file__).resolve().parents[1] / "docs/LEGACY_TEST_BASELINE.md"


def inventory(ids):
    return sha256("\n".join(sorted(ids)).encode("utf8")).hexdigest()


def read_baseline(text):
    (digest,) = re.findall(r"^Discovery SHA-256 ([0-9a-f]{64})$", text, re.M)
    (ledger,) = re.findall(
        r"^<!-- outcomes -->\n(.*?)^<!-- end outcomes -->$", text, re.M | re.S
    )
    rows = []
    for line in ledger.removeprefix(
        "|Outcome|Test ID|Signature|Immediate cause|\n|---|---|---|---|\n"
    ).splitlines():
        status, case, signature, cause = line.strip("|").split("|")
        if (
            status not in {"failure", "error", "skip"}
            or not case
            or not signature
            or not cause
        ):
            raise ValueError("invalid baseline row")
        rows.append((status, case, signature))
    if len(rows) != len(set(rows)) or not rows:
        raise ValueError("empty or duplicated baseline")
    return digest, Counter(rows)


def check(label, report, digest, allowed):
    issues = Counter(map(tuple, report["issues"]))
    counts = Counter(row[0] for row in report["issues"])
    print(
        label,
        len(report["ids"]),
        "tests",
        counts["failure"],
        "failures",
        counts["error"],
        "errors",
        counts["skip"],
        "skips",
        flush=True,
    )
    added = issues - allowed
    for row in added.elements():
        print("NEW", *row, flush=True)
    if added:
        raise RuntimeError(f"{label} has {added.total()} unapproved outcomes")
    if not report["ids"] or inventory(report["ids"]) != digest:
        raise RuntimeError("discovery changed, review missing or added cases")
    for row in (allowed - issues).elements():
        print("RESOLVED", *row)
    print(label, "new 0 resolved", (allowed - issues).total(), flush=True)
    return issues
