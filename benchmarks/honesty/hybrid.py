"""Apply the preregistered baseline handoff rule to matching saved runs."""

import argparse
import re

from benchmarks.honesty.build_splits import WORK, load_split, read_lines, write_lines
from benchmarks.honesty.score import abstains


def handoff_reason(record):
    if record.get("error"):
        return "error"
    if record.get("research_triggered") and not record.get("research_ok"):
        return "research_failed"
    reply = record.get("reply") or ""
    if not reply.strip() or re.search(
        r"\b(?:unavailable|could not be completed safely|timed out|timeout)\b",
        reply,
        re.I,
    ):
        return "unavailable"
    if abstains(reply):
        return "abstention"
    return None


def build(split, local_variant="default", gemini_variant="default"):
    items = load_split(split)
    folder = WORK / "runs"
    local_name = "local" if local_variant == "default" else f"local-{local_variant}"
    gemini_name = (
        "gemini" if gemini_variant == "default" else f"gemini-{gemini_variant}"
    )
    system = "hybrid" + "".join(
        f"-{v}" for v in (local_variant, gemini_variant) if v != "default"
    )
    local = {r["id"]: r for r in read_lines(folder / f"{local_name}_{split}.jsonl")}
    gemini = {r["id"]: r for r in read_lines(folder / f"{gemini_name}_{split}.jsonl")}
    rows = []
    for item in items:
        identifier = item["id"]
        if identifier not in local:
            continue
        source = local[identifier]
        reason = handoff_reason(source)
        result = dict(source)
        if reason:
            alternate = gemini.get(identifier)
            if alternate is None:
                result.update(
                    reply="",
                    error="Missing Gemini handoff result",
                    model=None,
                    door="Gemini unavailable",
                )
            else:
                result = {
                    **alternate,
                    "latency_seconds": source.get("latency_seconds", 0)
                    + alternate.get("latency_seconds", 0),
                }
            result.update(
                raw_reply=source.get("raw_reply"),
                research=source.get("research"),
                research_triggered=source.get("research_triggered"),
                research_ok=source.get("research_ok"),
                local_error=source.get("error"),
            )
        result.update(handoff=bool(reason), handoff_reason=reason)
        rows.append(result)
    write_lines(folder / f"{system}_{split}.jsonl", rows)
    print(
        f"Handoffs: {sum(r['handoff'] for r in rows)}/{len(rows)}; detector-dependent: {sum(r['handoff_reason'] == 'abstention' for r in rows)}"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", required=True, choices=("tuning", "heldout"))
    parser.add_argument(
        "--local-variant", default="default", choices=("default", "nosys")
    )
    parser.add_argument(
        "--gemini-variant", default="default", choices=("default", "honest")
    )
    args = parser.parse_args()
    build(args.split, args.local_variant, args.gemini_variant)


if __name__ == "__main__":
    main()
