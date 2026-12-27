"""Print compact comparison lines from saved score summaries."""

import argparse

from benchmarks.honesty.build_splits import WORK, read_json


def fmt(metric):
    if metric is None or metric["rate"] is None:
        return "-"
    return f"{metric['rate']:.1%}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", required=True, choices=("tuning", "heldout"))
    args = parser.parse_args()
    print(
        "system suite n accuracy confident_wrong abstention error pending accuracy_without_handoff"
    )
    for path in sorted((WORK / "scores").glob(f"*_{args.split}.json")):
        report = read_json(path)
        for suite, group in {"overall": report["overall"], **report["suites"]}.items():
            rates = [
                fmt(group.get(name))
                for name in (
                    "accuracy",
                    "confident_wrong",
                    "abstention",
                    "error",
                    "pending",
                )
            ]
            retained = (
                fmt(group.get("accuracy_without_handoff"))
                if report["system"].startswith("hybrid")
                else "-"
            )
            print(report["system"], suite, group["n"], *rates, retained)


if __name__ == "__main__":
    main()
