"""CLI for the Opensky Gemini bridge.

python scripts/opensky_gemini_bridge.py stage (--text TEXT | --file PATH | stdin) [--job-id ID]
python scripts/opensky_gemini_bridge.py send --job-id ID        (interactive approval required)
python scripts/opensky_gemini_bridge.py read --job-id ID [--timeout SEC] [--notify] [--no-archive]
python scripts/opensky_gemini_bridge.py watch ...               (alias of read)
python scripts/opensky_gemini_bridge.py status
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hub.control.opensky_gemini_bridge import (  # noqa: E402
    BridgeError,
    BridgePaths,
    archive_job,
    check_rate_limit,
    daily_cap,
    notify_completed,
    stage_prompt,
    send_job,
    wait_for_outbox,
)
import time  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Approval-gated OpenSky bridge to the Gemini Windows app"
    )
    parser.add_argument(
        "--root",
        default=None,
        help="bridge root (default ~/.jarvis/gemini_bridge)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    stage = sub.add_parser("stage", help="scrub and stage a prompt into inbox")
    source = stage.add_mutually_exclusive_group()
    source.add_argument("--text")
    source.add_argument("--file")
    stage.add_argument("--job-id")

    send = sub.add_parser(
        "send",
        help="paste one staged prompt into the Gemini window after interactive approval",
    )
    send.add_argument("--job-id", required=True)

    for name in ("read", "watch"):
        read = sub.add_parser(
            name, help="wait for the outbox Markdown answer and print it"
        )
        read.add_argument("--job-id", required=True)
        read.add_argument("--timeout", type=float, default=900.0)
        read.add_argument("--poll", type=float, default=2.0)
        read.add_argument("--notify", action="store_true")
        read.add_argument("--no-archive", action="store_true")

    sub.add_parser("status", help="show staged jobs and today's send count")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    paths = BridgePaths(Path(args.root)) if args.root else BridgePaths()
    try:
        if args.command == "stage":
            if args.text is not None:
                text = args.text
            elif args.file is not None:
                text = Path(args.file).read_text(encoding="utf-8-sig")
            else:
                text = sys.stdin.read()
            target = stage_prompt(text, args.job_id, paths)
            print(f"STAGED {target.stem}")
            print(f"inbox:  {target}")
            print(f"expect: {paths.outbox / (target.stem + '.md')}")
            print(
                f"next:   python scripts/opensky_gemini_bridge.py send --job-id {target.stem}"
            )
            return 0
        if args.command == "send":
            result = send_job(args.job_id, paths=paths)
            print(f"SENT {result['job_id']} -> {result['target']}")
            print(f"expect: {result['expected_outbox']}")
            return 0
        if args.command in ("read", "watch"):
            content = wait_for_outbox(
                args.job_id, paths, timeout=args.timeout, poll=args.poll
            )
            if not args.no_archive:
                archive_job(args.job_id, paths)
            if args.notify:
                code = notify_completed(args.job_id)
                print(f"[notify exit {code}]", file=sys.stderr)
            sys.stdout.write(content)
            return 0
        if args.command == "status":
            paths.ensure()
            staged = sorted(p.stem for p in paths.inbox.glob("*.md"))
            answers = sorted(p.stem for p in paths.outbox.glob("*.md"))
            print(f"staged:  {', '.join(staged) or '(none)'}")
            print(f"answers: {', '.join(answers) or '(none)'}")
            try:
                check_rate_limit(paths, time.time())
                print(f"send:    allowed now (daily cap {daily_cap()})")
            except BridgeError as exc:
                print(f"send:    {exc}")
            return 0
    except BridgeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
