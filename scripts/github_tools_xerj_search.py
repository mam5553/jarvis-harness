"""Thin CLI entry point for Xerj local search ( problem 5).

``hub.command_center`` does not import this: it changes no chat routing.
Jarvis can call the same thing in-process via
``hub.github_tools.xerj_search.local_search(folder, query, data_dir=...)``.
"""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hub.github_tools.xerj_search import local_search  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("query")
    parser.add_argument("--data-dir", required=True, type=Path)
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args(argv)
    result = local_search(
        args.folder, args.query, data_dir=args.data_dir, limit=args.limit
    )
    print(json.dumps(result, allow_nan=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
