"""Thin CLI entry point for Mem0 memory-cleanup suggestions ( problem 5).

``hub.command_center`` does not import this: it changes no chat routing.
Jarvis can call the same thing in-process via
``hub.github_tools.mem0_cleanup.suggest_cleanup(jarvis_memory, state_dir)``.
Read-only over ``memory.json``; writes only Mem0's own store beside it.
"""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hub.github_tools.mem0_cleanup import suggest_cleanup  # noqa: E402
from hub.jarvis_memory import JarvisMemory  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--state-dir", required=True, type=Path, help="directory holding memory.json"
    )
    args = parser.parse_args(argv)
    memory = JarvisMemory(args.state_dir)
    result = suggest_cleanup(memory, args.state_dir)
    print(json.dumps(result, allow_nan=False))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
