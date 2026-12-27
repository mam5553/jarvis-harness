"""Run one local Wave 1 clipping job and print its scheduler receipt."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hub.media import Wave1ClipExecutor  # noqa: E402
from hub.providers.local_runner import LocalOllamaRunner  # noqa: E402
from hub.providers.node_pool import NodePool  # noqa: E402
from hub.scheduler import LocalScheduler  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--staging-dir", required=True, type=Path)
    parser.add_argument("--db-path", type=Path)
    parser.add_argument("--start", type=float, default=0.0)
    parser.add_argument("--duration", type=float, default=3.0)
    parser.add_argument("--brief", default="")
    parser.add_argument(
        "--platform", choices=("reels", "shorts", "tiktok"), default="shorts"
    )
    parser.add_argument("--use-ollama", action="store_true")
    parser.add_argument(
        "--ffmpeg-skill-loudness",
        action="store_true",
        help="post-process each staged clip with ffmpeg-skill loudness normalize (opt-in; off leaves clips unchanged)",
    )
    parser.add_argument(
        "--loudness-target-lufs",
        type=float,
        default=-14.0,
        help="integrated loudness target for --ffmpeg-skill-loudness (default -14.0, streaming)",
    )
    args = parser.parse_args(argv)
    # These are the fixed loopback nodes. The bounded generate request checks
    # actual availability; an offline node falls back to deterministic copy.
    runner = (
        LocalOllamaRunner(pool=NodePool(health_probe=lambda _: True))
        if args.use_ollama
        else None
    )
    executor = Wave1ClipExecutor(
        args.staging_dir,
        allowed_input_roots=[args.input.resolve().parent, args.staging_dir],
        runner=runner,
        ffmpeg_skill_loudness=args.ffmpeg_skill_loudness,
        loudness_target_lufs=args.loudness_target_lufs,
    )
    executor.staging_root.mkdir(parents=True, exist_ok=True)
    scheduler = LocalScheduler(
        args.db_path or executor.staging_root / "wave1_scheduler.db",
        safety_probe=executor.safety_probe,
    )
    try:
        job = scheduler.enqueue(
            "wave1_clip",
            {
                "workflow": "wave1_clip",
                "input_video": str(args.input),
                "clips": [
                    {"start_seconds": args.start, "duration_seconds": args.duration}
                ],
                "brief": args.brief,
                "platform": args.platform,
                "use_ollama": args.use_ollama,
            },
            weight="heavy",
            max_retries=0,
        )
        result = scheduler.run_next(executor)
        print(json.dumps(result, allow_nan=False))
        return 0 if result["ran"] and result["job_id"] == job["id"] else 1
    finally:
        scheduler.close()


if __name__ == "__main__":
    raise SystemExit(main())
