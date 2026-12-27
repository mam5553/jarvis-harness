from pathlib import Path
import tomllib
from .contracts import Slot


def load(path: Path):
    config = tomllib.loads(path.read_text(encoding="utf8"))
    if config != {
        "stage": 0,
        "max_local_heavy_jobs": 1,
        "council": "explicit_only",
        "slots": {s.value: "disabled" for s in Slot},
    } or any(type(config[k]) is not int for k in ("stage", "max_local_heavy_jobs")):
        raise ValueError("only the offline Stage 0 configuration is supported")
    return config
