import sys
import shutil
from importlib.metadata import version
from pathlib import Path
from hub.config import load

if __name__ == "__main__":
    if sys.version_info[:2] != (3, 12):
        raise RuntimeError("requires Python 3.12")
    for item in Path("requirements-dev.txt").read_text().splitlines():
        package, pin = item.split("==")
        if version(package) != pin:
            raise RuntimeError("version mismatch for " + package)
    for tool in ("git", "npm.cmd", "node", "docker-compose", "pwsh"):
        if not shutil.which(tool):
            raise FileNotFoundError(tool)
    load(Path("config/jarvis.example.toml"))
    print("environment and configuration OK")
