"""Explicit owner-only launcher for the isolated localhost dashboard."""

import argparse
import os
from pathlib import Path
import shutil
import sys
import tempfile


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1"])
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")
    token = os.environ.get("JARVIS_DASHBOARD_TOKEN")
    if token is not None and not token.strip():
        parser.error("owner token must be nonempty")

    from hub.briefing import Briefing
    from hub.dashboard import Dashboard
    from hub.stage1a import Hub

    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="jarvis-dashboard-") as folder:
        state = Path(folder)
        settings = state / "jarvis.toml"
        shutil.copyfile(root / "config/jarvis.toml", settings)
        authority = object()
        hub = Hub(
            state / "hub.db", settings, gateway_options={"owner_authority": authority}
        )
        dashboard = Dashboard(
            Briefing(hub, settings),
            authority,
            host=args.host,
            port=args.port,
            owner_code=token,
        )
        try:
            if token is None:
                token_file = state / "dashboard_owner_token.txt"
                with os.fdopen(
                    os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                    "w",
                    encoding="utf-8",
                ) as stream:
                    stream.write(dashboard.owner_code)
                print(f"Owner token file: {token_file}", flush=True)
            print(f"http://127.0.0.1:{dashboard.server.server_port}", flush=True)
            dashboard.serve()
        except KeyboardInterrupt:
            pass
        finally:
            dashboard.close()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    main()
