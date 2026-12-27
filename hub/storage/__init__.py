"""Isolated Stage 1A SQLite store."""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import tempfile


class Store:
    def __init__(self, path: Path):
        self.path = path.resolve()
        # The scaffold must never point at a production database.
        root = Path(__file__).resolve().parents[2]
        if (
            self.path.is_relative_to(root / "dev")
            or self.path.is_relative_to(root.parent / "jarvis-work")
            or self.path.is_relative_to(root.parent / "jarvis-private")
        ):
            raise ValueError("operational database forbidden")
        # Permanent per-user live state home (outside Temp and outside the repo).
        permanent = (Path.home() / "jarvis-state").resolve()
        # Optional operator-configured permanent state home, so a local live
        # deployment can keep its existing state folder without hardcoding it.
        configured = os.environ.get("JARVIS_STATE_HOME", "").strip()
        configured_ok = False
        if configured:
            configured_root = Path(configured).resolve()
            configured_ok = configured_root.is_absolute() and self.path.is_relative_to(
                configured_root
            )
        if not (
            self.path.is_relative_to(root / ".stage1a-state")
            or self.path.is_relative_to(Path(tempfile.gettempdir()).resolve())
            or self.path.is_relative_to(permanent)
            or configured_ok
        ):
            raise ValueError("use isolated Stage 1A state or a temporary database")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.schema()

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def schema(self):
        statements = [
            """CREATE TABLE IF NOT EXISTS usage_ledger (
           id TEXT PRIMARY KEY, provider TEXT NOT NULL, stamp REAL NOT NULL,
           tokens INTEGER NOT NULL CHECK (tokens>=0), requests INTEGER NOT NULL DEFAULT 1,
           settled INTEGER NOT NULL DEFAULT 0)""",
            "CREATE INDEX IF NOT EXISTS usage_window ON usage_ledger(provider,stamp)",
            "CREATE TABLE IF NOT EXISTS cooldown(provider TEXT PRIMARY KEY, until REAL NOT NULL)",
            """CREATE TABLE IF NOT EXISTS jobs (
          id TEXT PRIMARY KEY, tag TEXT NOT NULL, heavy INTEGER NOT NULL, payload TEXT NOT NULL,
          state TEXT NOT NULL, created REAL NOT NULL, lease TEXT, expires REAL, result TEXT)""",
            """CREATE TABLE IF NOT EXISTS actions (
          id TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, state TEXT NOT NULL,
          receipt TEXT)""",
        ]
        with self.transaction() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            if app_id != 1245794625:
                if (
                    app_id
                    or db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table'"
                    ).fetchone()
                ):
                    raise ValueError("not a Stage 1A database")
                db.execute("PRAGMA application_id=1245794625")
            for statement in statements:
                db.execute(statement)
