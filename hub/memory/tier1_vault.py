"""Separate owner-only encrypted SQLite vault; no MCP or provider access."""

from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
from uuid import uuid4, UUID

from cryptography.fernet import Fernet, InvalidToken
from hub.orchestrator.schemas import string
from hub.security.gateway import GatewayDenied
from hub.orchestrator.tools import Tool
from hub.contracts import Tier

CATEGORIES = frozenset({"medical", "medication", "banking", "tax", "sensitive"})
_PBKDF2_ROUNDS = 200_000
_HASH_PREFIX = "pbkdf2_sha256"


def _hash_body(data: bytes) -> str:
    """Salted PBKDF2 digest. Format: pbkdf2_sha256$rounds$salt_hex$digest_hex."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", data, salt, _PBKDF2_ROUNDS)
    return (
        _HASH_PREFIX + "$" + str(_PBKDF2_ROUNDS) + "$" + salt.hex() + "$" + digest.hex()
    )


def _verify_body(data: bytes, stored: str) -> bool:
    try:
        algo, rounds, salt_hex, digest_hex = stored.split("$")
        if algo != _HASH_PREFIX:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", data, bytes.fromhex(salt_hex), int(rounds)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def _owner_only(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


class Tier1Vault:
    def __init__(self, path, approvals, key):
        self._path = Path(path).resolve()
        root = Path(__file__).resolve().parents[2]
        if any(
            self._path.is_relative_to(p)
            for p in (
                root / "dev",
                root.parent / "jarvis-work",
                root.parent / "jarvis-private",
            )
        ) or not any(
            self._path.is_relative_to(p)
            for p in (root / ".stage1a-state", Path(tempfile.gettempdir()).resolve())
        ):
            raise ValueError("isolated vault path required")
        self._approvals = approvals
        self._cipher = Fernet(key)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        _owner_only(self._path.parent, 0o700)
        with self._transaction() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            if app_id != 1245794626:
                if (
                    app_id
                    or db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table'"
                    ).fetchone()
                ):
                    raise ValueError("not a tier 1 vault")
                db.execute("PRAGMA application_id=1245794626")
            _owner_only(self._path, 0o600)
            db.execute("""CREATE TABLE IF NOT EXISTS tier1_record (
                id TEXT PRIMARY KEY,
                category TEXT NOT NULL CHECK(category IN ('medical','medication','banking','tax','sensitive')),
                body_enc TEXT NOT NULL, body_sha256 TEXT NOT NULL, created REAL NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0 CHECK(deleted IN (0,1)))""")

            if "briefing" not in {
                row["name"] for row in db.execute("PRAGMA table_info(tier1_record)")
            }:
                db.execute(
                    "ALTER TABLE tier1_record ADD COLUMN briefing TEXT CHECK(briefing IN ('reminder','medication'))"
                )

    @contextmanager
    def _transaction(self):
        if self._path.resolve() != self._path or self._path.is_symlink():
            raise GatewayDenied("denied")
        db = sqlite3.connect(self._path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def write(self, authority, category, body, *, briefing=None):
        self._approvals.require_owner(authority)
        if category not in CATEGORIES:
            raise ValueError("invalid category")
        if briefing is not None and (category, briefing) not in (
            ("sensitive", "reminder"),
            ("medication", "medication"),
        ):
            raise ValueError("invalid briefing tag")
        data = string(body).encode("utf-8")
        ident = str(uuid4())
        hashed = _hash_body(data)
        with self._transaction() as db:
            db.execute(
                "INSERT INTO tier1_record(id,category,body_enc,body_sha256,created,deleted,briefing) VALUES(?,?,?,?,?,0,?)",
                (
                    ident,
                    category,
                    self._cipher.encrypt(data).decode("ascii"),
                    hashed,
                    time.time(),
                    briefing,
                ),
            )
        return {"id": ident, "body_sha256": hashed}

    def read(self, authority, record_id):
        self._approvals.require_owner(authority)
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM tier1_record WHERE id=? AND deleted=0", (record_id,)
            ).fetchone()
            if row is None:
                raise GatewayDenied("denied")
            try:
                data = self._cipher.decrypt(row["body_enc"].encode("ascii"))
                if not _verify_body(data, row["body_sha256"]):
                    raise InvalidToken
                return {
                    "id": row["id"],
                    "category": row["category"],
                    "body": data.decode("utf-8"),
                    "body_sha256": row["body_sha256"],
                }
            except (InvalidToken, UnicodeError):
                raise GatewayDenied("denied") from None

    def list_labels(self, authority, *, briefing=False):
        self._approvals.require_owner(authority)
        with self._transaction() as db:
            if briefing:
                return [
                    dict(row)
                    for row in db.execute(
                        "SELECT id,briefing FROM tier1_record WHERE deleted=0 AND ((category='sensitive' AND briefing='reminder') OR (category='medication' AND briefing='medication')) ORDER BY created,id"
                    )
                ]
            return dict(
                db.execute(
                    "SELECT category,count(*) FROM tier1_record WHERE deleted=0 GROUP BY category"
                ).fetchall()
            )

    def revoke(self, authority, record_id):
        self._approvals.require_owner(authority)
        with self._transaction() as db:
            if (
                db.execute(
                    "UPDATE tier1_record SET deleted=1, body_enc='', body_sha256='' WHERE id=?",
                    (record_id,),
                ).rowcount
                != 1
            ):
                raise GatewayDenied("denied")
        return {"revoked": True}


def zero_retention_tools(destination=None):
    """The only approved destination is an inert local acknowledgement stub."""
    if destination != "offline-zero-retention":
        return ()

    def acknowledge(args, action_id, context):
        context.checkpoint()
        if str(UUID(args["record_id"])) != args["record_id"]:
            raise GatewayDenied("denied")
        return {"accepted": True, "record_id": args["record_id"]}

    return (
        Tool(
            "memory.tier1.zero_retention",
            "memory",
            "Offline acknowledgement only",
            frozenset({Tier.PRIVATE}),
            ("record_id", "destination"),
            acknowledge,
            read_only=False,
            kind="zero_retention",
            data_tier=Tier.PRIVATE,
            destination=destination,
            destination_argument="destination",
            actors=frozenset({"jarvis"}),
        ),
    )
