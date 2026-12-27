"""Owner-authorized source rights and canonical clip identity."""

import math
import re
import sqlite3

from hub.control.gate import ControlDenied


class RightsDenied(ControlDenied):
    pass


class DuplicateMedia(ControlDenied):
    pass


def hex_value(value, length):
    return (
        isinstance(value, str)
        and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None
    )


class Rights:
    def __init__(self, gateway):
        self.gateway = gateway
        self.store = gateway.store
        with self.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS media_rights (
                id TEXT PRIMARY KEY CHECK (length(id)=32),
                source_sha256 TEXT NOT NULL UNIQUE CHECK (length(source_sha256)=64),
                basis TEXT NOT NULL CHECK (basis IN ('owner_original','licensed','public_domain','client_authorized')),
                holder TEXT NOT NULL CHECK (length(holder) BETWEEN 1 AND 120),
                evidence_note TEXT NOT NULL CHECK (length(evidence_note) BETWEEN 1 AND 200),
                expires REAL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS media_asset (
                id TEXT PRIMARY KEY CHECK (length(id)=32),
                source_sha256 TEXT NOT NULL,
                start_ms INTEGER NOT NULL CHECK (start_ms>=0),
                end_ms INTEGER NOT NULL CHECK (end_ms>start_ms),
                canonical_sha256 TEXT NOT NULL UNIQUE,
                range_key TEXT NOT NULL UNIQUE
            )""")

    def grant(self, authority, row):
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()
        fields = ("id", "source_sha256", "basis", "holder", "evidence_note", "expires")
        if (
            type(row) is not dict
            or set(row) != set(fields)
            or not hex_value(row["id"], 32)
            or not hex_value(row["source_sha256"], 64)
            or not isinstance(row["holder"], str)
            or not 1 <= len(row["holder"]) <= 120
            or not isinstance(row["evidence_note"], str)
            or not 1 <= len(row["evidence_note"]) <= 200
        ):
            raise RightsDenied("invalid rights row")
        self.gateway.ensure_secret_free(row)
        expiry = row["expires"]
        if row["basis"] in ("licensed", "client_authorized"):
            if (
                type(expiry) not in (int, float)
                or not math.isfinite(expiry)
                or expiry <= self.gateway.clock()
            ):
                raise RightsDenied("future rights expiry required")
        elif (
            row["basis"] not in ("owner_original", "public_domain")
            or expiry is not None
        ):
            raise RightsDenied("invalid rights basis or expiry")
        try:
            with self.store.transaction() as db:
                db.execute(
                    "INSERT INTO media_rights VALUES(?,?,?,?,?,?)",
                    tuple(row[k] for k in fields),
                )
        except sqlite3.IntegrityError:
            raise RightsDenied("rights already recorded") from None
        self.gateway.audit.event("allow", "media_rights_granted")
        return row["id"]

    def require(self, rights_id, range_key=None):
        with self.store.transaction() as db:
            row = db.execute(
                "SELECT * FROM media_rights WHERE id=?", (rights_id,)
            ).fetchone()
            if not row or (
                row["expires"] is not None and row["expires"] <= self.gateway.clock()
            ):
                raise RightsDenied("missing or expired rights")
            if (
                range_key is not None
                and not db.execute(
                    "SELECT 1 FROM media_asset WHERE range_key=? AND source_sha256=?",
                    (range_key, row["source_sha256"]),
                ).fetchone()
            ):
                raise RightsDenied("asset not covered by rights")
            return dict(row)

    def register_asset(self, rights_id, asset_id, start_ms, end_ms, canonical_sha256):
        self.gateway.checkpoint()
        row = self.require(rights_id)
        if (
            not hex_value(asset_id, 32)
            or not hex_value(canonical_sha256, 64)
            or type(start_ms) is not int
            or type(end_ms) is not int
            or not 0 <= start_ms < end_ms <= 2**63 - 1
        ):
            raise RightsDenied("invalid asset")
        source = row["source_sha256"]
        key = f"{source}:{start_ms}:{end_ms}"
        if len(key) > 96:
            raise RightsDenied("range key exceeds job contract")
        with self.store.transaction() as db:
            if db.execute(
                "SELECT 1 FROM media_asset WHERE range_key=? OR canonical_sha256=?",
                (key, canonical_sha256),
            ).fetchone():
                raise DuplicateMedia("duplicate range or canonical hash")
            try:
                db.execute(
                    "INSERT INTO media_asset VALUES(?,?,?,?,?,?)",
                    (asset_id, source, start_ms, end_ms, canonical_sha256, key),
                )
            except sqlite3.IntegrityError:
                raise RightsDenied("asset id already recorded") from None
        self.gateway.audit.event("allow", "media_asset_registered")
        return key
