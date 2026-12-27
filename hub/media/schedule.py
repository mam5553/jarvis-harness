"""Offline media batches, public drip drafts and atomic publish intent."""

import sqlite3

from hub.control.gate import ControlDenied
from hub.memory.policy import PUBLIC
from hub.memory.tier3_sandbox import Tier3Sandbox, body_hash, public_body
from hub.orchestrator.schemas import digest, encode
from hub.security.approvals import Action, ApprovalDenied
from hub.security.firewall import Source
from hub.security.gateway import GatewayDenied
from .pipeline import validate_job
from .rights import hex_value


class Schedule:
    def __init__(self, pipeline, sandbox):
        if not isinstance(sandbox, Tier3Sandbox):
            raise ValueError("isolated public sandbox required")
        self.pipeline = pipeline
        self.gateway = pipeline.gateway
        self.store = pipeline.store
        self.sandbox = sandbox
        with self.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS media_batch (
                id TEXT PRIMARY KEY CHECK (length(id)=32),
                purpose TEXT NOT NULL CHECK (purpose IN ('drip','brand_test','client')),
                client_id TEXT,
                state TEXT NOT NULL CHECK (state IN ('scheduled','running','done','blocked')),
                heavy INTEGER NOT NULL CHECK (heavy=1)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS brand_test (
                id TEXT PRIMARY KEY CHECK (length(id)=32),
                started REAL NOT NULL,
                days INTEGER NOT NULL CHECK (days=14),
                budget_cents INTEGER NOT NULL CHECK (budget_cents=0),
                paid_inference INTEGER NOT NULL CHECK (paid_inference=0)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS drip_slot (
                test_id TEXT NOT NULL,
                day_index INTEGER NOT NULL CHECK (day_index BETWEEN 0 AND 13),
                draft_id TEXT NOT NULL,
                caption_sha256 TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('queued','held','approved_unsent')),
                PRIMARY KEY (test_id, day_index)
            )""")
            # Pipeline.enqueue opens its own transactions. Enforce the release
            # condition inside the actual dispatcher insertion as well.
            db.execute("""CREATE TRIGGER IF NOT EXISTS media_batch_release
                BEFORE INSERT ON jobs
                WHEN EXISTS (SELECT 1 FROM media_batch WHERE id=NEW.id)
                BEGIN
                    SELECT CASE WHEN NEW.heavy!=1 OR NEW.tag!='LOCAL'
                      OR json_extract(NEW.payload,'$.pipeline') IS NOT 'media'
                      OR NOT EXISTS (SELECT 1 FROM media_batch
                          WHERE id=NEW.id AND state='scheduled')
                      THEN RAISE(ABORT,'invalid batch job') END;
                    SELECT CASE WHEN EXISTS (SELECT 1 FROM jobs
                        WHERE heavy=1 AND state IN ('queued','running','orphaned'))
                        THEN RAISE(ABORT,'heavy batch busy') END;
                    SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM gateway_state
                        WHERE singleton=1 AND stopped=0)
                        THEN RAISE(ABORT,'batch stopped') END;
                END""")
            db.execute("""CREATE TRIGGER IF NOT EXISTS media_batch_job_state
                AFTER UPDATE OF state ON jobs
                WHEN EXISTS (SELECT 1 FROM media_batch WHERE id=NEW.id)
                BEGIN
                    UPDATE media_batch SET state=CASE NEW.state
                        WHEN 'queued' THEN 'scheduled'
                        WHEN 'running' THEN 'running'
                        WHEN 'done' THEN 'done'
                        ELSE 'blocked' END WHERE id=NEW.id;
                END""")

    def _caption(self, caption):
        public_body(caption, PUBLIC)
        self.gateway.screen(Source.AGENT, caption)

    def _draft(self, caption, key):
        return self.sandbox.submit("jarvis", "clips", caption, key, PUBLIC)

    def create_batch(self, batch):
        self.gateway.checkpoint()
        if (
            type(batch) is not dict
            or set(batch) != {"id", "purpose", "client_id", "caption"}
            or not hex_value(batch["id"], 32)
            or batch["purpose"] not in ("drip", "brand_test", "client")
            or (batch["purpose"] == "client" and not hex_value(batch["client_id"], 32))
            or (batch["purpose"] != "client" and batch["client_id"] is not None)
        ):
            raise ControlDenied("invalid batch")
        self._caption(batch["caption"])
        self.gateway.ensure_secret_free(batch)
        with self.sandbox.policy.lock, self.store.transaction() as db:
            self.gateway._check_stop(db)
            if db.execute("SELECT 1 FROM jobs WHERE id=?", (batch["id"],)).fetchone():
                raise ControlDenied("batch id already in use")
            db.execute(
                "INSERT INTO media_batch VALUES(?,?,?,'scheduled',1)",
                (batch["id"], batch["purpose"], batch["client_id"]),
            )
            draft = self._draft(batch["caption"], digest({"batch": batch["id"]}))
        self.gateway.audit.event("allow", "media_batch_scheduled")
        return draft

    def release(self, batch_id, payload):
        """Release one scheduled batch using its fixed Stage 4A media job."""
        self.gateway.checkpoint()
        validate_job(payload)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            batch = db.execute(
                "SELECT state FROM media_batch WHERE id=?", (batch_id,)
            ).fetchone()
            if not batch:
                raise ControlDenied("unknown batch")
            if (
                batch["state"] != "scheduled"
                or db.execute(
                    "SELECT 1 FROM jobs WHERE heavy=1 AND state IN ('queued','running','orphaned')"
                ).fetchone()
            ):
                return None
        try:
            return self.pipeline.enqueue(batch_id, payload)
        except sqlite3.IntegrityError as err:
            if str(err) == "heavy batch busy":
                return None
            raise

    def start_brand_test(self, test):
        self.gateway.checkpoint()
        if (
            type(test) is not dict
            or set(test) != {"id", "days", "budget_cents", "paid_inference", "slots"}
            or not hex_value(test["id"], 32)
            or any(
                type(test[k]) is not int or test[k] != v
                for k, v in (("days", 14), ("budget_cents", 0), ("paid_inference", 0))
            )
            or type(test["slots"]) is not list
            or len(test["slots"]) != 14
        ):
            raise ControlDenied("invalid brand test")
        days = set()
        for slot in test["slots"]:
            if (
                type(slot) is not dict
                or set(slot) != {"day_index", "caption"}
                or type(slot["day_index"]) is not int
                or not 0 <= slot["day_index"] <= 13
                or slot["day_index"] in days
            ):
                raise ControlDenied("invalid or duplicate day")
            days.add(slot["day_index"])
            self._caption(slot["caption"])
        slots = []
        with self.sandbox.policy.lock, self.store.transaction() as db:
            self.gateway._check_stop(db)
            db.execute(
                "INSERT INTO brand_test VALUES(?,?,14,0,0)",
                (test["id"], self.gateway.clock()),
            )
            for slot in test["slots"]:
                day = slot["day_index"]
                draft = self._draft(
                    slot["caption"], digest({"test": test["id"], "day": day})
                )
                db.execute(
                    "INSERT INTO drip_slot VALUES(?,?,?,?,'queued')",
                    (test["id"], day, draft["id"], draft["body_sha256"]),
                )
                slots.append(
                    {
                        "test_id": test["id"],
                        "day_index": day,
                        "draft_id": draft["id"],
                        "caption_sha256": draft["body_sha256"],
                    }
                )
        self.gateway.audit.event("allow", "media_brand_test_started")
        return slots

    def _action(self, db, slot):
        fields = ("test_id", "day_index", "draft_id", "caption_sha256")
        if (
            type(slot) is not dict
            or set(slot) != set(fields)
            or not hex_value(slot["test_id"], 32)
            or type(slot["day_index"]) is not int
        ):
            raise ApprovalDenied("invalid publish slot")
        row = db.execute(
            "SELECT * FROM drip_slot WHERE test_id=? AND day_index=?",
            (slot["test_id"], slot["day_index"]),
        ).fetchone()
        if (
            not row
            or row["state"] not in ("queued", "held")
            or any(row[k] != slot[k] for k in fields)
        ):
            raise ApprovalDenied("publish slot changed or consumed")
        try:
            draft = self.sandbox.for_publication("jarvis", row["draft_id"])
        except GatewayDenied:
            raise ApprovalDenied("public draft unavailable") from None
        if (
            draft.collection != "clips"
            or body_hash(draft.body) != row["caption_sha256"]
        ):
            raise ApprovalDenied("public caption changed")
        self._caption(draft.body)
        return Action(
            digest(
                {
                    "tool": "media.publish",
                    "test_id": row["test_id"],
                    "day_index": row["day_index"],
                }
            ),
            "jarvis",
            PUBLIC,
            "media.publish",
            "post",
            "publish:instagram",
            digest({k: row[k] for k in ("draft_id", "caption_sha256", "day_index")}),
        )

    def prepare_publish(self, authority, slot):
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()
        with self.sandbox.policy.lock, self.store.transaction() as db:
            self.gateway._check_stop(db)
            return self._action(db, slot)

    def publish(self, authority, slot, approval_id):
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()
        if not isinstance(approval_id, str) or not approval_id:
            raise ApprovalDenied("publish approval required")
        receipt = {"state": "approved_unsent"}
        with self.sandbox.policy.lock, self.store.transaction() as db:
            self.gateway._check_stop(db)
            action = self._action(db, slot)
            if db.execute("SELECT 1 FROM actions WHERE id=?", (action.id,)).fetchone():
                raise ApprovalDenied("publish action already attempted")
            self.gateway.approvals.consume(db, action, approval_id)
            db.execute(
                "UPDATE drip_slot SET state='approved_unsent' WHERE test_id=? AND day_index=?",
                (slot["test_id"], slot["day_index"]),
            )
            db.execute(
                "INSERT INTO actions VALUES(?,?,'done',?)",
                (action.id, action.payload_hash, encode(receipt)),
            )
            self.gateway.audit.event("allow", "media_publish_approved_unsent")
        return receipt
