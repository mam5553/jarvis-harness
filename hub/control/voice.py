"""Offline transcript plans and transactional named read-only action worker."""

import os
from uuid import uuid4

from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import digest, encode, object_fields, parse
from hub.security.approvals import Action, ApprovalDenied
from hub.security.firewall import Source
from hub.security.gateway import SENSITIVE, GatewayDenied
from .gate import ControlDenied, IDENT


ENGINES = ("whisper_local", "gemini_live", "openai_realtime")


def whisper_local():
    raise IntegrationUnavailable("whisper binary disabled")


def validate_event(event):
    object_fields(event, ("session_id", "plan_id", "seq", "text", "engine"))
    if (
        any(
            type(event[key]) is not str or not IDENT.fullmatch(event[key])
            for key in ("session_id", "plan_id")
        )
        or type(event["seq"]) is not int
        or not 0 <= event["seq"] <= 10000
        or type(event["text"]) is not str
        or not 1 <= len(event["text"]) <= 500
        or event["engine"] not in ENGINES
    ):
        raise ControlDenied("invalid voice event")
    return event


class VoicePlanner:
    def __init__(self, gate):
        self.gate = gate
        self.gateway = gate.gateway

    def cloud_action(self, event, action_id=None):
        validate_event(event)
        if event["engine"] == "whisper_local":
            raise ControlDenied("local fixture needs no grant")
        return Action(
            action_id or uuid4().hex,
            "jarvis",
            Tier.OPS.value,
            "voice.append",
            "zero_retention",
            "voice:" + event["engine"],
            digest(event),
        )

    def append(self, event, approval_id=None):
        event = validate_event(event)
        session, plan = event["session_id"], event["plan_id"]
        cloud = event["engine"] != "whisper_local"
        with self.gate.access(session, "input", "voice") as (db, _):
            event = self.gateway.screen(Source.AGENT, event)
            if cloud:
                if (
                    "zero_retention" not in SENSITIVE
                    or os.environ.get("RUN_LIVE_EVALS") != "1"
                ):
                    raise IntegrationUnavailable("cloud voice disabled")
                grant = db.execute(
                    "SELECT action_id FROM gateway_approvals WHERE id=?", (approval_id,)
                ).fetchone()
                if not grant:
                    raise ApprovalDenied("approval absent")
                self.gateway.approvals.consume(
                    db, self.cloud_action(event, grant["action_id"]), approval_id
                )
            else:
                old = db.execute(
                    "SELECT * FROM voice_plan WHERE id=?", (plan,)
                ).fetchone()
                if old and (
                    old["session_id"] != session or old["state"] != "streaming"
                ):
                    raise ControlDenied("plan unavailable")
                hashed = digest([old["transcript_sha256"] if old else "", event])
                if old:
                    db.execute(
                        "UPDATE voice_plan SET transcript_sha256=? WHERE id=?",
                        (hashed, plan),
                    )
                else:
                    db.execute(
                        "INSERT INTO voice_plan VALUES(?,?,'streaming',?)",
                        (plan, session, hashed),
                    )
        if cloud:
            # Consume the exact grant even though no live transport exists in 3A.
            raise IntegrationUnavailable("cloud voice transport disabled")
        return hashed

    def seal(self, plan_id, *, name="desktop.status", browser_session=None):
        if name not in ("desktop.status", "browser.status") or (
            (name == "browser.status") != (browser_session is not None)
        ):
            raise ControlDenied("unknown named action")
        with self.gate.store.transaction() as db:
            plan = db.execute(
                "SELECT * FROM voice_plan WHERE id=?", (plan_id,)
            ).fetchone()
            if not plan:
                raise ControlDenied("unknown voice plan")
            session = plan["session_id"]
        with self.gate.access(session, "input", "voice") as (db, _):
            old = db.execute(
                "SELECT * FROM named_action_queue WHERE plan_id=?", (plan_id,)
            ).fetchone()
            if old:
                return dict(old)
            target = browser_session if browser_session is not None else session
            if browser_session is not None:
                self.gate._assert_open(db, target, "capture", "browser")
            ident = uuid4().hex
            db.execute("UPDATE voice_plan SET state='sealed' WHERE id=?", (plan_id,))
            db.execute(
                "INSERT INTO named_action_queue VALUES(?,?,?,?,?,?,'queued',NULL)",
                (ident, plan_id, target, name, encode({}), digest({})),
            )
            return dict(
                db.execute(
                    "SELECT * FROM named_action_queue WHERE id=?", (ident,)
                ).fetchone()
            )


def run_queued(gate, action_id):
    """Execute one queued status read, with receipt and state in one transaction."""
    with gate.lock:
        try:
            gate.gateway.checkpoint()
            with gate.store.transaction() as db:
                gate.gateway._check_stop(db)
                row = db.execute(
                    "SELECT * FROM named_action_queue WHERE id=?", (action_id,)
                ).fetchone()
                if not row or row["state"] not in ("queued", "done"):
                    raise ControlDenied("action unavailable")
                plan = db.execute(
                    "SELECT * FROM voice_plan WHERE id=?", (row["plan_id"],)
                ).fetchone()
                if (
                    not plan
                    or plan["state"] != "sealed"
                    or row["args_json"] != "{}"
                    or row["args_hash"] != digest({})
                ):
                    raise ControlDenied("invalid queued action")
                gate._assert_open(db, plan["session_id"], "input", "voice")
                if (
                    row["name"] == "desktop.status"
                    and row["session_id"] == plan["session_id"]
                ):
                    result = gate._status(db)
                elif row["name"] == "browser.status":
                    target = gate._assert_open(
                        db, row["session_id"], "capture", "browser"
                    )
                    result = {"session_id": target["id"], "origin": target["origin"]}
                else:
                    raise ControlDenied("unknown queued action")
                if row["state"] == "done":
                    receipt = db.execute(
                        "SELECT receipt FROM actions WHERE id=?", (action_id,)
                    ).fetchone()
                    return parse(receipt["receipt"])
                receipt = {
                    "action_id": action_id,
                    "tool": row["name"],
                    "result": result,
                    "result_hash": digest(result),
                    "tier": Tier.OPS.value,
                }
                gate.gateway.ensure_secret_free(receipt)
                db.execute(
                    "INSERT INTO actions VALUES(?,?,'done',?)",
                    (action_id, row["args_hash"], encode(receipt)),
                )
                db.execute(
                    "UPDATE named_action_queue SET state='done' WHERE id=?",
                    (action_id,),
                )
                gate.gateway.audit.event("allow", "named_action")
                return receipt
        except GatewayDenied:
            with gate.store.transaction() as db:
                db.execute(
                    "UPDATE named_action_queue SET state='blocked' WHERE id=? AND state='queued'",
                    (action_id,),
                )
            gate.gateway.audit.event("deny", "named_action")
            raise
