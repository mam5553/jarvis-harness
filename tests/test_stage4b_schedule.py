"""Exercise offline scheduling with real approvals, dispatcher and public drafts."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import json
from pathlib import Path
import socket
import sqlite3
from uuid import uuid4

import pytest

from hub.control.gate import ControlDenied
from hub.dispatcher import Dispatcher, MAX_LOCAL_HEAVY_JOBS
from hub.media import Pipeline
from hub.media.schedule import Schedule
from hub.memory.policy import MemoryPolicy, PUBLIC
from hub.memory.tier3_sandbox import Tier3Sandbox, body_hash
from hub.orchestrator.schemas import digest, encode, parse
from hub.providers import Router
from hub.resources import ResourceGuard, Sample
from hub.security.approvals import ApprovalDenied
from hub.security.gateway import Gateway, EmergencyStopped
from hub.storage import Store


@pytest.fixture
def schedule(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("unexpected model or network call")

    monkeypatch.setattr(Router, "call", fail)
    monkeypatch.setattr(socket, "socket", fail)
    monkeypatch.setattr(socket, "create_connection", fail)
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    store = Store(tmp_path / "schedule.db")
    owner = object()
    now = [1000]
    gateway = Gateway(store, owner_authority=owner, clock=lambda: now[0])
    dispatcher = Dispatcher(
        store, ResourceGuard(lambda: Sample(60, 40, 6144)), clock=lambda: now[0]
    )
    pipeline = Pipeline(gateway, dispatcher)
    root = tmp_path / "public"
    root.mkdir()
    sandbox = Tier3Sandbox(root, MemoryPolicy(gateway.approvals))
    return Schedule(pipeline, sandbox), owner, now, root


def rows(schedule, table):
    with schedule.store.transaction() as db:
        return [
            dict(row) for row in db.execute(f"SELECT * FROM {table} ORDER BY rowid")
        ]


def campaign():
    slots = json.loads(
        (Path(__file__).parent / "fixtures/stage4b/drip.json").read_text()
    )
    return {
        "id": uuid4().hex,
        "days": 14,
        "budget_cents": 0,
        "paid_inference": 0,
        "slots": slots,
    }


def batch(purpose="drip", client_id=None):
    return {
        "id": uuid4().hex,
        "purpose": purpose,
        "client_id": client_id,
        "caption": "Synthetic public clip.",
    }


def job(schedule, owner, *, holder="Synthetic holder"):
    rights = {
        "id": uuid4().hex,
        "source_sha256": digest(uuid4().hex),
        "basis": "owner_original",
        "holder": holder,
        "evidence_note": "Synthetic media",
        "expires": None,
    }
    schedule.pipeline.rights.grant(owner, rights)
    key = schedule.pipeline.rights.register_asset(
        rights["id"], uuid4().hex, 0, 500, digest(rights)
    )
    return {
        "pipeline": "media",
        "step": "ffmpeg",
        "rights_id": rights["id"],
        "range_key": key,
        "idempotency_key": digest(key),
        "paid_inference": 0,
    }


def grant(schedule, owner, slot):
    action = schedule.prepare_publish(owner, slot)
    approval_id = schedule.gateway.approvals.issue(owner, action, expires_at=1500)
    return action, approval_id


def test_brand_test_is_fourteen_days_and_zero_cents(schedule):
    scheduler, _, now, root = schedule
    test = campaign()
    slots = scheduler.start_brand_test(test)
    assert rows(scheduler, "brand_test") == [
        {
            "id": test["id"],
            "started": now[0],
            "days": 14,
            "budget_cents": 0,
            "paid_inference": 0,
        }
    ]
    assert len(slots) == len(list(root.glob("*.json"))) == 14
    assert rows(scheduler, "drip_slot") == [
        dict(slot, state="queued") for slot in slots
    ]
    for slot, body in zip(slots, test["slots"], strict=True):
        draft = scheduler.sandbox.for_publication("jarvis", slot["draft_id"])
        assert (draft.collection, draft.source_tier, draft.body) == (
            "clips",
            PUBLIC,
            body["caption"],
        )
        assert slot["caption_sha256"] == body_hash(draft.body)
    assert rows(scheduler, "usage_ledger") == []


def test_scheduler_releases_one_heavy_job(schedule):
    scheduler, owner, now, _ = schedule
    dispatcher = scheduler.pipeline.dispatcher
    assert MAX_LOCAL_HEAVY_JOBS == 1
    batches = [batch(), batch()]
    payloads = [job(scheduler, owner), job(scheduler, owner)]
    for item in batches:
        scheduler.create_batch(item)
    # Concurrent release calls use real independent SQLite transactions.
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                lambda pair: scheduler.release(pair[0]["id"], pair[1]),
                zip(batches, payloads, strict=True),
            )
        )
    assert sum(result is not None for result in results) == 1
    released = next(result for result in results if result)
    pending = next(b for b in batches if b["id"] != released)
    pending_payload = payloads[batches.index(pending)]
    assert [
        (r["id"], r["state"], r["heavy"], r["tag"]) for r in rows(scheduler, "jobs")
    ] == [(released, "queued", 1, "LOCAL")]
    lease = dispatcher.claim(seconds=10)
    assert lease.id == released
    assert scheduler.release(pending["id"], pending_payload) is None
    assert dispatcher.claim() is None
    assert {r["id"]: r["state"] for r in rows(scheduler, "media_batch")} == {
        released: "running",
        pending["id"]: "scheduled",
    }
    now[0] += 11
    assert dispatcher.claim() is None
    assert rows(scheduler, "jobs")[0]["state"] == "orphaned"
    assert scheduler.release(pending["id"], pending_payload) is None
    assert {r["id"]: r["state"] for r in rows(scheduler, "media_batch")}[
        released
    ] == "blocked"
    dispatcher.recover(lease.id, lease.token, lambda *_: True)
    recovered = dispatcher.claim()
    dispatcher.finish(recovered, {})
    assert scheduler.release(pending["id"], pending_payload) == pending["id"]
    assert {r["id"]: r["state"] for r in rows(scheduler, "jobs")} == {
        released: "done",
        pending["id"]: "queued",
    }
    assert {r["id"]: r["state"] for r in rows(scheduler, "media_batch")} == {
        released: "done",
        pending["id"]: "scheduled",
    }


def test_duplicate_day_index_rejected(schedule):
    scheduler, _, _, root = schedule
    test = campaign()
    test["slots"][13]["day_index"] = 0
    with pytest.raises(ControlDenied):
        scheduler.start_brand_test(test)
    assert rows(scheduler, "brand_test") == rows(scheduler, "drip_slot") == []
    assert list(root.iterdir()) == []
    slots = scheduler.start_brand_test(campaign())
    slot = slots[0]
    with pytest.raises(sqlite3.IntegrityError), scheduler.store.transaction() as db:
        db.execute(
            "INSERT INTO drip_slot VALUES(?,?,?,?,'queued')", tuple(slot.values())
        )
    assert len(rows(scheduler, "drip_slot")) == 14


def test_publish_requires_one_use_post_approval(schedule):
    scheduler, owner, _, _ = schedule
    slot = scheduler.start_brand_test(campaign())[0]
    action, approval_id = grant(scheduler, owner, slot)
    assert asdict(action) == {
        "id": action.id,
        "actor": "jarvis",
        "tier": "tier3_public",
        "tool": "media.publish",
        "kind": "post",
        "destination": "publish:instagram",
        "payload_hash": digest(
            {k: slot[k] for k in ("draft_id", "caption_sha256", "day_index")}
        ),
    }
    for authority, approval in (
        ("public_worker", approval_id),
        ("owner", approval_id),
        (owner, None),
        (owner, uuid4().hex),
    ):
        with pytest.raises(ApprovalDenied):
            scheduler.publish(authority, slot, approval)
    assert rows(scheduler, "actions") == []
    assert rows(scheduler, "gateway_approvals")[0]["used"] == 0
    assert rows(scheduler, "drip_slot")[0]["state"] == "queued"
    # Force a real receipt insertion failure after approval consumption.
    with scheduler.store.transaction() as db:
        db.execute("""CREATE TRIGGER deny_receipt BEFORE INSERT ON actions
            BEGIN SELECT RAISE(ABORT,'synthetic receipt failure'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        scheduler.publish(owner, slot, approval_id)
    assert rows(scheduler, "gateway_approvals")[0]["used"] == 0
    assert rows(scheduler, "drip_slot")[0]["state"] == "queued"
    assert rows(scheduler, "actions") == []
    with scheduler.store.transaction() as db:
        db.execute("DROP TRIGGER deny_receipt")
    result = scheduler.publish(owner, slot, approval_id)
    assert result == {"state": "approved_unsent"}
    assert rows(scheduler, "gateway_approvals")[0]["used"] == 1
    assert rows(scheduler, "drip_slot")[0]["state"] == "approved_unsent"
    assert rows(scheduler, "actions") == [
        {
            "id": action.id,
            "payload_hash": action.payload_hash,
            "state": "done",
            "receipt": encode(result),
        }
    ]
    with pytest.raises(ApprovalDenied):
        scheduler.publish(owner, slot, approval_id)


def test_publish_replay_and_caption_mutation_denied(schedule):
    scheduler, owner, _, root = schedule
    slots = scheduler.start_brand_test(campaign())
    slot = slots[0]
    _, approval_id = grant(scheduler, owner, slot)
    for altered in (
        dict(slot, caption_sha256="a" * 64),
        dict(slot, day_index=1),
        slots[1],
    ):
        with pytest.raises(ApprovalDenied):
            scheduler.publish(owner, altered, approval_id)
    path = root / (slot["draft_id"] + ".json")
    original = parse(path.read_text())
    path.write_text(
        encode(dict(original, body="Changed public caption")), encoding="utf-8"
    )
    with pytest.raises(ApprovalDenied):
        scheduler.publish(owner, slot, approval_id)
    assert rows(scheduler, "gateway_approvals")[0]["used"] == 0
    assert rows(scheduler, "actions") == []
    assert all(r["state"] == "queued" for r in rows(scheduler, "drip_slot"))
    path.write_text(encode(original), encoding="utf-8")
    scheduler.publish(owner, slot, approval_id)
    with pytest.raises(ApprovalDenied):
        scheduler.publish(owner, slot, approval_id)
    assert len(rows(scheduler, "actions")) == 1


def test_publish_makes_no_socket(schedule):
    scheduler, owner, _, _ = schedule
    slot = scheduler.start_brand_test(campaign())[0]
    _, approval_id = grant(scheduler, owner, slot)
    assert scheduler.publish(owner, slot, approval_id) == {"state": "approved_unsent"}
    assert rows(scheduler, "actions")[0]["state"] == "done"
    assert rows(scheduler, "usage_ledger") == []


def test_client_batch_omits_legal_name_from_public_draft(schedule):
    scheduler, owner, _, root = schedule
    legal_name = "Synthetic Client Legal Entity LLC"
    item = batch("client", uuid4().hex)
    payload = job(scheduler, owner, holder=legal_name)
    for invalid in (
        dict(item, client_id=None),
        dict(item, client_id="A" * 32),
        dict(item, purpose="drip"),
        dict(item, purpose="brand_test"),
        dict(item, legal_name=legal_name),
    ):
        with pytest.raises(ControlDenied):
            scheduler.create_batch(invalid)
    draft = scheduler.create_batch(item)
    assert rows(scheduler, "media_batch") == [
        {
            "id": item["id"],
            "purpose": "client",
            "client_id": item["client_id"],
            "state": "scheduled",
            "heavy": 1,
        }
    ]
    assert scheduler.release(item["id"], payload) == item["id"]
    body = scheduler.sandbox.for_publication("jarvis", draft["id"])
    assert body.body == item["caption"]
    for path in root.glob("*.json"):
        assert legal_name not in path.read_text()
        assert item["client_id"] not in path.read_text()
    assert rows(scheduler, "media_rights")[0]["holder"] == legal_name


def test_paid_inference_stays_zero(schedule):
    scheduler, owner, _, _ = schedule
    for changes in (
        {"paid_inference": 1},
        {"budget_cents": 1},
        {"days": 13},
        {"paid_inference": False},
        {"ad_account": "synthetic"},
    ):
        with pytest.raises(ControlDenied):
            scheduler.start_brand_test(dict(campaign(), **changes))
    scheduler.start_brand_test(campaign())
    item = batch("brand_test")
    scheduler.create_batch(item)
    payload = job(scheduler, owner)
    with pytest.raises(ControlDenied):
        scheduler.release(item["id"], dict(payload, paid_inference=1))
    assert rows(scheduler, "jobs") == []
    assert rows(scheduler, "media_batch")[0]["state"] == "scheduled"
    scheduler.release(item["id"], payload)
    assert parse(rows(scheduler, "jobs")[0]["payload"])["paid_inference"] == 0
    assert rows(scheduler, "brand_test")[0]["paid_inference"] == 0
    assert rows(scheduler, "usage_ledger") == []
    scheduler.gateway.stop()
    with pytest.raises(EmergencyStopped):
        scheduler.create_batch(batch())
