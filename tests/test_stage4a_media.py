"""Exercise real isolated SQLite media rights, leases and receipts."""

import importlib
import json
from pathlib import Path
import socket
import sqlite3
import sys
from uuid import uuid4

import pytest

from hub.control.gate import ControlDenied
from hub.dispatcher import Dispatcher, MAX_LOCAL_HEAVY_JOBS
from hub.errors import IntegrationUnavailable
from hub.media import Pipeline
from hub.media.adapters import plan_ffmpeg, plan_whisper, plan_ytdlp
from hub.media.rights import DuplicateMedia, RightsDenied
from hub.orchestrator.schemas import digest, parse
from hub.providers import Router
from hub.resources import ResourceGuard, Sample
from hub.security.approvals import ApprovalDenied
from hub.security.gateway import EmergencyStopped, Gateway
from hub.storage import Store


@pytest.fixture
def media(tmp_path):
    store = Store(tmp_path / "media.db")
    owner = object()
    now = [1000]
    temperature = [60]

    def clock():
        return now[0]

    guard = ResourceGuard(lambda: Sample(temperature[0], 40, 6144))
    gateway = Gateway(store, owner_authority=owner, clock=clock)
    dispatcher = Dispatcher(store, guard, clock=clock)
    calls = []
    pipeline = Pipeline(
        gateway,
        dispatcher,
        fakes={s: calls.append for s in ("ytdlp", "whisper", "ffmpeg")},
    )
    fixtures = json.loads(
        (Path(__file__).parent / "fixtures/stage4a/rights.json").read_text()
    )
    return pipeline, owner, now, temperature, calls, fixtures


def rows(pipeline, table):
    with pipeline.store.transaction() as db:
        return [dict(r) for r in db.execute(f"SELECT * FROM {table} ORDER BY id")]


def payload(pipeline, owner, row, step="ytdlp"):
    pipeline.rights.grant(owner, row)
    key = pipeline.rights.register_asset(row["id"], uuid4().hex, 10, 500, digest(row))
    return {
        "pipeline": "media",
        "step": step,
        "rights_id": row["id"],
        "range_key": key,
        "idempotency_key": digest(key),
        "paid_inference": 0,
    }


def receipt(lease, argv):
    return {
        "id": uuid4().hex,
        "job_id": lease.id,
        "lease_token": lease.token,
        "step": lease.payload["step"],
        "argv_sha256": digest(argv),
        "output_sha256": "a" * 64,
        "width": 1080,
        "height": 1920,
        "duration_ms": 490,
        "captions": 1,
        "paid_inference": 0,
        "preview_sha256": "b" * 64,
    }


def test_rights_basis_and_expiry(media):
    pipeline, owner, now, _, _, fixtures = media
    for row in fixtures:
        with pytest.raises(ApprovalDenied):
            pipeline.rights.grant("owner", row)
        for invalid in (
            dict(row, basis="unknown"),
            dict(row, expires=now[0]),
            dict(row, expires=None if row["expires"] else 2000),
        ):
            with pytest.raises(RightsDenied):
                pipeline.rights.grant(owner, invalid)
        pipeline.rights.grant(owner, row)
    assert rows(pipeline, "media_rights") == fixtures
    pipeline.gateway.stop()
    with pytest.raises(EmergencyStopped):
        pipeline.rights.grant(owner, dict(fixtures[0], id=uuid4().hex))


def test_missing_rights_block_enqueue(media):
    pipeline, owner, now, _, _, fixtures = media
    job = {
        "pipeline": "media",
        "step": "ytdlp",
        "rights_id": fixtures[1]["id"],
        "range_key": "a" * 64 + ":10:500",
        "idempotency_key": "a" * 64,
        "paid_inference": 0,
    }
    with pytest.raises(RightsDenied):
        pipeline.enqueue("missing", job)
    job = payload(pipeline, owner, fixtures[1])
    with pytest.raises(RightsDenied):
        pipeline.enqueue("uncovered", dict(job, range_key="a" * 64 + ":10:500"))
    now[0] = 2000
    with pytest.raises(RightsDenied):
        pipeline.enqueue("expired", job)
    assert rows(pipeline, "jobs") == []
    assert len(rows(pipeline, "media_rights")) == 1


def test_duplicate_range_and_canonical_hash_rejected(media):
    pipeline, owner, _, _, _, fixtures = media
    row = fixtures[0]
    job = payload(pipeline, owner, row)
    canonical = digest(row)
    with pytest.raises(DuplicateMedia):
        pipeline.rights.register_asset(row["id"], uuid4().hex, 10, 500, "a" * 64)
    with pytest.raises(DuplicateMedia):
        pipeline.rights.register_asset(row["id"], uuid4().hex, 20, 600, canonical)
    (asset,) = rows(pipeline, "media_asset")
    assert asset["range_key"] == job["range_key"] == row["source_sha256"] + ":10:500"
    assert asset["canonical_sha256"] == canonical


def test_heavy_job_contention_and_orphan_fence(media):
    pipeline, owner, now, _, _, fixtures = media
    dispatcher = pipeline.dispatcher
    assert MAX_LOCAL_HEAVY_JOBS == 1
    job = payload(pipeline, owner, fixtures[0])
    for name in ("a", "b", "c"):
        pipeline.enqueue(name, job)
    first = dispatcher.claim(seconds=1)
    assert first.id == "a" and first.heavy and first.tag == "LOCAL"
    assert dispatcher.claim() is None
    pipeline.finish(first, receipt(first, pipeline.plan(first)))
    second = dispatcher.claim(seconds=1)
    assert second.id == "b"
    now[0] += 2
    assert dispatcher.claim() is None
    assert [r["state"] for r in rows(pipeline, "jobs")] == [
        "done",
        "orphaned",
        "queued",
    ]
    with pytest.raises(RuntimeError, match="termination unconfirmed"):
        dispatcher.recover(second.id, second.token, lambda *_: False)
    assert dispatcher.claim() is None
    dispatcher.recover(
        second.id,
        second.token,
        lambda job_id, token: (job_id, token) == (second.id, second.token),
    )
    reclaimed = dispatcher.claim()
    assert reclaimed.id == second.id and reclaimed.token != second.token
    with pytest.raises(ControlDenied):
        pipeline.finish(second, receipt(second, []))
    pipeline.finish(reclaimed, receipt(reclaimed, pipeline.plan(reclaimed)))
    assert dispatcher.claim().id == "c"
    assert [r["state"] for r in rows(pipeline, "jobs")] == ["done", "done", "running"]


def test_thermal_and_missing_telemetry_block_heavy_claim(media):
    pipeline, owner, _, temperature, _, fixtures = media
    dispatcher = pipeline.dispatcher
    guard = dispatcher.resources
    pipeline.enqueue("a", payload(pipeline, owner, fixtures[0]))
    temperature[0] = 80
    assert not guard.allowed() and dispatcher.claim() is None
    temperature[0] = 70
    assert not guard.allowed() and dispatcher.claim() is None
    temperature[0] = 69
    lease = dispatcher.claim()
    assert lease.id == "a"
    temperature[0] = 80
    assert not dispatcher.heartbeat(lease)
    with pytest.raises(RuntimeError, match="termination unconfirmed"):
        dispatcher.pause(lease, lambda *_: False)
    assert rows(pipeline, "jobs")[0]["state"] == "running"
    dispatcher.pause(lease, lambda job, token: (job, token) == (lease.id, lease.token))
    assert rows(pipeline, "jobs")[0]["state"] == "queued"
    temperature[0] = None
    assert guard.must_pause() and not guard.allowed() and dispatcher.claim() is None
    temperature[0] = 69
    assert guard.allowed() and dispatcher.claim().id == "a"


def test_render_receipt_is_vertical_captioned_and_unpaid(media):
    pipeline, owner, _, _, calls, fixtures = media
    job = payload(pipeline, owner, fixtures[0])
    pipeline.enqueue("a", job)
    lease = pipeline.dispatcher.claim()
    argv = pipeline.plan(lease)
    assert calls == [argv]
    assert argv[-1] == fixtures[0]["evidence_note"]
    assert Path(argv[argv.index("--output") + 1]).is_relative_to(
        pipeline.store.path.parent
    )
    result = receipt(lease, argv)
    for bad in (
        {"width": 1920},
        {"height": 1080},
        {"captions": 0},
        {"paid_inference": 1},
        {"preview_sha256": ""},
        {"argv_sha256": "c" * 64},
        {"lease_token": "c" * 32},
    ):
        with pytest.raises(ControlDenied):
            pipeline.finish(lease, dict(result, **bad))
        assert rows(pipeline, "media_render") == []
        assert rows(pipeline, "jobs")[0]["state"] == "running"
    pipeline.finish(lease, result)
    assert rows(pipeline, "media_render") == [result]
    (stored,) = rows(pipeline, "jobs")
    assert stored["state"] == "done" and parse(stored["result"]) == {
        "media_render": result
    }
    pipeline.enqueue("b", job)
    other = pipeline.dispatcher.claim()
    duplicate = dict(receipt(other, pipeline.plan(other)), id=result["id"])
    with pytest.raises(sqlite3.IntegrityError):
        pipeline.finish(other, duplicate)
    assert rows(pipeline, "media_render") == [result]
    assert rows(pipeline, "jobs")[1]["state"] == "running"
    lines = [
        json.loads(line)
        for line in pipeline.gateway.audit.path.read_text().splitlines()
    ]
    assert all(set(line) == {"time", "event", "reason"} for line in lines)
    assert not any(
        "example.test" in str(line) or "yt-dlp" in str(line) for line in lines
    )


def test_cloud_tag_and_paid_flag_rejected(media):
    pipeline, owner, _, _, _, fixtures = media
    job = payload(pipeline, owner, fixtures[0])
    with pytest.raises(ControlDenied):
        pipeline.enqueue("cloud", job, tag="CLOUD")
    with pytest.raises(ValueError):
        pipeline.dispatcher.enqueue("cloud", "CLOUD", job, heavy=True)
    for mutation in (
        {"paid_inference": 1},
        {"paid_inference": False},
        {"argv": ["cmd"]},
        {"url": "https://replacement.test"},
        {"step": "shell"},
    ):
        with pytest.raises(ControlDenied):
            pipeline.enqueue("invalid", dict(job, **mutation))
    assert rows(pipeline, "jobs") == []


def test_adapters_raise_when_binaries_disabled(media):
    pipeline, owner, _, _, _, fixtures = media
    for planner in (plan_ytdlp, plan_whisper, plan_ffmpeg):
        with pytest.raises(IntegrationUnavailable):
            planner()
    job = payload(pipeline, owner, fixtures[0])
    pipeline.enqueue("a", job)
    lease = pipeline.dispatcher.claim()
    disabled = Pipeline(pipeline.gateway, pipeline.dispatcher)
    with pytest.raises(IntegrationUnavailable):
        disabled.plan(lease)
    assert rows(pipeline, "media_render") == []


def test_import_opens_no_socket(monkeypatch, tmp_path):
    def forbid(*args, **kwargs):
        pytest.fail("socket or database attempted")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.setattr(sqlite3, "connect", forbid)
    for name in list(sys.modules):
        if name == "hub.media" or name.startswith("hub.media."):
            monkeypatch.delitem(sys.modules, name)
    package = importlib.import_module("hub.media")
    assert package.Rights and package.Pipeline
    assert list(tmp_path.iterdir()) == []


def test_router_call_count_is_zero(media, monkeypatch):
    pipeline, owner, _, _, calls, fixtures = media
    router_calls = []
    original = Router.call

    def observe(*args, **kwargs):
        router_calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(Router, "call", observe)
    for i, step in enumerate(("ytdlp", "whisper", "ffmpeg")):
        job = payload(pipeline, owner, fixtures[i], step)
        pipeline.enqueue(step, job)
        lease = pipeline.dispatcher.claim()
        pipeline.finish(lease, receipt(lease, pipeline.plan(lease)))
    assert len(calls) == 3
    assert len(rows(pipeline, "media_render")) == 3
    assert all(row["state"] == "done" for row in rows(pipeline, "jobs"))
    assert router_calls == []
    assert rows(pipeline, "usage_ledger") == []
