"""Offline Stage 5B ledger and owner approval invariants."""

from hashlib import sha256
import json
from pathlib import Path
import socket

import pytest

from cryptography.fernet import Fernet

from hub.errors import IntegrationUnavailable
from hub.memory import MemoryPolicy, Tier1Vault, Tier3Sandbox
from hub.memory.policy import OPS, PUBLIC
from hub.providers import Router
from hub.security.gateway import GatewayDenied
from hub.security.approvals import ApprovalDenied
from hub.stage1a import Hub
from modules.revenue import (
    Delivery,
    DuplicateCharge,
    Glasses,
    Ledger,
    VoiceVendor,
    charge,
    reconcile,
)

PAYMENTS = json.loads(Path("tests/fixtures/stage5b/payments.json").read_text())


@pytest.fixture
def setup(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected live connection")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, forbidden)
    monkeypatch.setattr(Router, "call", forbidden)
    owner = object()
    hub = Hub(
        tmp_path / "ledger.db",
        Path("config/jarvis.toml"),
        gateway_options={"owner_authority": owner, "clock": lambda: 1000},
    )
    book = Ledger(hub.gateway)
    client = book.register_client(owner, "Example Client", "active")
    return hub, owner, book, client


def pay(setup, **changes):
    _, owner, book, client = setup
    return book.record(owner, client, **(PAYMENTS[0] | changes))


def funded(setup):
    for payment in PAYMENTS:
        pay(setup, **payment)


def test_reconcile_excludes_proposals(setup):
    funded(setup)
    _, owner, book, _ = setup
    book.propose(owner, 8000)
    assert reconcile(book) == {
        "collected": 110000,
        "refunds": 10000,
        "net": 100000,
        "proposals": 100000,
    }
    assert len(book.export(owner)) == 3


def test_proposal_blocked_until_100000_cents_net(setup):
    _, owner, book, _ = setup
    with pytest.raises(ApprovalDenied):
        book.propose(owner, 8000)
    pay(setup, amount_cents=99999)
    with pytest.raises(ApprovalDenied):
        book.propose(owner, 8000)
    pay(setup, amount_cents=1, external_ref=sha256(b"extra").hexdigest())
    assert book.propose(owner, 8000)["amount_cents"] == 100000


def test_proposal_bps_bounds_and_cent_split(setup):
    funded(setup)
    _, owner, book, _ = setup
    for bps in (8000, 8500):
        row = book.propose(owner, bps)
        assert row["upgrade_bps"] == 10000 - bps
        assert row["debt_cents"] == 100000 * bps // 10000
        assert row["debt_cents"] + row["upgrade_cents"] == 100000
        assert row["executed"] == 0
    for bps in (7999, 8501, True, 8000.0):
        with pytest.raises(ValueError):
            book.propose(owner, bps)
    pay(setup, amount_cents=1, external_ref=sha256(b"rounding").hexdigest())
    row = book.propose(owner, 8500)
    assert (row["debt_cents"], row["upgrade_cents"]) == (85000, 15001)


def test_no_transfer_method(setup):
    book = setup[2]
    assert not any(
        hasattr(book, name) for name in ("transfer", "payout", "wire", "ach", "wallet")
    )


def test_duplicate_external_ref_replays_same_amount(setup):
    assert pay(setup) == pay(setup)
    assert reconcile(setup[2])["collected"] == 110000


def test_duplicate_external_ref_rejects_mutated_amount(setup):
    pay(setup)
    for changes in ({"amount_cents": 1}, {"kind": "refund"}):
        with pytest.raises(DuplicateCharge):
            pay(setup, **changes)
    _, owner, book, _ = setup
    another = book.register_client(owner, "Other Example")
    with pytest.raises(DuplicateCharge):
        book.record(owner, another, **PAYMENTS[0])
    with pytest.raises(ApprovalDenied):
        book.record(owner, "missing", **PAYMENTS[1])
    with pytest.raises(ValueError):
        pay(setup, external_ref="invalid")


def test_outscraper_charge_stays_unexecuted_after_threshold(setup):
    _, owner, book, _ = setup
    with pytest.raises(ApprovalDenied):
        charge(book, {"price_cents": 1})
    funded(setup)
    book.propose(owner, 8000)
    with pytest.raises(IntegrationUnavailable, match="spend is a proposal"):
        charge(book, {"price_cents": 1})
    assert all(row["executed"] == 0 for row in book.export(owner))


def test_white_label_handoff_is_one_use_and_omits_legal_name_from_public(
    setup, tmp_path
):
    hub, owner, _, client = setup
    delivery = Delivery(hub.gateway)
    artifact = sha256(b"artifact").hexdigest()
    ident = delivery.create(owner, client, "white_label", artifact)
    action = delivery.prepare(owner, ident)
    assert action.destination == "client:" + client
    approval = hub.gateway.approvals.issue(owner, action, expires_at=1100)
    assert delivery.handoff(owner, ident, approval) == {"state": "approved_unsent"}
    with pytest.raises(ApprovalDenied):
        delivery.handoff(owner, ident, approval)
    caption = delivery.public_media(owner, ident)
    assert caption == {"artifact_sha256": artifact}
    root = tmp_path / "public"
    root.mkdir()
    sandbox = Tier3Sandbox(root, MemoryPolicy(hub.gateway.approvals))
    sandbox.submit("jarvis", "clips", json.dumps(caption), artifact, PUBLIC)
    assert all("Example Client" not in file.read_text() for file in root.iterdir())
    with pytest.raises(ApprovalDenied):
        delivery.public_media("public_worker", ident)


def test_voice_vendor_rejects_local_ollama_and_stores_no_secret(setup):
    hub, owner, _, _ = setup
    config = {
        "provider": "retell",
        "mode": "after_hours",
        "handler": "hosted_vendor",
        "script_id": "fixture-script",
        "secret_slot": "vault:voice_vendor",
    }
    vendor = VoiceVendor(hub.gateway)
    with pytest.raises(ValueError):
        vendor.save(owner, config | {"handler": "local_ollama"})
    with pytest.raises(ValueError):
        vendor.save(owner, config | {"extra": "invalid"})
    vendor.save(owner, config)
    with hub.store.transaction() as db:
        assert (
            dict(db.execute("SELECT * FROM voice_vendor_config").fetchone())
            == {"id": "after_hours"} | config
        )
    from modules.revenue import vendors

    assert not hasattr(vendors, "serve")


def manifest(body):
    return {
        "device": "smart_glasses",
        "scene": "mentorship",
        "sha256": sha256(body).hexdigest(),
        "duration_s": 12,
    }


def test_glasses_ingest_requires_bound_approval(setup):
    hub, owner, _, _ = setup
    glasses = Glasses(hub.gateway)
    body = b"synthetic recording"
    data = manifest(body)
    action = glasses.prepare(owner, data)
    approval = hub.gateway.approvals.issue(owner, action, expires_at=1100)
    for actor, dest in (("public_worker", "glasses:local"), (owner, "cloud")):
        with pytest.raises(ApprovalDenied):
            glasses.ingest(actor, data, approval, body=body, destination=dest)
    with pytest.raises(ApprovalDenied):
        glasses.ingest(owner, data | {"duration_s": 13}, approval, body=body)
    with pytest.raises(ValueError):
        glasses.ingest(owner, data, approval, body=b"wrong")
    with pytest.raises(ValueError):
        glasses.prepare(owner, data | {"extra": 1})
    assert glasses.ingest(owner, data, approval, body=body)["tier"] == "tier2_ops"
    with pytest.raises(ApprovalDenied):
        glasses.ingest(owner, data, approval, body=body)
    assert (action.kind, action.tool, action.destination, action.tier) == (
        "sensitive_device",
        "revenue.glasses.ingest",
        "glasses:local",
        OPS,
    )


def test_glasses_body_absent_from_tier1_and_tier3(setup, tmp_path):
    hub, owner, _, _ = setup
    glasses = Glasses(hub.gateway)
    vault = Tier1Vault(
        tmp_path / "private.db", hub.gateway.approvals, Fernet.generate_key()
    )
    root = tmp_path / "public"
    root.mkdir()
    sandbox = Tier3Sandbox(root, MemoryPolicy(hub.gateway.approvals))
    body = b"fixture mentorship recording"
    note = "Synthetic mentorship note"
    data = manifest(body)
    action = glasses.prepare(owner, data, mentorship_text=note)
    approval = hub.gateway.approvals.issue(owner, action, expires_at=1100)
    receipt = glasses.ingest(owner, data, approval, body=body, mentorship_text=note)
    assert note not in json.dumps(receipt)
    assert vault.list_labels(owner) == {}
    with pytest.raises(GatewayDenied):
        sandbox.submit("jarvis", "clips", note, data["sha256"], OPS)
    assert not list(root.iterdir())
    with hub.store.transaction() as db:
        row = db.execute("SELECT body,ops_note,tier FROM glasses_ingest").fetchone()
        assert tuple(row) == (body, note, "tier2_ops")
        for table in ("actions", "jobs", "gateway_approvals"):
            assert note not in str(
                [tuple(row) for row in db.execute(f"SELECT * FROM {table}")]
            )


def test_privacy_email_still_absent_from_ledger_export(setup):
    _, owner, book, _ = setup
    email = "fixture@example.test"
    client = book.register_client(owner, email)
    book.record(owner, client, **PAYMENTS[0])
    exported = json.dumps(book.export(owner))
    assert email not in exported
    assert client not in exported
    assert PAYMENTS[0]["external_ref"] not in exported
