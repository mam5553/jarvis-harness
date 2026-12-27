"""Tests for the OpenCLI gated adapter + stub runner.

No real browser, daemon or extension is ever invoked by this module (see
SECURITY_REVIEW.md) — these tests exercise the real gate/approval/stub-
runner code, the one real tool this module implements.
"""

import pytest

from hub.github_tools.opencli_gate import (
    BrowserAction,
    OpenCliDenied,
    OpenCliGate,
    is_blocked_url,
    stub_runner,
)
from hub.security.gateway import Gateway
from hub.storage import Store


@pytest.fixture(autouse=True)
def explicit_opt_in(monkeypatch):
    monkeypatch.setenv("JARVIS_OPENCLI", "1")


OWNER = object()
NOT_OWNER = object()


def make_gate(tmp_path, name="opencli-gate.db"):
    """Real Approvals backed by a real isolated Store (tmp_path), proving
    grants are rows in the actual shared approval store, not an in-memory
    stand-in."""
    store = Store(tmp_path / name)
    return OpenCliGate(Gateway(store, owner_authority=OWNER))


def test_off_by_default_refuses_run(tmp_path):
    gate = make_gate(tmp_path)
    assert gate.status() == {"enabled": False}
    action = BrowserAction(kind="navigate", url="https://example.com/")
    with pytest.raises(OpenCliDenied, match="off"):
        gate.run(action, "any-grant-id")


def test_enable_requires_owner_authority(tmp_path):
    gate = make_gate(tmp_path)
    with pytest.raises(OpenCliDenied):
        gate.enable(NOT_OWNER)
    assert gate.status() == {"enabled": False}
    gate.enable(OWNER)
    assert gate.status() == {"enabled": True}


def test_enabled_without_a_grant_refuses(tmp_path):
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    with pytest.raises(OpenCliDenied, match="approval"):
        gate.run(action, "no-such-grant")


def test_blocked_domain_refused_even_with_a_valid_grant(tmp_path):
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://accounts.chase.com/login")
    grant_id = gate.approve(OWNER, action)
    with pytest.raises(OpenCliDenied, match="blocked"):
        gate.run(action, grant_id)


@pytest.mark.parametrize(
    "url",
    [
        "chrome://settings",
        "chrome://password-manager/passwords",
        "file:///etc/passwd",
        "chrome-extension://abcdefg/page.html",
        "about:blank",
        "edge://settings",
    ],
)
def test_browser_internal_and_file_schemes_are_always_blocked(url):
    assert is_blocked_url(url) is True


@pytest.mark.parametrize(
    "url",
    [
        # Percent-encoded host: must not slip past a check that only
        # looked at the raw, un-decoded text.
        "https://%63hase.com/",
        "https://chase.com%2e/",
        # Backslash tricks: WHATWG URL parsing (real browsers) treats a
        # backslash as a forward slash inside the authority; refused
        # outright rather than trusted to parse the same way as Python.
        "https://chase.com\\@example.com/",
        "https://example.com\\.chase.com/",
        # localhost and alternative numeric IP forms.
        "https://localhost/",
        "https://sub.localhost/",
        "https://printer.local/",
        "https://2130706433/",  # decimal for 127.0.0.1
        "https://0x7f000001/",  # hex for 127.0.0.1
        "https://017700000001/",  # octal-looking for 127.0.0.1
        "https://example.com@chase.com/",
        "https://chase.com@example.com/",
        "https://chase。com/",
        "https://%65xample.com/",
        "https://example.com:invalid/",
        "https://[bad/",
        "https://unreviewed.example/",
        "https://127.1/",  # partial dotted form for 127.0.0.1
    ],
)
def test_url_normalization_bypasses_are_blocked(url):
    assert is_blocked_url(url) is True


def test_ordinary_unambiguous_domains_are_not_blocked():
    assert is_blocked_url("https://example.com/") is False
    assert is_blocked_url("https://docs.python.org/3/") is False


@pytest.mark.parametrize(
    "domain",
    [
        "coinbase.com",
        "secure.chase.com",
        "login.paypal.com",
        "vault.bitwarden.com",
        "www.lastpass.com",
    ],
)
def test_wallet_bank_and_password_manager_domains_are_blocked(domain):
    assert is_blocked_url(f"https://{domain}/") is True


@pytest.mark.parametrize(
    "url",
    [
        "https://1.2.3.4/",
        "https://93.184.216.34/login",
        "https://[::1]/",
        "https://[2001:db8::1]/",
    ],
)
def test_bare_ip_literal_hosts_are_always_blocked(url):
    # A domain blocklist cannot tell whether an IP literal is one of the
    # blocked sites, so every IP literal is refused, not just named domains.
    assert is_blocked_url(url) is True


def test_allowed_action_reaches_stub_runner_exactly_once(tmp_path):
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    grant_id = gate.approve(OWNER, action)

    calls = []
    outcome = gate.run(
        action, grant_id, runner=lambda a: calls.append(a) or {"ok": True}
    )
    assert outcome == {"ok": True}
    assert len(calls) == 1

    with pytest.raises(OpenCliDenied, match="consumed"):
        gate.run(action, grant_id, runner=lambda a: calls.append(a))
    assert len(calls) == 1


def test_default_runner_never_touches_a_real_browser(tmp_path):
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    grant_id = gate.approve(OWNER, action)
    outcome = gate.run(action, grant_id)
    assert outcome == stub_runner(action)
    assert outcome["executed"] is False


def test_module_off_switch_refuses_even_when_gate_object_is_enabled(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("JARVIS_OPENCLI", "0")
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    grant_id = gate.approve(OWNER, action)
    with pytest.raises(OpenCliDenied, match="off"):
        gate.run(action, grant_id)


def test_grant_is_a_row_in_the_shared_approval_store_not_memory(tmp_path):
    """The grant must be real, store-backed state: a second OpenCliGate
    wrapping Approvals over the same Store can consume a grant issued by
    the first gate's Approvals instance."""
    store = Store(tmp_path / "shared.db")
    gateway = Gateway(store, owner_authority=OWNER)
    issuer = OpenCliGate(gateway)
    runner_gate = OpenCliGate(Gateway(store, owner_authority=OWNER))
    issuer.enable(OWNER)
    runner_gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    grant_id = issuer.approve(OWNER, action)
    outcome = runner_gate.run(action, grant_id)
    assert outcome == stub_runner(action)


@pytest.mark.parametrize("bad_grant_id", [None, "", "   "])
def test_run_requires_a_nonempty_grant_id_even_with_a_valid_approval(
    tmp_path, bad_grant_id
):
    """``Approvals.consume()`` treats ``approval_id=None`` as "skip the
    specific-grant check"; ``run()`` must refuse that outright rather than
    letting any still-valid approval for the action stand in for it."""
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    gate.approve(OWNER, action)
    with pytest.raises(OpenCliDenied, match="grant id"):
        gate.run(action, bad_grant_id)


def test_identical_action_can_be_reapproved_after_the_first_grant_is_consumed(
    tmp_path,
):
    """A deterministic, content-only approval id would mean that once one
    grant for this exact kind/url/note had been consumed, the owner could
    never approve that same action again."""
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")

    first_grant = gate.approve(OWNER, action)
    gate.run(action, first_grant)

    second_grant = gate.approve(OWNER, action)
    assert second_grant != first_grant
    outcome = gate.run(action, second_grant)
    assert outcome == stub_runner(action)


def test_approval_cannot_be_forged_for_a_different_action(tmp_path):
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    original = BrowserAction(kind="navigate", url="https://example.com/")
    mutated = BrowserAction(kind="navigate", url="https://example.com/other")
    grant_id = gate.approve(OWNER, original)
    with pytest.raises(OpenCliDenied, match="approval"):
        gate.run(mutated, grant_id)


def test_unset_environment_refuses_owner_enabled_gate(tmp_path, monkeypatch):
    monkeypatch.delenv("JARVIS_OPENCLI", raising=False)
    gate = make_gate(tmp_path)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    grant = gate.approve(OWNER, action)
    with pytest.raises(OpenCliDenied, match="off"):
        gate.run(action, grant)


def test_emergency_stop_blocks_approved_runner(tmp_path):
    gateway = Gateway(Store(tmp_path / "stopped.db"), owner_authority=OWNER)
    gate = OpenCliGate(gateway)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    grant = gate.approve(OWNER, action)
    gateway.stop()
    calls = []
    with pytest.raises(OpenCliDenied, match="emergency stop"):
        gate.run(action, grant, runner=calls.append)
    assert calls == []


def test_emergency_stop_after_approval_consumption_blocks_runner(tmp_path, monkeypatch):
    gateway = Gateway(Store(tmp_path / "stopped.db"), owner_authority=OWNER)
    gate = OpenCliGate(gateway)
    gate.enable(OWNER)
    action = BrowserAction(kind="navigate", url="https://example.com/")
    grant = gate.approve(OWNER, action)
    consume = gateway.approvals.consume

    def stop_during_consumption(db, *args):
        consume(db, *args)
        db.execute("UPDATE gateway_state SET stopped=1 WHERE singleton=1")

    monkeypatch.setattr(gateway.approvals, "consume", stop_during_consumption)
    calls = []
    with pytest.raises(OpenCliDenied, match="emergency stop"):
        gate.run(action, grant, runner=calls.append)
    assert calls == []
