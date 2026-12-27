from pathlib import Path

from hub.maintenance import OfflineSandboxEvaluator
from hub.orchestrator.schemas import digest


def _make_contracts_candidate(replacement=None, path="hub/contracts.py", crlf=False):
    original = (
        '    raise IntegrationUnavailable("All integrations disabled in Stage 0")'
    )
    if replacement is None:
        replacement = original + "  # offline"
    context = (
        "     # TODO Stage 1: bind only policy-checked adapters behind the gateway.\n"
    )
    diff = (
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        "@@ -23,2 +23,2 @@\n"
        f"{context}"
        f"-{original}\n"
        f"+{replacement}\n"
    )
    if crlf:
        diff = diff.replace("\n", "\r\n")
    return {"diff": diff, "rollback": "Reverse the source edit."}


def _force_contracts_eol(monkeypatch, eol):
    real_read_bytes = Path.read_bytes
    target_source = (Path.cwd() / "hub/contracts.py").resolve()
    raw = real_read_bytes(target_source).replace(b"\r\n", b"\n")
    forced = raw.replace(b"\n", eol)

    def read_bytes(self):
        if self.resolve() == target_source:
            return forced
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)


def test_sandbox_evaluator_handles_crlf_source_and_diff(monkeypatch):
    source = Path("hub/contracts.py")
    before = source.read_bytes()
    evaluator = OfflineSandboxEvaluator()
    expected_checks = ["git apply --check", *OfflineSandboxEvaluator.checks]

    candidate_lf = _make_contracts_candidate(crlf=False)
    candidate_crlf = _make_contracts_candidate(crlf=True)

    _force_contracts_eol(monkeypatch, b"\r\n")
    receipt_lf_on_crlf = evaluator(dict(candidate_lf))
    assert receipt_lf_on_crlf == {
        "candidate_hash": digest(candidate_lf),
        "passed": True,
        "checks": expected_checks,
    }
    receipt_crlf_on_crlf = evaluator(dict(candidate_crlf))
    assert receipt_crlf_on_crlf == {
        "candidate_hash": digest(candidate_crlf),
        "passed": True,
        "checks": expected_checks,
    }

    _force_contracts_eol(monkeypatch, b"\n")
    receipt_lf_on_lf = evaluator(dict(candidate_lf))
    assert receipt_lf_on_lf == {
        "candidate_hash": digest(candidate_lf),
        "passed": True,
        "checks": expected_checks,
    }

    monkeypatch.undo()
    assert source.read_bytes() == before


def test_sandbox_evaluator_preserves_safety_checks_on_crlf_source(monkeypatch):
    evaluator = OfflineSandboxEvaluator()
    _force_contracts_eol(monkeypatch, b"\r\n")

    broken = _make_contracts_candidate(replacement="    return None", crlf=False)
    assert evaluator(broken)["passed"] is False

    forbidden = _make_contracts_candidate(path="evals/runner.py", crlf=False)
    assert evaluator(forbidden)["passed"] is False

    synthetic_cred = "    " + "api_" + 'key = "synthetic_secret_value"'
    secret_candidate = _make_contracts_candidate(replacement=synthetic_cred, crlf=False)
    assert evaluator(secret_candidate)["passed"] is False


def test_sandbox_evaluator_eol_test_is_allowlisted():
    from scripts.verify_git_contents import ALLOWED, validate

    rel = "tests/test_sandbox_evaluator_eol.py"
    assert rel in ALLOWED
    validate(rel, Path(rel).read_bytes())
