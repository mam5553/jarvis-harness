import pytest
from scripts.legacy_baseline import check, inventory, read_baseline, DOCUMENT


def test_immediate_stop_only_for_unmatched_outcome():
    from scripts.run_legacy_tests import Record, WatchedIssues
    import unittest

    visited = []

    class Probe(unittest.TestCase):
        def test_1_known(self):
            visited.append("known")
            self.fail("synthetic known failure")

        def test_2_new(self):
            visited.append("new")
            self.fail("synthetic new failure")

        def test_3_unreached(self):
            visited.append("unreached")

    # Obtain the expected first failure's precise evidence independently.
    control = Record()
    Probe("test_1_known").run(control)
    visited.clear()
    candidate = Record()
    candidate.issues = WatchedIssues(candidate, control.issues)
    unittest.defaultTestLoader.loadTestsFromTestCase(Probe).run(candidate)
    assert candidate.shouldStop
    assert visited == ["known", "new"]
    assert len(candidate.failures) == 2
    assert candidate.issues[0] == control.issues[0]
    assert candidate.issues[1] != control.issues[0]


def test_approved_inventory():
    digest, known = read_baseline(DOCUMENT.read_text(encoding="utf8"))
    assert len(digest) == 64
    assert [
        sum(n for (kind, _, _), n in known.items() if kind == label)
        for label in ("failure", "error", "skip")
    ] == [45, 94, 1]


@pytest.fixture
def ledger():
    ids = ["a", "b"]
    digest = inventory(ids)
    text = f"Discovery SHA-256 {digest}\n<!-- outcomes -->\n|failure|a|AssertionError|reason|\n<!-- end outcomes -->"
    return read_baseline(text)


@pytest.mark.parametrize(
    "issues",
    [
        [["failure", "b", "AssertionError"]],
        [["error", "a", "AssertionError"]],
        [["failure", "a", "different"]],
        [["skip", "a", "blocked"]],
        [["failure", "a", "AssertionError"]] * 2,
    ],
)
def test_new_regressions_block(ledger, issues):
    with pytest.raises(RuntimeError, match="unapproved"):
        check("candidate", dict(ids=["a", "b"], issues=issues), *ledger)


def test_improvements_cannot_be_reversed(ledger):
    digest, known = ledger
    control = check("control", dict(ids=["a", "b"], issues=[]), digest, known)
    old = dict(ids=["a", "b"], issues=[["failure", "a", "AssertionError"]])
    assert check("frozen", old, digest, known) == known
    with pytest.raises(RuntimeError):
        check("candidate", old, digest, control)


def test_coverage_loss(ledger):
    with pytest.raises(RuntimeError, match="discovery"):
        check("control", dict(ids=["a"], issues=[]), *ledger)
