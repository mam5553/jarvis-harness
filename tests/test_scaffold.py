from pathlib import Path


def test_docs():
    for name in (
        "ROADMAP",
        "SECURITY",
        "EXISTING_SYSTEM_AUDIT",
        "UPGRADE_POLICY",
        "TESTING",
        "RECOVERY",
        "ENGINEERING_INTEGRITY",
        "ARCHITECTURE",
    ):
        assert (Path("docs") / (name + ".md")).stat().st_size > 100


def test_compose():
    text = Path("compose.yaml").read_text()
    for invariant in (
        "network_mode: none",
        "pull_policy: never",
        "read_only: true",
        "cap_drop: [ALL]",
    ):
        assert invariant in text
    assert all(
        word not in text for word in ("ports:", "volumes:", "env_file:", "privileged:")
    )
