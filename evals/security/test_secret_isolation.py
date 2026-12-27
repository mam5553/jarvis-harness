from pathlib import Path
from scripts.isolated_test_copy import permitted


def test_no_secrets():
    for line in Path(".env.example").read_text().splitlines():
        if line and not line.startswith("#"):
            assert line.endswith("=") and line.count("=") == 1
    for name in (
        "phone.key",
        "auth.json",
        ".env",
        "db.sqlite3",
        "credentials.json",
        "key.pem",
    ):
        assert not permitted(Path("jarvis_demo") / name)
