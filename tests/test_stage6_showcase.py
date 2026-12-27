"""Sanitized showcase bundle and leak scanner coverage."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from hub.runtime import OPTIONAL_OVERFLOW
from scripts.build_showcase import LeakDetectedError, build_showcase, scan_for_leaks


REPO = Path(__file__).resolve().parents[1]


def leak_samples():
    return (
        ("private-key", "-----BEGIN " + "PRIVATE KEY-----\n"),
        ("private-key", "-----BEGIN " + "RSA PRIVATE KEY-----\n"),
        ("private-key", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n"),
        ("api-key", "sk-" + "a" * 24),
        ("api-key", "ghp_" + "b" * 24),
        ("api-key", "AKIA" + "C" * 18),
        ("api-key", "AIza" + "d" * 20),
        ("api-key", "gsk_" + "e" * 24),
        ("jwt", "eyJ" + "f" * 8 + "." + "g" * 8 + "." + "h" * 8),
        ("credential-assignment", "password" + "='" + "secret1" + "'"),
        ("credential-assignment", "api_key" + ' = "' + "secret1" + '"'),
        ("credential-assignment", "access_token" + "='" + "secret1" + "'"),
        ("email", "person" + "@" + "example.test"),
        ("evm", "0x" + "ab" * 20),
        ("solana", "1" * 44),
        ("phone", "202" + "-555-" + "0100"),
        ("ssn", "219" + "-09-" + "9999"),
        ("tier1-marker", "tier1_" + "private"),
        ("tier1-marker", "body_enc"),
        ("tier1-marker", "vault:" + "briefing"),
        ("tier1-marker", "tier1_" + "record"),
        ("windows-user-path", "C:" + "\\Users\\" + "someone"),
    )


def test_scan_accepts_clean_text(tmp_path):
    folder = tmp_path / "clean"
    folder.mkdir()
    (folder / "README.md").write_text(
        "local-first open-source zero required API keys\n" + OPTIONAL_OVERFLOW + "\n",
        encoding="utf-8",
    )
    scan_for_leaks(folder)


def test_scan_rejects_every_leak_category(tmp_path):
    seen = set()
    for index, (category, text) in enumerate(leak_samples()):
        seen.add(category)
        folder = tmp_path / f"{index}-{category}"
        folder.mkdir()
        (folder / "note.txt").write_text(text, encoding="utf-8")
        with pytest.raises(LeakDetectedError) as caught:
            scan_for_leaks(folder)
        assert caught.value.category == category
        assert text not in str(caught.value)
    assert seen == {
        "private-key",
        "api-key",
        "jwt",
        "credential-assignment",
        "email",
        "evm",
        "solana",
        "phone",
        "ssn",
        "tier1-marker",
        "windows-user-path",
    }


def test_build_showcase_bundle_is_sanitized(tmp_path):
    output = tmp_path / "showcase"
    manifest = build_showcase(REPO, output)
    names = [
        "ARCHITECTURE_SUMMARY.md",
        "README.md",
        "SECURITY_EVAL_SUMMARY.json",
        "STAGE_LEDGER.json",
    ]
    assert [item["path"] for item in manifest["files"]] == names
    assert manifest["zero_api_keys_required"] is True
    assert manifest["local_first"] is True
    assert sorted(path.name for path in output.iterdir()) == sorted(
        [*names, "MANIFEST.json"]
    )
    for item in manifest["files"]:
        digest = hashlib.sha256((output / item["path"]).read_bytes()).hexdigest()
        assert digest == item["sha256"]
    scan_for_leaks(output)
    blob = "\n".join(path.read_text(encoding="utf-8") for path in output.iterdir())
    assert "C:\\Users" not in blob
    assert "C:/Users" not in blob
    assert "@" not in blob
    readme = (output / "README.md").read_text(encoding="utf-8")
    architecture = (output / "ARCHITECTURE_SUMMARY.md").read_text(encoding="utf-8")
    assert "local-first" in readme
    assert "open-source" in readme
    assert "zero required API keys" in readme
    assert OPTIONAL_OVERFLOW in readme
    assert "default-deny" in readme
    assert "Ollama" in architecture
    assert "default-deny" in architecture.casefold() or "Default-deny" in architecture
    assert "FFmpeg" in architecture
    assert "Playwright" in architecture
    assert "SearXNG" in architecture
    assert "Whisper" in architecture
    assert OPTIONAL_OVERFLOW in architecture
    ledger = json.loads((output / "STAGE_LEDGER.json").read_text(encoding="utf-8"))
    assert ledger["local_first"] is True
    assert ledger["zero_api_keys_required"] is True
    assert ledger["external_integration_slots"] == "disabled"
    assert [stage["id"] for stage in ledger["stages"]] == [
        "0",
        "1",
        "2",
        "3",
        "4",
        "5",
        "6",
        "7",
    ]
    assert all(stage["ready"] for stage in ledger["stages"])
    security = json.loads(
        (output / "SECURITY_EVAL_SUMMARY.json").read_text(encoding="utf-8")
    )
    assert security["default_deny"] is True
    assert security["zero_api_keys_required"] is True
    assert security["optional_overflow"] == OPTIONAL_OVERFLOW
    assert "evals/security/test_default_deny.py" in security["eval_modules"]
    assert "evals/security/test_secret_isolation.py" in security["eval_modules"]


def test_build_refuses_to_write_inside_the_repository(tmp_path):
    with pytest.raises(ValueError):
        build_showcase(REPO, REPO)
    inside = REPO / "showcase-out"
    with pytest.raises(ValueError):
        build_showcase(REPO, inside)
    assert not inside.exists()
    output = tmp_path / "outside"
    build_showcase(REPO, output)
    assert (output / "MANIFEST.json").is_file()


def test_showcase_cli_writes_outside_and_rejects_the_repo(tmp_path):
    denied = subprocess.run(
        [sys.executable, "scripts/build_showcase.py", "--output", str(REPO / "nope")],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert denied.returncode == 1
    assert "ValueError" in denied.stderr
    assert not (REPO / "nope").exists()
    output = tmp_path / "cli-out"
    accepted = subprocess.run(
        [sys.executable, "scripts/build_showcase.py", "--output", str(output)],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert accepted.returncode == 0
    assert "showcase ok" in accepted.stdout
    assert (output / "README.md").is_file()
    assert "C:\\Users" not in accepted.stdout
    assert "C:/Users" not in accepted.stdout
