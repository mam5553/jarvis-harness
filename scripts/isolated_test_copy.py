"""Build a disposable source tree. No directory cloning or live state."""

from pathlib import Path
import tempfile
from datetime import datetime
import difflib

ROOT = Path(__file__).resolve().parents[1]
PROTECTED = {
    "jarvis_input_bus/voice.py",
    "jarvis_interface/app.py",
    "jarvis_interface/run.py",
    "jarvis_interface/static/index.html",
    "start_jarvis.ps1",
    "phone.key",
    "auth.json",
}
FIXTURES = {
    "jarvis_private.py",
    "verify_memory.py",
    "verify_adapter.py",
    "OPERATING_DIRECTIVE.md",
    "autonomy_lab/worker_registry.json",
    "router_lab/model_registry.json",
    "governor_lab/phase1_policy.json",
    "review_test_support.py",
    "run_safe_tests.py",
}
PATCHES = {
    "jarvis_control/tools_registry.py": (
        "    session = TurnTools(tools, allow=lambda entry:",
        """    if not council_requested:
        tools = [entry for entry in tools if entry.name != 'council_ask']
    session = TurnTools(tools, allow=lambda entry:""",
    ),
    "jarvis_input_bus/conversation.py": (
        "((understood or {}).get('council') is True or bool(_COUNCIL_ASK.search(text or '')))",
        "bool(_COUNCIL_ASK.search(text or ''))",
    ),
    "jarvis_research/council.py": (
        "    stamp, members = reserve(question)",
        """    if not isinstance(question, str) or not question.strip():
        return ''
    stamp, members = reserve(question)""",
    ),
}


def permitted(rel):
    if (
        rel.is_absolute()
        or ".." in rel.parts
        or rel.as_posix().lower() in PROTECTED
        or ".bak" in rel.name.lower()
    ):
        return False
    if rel.as_posix() in FIXTURES:
        return True
    return (
        len(rel.parts) > 1
        and (
            rel.parts[0].startswith("jarvis_")
            or rel.parts[0] in {"tests", "clip", "telegram_lab"}
        )
        and rel.suffix in {".py", ".sql"}
        and all(x.isidentifier() for x in rel.parts[:-1])
        and rel.stem.isidentifier()
    )


PUBLIC_COUNCIL_FIXTURE = ROOT / "tests" / "fixtures" / "council_policy" / "dev"


def build(source=None):
    if source is None:
        # The private runtime tree is not part of the public export; fall back to
        # the synthetic public fixture that carries the same reviewed anchors.
        source = ROOT / "dev"
        if not source.is_dir():
            source = PUBLIC_COUNCIL_FIXTURE
    if source.is_symlink() or source.is_junction():
        raise ValueError("unsafe source")
    dest = Path(tempfile.mkdtemp(prefix="jarvis-stage0-")) / "dev"
    dest.mkdir()
    for folder, dirs, files in source.walk():
        dirs[:] = [
            x
            for x in dirs
            if x.isidentifier()
            and (
                folder != source
                or x.startswith("jarvis_")
                or x
                in {
                    "clip",
                    "tests",
                    "telegram_lab",
                    "autonomy_lab",
                    "router_lab",
                    "governor_lab",
                }
            )
            and not (folder / x).is_junction()
            and not (folder / x).is_symlink()
            and x != "__pycache__"
        ]
        for name in files:
            p = folder / name
            rel = p.relative_to(source)
            if not permitted(rel) or p.is_symlink() or not p.is_file():
                continue
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(p.read_bytes())
    (dest / "PERSONA.md").write_text("Synthetic test persona")
    (dest / ".isolated-review").write_text("synthetic state only")
    return dest


def patch(dest):
    if (
        not dest.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())
        or not (dest / ".isolated-review").is_file()
    ):
        raise ValueError("requires disposable tree")
    diff = []
    for name, (before, after) in PATCHES.items():
        p = dest / name
        if not p.resolve().is_relative_to(dest.resolve()):
            raise ValueError("unsafe path")
        raw = p.read_bytes()
        old = raw.decode("utf8")
        if old.count(before) != 1:
            raise ValueError("review source drift in " + name)
        updated = old.replace(before, after)
        compile(updated, name, "exec")
        with open(
            str(p) + datetime.now().strftime(".bak_stage0_%Y%m%d_%H%M%S"), "xb"
        ) as f:
            f.write(raw)
        p.write_text(updated, encoding="utf8", newline="")
        diff.extend(
            difflib.unified_diff(
                old.splitlines(True), updated.splitlines(True), name, name, n=1
            )
        )
    (dest.parent / "candidate.diff").write_text("".join(diff), encoding="utf8")
