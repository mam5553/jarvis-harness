"""Check the exact reviewed paths, including the index when present."""

import re
import subprocess
from pathlib import Path

ALLOWED = set(
    """.env.example
.githooks/pre-commit
.gitignore
AGENTS.md
CLAUDE.md
compose.yaml
config/jarvis.example.toml
dashboard/package-info.js
dashboard/tests/scaffold.test.js
docs/ARCHITECTURE.md
README.md
.github/workflows/ci.yml
LICENSE
docs/adr/0001-local-first-brain-vs-harness.md
docs/adr/0002-deny-by-default-cloud-gating-and-local-only-vision.md
docs/adr/0003-tool-verified-answers-and-honesty-evals.md
docs/adr/0004-red-alert-opsec-sandbox.md
docs/adr/0005-zero-history-public-export-and-dual-model-gate.md
docs/ENGINEERING_INTEGRITY.md
docs/EXISTING_SYSTEM_AUDIT.md
docs/LEGACY_TEST_BASELINE.md
scripts/legacy_baseline.py
tests/test_legacy_baseline.py
docs/RECOVERY.md
docs/ROADMAP.md
docs/SECURITY.md
docs/TESTING.md
docs/STAGE2_PLAN.md
docs/UPGRADE_POLICY.md
eslint.config.mjs
evals/__init__.py
evals/fixtures/synthetic_inputs.json
evals/runner.py
evals/security/test_default_deny.py
evals/security/test_protected_paths.py
evals/security/test_secret_isolation.py
hub/__init__.py
hub/config.py
hub/contracts.py
hub/errors.py
package-lock.json
package.json
pyproject.toml
requirements-dev.txt
scripts/audit_workspace.py
scripts/check_environment.py
scripts/check_stage.ps1
scripts/isolated_test_copy.py
scripts/run_legacy_tests.py
scripts/start_dashboard.py
scripts/verify_git_contents.py
scripts/verify_protected_files.py
tests/conftest.py
tests/test_config.py
tests/test_contracts.py
tests/test_council_policy.py
tests/test_isolation.py
tests/test_scaffold.py
hub/storage/__init__.py
hub/orchestrator/schemas.py
hub/orchestrator/spec_compiler.py
hub/usage/__init__.py
hub/providers/__init__.py
hub/resources.py
hub/dispatcher/__init__.py
hub/orchestrator/tools.py
hub/workers/__init__.py
hub/orchestrator/__init__.py
hub/stage1a.py
config/jarvis.toml
tests/test_stage1a.py
hub/security/firewall.py
hub/security/approvals.py
hub/security/secrets.py
hub/security/gateway.py
tests/test_stage1b1.py
hub/briefing.py
hub/dashboard.py
hub/maintenance.py
dashboard/controls.js
dashboard/tests/briefing.test.js
tests/test_stage1b2.py
scripts/benchmark_ollama.py
tests/test_benchmark_ollama.py
hub/memory/__init__.py
hub/memory/policy.py
hub/memory/tier1_vault.py
hub/memory/ops_store.py
hub/memory/tier3_sandbox.py
hub/memory/mcp_server.py
hub/memory/sql/tier2_ops.sql
tests/test_stage2a_memory.py
hub/devices/__init__.py
hub/devices/alerts.py
hub/devices/bridges/__init__.py
hub/devices/bridges/home_assistant.py
hub/devices/bridges/matter.py
hub/devices/bridges/mdns.py
hub/devices/bridges/mqtt.py
hub/devices/pairing.py
hub/devices/policy.py
hub/devices/registry.py
schemas/devices/advertisement.schema.json
schemas/devices/command.schema.json
schemas/devices/device.schema.json
schemas/devices/pairing_grant.schema.json
hub/memory/tier1_briefing.py
tests/test_stage2b_devices.py
tests/test_stage2b_briefing.py
hub/control/__init__.py
hub/control/gate.py
hub/control/browser.py
hub/control/desktop.py
hub/control/eval_contract.py
hub/control/voice.py
hub/control/mcp_server.py
schemas/control/browser_session.schema.json
schemas/control/desktop_action.schema.json
schemas/control/backend_report.schema.json
schemas/control/voice_event.schema.json
schemas/control/named_action.schema.json
tests/test_stage3a_control.py
tests/fixtures/stage3a/backends.json
tests/fixtures/stage3a/voice_events.json
hub/control/remote.py
schemas/control/remote_envelope.schema.json
tests/test_stage3b_remote.py
tests/fixtures/stage3b/envelopes.json
hub/media/__init__.py
hub/media/rights.py
hub/media/pipeline.py
hub/media/adapters.py
hub/media/wave1_executor.py
scripts/run_wave1_clip.py
tests/test_stage10_wave1_executor.py
schemas/media/rights.schema.json
schemas/media/job.schema.json
schemas/media/render.schema.json
tests/test_stage4a_media.py
tests/fixtures/stage4a/rights.json
hub/media/schedule.py
schemas/media/batch.schema.json
schemas/media/brand_test.schema.json
tests/test_stage4b_schedule.py
tests/fixtures/stage4b/drip.json
modules/__init__.py
modules/revenue/__init__.py
modules/revenue/schema.py
modules/revenue/leads.py
modules/revenue/outreach.py
modules/revenue/templates.py
modules/revenue/audit.py
schemas/revenue/lead.schema.json
schemas/revenue/outreach_draft.schema.json
schemas/revenue/audit_plan.schema.json
tests/test_stage5a_outreach.py
tests/fixtures/stage5a/leads.json
modules/revenue/ledger.py
modules/revenue/delivery.py
modules/revenue/vendors.py
modules/revenue/glasses.py
schemas/revenue/ledger.schema.json
schemas/revenue/proposal.schema.json
schemas/revenue/deliverable.schema.json
schemas/revenue/voice_vendor.schema.json
schemas/revenue/glasses.schema.json
tests/fixtures/stage5b/payments.json
tests/test_stage5b_ledger.py
hub/providers/free_overflow.py
tests/test_tier3_free_overflow.py
hub/runtime.py
hub/providers/node_pool.py
scripts/jarvis_doctor.py
scripts/eval_jarvis_operator.py
scripts/build_showcase.py
tests/test_stage6_runtime.py
tests/test_stage6_doctor_and_pool.py
tests/test_stage6_showcase.py
hub/providers/local_runner.py
hub/scheduler.py
tests/test_stage7_runner_and_safety.py
tests/test_stage7_scheduler_and_api.py
dashboard/mode_controls.js
dashboard/command_center.html
dashboard/command_center.css
dashboard/stage11_bg.jpg
dashboard/command_center.js
dashboard/tests/command_center.test.js
hub/command_center.py
hub/encoded_image.py
hub/answer_tools.py
tests/test_answer_tools.py
hub/provenance_defense.py
tests/test_provenance_defense.py
tests/test_privacy_filter_precision.py
hub/jarvis_memory.py
hub/jarvis_tasks.py
tests/test_stage12_jarvis_brain.py
hub/jarvis_training.py
hub/jarvis_research.py
docs/JARVIS_TRAINING_PLAN.md
tests/test_stage13_jarvis_operator.py
tests/test_permanent_state_path.py
tests/test_stage11_command_center.py
dashboard/tests/mode_controls.test.js
tests/test_stage8_hardening.py
vitest.config.mjs
hub/control/opensky.py
hub/control/opensky_windows.py
dashboard/opensky_controls.js
dashboard/tests/opensky_controls.test.js
tests/test_opensky.py
hub/github_tools/__init__.py
hub/github_tools/headroom_shrink.py
hub/github_tools/xerj_search.py
hub/github_tools/mem0_cleanup.py
hub/github_tools/opencli_gate.py
hub/github_tools/ffmpeg_skill.py
tests/test_github_tools_headroom.py
tests/test_github_tools_xerj.py
tests/test_github_tools_mem0.py
tests/test_github_tools_opencli.py
tests/test_github_tools_ffmpeg_skill.py
tests/test_github_tools_ffmpeg_skill_wave1.py
tests/test_github_tools_xerj_cli.py
tests/test_github_tools_mem0_cli.py
scripts/github_tools_xerj_search.py
scripts/github_tools_mem0_cleanup.py
benchmarks/honesty/README.md
benchmarks/honesty/build_splits.py
benchmarks/honesty/ifeval.py
benchmarks/honesty/run.py
benchmarks/honesty/score.py
benchmarks/honesty/hybrid.py
benchmarks/honesty/human_runner.py
benchmarks/honesty/injection_provenance.py
benchmarks/honesty/compare.py
tests/test_honesty_fixes.py
benchmarks/honesty/splits_manifest.json
tests/test_honesty_benchmark.py
hub/origin.py
hub/injection_defense.py
tests/test_injection_defense.py
docs/injection_hardening.md
tests/test_research_network_hardening.py
tests/test_owner_intent_guards.py
tests/test_chat_context_fix.py
tests/test_sandbox_evaluator_eol.py
hub/control/opensky_gemini_bridge.py
scripts/opensky_gemini_bridge.py
tests/test_opensky_gemini_bridge.py
hub/control/red_alert_sandbox.py
dashboard/red_alert_controls.js
dashboard/tests/red_alert_controls.test.js
tests/test_red_alert_sandbox.py
docs/RED_ALERT_SANDBOX.md
hub/agent_hub.py
dashboard/agent_hub.js
dashboard/tests/agent_hub.test.js
tests/test_agent_hub.py""".splitlines()
)


ALLOWED_BINARY = {"dashboard/stage11_bg.jpg"}


def git(*args):
    return subprocess.check_output(["git", *args])


def validate(name, data):
    if name not in ALLOWED or re.search(
        rb"-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY-----|(?:sk-|ghp_|AKIA)[A-Za-z0-9_-]{18,}|(?i:password|api_key|access_token)\s*=\s*['\"][^'\"]{6,}",
        data,
    ):
        raise ValueError("unapproved file or credential pattern")
    if name in ALLOWED_BINARY:
        if (
            len(data) > 250_000
            or not data.startswith(b"\xff\xd8\xff")
            or not data.endswith(b"\xff\xd9")
        ):
            raise ValueError("invalid JPEG asset")
        return
    if b"\0" in data:
        raise ValueError("unapproved file or credential pattern")
    data.decode("utf8")


if __name__ == "__main__":
    for name in sorted(ALLOWED):
        p = Path(name)
        if p.resolve() != Path.cwd() / p or p.is_symlink() or not p.is_file():
            raise ValueError("unsafe source path")
        validate(name, p.read_bytes())
    # Stage 0 is the immutable eval reference for this approved stage.
    original = set(
        git("ls-tree", "-r", "--name-only", "0358186", "--", "evals")
        .decode()
        .splitlines()
    )
    current = {
        p.as_posix()
        for p in Path("evals").rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and ".bak_" not in p.name
    }
    if current != original or git("diff", "0358186", "--", "evals"):
        raise ValueError("unauthorized eval changes")
    for name in original:
        if git("show", "0358186:" + name) != git("show", ":" + name):
            raise ValueError("staged eval altered")
    index = git("ls-files", "--stage", "-z").split(b"\0")
    names = set()
    for entry in filter(None, index):
        meta, path = entry.decode().split("\t", 1)
        mode, oid, stage = meta.split()
        if (
            path not in ALLOWED
            or stage != "0"
            or mode != ("100755" if path == ".githooks/pre-commit" else "100644")
        ):
            raise ValueError("unexpected index entry")
        validate(path, git("cat-file", "blob", oid))
        names.add(path)
    if names and (names != ALLOWED or git("diff", "--name-only")):
        raise ValueError("incomplete or stale Git index")
    print("source scan", len(ALLOWED), "indexed", len(names))
