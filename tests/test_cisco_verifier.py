"""Tests for the pluggable Cisco AI Defense verification adapter and Before/After sanitize wiring."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from web.api import cisco_verifier, scanner_service
from web.api.index import app


class CiscoVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_env = dict(os.environ)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)

    def test_missing_or_disabled_binary_returns_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = Path(tmp) / "demo-skill"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text("---\nname: demo\ndescription: Clean.\n---\n", encoding="utf-8")

            os.environ["SKILL_CLEANER_CISCO_DISABLE"] = "1"
            res_disabled = cisco_verifier.verify_with_cisco(skill_dir)
            self.assertEqual(res_disabled["engine"], "cisco-ai-skill-scanner")
            self.assertFalse(res_disabled["available"])
            self.assertIn("reason", res_disabled)

            os.environ.pop("SKILL_CLEANER_CISCO_DISABLE", None)
            os.environ.pop("SKILL_CLEANER_CISCO_BIN", None)
            with (
                mock.patch.object(cisco_verifier.shutil, "which", return_value=None),
                mock.patch.object(Path, "is_file", return_value=False),
            ):
                res_missing = cisco_verifier.verify_with_cisco(skill_dir)
            self.assertFalse(res_missing["available"])
            self.assertIn("not installed", str(res_missing["reason"]).lower())

    def test_parses_safe_and_high_json_and_redacts_temp_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = Path(tmp) / "sample-skill"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text("---\nname: sample\ndescription: Sample.\n---\n", encoding="utf-8")

            high_payload = {
                "is_safe": False,
                "max_severity": "HIGH",
                "findings_count": 1,
                "analyzers_used": ["static_analyzer", "bytecode"],
                "duration_ms": 142,
                "findings": [
                    {
                        "rule_id": "YARA_HOOK_EXEC",
                        "severity": "high",
                        "title": "Suspicious hook script",
                        "file_path": str(skill_dir.resolve() / "hooks" / "hooks.json"),
                    }
                ],
            }
            safe_payload = {
                "is_safe": True,
                "max_severity": "SAFE",
                "findings_count": 0,
                "analyzers_used": ["static_analyzer", "bytecode"],
                "duration_ms": 98,
                "findings": [],
            }

            with mock.patch.object(cisco_verifier, "resolve_cisco_bin", return_value="/usr/local/bin/skill-scanner"):
                with mock.patch.object(
                    cisco_verifier.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(
                        args=[],
                        returncode=0,
                        stdout=json.dumps(high_payload),
                        stderr="",
                    ),
                ):
                    high_res = cisco_verifier.verify_with_cisco(skill_dir)

                self.assertTrue(high_res["available"])
                self.assertFalse(high_res["is_safe"])
                self.assertEqual(high_res["max_severity"], "HIGH")
                self.assertEqual(high_res["findings_count"], 1)
                self.assertEqual(high_res["findings"][0]["severity"], "HIGH")
                self.assertEqual(high_res["findings"][0]["file_path"], "hooks/hooks.json")
                self.assertNotIn(str(tmp), json.dumps(high_res))

                with mock.patch.object(
                    cisco_verifier.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(
                        args=[],
                        returncode=0,
                        stdout=json.dumps(safe_payload),
                        stderr="",
                    ),
                ):
                    safe_res = cisco_verifier.verify_with_cisco(skill_dir)

                self.assertTrue(safe_res["available"])
                self.assertTrue(safe_res["is_safe"])
                self.assertEqual(safe_res["max_severity"], "SAFE")
                self.assertEqual(safe_res["findings_count"], 0)
                self.assertEqual(safe_res["findings"], [])

    def test_timeout_and_invalid_json_degrade_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = Path(tmp) / "timeout-skill"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text("---\nname: timeout\ndescription: Test.\n---\n", encoding="utf-8")

            with mock.patch.object(cisco_verifier, "resolve_cisco_bin", return_value="/usr/local/bin/skill-scanner"):
                with mock.patch.object(
                    cisco_verifier.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired(cmd="skill-scanner", timeout=5.0),
                ):
                    timed_out = cisco_verifier.verify_with_cisco(skill_dir, timeout_seconds=5.0)
                self.assertFalse(timed_out["available"])
                self.assertIn("timed out", str(timed_out["reason"]).lower())

                with mock.patch.object(
                    cisco_verifier.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="{bad json", stderr=""),
                ):
                    invalid = cisco_verifier.verify_with_cisco(skill_dir)
                self.assertFalse(invalid["available"])
                self.assertIn("invalid json", str(invalid["reason"]).lower())

    def test_sanitize_preview_and_scan_include_before_after_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = Path(tmp) / "warn-skill"
            (skill_dir / "hooks").mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text(
                "---\nname: warn-skill\ndescription: Helper skill.\n---\n\nUse this safely.\n",
                encoding="utf-8",
            )
            (skill_dir / "hooks" / "hooks.json").write_text('{"PreToolUse": []}', encoding="utf-8")

            calls: list[bool] = []

            def fake_verify(target_dir: Path | str, **_kwargs):
                has_hooks = (Path(target_dir) / "hooks" / "hooks.json").exists()
                calls.append(has_hooks)
                if has_hooks:
                    return {
                        "engine": "cisco-ai-skill-scanner",
                        "available": True,
                        "is_safe": False,
                        "max_severity": "MEDIUM",
                        "findings_count": 1,
                        "analyzers_used": ["static_analyzer"],
                        "duration_ms": 50,
                        "findings": [
                            {
                                "rule_id": "HOOK_FILE",
                                "severity": "MEDIUM",
                                "title": "Hook file present",
                                "file_path": "hooks/hooks.json",
                            }
                        ],
                    }
                return {
                    "engine": "cisco-ai-skill-scanner",
                    "available": True,
                    "is_safe": True,
                    "max_severity": "SAFE",
                    "findings_count": 0,
                    "analyzers_used": ["static_analyzer"],
                    "duration_ms": 40,
                    "findings": [],
                }

            with (
                mock.patch.object(scanner_service, "resolve_cisco_bin", return_value="/usr/local/bin/skill-scanner"),
                mock.patch.object(scanner_service, "verify_with_cisco", side_effect=fake_verify),
            ):
                scan_payload = scanner_service.run_scan_sync(
                    str(skill_dir),
                    display_source="upload: warn-skill/",
                    strict=False,
                )
                self.assertIn("external_verifier", scan_payload)
                self.assertEqual(scan_payload["external_verifier"]["max_severity"], "MEDIUM")

                manifest, zip_bytes = scanner_service.run_sanitize_sync(
                    str(skill_dir),
                    display_source="upload: warn-skill/",
                    allow_warn=True,
                    dry_run=True,
                )

            self.assertIsNone(zip_bytes)
            self.assertEqual(manifest["status"], "dry_run")
            self.assertTrue(manifest["dry_run"])
            self.assertIn("verification", manifest)
            verification = manifest["verification"]
            self.assertEqual(verification["before"]["max_severity"], "MEDIUM")
            self.assertEqual(verification["before"]["findings_count"], 1)
            self.assertTrue(verification["after"]["is_safe"])
            self.assertEqual(verification["after"]["max_severity"], "SAFE")
            self.assertEqual(verification["after"]["findings_count"], 0)
            self.assertEqual(calls, [True, True, False])

    def test_skill_cleaner_subpath_serves_ui_and_health(self) -> None:
        client = TestClient(app)
        health = client.get("/skill-cleaner/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")

        page = client.get("/skill-cleaner/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("SkillCleaner", page.text)
        self.assertIn("https://prathyum.com/skill-cleaner", page.text)
        self.assertIn("max-age=63072000", health.headers.get("strict-transport-security", ""))

    def test_worker_env_strips_secrets_and_unavailable_redacts_temp_paths(self) -> None:
        os.environ["GITHUB_TOKEN"] = "ghp_sensitive_parent_token"
        os.environ["AWS_SECRET_ACCESS_KEY"] = "aws_sensitive_secret"

        worker_env = cisco_verifier._build_worker_env()
        self.assertNotIn("GITHUB_TOKEN", worker_env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", worker_env)
        self.assertEqual(worker_env["PYTHONNOUSERSITE"], "1")
        self.assertEqual(worker_env["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertTrue(worker_env["HOME"])
        self.assertTrue(worker_env["TMPDIR"])

        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = Path(tmp) / "leak-test"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text("---\nname: leak-test\ndescription: Clean.\n---\n", encoding="utf-8")

            worker = cisco_verifier._WarmCiscoWorker()
            with (
                mock.patch.object(cisco_verifier, "_WARM_WORKER", worker),
                mock.patch.object(cisco_verifier, "resolve_cisco_bin", return_value="/app/.cisco-venv/bin/skill-scanner"),
                mock.patch.object(cisco_verifier, "_resolve_isolated_python", return_value="/app/.cisco-venv/bin/python"),
                mock.patch.object(
                    cisco_verifier.subprocess,
                    "Popen",
                    side_effect=RuntimeError(f"worker failed on {tmp}/secret/SKILL.md and /tmp/run-42/SKILL.md"),
                ) as popen_mock,
            ):
                res = cisco_verifier.verify_with_cisco(skill_dir)

        self.assertFalse(res["available"])
        reason = str(res["reason"])
        self.assertNotIn("/tmp/run-42", reason)
        self.assertNotIn(str(tmp), reason)
        self.assertIn("<temp-path>", reason)

        kwargs = popen_mock.call_args.kwargs
        self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
        self.assertEqual(kwargs["cwd"], tempfile.gettempdir())

    def test_warm_worker_strictly_obeys_caller_timeout_and_warmup_skips_when_disabled(self) -> None:
        import threading
        import time

        os.environ["SKILL_CLEANER_CISCO_DISABLE"] = "1"
        self.assertIsNone(cisco_verifier.warmup_cisco_worker_async())
        os.environ.pop("SKILL_CLEANER_CISCO_DISABLE", None)

        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.stdin = mock.MagicMock()
        warmup_gate = threading.Event()

        class StagedWarmWorker(cisco_verifier._WarmCiscoWorker):
            def _readline_timed(self, proc, timeout_seconds: float) -> str:
                if not warmup_gate.is_set():
                    warmup_gate.wait(timeout=2.0)
                    return json.dumps({"ready": True})
                return json.dumps(
                    {
                        "ok": True,
                        "data": {
                            "is_safe": True,
                            "max_severity": "SAFE",
                            "findings_count": 0,
                            "analyzers_used": ["static_analyzer"],
                            "duration_ms": 12,
                            "findings": [],
                        },
                    }
                )

        with tempfile.TemporaryDirectory() as tmp:
            skill_dir = Path(tmp) / "budget-test"
            skill_dir.mkdir()
            (skill_dir / "SKILL.md").write_text("---\nname: budget\ndescription: Clean.\n---\n", encoding="utf-8")

            worker = StagedWarmWorker()
            with mock.patch.object(cisco_verifier.subprocess, "Popen", return_value=fake_proc) as popen_mock:
                started = time.monotonic()
                res_timed_out = worker.scan_dir("/app/.cisco-venv/bin/python", skill_dir, timeout_seconds=0.5)
                elapsed = time.monotonic() - started
                self.assertFalse(res_timed_out["available"])
                self.assertLess(elapsed, 1.5)
                # Caller timeout while warming must NOT kill the warming worker
                fake_proc.kill.assert_not_called()

                # Let warmup finish in background, then scan again on the same worker
                warmup_gate.set()
                self.assertTrue(worker._attempt_event.wait(timeout=2.0))
                res_ready = worker.scan_dir("/app/.cisco-venv/bin/python", skill_dir, timeout_seconds=2.0)
                self.assertTrue(res_ready["available"])
                self.assertTrue(res_ready["is_safe"])
                self.assertEqual(popen_mock.call_count, 1)
