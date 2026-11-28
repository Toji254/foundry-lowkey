import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lowkey import composite_audit, verification_cli
from lowkey.composite_audit import MiescCompositeAdapter


class MiescCompositeAdapterTests(unittest.TestCase):
    def make_project(self, root: Path) -> None:
        (root / "src").mkdir()
        (root / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.20; contract Vault {}\n", encoding="utf-8"
        )
        (root / "src" / "Token.vy").write_text(
            "@external\ndef ping() -> uint256:\n    return 1\n", encoding="utf-8"
        )
        (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")

    def test_inventory_separates_composite_provider_and_discloses_license(self):
        adapter = MiescCompositeAdapter()
        with patch.object(adapter, "available", return_value=False):
            inventory = adapter.inventory()
        self.assertEqual(inventory["category"], "composite-audit")
        self.assertFalse(inventory["available"])
        self.assertEqual(inventory["license"], "AGPL-3.0-only")
        self.assertIn("excluded from native verification campaigns", inventory["execution_policy"])
        self.assertIn("Slither", inventory["overlap_warning"])

    def test_plan_uses_only_read_analysis_commands_and_project_relative_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()
            with patch.object(adapter, "available", return_value=True):
                scan = adapter.plan(root, mode="scan", target="src")
                quick = adapter.plan(root, mode="quick", target="src/Vault.sol")
                full = adapter.plan(root, mode="full", target="src/Vault.sol")
        self.assertEqual(scan["argv"][:3], ["miesc", "scan", "src"])
        self.assertEqual(quick["argv"][:4], ["miesc", "audit", "quick", "src/Vault.sol"])
        self.assertEqual(full["argv"][:4], ["miesc", "audit", "full", "src/Vault.sol"])
        for item in (scan, quick, full):
            self.assertIn("-o", item["argv"])
            self.assertTrue(item["report_relative_path"].startswith(".audit/composite/"))
            self.assertTrue(item["requires_overlap_acknowledgement"])
            self.assertFalse(item["automatic_remediation"])
        self.assertTrue(full["requires_full_audit_confirmation"])

    def test_plan_rejects_path_traversal_symlink_escape_and_bad_extension(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            self.make_project(root)
            (root / "outside-link").symlink_to(Path(outside), target_is_directory=True)
            adapter = MiescCompositeAdapter()
            for target in ("../outside.sol", "/etc/passwd", "src/missing.sol", "src/../src/Vault.sol", "src/no.txt"):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    adapter.plan(root, mode="quick", target=target)
            with self.assertRaisesRegex(ValueError, "outside"):
                adapter.plan(root, mode="scan", target="outside-link")

    def test_run_is_blocked_without_overlap_acknowledgement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()
            with patch.object(adapter, "available", return_value=True), patch.object(composite_audit.subprocess, "Popen") as popen:
                result = adapter.run(root, mode="scan", target="src", acknowledge_overlap=False)
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["raw_evidence"]["execution_started"])
        popen.assert_not_called()

    def test_full_audit_requires_separate_confirmation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()
            with patch.object(adapter, "available", return_value=True), patch.object(composite_audit.subprocess, "Popen") as popen:
                result = adapter.run(
                    root, mode="full", target="src/Vault.sol",
                    acknowledge_overlap=True, confirm_full=False,
                )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["raw_evidence"]["block_reason"], "full_audit_confirmation_required")
        popen.assert_not_called()

    def test_missing_miesc_is_reported_without_install_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()
            with patch.object(adapter, "available", return_value=False), patch.object(composite_audit.subprocess, "Popen") as popen:
                result = adapter.run(
                    root, mode="scan", target="src", acknowledge_overlap=True,
                )
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["raw_evidence"]["execution_started"])
        popen.assert_not_called()

    def test_successful_run_preserves_parent_provenance_and_hashes_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()

            class FakeProcess:
                pid = 2_000_000_001
                def poll(self):
                    return 0
                def wait(self, *args, **kwargs):
                    return 0

            def fake_popen(argv, *, cwd, stdin, stdout, stderr, start_new_session):
                report = Path(cwd) / argv[argv.index("-o") + 1]
                report.parent.mkdir(parents=True, exist_ok=True)
                report.write_text(json.dumps({"findings": [], "engine": "miesc"}), encoding="utf-8")
                stdout.write(b"scan finished\n")
                return FakeProcess()

            with patch.object(adapter, "available", return_value=True), \
                 patch.object(composite_audit.subprocess, "Popen", side_effect=fake_popen) as popen:
                result = adapter.run(
                    root, mode="scan", target="src", timeout_seconds=10,
                    acknowledge_overlap=True, job_id="fixture123",
                )
                report_exists_after_run = Path(result["raw_evidence"]["report_path"]).is_file()
        self.assertEqual(result["status"], "completed")
        self.assertIn("scan finished", result["raw_stdout"])
        evidence = result["raw_evidence"]
        self.assertTrue(evidence["report_valid_json"])
        self.assertEqual(evidence["report_top_level_keys"], ["engine", "findings"])
        self.assertEqual(len(evidence["report_sha256"]), 64)
        self.assertEqual(evidence["child_tool_execution"], "delegated_to_miesc_native_report")
        self.assertTrue(evidence["potential_duplicate_execution"])
        self.assertTrue(report_exists_after_run)
        popen.assert_called_once()
        self.assertNotIn("fix", popen.call_args.args[0])
        self.assertNotIn("remediate", popen.call_args.args[0])

    def test_nonzero_exit_is_execution_error_not_security_finding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()
            class FakeProcess:
                pid = 2_000_000_002
                def poll(self):
                    return 2
                def wait(self, *args, **kwargs):
                    return 2

            with patch.object(adapter, "available", return_value=True), patch.object(
                composite_audit.subprocess, "Popen", return_value=FakeProcess()
            ):
                result = adapter.run(
                    root, mode="scan", target="src", acknowledge_overlap=True,
                )
        self.assertEqual(result["status"], "error")
        self.assertIn("not a vulnerability verdict", result["summary"])

    def test_zero_exit_without_parseable_report_remains_inconclusive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()

            class FakeProcess:
                pid = 2_000_000_003
                def poll(self):
                    return 0
                def wait(self, *args, **kwargs):
                    return 0

            with patch.object(adapter, "available", return_value=True), patch.object(
                composite_audit.subprocess, "Popen", return_value=FakeProcess()
            ):
                result = adapter.run(
                    root, mode="quick", target="src/Vault.sol", acknowledge_overlap=True,
                )
        self.assertEqual(result["status"], "inconclusive")
        self.assertFalse(result["raw_evidence"]["report_exists"])

    def test_explicit_job_id_cannot_overwrite_existing_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()
            with patch.object(adapter, "available", return_value=True):
                plan = adapter.plan(root, mode="scan", target="src", job_id="samejob")
                output = Path(plan["report_path"])
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text("preserve me", encoding="utf-8")
                with self.assertRaises(FileExistsError):
                    adapter.run(root, mode="scan", target="src", acknowledge_overlap=True, job_id="samejob")
            self.assertEqual(output.read_text(encoding="utf-8"), "preserve me")

    def test_full_audit_process_group_memory_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            adapter = MiescCompositeAdapter()

            class FakeProcess:
                pid = 2_000_000_004
                def poll(self):
                    return None
                def wait(self, *args, **kwargs):
                    return 137

            with patch.object(adapter, "available", return_value=True), \
                 patch.object(composite_audit.subprocess, "Popen", return_value=FakeProcess()), \
                 patch.object(composite_audit, "_process_group_rss_bytes", return_value=4 * 1024 * 1024 * 1024), \
                 patch.object(composite_audit.os, "killpg") as killpg:
                result = adapter.run(
                    root, mode="full", target="src/Vault.sol",
                    acknowledge_overlap=True, confirm_full=True, max_memory_mb=1024,
                )
        self.assertEqual(result["status"], "resource_limit")
        self.assertTrue(result["raw_evidence"]["resource_limit_exceeded"])
        self.assertEqual(result["raw_evidence"]["max_memory_mb"], 1024)
        killpg.assert_called_once()

    def test_report_path_symlink_escape_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = Path(directory)
            self.make_project(root)
            (root / ".audit").symlink_to(Path(outside), target_is_directory=True)
            adapter = MiescCompositeAdapter()
            with patch.object(adapter, "available", return_value=True), self.assertRaisesRegex(ValueError, "report path resolves outside"):
                adapter.plan(root, mode="scan", target="src")

    def test_composite_status_and_plan_are_successful_read_only_queries_when_miesc_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            output = []
            with patch("lowkey.composite_audit.MiescCompositeAdapter.available", return_value=False):
                status_code = composite_audit.run_cli(["status", "--json"], project_root=root)
                plan_code = composite_audit.run_cli(
                    ["plan", "--mode", "scan", "--target", "src", "--json"], project_root=root,
                )
        self.assertEqual(status_code, 0)
        self.assertEqual(plan_code, 0)

    def test_verification_inventory_exposes_separate_composite_auditors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            with patch("lowkey.composite_audit.MiescCompositeAdapter.available", return_value=False):
                payload = verification_cli.engine_inventory(root)
        self.assertEqual(len(payload["composite_auditors"]), 1)
        provider = payload["composite_auditors"][0]
        self.assertEqual(provider["name"], "miesc")
        self.assertEqual(provider["category"], "composite-audit")
        self.assertFalse(provider["available"])

    def test_cli_composite_run_requires_explicit_overlap_acknowledgement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.make_project(root)
            output = []
            with patch("lowkey.composite_audit.MiescCompositeAdapter.available", return_value=True), \
                 patch("lowkey.verification_cli._project_root", return_value=root), \
                 patch("sys.stdout.write", side_effect=lambda value: output.append(value)):
                code = verification_cli.run_cli([
                    "composite", "run", "--mode", "scan", "--target", "src",
                ])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
