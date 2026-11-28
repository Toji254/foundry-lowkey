import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lowkey.verification_adapters import (
    CapabilityRegistry,
    EngineCapability,
    EngineResult,
    ExecutableAdapter,
    KontrolAdapter,
    default_registry,
    inspect_project,
)
from lowkey import verification_cli


class KontrolAdapterTests(unittest.TestCase):
    def make_project(self, root: Path) -> dict:
        (root / "src").mkdir()
        (root / "test").mkdir()
        (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
        (root / "src" / "Vault.sol").write_text("pragma solidity ^0.8.20; contract Vault {}", encoding="utf-8")
        return inspect_project(root)

    def make_adapter(self) -> KontrolAdapter:
        return KontrolAdapter(EngineCapability(
            "kontrol", "kontrol", ("formal",), ("solidity",), ("foundry",),
            ("foundry.toml",), memory_class="high",
        ))

    def test_requires_explicit_contract_and_test_name(self):
        adapter = self.make_adapter()
        missing, reason = adapter.request_configuration({}, {})
        malformed, _ = adapter.request_configuration({}, {"test": "../../Vault.test"})
        valid, _ = adapter.request_configuration({}, {"test": "VaultTest.testWithdraw"})
        self.assertIsNone(missing)
        self.assertIn("will not guess", reason)
        self.assertIsNone(malformed)
        self.assertEqual(valid, ["prove", "--test", "VaultTest.testWithdraw"])

    def test_support_is_formal_foundry_only(self):
        adapter = self.make_adapter()
        project = {
            "root": ".", "languages": ["solidity"], "build_systems": ["foundry"],
            "markers": ["foundry.toml"],
        }
        with patch("lowkey.verification_adapters.shutil.which", return_value="/usr/bin/kontrol"):
            self.assertTrue(adapter.supports(project, "formal")[0])
            self.assertFalse(adapter.supports(project, "fuzz")[0])
            self.assertFalse(adapter.supports({"languages": ["solidity"], "build_systems": ["hardhat"]}, "formal")[0])

    def test_build_runs_before_prove_and_completed_summary_is_required(self):
        adapter = self.make_adapter()
        with tempfile.TemporaryDirectory() as directory:
            project = self.make_project(Path(directory))
            native_results = [
                EngineResult("kontrol", "passed", 0, raw_stdout="K definition built", duration_seconds=2.0),
                EngineResult("kontrol", "passed", 0, raw_stdout="1/1 completed. 1 passed. 0 failed.", duration_seconds=3.0),
            ]
            calls = []

            def fake_run(_adapter, _project, request, *, budget):
                calls.append((list(request["argv"]), dict(budget)))
                return native_results.pop(0)

            with patch("lowkey.verification_adapters.shutil.which", return_value="/usr/bin/kontrol"), \
                 patch.object(ExecutableAdapter, "run", new=fake_run):
                result = adapter.run(
                    project, {"test_kind": "formal", "test": "VaultTest.testWithdraw"},
                    budget={"timeout_seconds": 30, "max_memory_mb": 4096},
                )

        self.assertEqual([call[0] for call in calls], [
            ["build"], ["prove", "--test", "VaultTest.testWithdraw"],
        ])
        self.assertEqual(calls[1][1]["timeout_seconds"], 28)
        self.assertEqual(result.status, "passed")
        self.assertEqual(result.metadata["result_semantics"], "kontrol_all_selected_proofs_passed")
        self.assertEqual(result.metadata["build_status"], "passed")
        self.assertIn("K definition built", result.raw_stdout)
        self.assertIn("1/1 completed", result.raw_stdout)
        self.assertIn("build", result.raw_evidence)
        self.assertIn("prove", result.raw_evidence)

    def test_build_failure_prevents_prove(self):
        adapter = self.make_adapter()
        with tempfile.TemporaryDirectory() as directory:
            project = self.make_project(Path(directory))
            calls = []

            def fake_run(_adapter, _project, request, *, budget):
                calls.append(request["argv"])
                return EngineResult("kontrol", "failed", 1, raw_stderr="build error")

            with patch("lowkey.verification_adapters.shutil.which", return_value="/usr/bin/kontrol"), \
                 patch.object(ExecutableAdapter, "run", new=fake_run):
                result = adapter.run(
                    project, {"test_kind": "formal", "test": "VaultTest.testWithdraw"},
                    budget={"timeout_seconds": 30},
                )

        self.assertEqual(calls, [["build"]])
        self.assertEqual(result.status, "error")
        self.assertEqual(result.metadata["prove_status"], "not_run")
        self.assertEqual(result.metadata["result_semantics"], "kontrol_build_stage_not_completed")

    def test_failing_proof_branch_is_not_called_a_success(self):
        adapter = self.make_adapter()
        result = EngineResult(
            "kontrol", "passed", 0,
            raw_stdout="1 Failure nodes. (0 pending and 1 failing)",
        )
        interpreted = adapter._interpret_proof_result(result)
        self.assertEqual(interpreted.status, "failed")
        self.assertEqual(interpreted.metadata["result_semantics"], "kontrol_proof_has_failing_branches")

    def test_pending_or_unrecognized_proof_output_stays_inconclusive(self):
        adapter = self.make_adapter()
        pending = adapter._interpret_proof_result(EngineResult(
            "kontrol", "passed", 0,
            raw_stdout="2 Failure nodes. (2 pending and 0 failing)",
        ))
        unclear = adapter._interpret_proof_result(EngineResult(
            "kontrol", "passed", 0, raw_stdout="Kontrol finished.",
        ))
        self.assertEqual(pending.status, "inconclusive")
        self.assertEqual(unclear.status, "inconclusive")

    def test_cli_inventory_exposes_kontrol_capability_and_install_state(self):
        with tempfile.TemporaryDirectory() as directory:
            project = self.make_project(Path(directory))
            with patch("lowkey.verification_adapters.shutil.which", return_value="/usr/bin/kontrol"):
                report = verification_cli.engine_inventory(Path(project["root"]))
        kontrol = next(item for item in report["engines"] if item["name"] == "kontrol")
        self.assertTrue(kontrol["available"])
        self.assertEqual(kontrol["memory_class"], "high")
        self.assertEqual(kontrol["supported_test_kinds"], ["formal"])
        self.assertIn("deep profile only", kontrol["notes"])

    def test_default_registry_keeps_kontrol_deep_only_and_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            project = self.make_project(Path(directory))
            registry = default_registry(load_plugins=False)
            with patch("lowkey.verification_adapters.shutil.which", return_value="/usr/bin/kontrol"):
                light = registry.plan(
                    project, "formal", profile="light",
                    request={"engine_config_by_engine": {"kontrol": {"test": "VaultTest.testWithdraw"}}},
                )
                deep = registry.plan(
                    project, "formal", profile="deep",
                    request={"engine_config_by_engine": {"kontrol": {"test": "VaultTest.testWithdraw"}}},
                )
        self.assertNotIn("kontrol", {item["engine"] for item in light["selected"]})
        self.assertIn("kontrol", {item["engine"] for item in deep["selected"]})


if __name__ == "__main__":
    unittest.main()
