import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import call, patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "forge_tools.py"
spec = importlib.util.spec_from_file_location("forge_tools", MODULE)
forge_tools = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = forge_tools
spec.loader.exec_module(forge_tools)

class LowkeyForgeTests(unittest.TestCase):
    def test_audit_dashboard_renders_slither_status(self):
        context = {
            "target": {"address": "0x" + "1" * 40, "contract": "Fixture"},
            "actor": "attacker",
            "signals": [
                {"status": "open"},
                {
                    "status": "open",
                    "category": "security-pattern",
                    "pattern_id": "REPLAY-001",
                    "verification_status": "REVIEW",
                },
            ],
            "focus": {"signal_id": "SLITHER-ABC", "title": "raw call"},
            "tools": {
                "forge-build": {"status": "completed", "summary": "build audit step"},
                "slither": {"status": "completed", "summary": "2 finding(s)", "finding_count": 2},
                "forge-tests": {"status": "completed", "summary": "tests audit step"},
                "forge-coverage": {"status": "completed", "summary": "coverage audit step"},
                "generator": {"status": "completed", "summary": "poc generated", "placeholder": True, "candidate_signal": "SLITHER-ABC"},
            },
        }
        with patch("forge_tools.audit_context.load", return_value=context):
            output = io.StringIO()
            with patch("sys.stdout", output):
                result = forge_tools.render_audit_dashboard(pathlib.Path("/project"), 0)
        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("LOWKEY AUDIT DASHBOARD", rendered)
        self.assertIn("Slither", rendered)
        self.assertIn("PASS", rendered)
        self.assertIn("2 finding(s)", rendered)
        self.assertIn("PoC evidence", rendered)
        self.assertIn("no PoC validation evidence recorded", rendered)
        self.assertIn("SLITHER-ABC", rendered)
        self.assertIn("Security patterns:", rendered)
        self.assertIn("1 review", rendered)
        self.assertIn("REPLAY-001", rendered)

    def test_dashboard_marks_baseline_and_missing_target(self):
        context = {
            "target": {"address": None, "contract": None},
            "actor": "lab-deployer",
            "signals": [],
            "tools": {
                "forge-build": {"status": "completed"},
                "forge-tests": {"status": "completed"},
                "forge-coverage": {"status": "completed"},
            },
        }
        output = io.StringIO()
        with patch.object(forge_tools.audit_context, "load", return_value=context):
            with patch("sys.stdout", output):
                result = forge_tools.render_audit_dashboard(pathlib.Path("/project"), 0)
        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("REVIEW NEEDED", rendered)
        self.assertIn("No live project target", rendered)
        self.assertIn("lk audit --checks", rendered)

    def test_dashboard_marks_open_signals_for_review_without_failing_pipeline(self):
        context = {
            "target": {"address": "0x" + "1" * 40, "contract": "Fixture"},
            "actor": "Alice",
            "signals": [{"status": "open"}],
            "tools": {
                "forge-build": {"status": "completed"},
                "forge-tests": {"status": "completed"},
                "forge-coverage": {"status": "completed"},
            },
        }
        output = io.StringIO()
        with patch.object(forge_tools.audit_context, "load", return_value=context):
            with patch("sys.stdout", output):
                result = forge_tools.render_audit_dashboard(pathlib.Path("/project"), 0)
        self.assertEqual(result, 0)
        self.assertIn("REVIEW NEEDED", output.getvalue())

    def test_dashboard_marks_missing_target_as_review_needed(self):
        context = {
            "target": {"address": None, "contract": None},
            "actor": "lab-deployer",
            "signals": [],
            "tools": {
                "forge-build": {"status": "completed"},
                "forge-tests": {"status": "completed"},
                "forge-coverage": {"status": "completed"},
            },
        }
        output = io.StringIO()
        with patch.object(forge_tools.audit_context, "load", return_value=context):
            with patch("sys.stdout", output):
                result = forge_tools.render_audit_dashboard(pathlib.Path("/project"), 0)
        self.assertEqual(result, 0)
        self.assertIn("REVIEW NEEDED", output.getvalue())
        self.assertIn("Target : not configured", output.getvalue())

    def test_review_status_code_does_not_masquerade_as_pipeline_failure(self):
        context = {
            "target": {"address": None, "contract": None},
            "actor": "lab-deployer",
            "signals": [],
            "tools": {
                "forge-build": {"status": "completed"},
                "forge-tests": {"status": "completed"},
                "forge-coverage": {"status": "completed"},
            },
        }
        output = io.StringIO()
        with patch.object(forge_tools.audit_context, "load", return_value=context):
            with patch("sys.stdout", output):
                result = forge_tools.render_audit_dashboard(
                    pathlib.Path("/project"), 2, execution_failed=False
                )
        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("Overall: REVIEW NEEDED", rendered)
        self.assertNotIn("PIPELINE FAILED", rendered)

    def test_execution_error_still_renders_pipeline_failed(self):
        context = {
            "target": {"address": "0x" + "1" * 40, "contract": "Fixture"},
            "actor": "Alice",
            "signals": [],
            "tools": {
                "forge-build": {"status": "completed"},
                "forge-tests": {"status": "completed"},
                "forge-coverage": {"status": "completed"},
            },
        }
        output = io.StringIO()
        with patch.object(forge_tools.audit_context, "load", return_value=context):
            with patch("sys.stdout", output):
                result = forge_tools.render_audit_dashboard(pathlib.Path("/project"), 2)
        self.assertEqual(result, 1)
        rendered = output.getvalue()
        self.assertIn("Overall: PIPELINE FAILED", rendered)

    def test_audit_does_not_invent_poc_without_impact_assertion(self):
        import types
        fake_generator = types.ModuleType("generator")
        fake_generator.run_generate = lambda config, args: 0
        with patch.object(forge_tools, "run_forge", return_value=0), \
             patch.object(forge_tools, "run_slither_preflight", return_value=0), \
             patch.object(forge_tools, "run_forge_diagnostics", return_value=0), \
             patch.object(forge_tools, "command_available", return_value=False), \
             patch.object(forge_tools, "run_coverage_audit", return_value=0), \
             patch.object(forge_tools, "render_audit_dashboard", return_value=0), \
             patch.dict("sys.modules", {"generator": fake_generator}):
            result = forge_tools.run_audit(["--checks"])
        self.assertEqual(result, 2)

    def test_script_broadcast_to_unmanaged_rpc_is_blocked_before_forge(self):
        root = pathlib.Path("/workspace/fixture")
        identity = {
            "identity_verified": True,
            "managed_session_verified": False,
            "execution_boundary": "EXTERNAL_EVM",
            "reason": "RPC identity is known, but it is not a process-owned Lowkey Anvil session.",
        }
        output = io.StringIO()
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "command_available", return_value=True), \
             patch.object(forge_tools, "_forge_broadcast_network_identity", return_value=identity), \
             patch.object(forge_tools, "run_forge") as run_forge, \
             patch.object(forge_tools.audit_context, "emit"), \
             patch.object(forge_tools.audit_context, "record_tool"), \
             patch("sys.stderr", output):
            result = forge_tools.main([
                "script", "script/Deploy.s.sol", "--rpc-url", "https://rpc.example", "--broadcast", "--yes",
            ])
        self.assertEqual(result, 2)
        self.assertIn("Forge transaction broadcast blocked", output.getvalue())
        self.assertIn("No Forge transaction was started", output.getvalue())
        run_forge.assert_not_called()

    def test_forge_create_to_unmanaged_rpc_is_blocked(self):
        root = pathlib.Path("/workspace/fixture")
        identity = {
            "identity_verified": True,
            "managed_session_verified": False,
            "execution_boundary": "EXTERNAL_EVM",
            "reason": "unmanaged RPC",
        }
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "command_available", return_value=True), \
             patch.object(forge_tools, "_forge_broadcast_network_identity", return_value=identity), \
             patch.object(forge_tools, "run_forge") as run_forge, \
             patch.object(forge_tools.audit_context, "emit"), \
             patch.object(forge_tools.audit_context, "record_tool"), \
             patch("sys.stderr", io.StringIO()):
            result = forge_tools.main(["create", "src/Vault.sol:Vault", "--rpc-url", "https://rpc.example"])
        self.assertEqual(result, 2)
        run_forge.assert_not_called()

    def _managed_forge_plan(self, digest="a" * 64):
        return {
            "intent_sha256": digest,
            "confirmation_phrase": "RUN LOCAL FORGE Deploy.s.sol " + digest[:12].upper(),
            "network": {
                "identity_verified": True,
                "managed_session_verified": True,
                "execution_boundary": "MANAGED_LOCAL_EVM",
                "identity_fingerprint": "f" * 64,
                "managed_session_id": "session-local",
                "chain_id": 31337,
            },
            "sender": "0x" + "11" * 20,
            "script_path": "script/Deploy.s.sol",
            "script_sha256": "b" * 64,
            "source_manifest": {"file_count": 5, "bytes_hashed": 900, "manifest_sha256": "c" * 64},
            "environment_sha256": "d" * 64,
            "forge_version": "forge 1.0.0",
            "limitations": ["test limitation"],
        }

    def test_managed_script_broadcast_requires_typed_intent_bound_confirmation(self):
        root = pathlib.Path("/workspace/fixture")
        plan = self._managed_forge_plan()
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "command_available", return_value=True), \
             patch.object(forge_tools, "_forge_broadcast_plan", side_effect=[plan, plan]) as build_plan, \
             patch.object(forge_tools, "run_forge", return_value=0) as run_forge, \
             patch("sys.stdin.isatty", return_value=True), \
             patch("builtins.input", return_value=plan["confirmation_phrase"]), \
             patch("sys.stdout", io.StringIO()):
            result = forge_tools.main([
                "script", "script/Deploy.s.sol", "--rpc-url", "http://127.0.0.1:8545", "--broadcast",
            ])
        self.assertEqual(result, 0)
        self.assertEqual(build_plan.call_count, 2)
        run_forge.assert_called_once()

    def test_yes_cannot_bypass_wrong_local_forge_confirmation(self):
        root = pathlib.Path("/workspace/fixture")
        plan = self._managed_forge_plan()
        output = io.StringIO()
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "command_available", return_value=True), \
             patch.object(forge_tools, "_forge_broadcast_plan", return_value=plan), \
             patch.object(forge_tools, "run_forge") as run_forge, \
             patch("sys.stdin.isatty", return_value=True), \
             patch("builtins.input", return_value="yes"), \
             patch("sys.stderr", output):
            result = forge_tools.main([
                "script", "script/Deploy.s.sol", "--rpc-url", "http://127.0.0.1:8545", "--broadcast", "--yes",
            ])
        self.assertEqual(result, 2)
        self.assertIn("cancelled", output.getvalue().lower())
        run_forge.assert_not_called()

    def test_local_forge_confirmation_is_invalidated_when_intent_changes(self):
        root = pathlib.Path("/workspace/fixture")
        first = self._managed_forge_plan("a" * 64)
        changed = self._managed_forge_plan("e" * 64)
        output = io.StringIO()
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "command_available", return_value=True), \
             patch.object(forge_tools, "_forge_broadcast_plan", side_effect=[first, changed]), \
             patch.object(forge_tools, "run_forge") as run_forge, \
             patch("sys.stdin.isatty", return_value=True), \
             patch("builtins.input", return_value=first["confirmation_phrase"]), \
             patch("sys.stderr", output):
            result = forge_tools.main([
                "script", "script/Deploy.s.sol", "--rpc-url", "http://127.0.0.1:8545", "--broadcast",
            ])
        self.assertEqual(result, 2)
        self.assertIn("intent changed", output.getvalue().lower())
        run_forge.assert_not_called()

    def test_noninteractive_local_forge_requires_exact_full_intent_digest(self):
        root = pathlib.Path("/workspace/fixture")
        plan = self._managed_forge_plan()
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "command_available", return_value=True), \
             patch.object(forge_tools, "_forge_broadcast_plan", side_effect=[plan, plan]), \
             patch.object(forge_tools, "run_forge", return_value=0) as run_forge, \
             patch("sys.stdin.isatty", return_value=False), \
             patch.dict("os.environ", {"LOWKEY_NONINTERACTIVE_FORGE_INTENT_SHA256": plan["intent_sha256"]}):
            result = forge_tools.main([
                "script", "script/Deploy.s.sol", "--rpc-url", "http://127.0.0.1:8545", "--broadcast",
            ])
        self.assertEqual(result, 0)
        run_forge.assert_called_once()

    def test_forge_simulation_without_broadcast_flag_keeps_existing_path(self):
        root = pathlib.Path("/workspace/fixture")
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "command_available", return_value=True), \
             patch.object(forge_tools, "run_forge", return_value=0) as run_forge:
            result = forge_tools.main(["script", "script/Deploy.s.sol", "--rpc-url", "https://rpc.example"])
        self.assertEqual(result, 0)
        run_forge.assert_called_once()

    def test_forge_local_intent_changes_when_any_project_solidity_input_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "foundry.toml").write_text("[profile.default]\nsrc='src'\n", encoding="utf-8")
            source = root / "src" / "Vault.sol"
            source.parent.mkdir()
            source.write_text("pragma solidity ^0.8.20; contract Vault { uint256 value; }", encoding="utf-8")
            script = root / "script" / "Deploy.s.sol"
            script.parent.mkdir()
            script.write_text("pragma solidity ^0.8.20; contract Deploy {}", encoding="utf-8")
            identity = {
                "identity_verified": True, "managed_session_verified": True,
                "execution_boundary": "MANAGED_LOCAL_EVM", "identity_fingerprint": "f" * 64,
                "endpoint_fingerprint": "e" * 64, "managed_session_id": "session-1",
                "chain_id": 31337, "genesis_hash": "0x" + "a" * 64,
            }
            args = ["script/Deploy.s.sol", "--rpc-url", "http://127.0.0.1:8545", "--broadcast"]
            with patch.object(forge_tools, "_forge_broadcast_network_identity", return_value=identity), \
                 patch.object(forge_tools, "_forge_transaction_sender", return_value="0x" + "1" * 40), \
                 patch.object(forge_tools, "forge_path", return_value="/usr/bin/forge"), \
                 patch.object(forge_tools.subprocess, "run", return_value=type("Result", (), {"returncode": 0, "stdout": "forge 1.0.0", "stderr": ""})()):
                first = forge_tools._forge_broadcast_plan(root, "script", args)
                source.write_text("pragma solidity ^0.8.20; contract Vault { uint256 value; function withdraw() external {} }", encoding="utf-8")
                second = forge_tools._forge_broadcast_plan(root, "script", args)
            self.assertNotEqual(first["intent_sha256"], second["intent_sha256"])
            self.assertNotEqual(first["source_manifest"]["manifest_sha256"], second["source_manifest"]["manifest_sha256"])
            self.assertNotIn("pragma", json.dumps(first))

    def test_script_broadcast_without_rpc_fails_closed(self):
        root = pathlib.Path("/workspace/fixture")
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "command_available", return_value=True), \
             patch.object(forge_tools, "run_forge") as run_forge, \
             patch("sys.stderr", io.StringIO()):
            result = forge_tools.main(["script", "script/Deploy.s.sol", "--broadcast"])
        self.assertEqual(result, 2)
        run_forge.assert_not_called()

    def test_native_commands(self):
        for command in ("build", "test", "inspect", "script", "coverage", "snapshot", "lint", "clone", "fuzz", "lsp"):
            self.assertIn(command, forge_tools.NATIVE_COMMANDS)
        self.assertNotIn("geiger", forge_tools.NATIVE_COMMANDS)
        self.assertNotIn("debug", forge_tools.NATIVE_COMMANDS)

    def test_unsupported_debug_is_rejected(self):
        with patch("forge_tools.forge_path", return_value="/usr/bin/forge"):
            with patch("forge_tools.subprocess.run") as run:
                run.return_value.returncode = 0
                self.assertEqual(forge_tools.main(["debug"]), 2)
                run.assert_not_called()

    def test_build_without_foundry_config_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            with patch.object(forge_tools, "_project_root", return_value=root),                  patch.object(forge_tools, "forge_path", return_value="/usr/bin/forge"),                  patch.object(forge_tools, "command_available", return_value=True),                  patch.object(forge_tools.subprocess, "run") as run:
                self.assertEqual(forge_tools.main(["build"]), 2)
                run.assert_not_called()

    @patch("forge_tools.forge_path", return_value="/usr/bin/forge")
    @patch("forge_tools.subprocess.run")
    def test_main_geiger_uses_unsafe_cheatcode_lint(self, run, _path):
        run.return_value = type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        with patch.object(forge_tools, "_supports_option", return_value=True), patch.object(
            forge_tools, "command_available", return_value=True
        ):
            self.assertEqual(forge_tools.main(["geiger"]), 0)
        run.assert_called_once()
        self.assertEqual(
            run.call_args.args[0][1:4],
            ["lint", "--only-lint", "unsafe-cheatcode"],
        )

    @patch("forge_tools.forge_path", return_value="/usr/bin/forge")
    @patch("forge_tools.subprocess.run")
    def test_passthrough(self, run, _path):
        run.return_value.returncode = 0
        self.assertEqual(forge_tools.run_forge(["test", "-vvvv"]), 0)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], ["/usr/bin/forge", "test", "-vvvv"])
        self.assertEqual(run.call_args.kwargs["timeout"], 900)

    @patch("forge_tools.forge_path", return_value="/usr/bin/forge")
    @patch("forge_tools.subprocess.run")
    def test_run_forge_quiet_suppresses_success_output(self, run, _path):
        run.return_value = type("Result", (), {"returncode": 0, "stdout": "noisy forge", "stderr": ""})()
        output = io.StringIO()
        with patch("sys.stdout", output):
            self.assertEqual(forge_tools.run_forge(["build"], quiet=True), 0)
        self.assertEqual(output.getvalue(), "")

    def test_run_audit_returns_zero_only_for_a_complete_baseline(self):
        root = pathlib.Path("/workspace/fixture")
        complete_context = {
            "target": {"address": "0x" + "1" * 40, "contract": "Fixture"},
            "signals": [],
            "tools": {
                "forge-build": {"status": "completed"},
                "forge-tests": {"status": "completed"},
                "forge-coverage": {"status": "completed"},
                "slither": {"status": "completed"},
                "forge-lint": {"status": "completed"},
                "forge-geiger": {"status": "completed"},
            },
        }
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools, "_project_owned_tests", return_value=[root / "test" / "Fixture.t.sol"]), \
             patch.object(forge_tools.audit_context, "load", return_value=complete_context), \
             patch.object(forge_tools.audit_context, "record_tool"), \
             patch.object(forge_tools.audit_context, "emit"), \
             patch.object(forge_tools, "run_forge", return_value=0), \
             patch.object(forge_tools, "run_forge_diagnostics", return_value=0), \
             patch.object(forge_tools, "run_slither_preflight", return_value=0), \
             patch.object(forge_tools, "_geiger_command", return_value=["lint", "--only-lint", "unsafe-cheatcode"]), \
             patch.object(forge_tools, "run_coverage_audit", return_value=0), \
             patch.object(forge_tools, "_coverage_compatibility_flags", return_value=[]), \
             patch.object(forge_tools, "_supports_option", return_value=True), \
             patch.object(forge_tools, "render_audit_dashboard", return_value=0):
            self.assertEqual(forge_tools.run_audit([]), 0)

    def test_run_audit_uses_active_project_when_called_from_workspace_parent(self):
        root = pathlib.Path("/workspace/pkg/quantamm")
        profile = {
            "root": str(root),
            "kind": "multi-stack",
            "stacks": ["foundry", "hardhat"],
            "languages": {"solidity": 10},
        }
        with patch.object(forge_tools, "_project_root", return_value=root), \
             patch.object(forge_tools.project_tools, "detect_project", return_value=profile), \
             patch.object(forge_tools, "run_forge", return_value=0), \
             patch.object(forge_tools, "run_forge_diagnostics", return_value=0), \
             patch.object(forge_tools, "run_slither_preflight", return_value=0), \
             patch.object(forge_tools, "_geiger_command", return_value=["lint", "--only-lint", "unsafe-cheatcode"]), \
             patch.object(forge_tools, "run_coverage_audit", return_value=0), \
             patch.object(forge_tools, "_coverage_compatibility_flags", return_value=[]), \
             patch.object(forge_tools, "_supports_option", return_value=True):
            self.assertEqual(forge_tools.run_audit([]), 2)

    @patch("forge_tools.run_forge", return_value=0)
    @patch("forge_tools.run_coverage_audit", return_value=0)
    @patch("forge_tools.run_forge_diagnostics", return_value=0)
    @patch("forge_tools.run_slither_preflight", return_value=0)
    @patch("forge_tools._geiger_command", return_value=["lint", "--only-lint", "unsafe-cheatcode"])
    @patch("forge_tools.command_available", return_value=True)
    @patch("forge_tools._coverage_compatibility_flags", return_value=[])
    @patch("forge_tools._supports_option", return_value=True)
    def test_run_audit_is_quiet_by_default(self, _supports, _compat, available, geiger, slither, diagnostics, coverage, run):
        output = io.StringIO()
        with patch("sys.stdout", output):
            self.assertEqual(forge_tools.run_audit([]), 2)
        rendered = output.getvalue()
        self.assertIn("Mode    : quiet", rendered)
        self.assertNotIn("=== LOWKEY FORGE", rendered)
        self.assertTrue(all(call.kwargs.get("quiet") is True for call in run.call_args_list))
        self.assertTrue(all(call.kwargs.get("quiet") is True for call in diagnostics.call_args_list))
        self.assertTrue(slither.call_args.kwargs.get("quiet") is True)
        self.assertTrue(coverage.call_args.kwargs.get("quiet") is True)
    @patch("forge_tools.forge_path", return_value=None)
    def test_missing_forge(self, _path):
        self.assertEqual(forge_tools.run_forge(["test"]), 2)

    @patch("forge_tools.run_forge", return_value=0)
    def test_test_audit_adds_trace(self, run):
        self.assertEqual(forge_tools.run_test_audit(["--match-test", "testFoo"]), 0)
        run.assert_called_once_with(["test", "-vvvv", "--match-test", "testFoo"])

    @patch("forge_tools.run_forge", return_value=0)
    @patch("forge_tools.run_coverage_audit", return_value=0)
    @patch("forge_tools.run_forge_diagnostics", return_value=0)
    @patch("forge_tools.run_slither_preflight", return_value=0)
    @patch("forge_tools._geiger_command", return_value=["lint", "--only-lint", "unsafe-cheatcode"])
    @patch("forge_tools.command_available", return_value=True)
    @patch("forge_tools._coverage_compatibility_flags", return_value=[])
    @patch("forge_tools._supports_option", return_value=True)
    def test_audit_sequence(self, _supports, _compat, available, geiger, slither, diagnostics, coverage, run):
        self.assertEqual(forge_tools.run_audit([]), 2)
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [["build", "--skip", "test", "--skip", "script"],
                          ["test", "-vvv", "--no-match-path", "test/Lowkey_*"]])
        slither.assert_called_once()
        self.assertEqual(
            diagnostics.call_args_list[0].args[0],
            ["lint"],
        )
        self.assertEqual(
            diagnostics.call_args_list[1].args[0],
            ["lint", "--only-lint", "unsafe-cheatcode"],
        )
        self.assertEqual(
            coverage.call_args.args[0],
            ["coverage"],
        )

    @patch("forge_tools.run_forge", return_value=0)
    @patch("forge_tools.run_coverage_audit", return_value=0)
    @patch("forge_tools.run_slither_preflight", return_value=0)
    @patch("forge_tools.command_available", return_value=False)
    @patch("forge_tools._coverage_compatibility_flags", return_value=[])
    @patch("forge_tools._supports_option", return_value=True)
    def test_audit_checks_runs_slither_preflight(self, supports, compat, available, slither, coverage, run):
        self.assertEqual(forge_tools.run_audit(["--checks"]), 2)
        slither.assert_called_once()
        self.assertEqual(run.call_args_list[0].args[0], ["build", "--skip", "test", "--skip", "script"])
        self.assertEqual(run.call_args_list[1].args[0], ["test", "-vvv", "--no-match-path", "test/Lowkey_*"])
        self.assertEqual(
            coverage.call_args.args[0],
            ["coverage"],
        )
        self.assertEqual(run.call_count, 2)
        self.assertGreaterEqual(available.call_count, 1)

    @patch("forge_tools.run_slither_preflight", return_value=0)
    @patch("forge_tools.run_forge_diagnostics", return_value=0)
    @patch("forge_tools.run_forge", return_value=0)
    @patch("forge_tools.run_coverage_audit", return_value=0)
    @patch("forge_tools._geiger_command", return_value=["lint", "--only-lint", "unsafe-cheatcode"])
    @patch("forge_tools.command_available", return_value=True)
    @patch("forge_tools._coverage_compatibility_flags", return_value=[])
    @patch("forge_tools._supports_option", return_value=True)
    def test_audit_runs_static_checks_by_default(self, _supports, _compat, available, geiger, coverage, run, diagnostics, slither):
        self.assertEqual(forge_tools.run_audit([]), 2)
        slither.assert_called_once()
        self.assertEqual(
            [call.args[0] for call in diagnostics.call_args_list],
            [["lint"], ["lint", "--only-lint", "unsafe-cheatcode"]],
        )
        geiger.assert_called_once()

    @patch("forge_tools.command_available", return_value=True)
    @patch("forge_tools._supports_option", return_value=True)
    def test_geiger_uses_modern_unsafe_cheatcode_lint(self, supports, available):
        self.assertEqual(
            forge_tools._geiger_command(),
            ["lint", "--only-lint", "unsafe-cheatcode"],
        )
        supports.assert_called_once_with("lint", "--only-lint")

    @patch("forge_tools.forge_path", return_value="/usr/bin/forge")
    @patch("forge_tools.audit_context.foundry_project_root")
    @patch("forge_tools.subprocess.run")
    @patch("forge_tools.audit_context.emit")
    @patch("forge_tools.audit_context.record_tool")
    def test_generated_only_lint_failure_does_not_fail_diagnostic(
        self, record_tool, emit, run, root_getter, _forge
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            root_getter.return_value = root
            run.return_value = type(
                "Result",
                (),
                {
                    "returncode": 1,
                    "stdout": "",
                    "stderr": (
                        "warning: invalid inline config item: disable-next-line low-level-calls\n"
                        "  ╭▸ script/LowkeyPoC_Fallback.s.sol:50:9\n\n"
                        "Error: aborting due to 1 linter warning(s)\n"
                    ),
                },
            )()
            code = forge_tools.run_forge_diagnostics(["lint"], "lint")
            self.assertEqual(code, 0)
            self.assertTrue((root / ".audit" / "forge" / "lint.latest.txt").exists())
            data = record_tool.call_args.kwargs["data"]
            self.assertEqual(data["raw_exit_code"], 1)
            self.assertEqual(data["exit_code"], 0)
            self.assertEqual(data["filtered"], 1)

    def test_filter_generated_diagnostics(self):
        output = """note[custom-errors]: use custom errors
  ╭▸ src/Escrow.sol:10:5
  ╰ help: https://example.invalid

note[low-level-calls]: generated helper
  ╭▸ test/Lowkey_probe_release_abcd.t.sol:20:9
  ╰ help: https://example.invalid
"""
        visible, filtered = forge_tools._filter_generated_diagnostics(output)
        self.assertIn("src/Escrow.sol:10:5", visible)
        self.assertNotIn("test/Lowkey_probe_release_abcd.t.sol", visible)
        self.assertEqual(filtered, 1)

    @patch("forge_tools.run_forge", return_value=0)
    def test_inspect_audit_sequence(self, run):
        self.assertEqual(forge_tools.run_inspect_audit(["Vault"]), 0)
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [["build"], ["inspect", "Vault", "abi"],
                          ["inspect", "Vault", "methods"],
                          ["inspect", "Vault", "errors"],
                          ["inspect", "Vault", "events"],
                          ["inspect", "Vault", "storage-layout"]])

    @patch("forge_tools.run_forge", side_effect=[0, 0, 1, 0, 2, 0])
    def test_inspect_audit_aggregates_failures(self, run):
        self.assertEqual(forge_tools.run_inspect_audit(["Vault"]), 1)
        self.assertEqual(run.call_count, 6)


    def test_coverage_table_is_parsed_and_summarised(self):
        output = """╭--------------------------------------------+------------------+------------------+------------------+-----------------╮
| File                                       | % Lines          | % Statements     | % Branches       | % Funcs         |
+=======================================================================================================================+
| src/ConfidencePool.sol                     | 96.89% (312/322) | 97.01% (422/435) | 94.23% (98/104)  | 96.88% (31/32)  |
| src/ConfidencePoolFactory.sol              | 92.16% (47/51)   | 92.98% (53/57)   | 100.00% (13/13) | 100.00% (12/12) |
| src/mocks/MockERC20.sol                    | 100.00% (3/3)    | 100.00% (1/1)    | N/A (0/0)        | 100.00% (2/2)   |
| Total                                      | 87.60% (431/492) | 89.83% (530/590) | 92.62% (113/122)| 85.00% (68/80) |
╰--------------------------------------------+------------------+------------------+------------------+-----------------╯
"""
        rows = forge_tools._parse_coverage_table(output)
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["file"], "src/ConfidencePool.sol")
        self.assertEqual(rows[0]["branches"], ("94.23", 98, 104))
        self.assertEqual(rows[2]["branches"], None)

        report = forge_tools._format_coverage_report(output)
        self.assertIn("COVERAGE TABLE", report)
        self.assertIn("src/ConfidencePool.sol", report)
        self.assertIn("312/322 (96.89%)", report)
        self.assertIn("10 / 13 / 6 / 1", report)
        self.assertIn("src/mocks/MockERC20.sol", report)
        self.assertIn("All reported files", report)

    def test_raw_coverage_table_is_stripped_before_display(self):
        output = """before
╭----------+
| File     | % Lines | % Statements | % Branches | % Funcs |
+----------+
| src/A.sol | 50.00% (1/2) | 50.00% (1/2) | 50.00% (1/2) | 100.00% (1/1) |
╰----------+
after
"""
        visible = forge_tools._strip_coverage_table(output)
        self.assertIn("before", visible)
        self.assertIn("after", visible)
        self.assertNotIn("| src/A.sol |", visible)
        self.assertNotIn("╭----------+", visible)


    @patch("forge_tools.audit_context.record_tool")
    @patch("forge_tools.audit_context.emit")
    @patch("forge_tools.forge_path", return_value="/usr/bin/forge")
    @patch("forge_tools.subprocess.run")
    def test_coverage_renders_table_from_stderr(self, run, _path, _emit, _record):
        result = type("Result", (), {
            "returncode": 0,
            "stdout": "",
            "stderr": """╭--------------------------------------------+------------------+------------------+------------------+-----------------╮
| File                                       | % Lines          | % Statements     | % Branches       | % Funcs         |
+=======================================================================================================================+
| src/ConfidencePool.sol                     | 96.89% (312/322) | 97.01% (422/435) | 94.23% (98/104)  | 96.88% (31/32)  |
╰--------------------------------------------+------------------+------------------+------------------+-----------------╯
"""
        })()
        run.return_value = result

        with patch("builtins.print") as printed:
            self.assertEqual(
                forge_tools.run_coverage_audit(["coverage"], pathlib.Path("/project")),
                0,
            )

        output = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn("COVERAGE TABLE", output)
        self.assertIn("312/322 (96.89%)", output)
        self.assertNotIn("| src/ConfidencePool.sol", output)

    @patch("forge_tools._supports_option", return_value=True)
    @patch("forge_tools._coverage_needs_ir", return_value=True)
    def test_coverage_compatibility_flags_detect_via_ir(self, needs_ir, supports):
        flags = forge_tools._coverage_compatibility_flags(pathlib.Path("/project"), [])
        self.assertEqual(flags, ["--ir-minimum"])
        needs_ir.assert_called_once()
        supports.assert_called_once_with("coverage", "--ir-minimum")

    @patch("forge_tools._coverage_needs_ir", return_value=True)
    def test_coverage_compatibility_flags_respects_existing_ir_flag(self, needs_ir):
        self.assertEqual(
            forge_tools._coverage_compatibility_flags(pathlib.Path("/project"), ["--ir-minimum"]),
            [],
        )
        needs_ir.assert_not_called()

    @patch("forge_tools._supports_option", return_value=True)
    @patch("forge_tools.audit_context.record_tool")
    @patch("forge_tools.audit_context.emit")
    @patch("forge_tools.forge_path", return_value="/usr/bin/forge")
    @patch("forge_tools.subprocess.run")
    def test_coverage_retries_stack_too_deep_with_ir_minimum(
        self, run, _path, _emit, _record, _supports
    ):
        first = type("Result", (), {
            "returncode": 1,
            "stdout": "",
            "stderr": "Error: Compiler error: Stack too deep.",
        })()
        second = type("Result", (), {
            "returncode": 0,
            "stdout": "coverage ok\n",
            "stderr": "",
        })()
        run.side_effect = [first, second]

        self.assertEqual(
            forge_tools.run_coverage_audit(
                ["coverage", "--no-match-path", "test/Lowkey_*"],
                pathlib.Path("/project"),
            ),
            0,
        )
        self.assertEqual(run.call_count, 2)
        self.assertEqual(
            run.call_args_list[1].args[0],
            ["/usr/bin/forge", "coverage", "--no-match-path", "test/Lowkey_*", "--ir-minimum"],
        )
        _record.assert_called_once()
        self.assertEqual(_record.call_args.kwargs["status"], "completed")
        self.assertEqual(_record.call_args.kwargs["data"]["attempts"], 2)

    @patch("forge_tools._supports_option", return_value=True)
    @patch("forge_tools.audit_context.record_tool")
    @patch("forge_tools.audit_context.emit")
    @patch("forge_tools.forge_path", return_value="/usr/bin/forge")
    @patch("forge_tools.subprocess.run")
    def test_coverage_does_not_retry_unrelated_failure(
        self, run, _path, _emit, _record, _supports
    ):
        result = type("Result", (), {
            "returncode": 1,
            "stdout": "",
            "stderr": "Error: test fixture failed.",
        })()
        run.return_value = result

        self.assertEqual(
            forge_tools.run_coverage_audit(["coverage"], pathlib.Path("/project")),
            1,
        )
        run.assert_called_once()
        _record.assert_called_once()
        self.assertEqual(_record.call_args.kwargs["data"]["attempts"], 1)

    @patch("forge_tools.run_forge", return_value=0)
    @patch("forge_tools.run_coverage_audit", return_value=0)
    @patch("forge_tools.run_forge_diagnostics", return_value=0)
    @patch("forge_tools.run_slither_preflight", return_value=0)
    @patch("forge_tools.command_available", return_value=False)
    @patch("forge_tools._coverage_compatibility_flags", return_value=[])
    @patch("forge_tools._supports_option", return_value=True)
    def test_audit_keeps_default_verbosity_with_unrelated_v_flag_prefix(self, _supports, _compat, available, slither, diagnostics, coverage, run):
        self.assertEqual(forge_tools.run_audit(["--via-ir"]), 2)
        self.assertEqual(
            run.call_args_list[1].args[0],
            ["test", "-vvv", "--via-ir", "--no-match-path", "test/Lowkey_*"],
        )
        self.assertEqual(
            coverage.call_args.args[0],
            ["coverage", "--via-ir"],
        )

    @patch("forge_tools.run_forge", return_value=0)
    @patch("forge_tools.run_coverage_audit", return_value=0)
    @patch("forge_tools.run_forge_diagnostics", return_value=0)
    @patch("forge_tools.run_slither_preflight", return_value=0)
    @patch("forge_tools.command_available", return_value=False)
    @patch("forge_tools._coverage_compatibility_flags", return_value=[])
    @patch("forge_tools._supports_option", return_value=True)
    def test_audit_respects_explicit_verbosity(self, _supports, _compat, available, slither, diagnostics, coverage, run):
        self.assertEqual(forge_tools.run_audit(["--verbosity", "4"]), 2)
        self.assertEqual(
            run.call_args_list[1].args[0],
            ["test", "--verbosity", "4", "--no-match-path", "test/Lowkey_*"],
        )
        self.assertEqual(
            coverage.call_args.args[0],
            ["coverage", "--verbosity", "4"],
        )

if __name__ == "__main__":
    unittest.main()
