from __future__ import annotations

import importlib.util
import pathlib
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "lk.py"
spec = importlib.util.spec_from_file_location("lowkey_untrusted_project_safety", MODULE)
lk = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = lk
spec.loader.exec_module(lk)


class UntrustedProjectCloneSafetyTests(unittest.TestCase):
    def test_clone_does_not_build_audit_or_start_a_local_lab_automatically(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = pathlib.Path(temp) / "cloned-project"
            destination.mkdir()
            (destination / "foundry.toml").write_text("[profile.default]\nsrc='src'\n", encoding="utf-8")
            (destination / "script").mkdir()
            (destination / "script" / "Deploy.s.sol").write_text(
                "contract Deploy { function run() external {} }", encoding="utf-8"
            )
            fake_clone = types.ModuleType("clone_tools")
            fake_clone.parse_clone_args = lambda args: (
                "https://example.invalid/untrusted.git", str(destination), 1, 4, True
            )
            fake_clone.resolve_destination = lambda url, path: destination
            fake_clone.run_clone = lambda args: 0
            impact = []
            output = []
            with patch.dict(sys.modules, {"clone_tools": fake_clone}), \
                 patch.object(lk.project_tools, "detect_project", return_value={"kind": "foundry", "languages": {"solidity": 2}}), \
                 patch.object(lk, "_record_operation_impact", side_effect=lambda *args, **kwargs: impact.append((args, kwargs))), \
                 patch.object(lk, "run_foundry") as run_foundry, \
                 patch.object(lk, "_run_project_build") as run_project_build, \
                 patch.object(lk, "run_audit") as run_audit, \
                 patch.object(lk, "ensure_project_anvil") as ensure_anvil, \
                 patch.object(lk, "run_lab") as run_lab, \
                 patch.object(lk, "_sync_security_patterns") as sync_patterns, \
                 patch("sys.stdout", new_callable=__import__("io").StringIO) as stdout:
                code = lk.run_clone({}, ["https://example.invalid/untrusted.git", str(destination)])
                rendered = stdout.getvalue()
            self.assertEqual(code, 0)
            self.assertIn("Execution: NOT STARTED", rendered)
            self.assertIn("No build/test scripts", rendered)
            run_foundry.assert_not_called()
            run_project_build.assert_not_called()
            run_audit.assert_not_called()
            ensure_anvil.assert_not_called()
            run_lab.assert_not_called()
            sync_patterns.assert_not_called()
            self.assertEqual(len(impact), 1)
            self.assertEqual(impact[0][1]["boundary"], "LOCAL_FILESYSTEM")
            self.assertIn("FILESYSTEM_MUTATION", impact[0][1]["impacts"])

    def test_clone_identification_failure_does_not_trigger_project_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = pathlib.Path(temp) / "cloned-project"
            destination.mkdir()
            fake_clone = types.ModuleType("clone_tools")
            fake_clone.parse_clone_args = lambda args: (
                "https://example.invalid/untrusted.git", str(destination), 1, 4, True
            )
            fake_clone.resolve_destination = lambda url, path: destination
            fake_clone.run_clone = lambda args: 0
            with patch.dict(sys.modules, {"clone_tools": fake_clone}), \
                 patch.object(lk.project_tools, "detect_project", side_effect=RuntimeError("bad manifest")), \
                 patch.object(lk, "_record_operation_impact"), \
                 patch.object(lk, "run_audit") as run_audit, \
                 patch.object(lk, "run_lab") as run_lab:
                code = lk.run_clone({}, ["https://example.invalid/untrusted.git", str(destination)])
            self.assertEqual(code, 1)
            run_audit.assert_not_called()
            run_lab.assert_not_called()


if __name__ == "__main__":
    unittest.main()
