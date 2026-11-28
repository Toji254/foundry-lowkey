from __future__ import annotations

import importlib.util
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "lk.py"
spec = importlib.util.spec_from_file_location("lowkey_audit_session_recovery", MODULE)
lk = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = lk
spec.loader.exec_module(lk)


class AuditSessionRecoveryTests(unittest.TestCase):
    def _fixture(self, root: pathlib.Path):
        (root / "foundry.toml").write_text("[profile.default]\nsrc='src'\n", encoding="utf-8")
        audit = root / ".audit"
        return {
            "root": str(audit),
            "session": str(audit / "history" / "session.log"),
            "findings": str(audit / "findings.md"),
        }

    def _run(self, root, paths, config, action, impact):
        with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
             patch.object(lk, "workspace_paths", return_value=paths), \
             patch.object(lk, "save_config"), \
             patch.object(lk, "_record_operation_impact", side_effect=lambda *a, **kw: impact.append((a, kw))):
            return lk.run_session_lifecycle(config, action)

    def test_session_survives_restart_and_tags_new_finding_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            paths = self._fixture(root)
            impact = []
            first_process_config = {}
            self.assertEqual(self._run(root, paths, first_process_config, "start", impact), 0)
            saved = lk.audit_context.load(root)
            session_id = saved["session"]["id"]
            self.assertEqual(saved["session"]["status"], "ACTIVE")

            # A second process has no in-memory state; it reconstructs the open
            # session from the append-only event journal and records the resume.
            second_process_config = {}
            self.assertEqual(self._run(root, paths, second_process_config, "resume", impact), 0)
            signal = lk.audit_context.add_signal({
                "tool": "test", "check": "session-recovery", "title": "Recovery fixture evidence",
                "file": "src/Vault.sol", "line": 12,
            }, root)
            self.assertEqual(signal["session_id"], session_id)
            events = lk.audit_context.read_events(root, limit=20)
            self.assertTrue(any(item.get("type") == "audit-session-started" and item.get("session_id") == session_id for item in events))
            self.assertTrue(any(item.get("type") == "audit-session-resumed" and item.get("session_id") == session_id for item in events))
            self.assertTrue(any(item.get("type") == "signal-added" and item.get("data", {}).get("session_id") == session_id for item in events))
            self.assertEqual(self._run(root, paths, second_process_config, "end", impact), 0)
            self.assertEqual(lk.audit_context.session_state(root)["status"], "ENDED")
            self.assertEqual(lk.audit_context.inspect_event_journal(root)["status"], "VALID_HASH_CHAIN")
            self.assertEqual(len(impact), 3)

    def test_interrupted_after_start_event_before_context_save_is_recovered_from_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            paths = self._fixture(root)
            session_id = "session-recorded-before-process-crash"
            lk.audit_context.emit(
                "audit-session-started", root, tool="audit-session", status="active",
                session_id=session_id, data={"session_id": session_id, "project_root": str(root)},
            )
            self.assertFalse(lk.audit_context.context_path(root).exists())
            self.assertEqual(lk.audit_context.session_state(root)["id"], session_id)
            code = self._run(root, paths, {}, "resume", [])
            self.assertEqual(code, 0)
            self.assertEqual(lk.audit_context.load(root)["session"]["id"], session_id)

    def test_duplicate_start_does_not_create_a_second_active_session(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            paths = self._fixture(root)
            self.assertEqual(self._run(root, paths, {}, "start", []), 0)
            before = lk.audit_context.inspect_event_journal(root)["record_count"]
            self.assertEqual(self._run(root, paths, {}, "start", []), 0)
            after = lk.audit_context.inspect_event_journal(root)["record_count"]
            self.assertEqual(after, before)

    def test_corrupt_event_journal_blocks_session_resume_without_modifying_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            paths = self._fixture(root)
            self.assertEqual(self._run(root, paths, {}, "start", []), 0)
            journal = lk.audit_context.events_path(root)
            with journal.open("a", encoding="utf-8") as handle:
                handle.write("{damaged\n")
            before = journal.read_bytes()
            code = self._run(root, paths, {}, "resume", [])
            self.assertNotEqual(code, 0)
            self.assertEqual(journal.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
