import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "audit_context.py"

spec = importlib.util.spec_from_file_location("audit_context", MODULE)
audit_context = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = audit_context
spec.loader.exec_module(audit_context)


class AuditContextTests(unittest.TestCase):
    def test_load_creates_project_scoped_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            context = audit_context.load(root)
            self.assertEqual(context["project"]["root"], str(root))
            self.assertEqual(context["target"]["contract"], None)
            self.assertEqual(context["signals"], [])

    def test_project_root_accepts_string_paths_from_cli_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            self.assertEqual(audit_context.foundry_project_root(str(root)), root.resolve())

    def test_read_does_not_create_audit_dir_for_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            context = audit_context.load(root)
            self.assertEqual(context["signals"], [])
            self.assertFalse((root / ".audit").exists())

    def test_stale_audit_context_is_ignored_outside_auditable_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            audit_dir = root / ".audit"
            audit_dir.mkdir()
            (audit_dir / "context.json").write_text(
                json.dumps({
                    "project": {"root": "/home/rogue/2026-07-bc-confidence-pools"},
                    "signals": [{
                        "id": "SLITHER-STALE",
                        "tool": "slither",
                        "title": "Incorrect Equality",
                        "file": "src/ConfidencePool.sol",
                        "line": 696,
                        "status": "open",
                    }],
                }),
                encoding="utf-8",
            )

            loaded = audit_context.load(root)
            self.assertEqual(loaded["signals"], [])
            self.assertEqual(audit_context.signals(root), [])

    def test_source_link_does_not_hyperlink_outside_active_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            with patch.dict("os.environ", {"TERM_PROGRAM": "vscode"}):
                linked = audit_context.source_link(
                    "/tmp/another-project/src/Vault.sol",
                    42,
                    root=root,
                )
            self.assertIn("external source: Vault.sol:42", linked)
            self.assertNotIn("/tmp/another-project/src/Vault.sol", linked)
            self.assertNotIn("vscode://file/", linked)

    def test_load_rejects_context_owned_by_another_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit_dir = root / ".audit"
            audit_dir.mkdir()
            (audit_dir / "context.json").write_text(
                json.dumps({
                    "project": {"root": "/home/rogue/other-project"},
                    "signals": [{
                        "id": "SLITHER-STALE",
                        "tool": "slither",
                        "title": "stale",
                        "file": "/home/rogue/other-project/src/Vault.sol",
                        "line": 42,
                    }],
                }),
                encoding="utf-8",
            )
            loaded = audit_context.load(root)
            self.assertEqual(loaded["project"]["root"], str(root))
            self.assertEqual(loaded["signals"], [])

    def test_source_link_preserves_relative_label_and_targets_exact_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            with patch.dict("os.environ", {"TERM_PROGRAM": "vscode"}):
                linked = audit_context.source_link(
                    "src/Vault.sol",
                    42,
                    7,
                    root,
                )
        self.assertIn("src/Vault.sol:42:7", linked)
        self.assertIn("vscode://file/", linked)
        self.assertIn(":42:7", linked)


    def test_update_and_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit_context.update(root, actor="attacker", rpc="http://127.0.0.1:8545")
            loaded = audit_context.load(root)
            self.assertEqual(loaded["actor"], "attacker")
            self.assertEqual(loaded["rpc"], "http://127.0.0.1:8545")

    def test_signal_is_stable_and_updates_without_losing_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            signal = {
                "tool": "slither",
                "check": "low-level-calls",
                "title": "Low-level external call",
                "impact": "Informational",
                "confidence": "High",
                "file": "src/Vault.sol",
                "line": 42,
            }
            first = audit_context.add_signal(signal, root)
            first_id = first["id"]
            self.assertTrue(first_id.startswith("SLITHER-"))

            context = audit_context.load(root)
            context["signals"][0]["status"] = "investigating"
            audit_context.save(context, root)

            second = audit_context.add_signal(signal, root)
            self.assertEqual(second["id"], first_id)
            self.assertEqual(len(audit_context.signals(root)), 1)
            self.assertEqual(second["status"], "investigating")

    def test_update_signal_status_records_triage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            signal = audit_context.add_signal({
                "tool": "slither",
                "check": "tx-origin",
                "title": "tx.origin used for authorization",
                "impact": "Medium",
                "confidence": "High",
                "file": "src/Auth.sol",
                "line": 20,
            }, root)
            updated = audit_context.update_signal_status(
                signal["id"],
                "investigating",
                root,
                note="Checking the caller boundary",
            )
            self.assertEqual(updated["status"], "investigating")
            self.assertEqual(updated["triage_note"], "Checking the caller boundary")
            events = audit_context.events_path(root).read_text(encoding="utf-8")
            self.assertIn("signal-status", events)


    def test_new_events_have_verified_sequence_and_hash_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit_context.emit("first", root, tool="test")
            audit_context.emit("second", root, tool="test")
            integrity = audit_context.inspect_event_journal(root, include_records=True)
            self.assertEqual(integrity["status"], "VALID_HASH_CHAIN")
            self.assertEqual(integrity["record_count"], 2)
            self.assertEqual([item["sequence"] for item in integrity["records"]], [1, 2])
            self.assertEqual(integrity["records"][1]["previous_hash"], integrity["records"][0]["event_hash"])
            self.assertEqual(len(integrity["last_hash"]), 64)

    def test_legacy_event_prefix_is_preserved_and_anchored_by_new_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            events = audit_context.events_path(root)
            events.parent.mkdir(parents=True)
            legacy = '{"timestamp":"2026-01-01T00:00:00+00:00","tool":"old","type":"legacy","status":"completed"}\n'
            events.write_text(legacy, encoding="utf-8")
            before = events.read_bytes()
            self.assertEqual(audit_context.inspect_event_journal(root)["status"], "LEGACY_UNVERIFIED")
            audit_context.emit("after-legacy", root, tool="test")
            self.assertTrue(events.read_bytes().startswith(before))
            integrity = audit_context.inspect_event_journal(root, include_records=True)
            self.assertEqual(integrity["status"], "VALID_HASH_CHAIN")
            self.assertEqual(integrity["legacy_records"], 1)
            self.assertEqual(integrity["records"][1]["sequence"], 2)

    def test_corrupt_event_line_is_visible_and_blocks_new_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit_context.emit("good-event", root)
            path = audit_context.events_path(root)
            with path.open("a", encoding="utf-8") as handle:
                handle.write('{broken-json\n')
            original = path.read_bytes()
            integrity = audit_context.inspect_event_journal(root)
            self.assertEqual(integrity["status"], "CORRUPT")
            visible = audit_context.read_events(root)
            self.assertTrue(any(item.get("type") == "audit-journal-integrity-warning" for item in visible))
            with self.assertRaisesRegex(audit_context.AuditStateIntegrityError, "integrity check failed"):
                audit_context.emit("must-not-append", root)
            self.assertEqual(path.read_bytes(), original)

    def test_corrupt_context_is_not_overwritten_by_default_context_save(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            path = audit_context.context_path(root)
            path.parent.mkdir(parents=True)
            path.write_text('{bad-json', encoding="utf-8")
            original = path.read_bytes()
            loaded = audit_context.load(root)
            self.assertEqual(loaded["_recovery"]["status"], "CORRUPT")
            self.assertTrue(loaded["_recovery"]["writes_blocked"])
            with self.assertRaisesRegex(audit_context.AuditStateIntegrityError, "original file was preserved"):
                audit_context.save(loaded, root)
            self.assertEqual(path.read_bytes(), original)

    def test_foreign_project_context_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "current"
            root.mkdir()
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            path = audit_context.context_path(root)
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({"project": {"root": str(root.parent / "other")}, "signals": []}), encoding="utf-8")
            original = path.read_bytes()
            loaded = audit_context.load(root)
            self.assertEqual(loaded["_recovery"]["status"], "FOREIGN_PROJECT_CONTEXT")
            with self.assertRaises(audit_context.AuditStateIntegrityError):
                audit_context.save(loaded, root)
            self.assertEqual(path.read_bytes(), original)

    def test_evidence_writes_are_blocked_if_event_journal_is_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit_context.emit("valid", root)
            events = audit_context.events_path(root)
            with events.open("a", encoding="utf-8") as handle:
                handle.write('not-json\n')
            context_path = audit_context.context_path(root)
            with self.assertRaises(audit_context.AuditStateIntegrityError):
                audit_context.add_signal({"tool": "test", "title": "would be lost"}, root)
            self.assertFalse(context_path.exists())

    def test_emit_creates_append_only_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit_context.emit("test-event", root, tool="test", summary="hello")
            lines = audit_context.events_path(root).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            event = json.loads(lines[0])
            self.assertEqual(event["type"], "test-event")
            self.assertEqual(event["tool"], "test")


if __name__ == "__main__":
    unittest.main()
