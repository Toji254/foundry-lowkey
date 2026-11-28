from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lowkey_operation_impact_integration", ROOT / "lowkey" / "lk.py")
lk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lk)


class OperationImpactCommandIntegrationTests(unittest.TestCase):
    def test_audit_workspace_mutators_emit_local_filesystem_impact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            paths = {
                "root": str(root / ".audit"),
                "notes": str(root / ".audit" / "notes.md"),
                "todos": str(root / ".audit" / "TODO.md"),
                "findings": str(root / ".audit" / "findings.md"),
                "session": str(root / ".audit" / "history" / "session.log"),
                "matrix": str(root / ".audit" / "matrix"),
                "matrix_actors": str(root / ".audit" / "matrix" / "actors.json"),
                "matrix_states": str(root / ".audit" / "matrix" / "states.json"),
                "matrix_scenarios": str(root / ".audit" / "matrix" / "scenarios.json"),
                "config": str(root / ".audit" / "config.json"),
            }
            events = []
            def capture(command, operation, **kwargs):
                events.append((command, operation, kwargs))
                return {"execution_boundary": kwargs["boundary"], "execution_mode": kwargs["mode"], "impact_categories": kwargs["impacts"]}

            with patch.object(lk, "workspace_paths", return_value=paths), \
                 patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "_record_operation_impact", side_effect=capture):
                lk.run_note("check vault withdrawal")
                lk.run_todo("trace oracle callback")
                lk.run_workspace({"target": None}, ["init"], root=root)
                lk.run_matrix({"target": None}, ["init"])
                lk.run_checklist({"target": None}, action="reset")

            self.assertEqual({event[0] for event in events}, {
                "lk note", "lk todo", "lk workspace init", "lk matrix init", "lk checklist reset"
            })
            self.assertTrue(all(event[2]["boundary"] == "LOCAL_FILESYSTEM" for event in events))
            self.assertTrue(all("FILESYSTEM_MUTATION" in event[2]["impacts"] for event in events))
            self.assertTrue(pathlib.Path(paths["notes"]).is_file())
            self.assertTrue(pathlib.Path(paths["todos"]).is_file())

    def test_manual_finding_and_signal_status_emit_project_scoped_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            paths = {"root": str(root / ".audit"), "findings": str(root / ".audit" / "findings.md")}
            events = []
            signal = {"id": "S-1", "title": "Manual signal", "status": "open"}
            with patch.object(lk, "workspace_paths", return_value=paths), \
                 patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk.audit_context, "is_audit_project", return_value=True), \
                 patch.object(lk.audit_context, "load", return_value={}), \
                 patch.object(lk.audit_context, "add_signal", return_value=signal), \
                 patch.object(lk.audit_context, "emit"), \
                 patch.object(lk.audit_context, "update_signal_status", return_value=signal), \
                 patch.object(lk, "_sync_security_patterns", return_value=[]), \
                 patch.object(lk.audit_context, "signals", return_value=[signal]), \
                 patch.object(lk, "_record_operation_impact", side_effect=lambda *a, **kw: events.append((a, kw))):
                lk.run_finding({}, "[high] accounting mismatch: share backing differs")
                code = lk.run_signals({}, ["set", "S-1", "investigating", "reproduce locally"])
            self.assertEqual(code, 0)
            commands = [call[0][0] for call in events]
            self.assertIn("lk finding", commands)
            self.assertIn("lk signals set", commands)
            self.assertTrue(pathlib.Path(paths["findings"]).is_file())

    def test_session_start_resume_and_end_record_configuration_writes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            paths = {
                "root": str(root / ".audit"),
                "session": str(root / ".audit" / "history" / "session.log"),
            }
            config = {}
            events = []
            with patch.object(lk, "workspace_paths", return_value=paths), \
                 patch.object(lk, "save_config"), \
                 patch.object(lk, "_record_operation_impact", side_effect=lambda *a, **kw: events.append((a, kw))):
                lk.run_session_lifecycle(config, "start")
                lk.run_session_lifecycle(config, "resume")
            self.assertTrue(pathlib.Path(paths["session"]).is_file())
            self.assertEqual([call[1]["boundary"] for call in events], ["LOCAL_FILESYSTEM", "LOCAL_FILESYSTEM"])
            self.assertEqual([call[1]["mode"] for call in events], ["LOCAL_STATE_CHANGE", "LOCAL_STATE_CHANGE"])

    def test_atomic_config_persistence_records_filesystem_and_configuration_impact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            config_dir = root / ".lowkey"
            config_file = config_dir / "config.json"
            events = []
            with patch.object(lk, "CONFIG_DIR", str(config_dir)), \
                 patch.object(lk, "CONFIG_FILE", str(config_file)), \
                 patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(
                     lk, "_record_operation_impact",
                     side_effect=lambda command, operation, **kwargs: events.append((command, operation, kwargs)),
                 ):
                lk.save_config({"actor": "Alice", "wallets": {"Alice": {"env": "ALICE_KEY"}}})
            persisted = json.loads(config_file.read_text(encoding="utf-8"))
            self.assertEqual(persisted["actor"], "Alice")
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0][0], "Lowkey configuration persist")
            self.assertEqual(events[0][2]["boundary"], "LOCAL_FILESYSTEM")
            self.assertEqual(
                set(events[0][2]["impacts"]),
                {"FILESYSTEM_MUTATION", "CONFIGURATION_MUTATION"},
            )

    def test_project_fixture_lab_records_local_evm_and_filesystem_effects(self):
        events = []
        with patch.object(
            lk, "_record_operation_impact",
            side_effect=lambda command, operation, **kwargs: events.append((command, operation, kwargs)),
        ), patch.object(lk, "_fixture_state_files", return_value=pathlib.Path("/tmp/lowkey-fixture-state.json")):
            # Stop before touching Anvil/Foundry. The impact record must be
            # emitted before state cleanup, temporary harness generation or
            # project-owned Solidity code execution.
            with patch.object(pathlib.Path, "unlink", side_effect=OSError("fixture stop")):
                with tempfile.TemporaryDirectory() as temp:
                    result = lk.run_test_fixture_lab(
                        {}, pathlib.Path(temp),
                        {"contract": "Vault", "relative": "test/Vault.t.sol"},
                        "http://127.0.0.1:8545", ["0x" + "1" * 40], None,
                    )
        self.assertNotEqual(result, 0)
        self.assertEqual(len(events), 1)
        command, operation, impact = events[0]
        self.assertEqual(command, "lk lab execute project fixture and materialize local state")
        self.assertEqual(operation, "local-fixture-execution")
        self.assertEqual(impact["boundary"], "MANAGED_LOCAL_EVM")
        self.assertEqual(impact["mode"], "LOCAL_STATE_CHANGE")
        self.assertEqual(
            set(impact["impacts"]),
            {"BLOCKCHAIN_STATE_MUTATION", "FILESYSTEM_MUTATION"},
        )

    def test_ephemeral_config_persistence_does_not_write_or_emit_impact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            config_dir = root / ".lowkey"
            config_file = config_dir / "config.json"
            events = []
            with patch.object(lk, "CONFIG_DIR", str(config_dir)), \
                 patch.object(lk, "CONFIG_FILE", str(config_file)), \
                 patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(
                     lk, "_record_operation_impact",
                     side_effect=lambda command, operation, **kwargs: events.append((command, operation, kwargs)),
                 ):
                lk.save_config({"_ephemeral": True, "actor": "Alice"})
            self.assertFalse(config_dir.exists())
            self.assertEqual(events, [])

    def test_structured_classifier_preserves_local_admin_and_irreversible_dimensions(self):
        model = lk.operation_safety.classify_operation(
            "cleanup-destructive",
            execution_boundary="LOCAL_FILESYSTEM",
            execution_mode="DESTRUCTIVE_ACTION",
            impact_categories=["FILESYSTEM_MUTATION", "CONFIGURATION_MUTATION"],
            risk_attributes=["PRIVILEGED", "POTENTIALLY_IRREVERSIBLE"],
            irreversible=True,
        )
        self.assertEqual(model["execution_boundary"], "LOCAL_FILESYSTEM")
        self.assertEqual(model["execution_mode"], "DESTRUCTIVE_ACTION")
        self.assertEqual(set(model["impact_categories"]), {"FILESYSTEM_MUTATION", "CONFIGURATION_MUTATION"})
        self.assertTrue(model["privileged"])
        self.assertTrue(model["irreversible"])


    def test_abi_materialization_and_storage_snapshot_record_filesystem_writes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            source = root / "build" / "Target.json"
            source.parent.mkdir()
            source.write_text("{}", encoding="utf-8")
            abi_path = root / ".audit" / "abi" / "Target.json"
            snapshot_path = root / ".lowkey" / "snapshot.json"
            snapshot_path.parent.mkdir(parents=True)
            events = []

            def capture(command, operation, **kwargs):
                events.append((command, operation, kwargs))
                return {"execution_boundary": kwargs["boundary"]}

            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "audit_abi_path", return_value=abi_path), \
                 patch.object(lk, "read_artifact", return_value={"contractName": "Target", "abi": []}), \
                 patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
                 patch.object(lk, "snapshot_path", return_value=str(snapshot_path)), \
                 patch.object(lk, "run_cast", side_effect=["0x01", "0x20", "0x7a69"]), \
                 patch.object(lk, "_record_operation_impact", side_effect=capture):
                materialized = lk.materialize_audit_abi(
                    "0x" + "1" * 40, source, {"target_contract": "Target"}
                )
                lk.run_snapshot({"target": "0x" + "1" * 40}, slots=["0"])

            self.assertEqual(materialized, abi_path)
            self.assertTrue(abi_path.is_file())
            self.assertTrue(snapshot_path.is_file())
            self.assertEqual(
                [event[0] for event in events],
                ["lk ABI materialize", "lk snapshot save"],
            )
            self.assertTrue(all(event[2]["boundary"] == "LOCAL_FILESYSTEM" for event in events))
            self.assertTrue(all("FILESYSTEM_MUTATION" in event[2]["impacts"] for event in events))

    def test_test_gen_and_generated_test_write_cleanup_emit_file_impacts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            history = root / "session.log"
            history.write_text(
                "CMD: cast send 0x" + "1" * 40 + " setValue 10\n",
                encoding="utf-8",
            )
            events = []
            old_cwd = __import__("os").getcwd()
            try:
                __import__("os").chdir(root)
                with patch.object(lk, "SESSION_FILE", str(history)), \
                     patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                     patch.object(lk, "cast_output", return_value=(0, "0x12345678", "")), \
                     patch.object(lk.audit_context, "record_tool"), \
                     patch.object(lk, "_record_operation_impact", side_effect=lambda c, op, **kw: events.append((c, op, kw))):
                    lk.run_test_gen({})
                    generated = lk.write_generated_test("Callback", "contract Generated {}")
                    lk.discard_generated_test(generated)
            finally:
                __import__("os").chdir(old_cwd)

            self.assertTrue(list((root / "test").glob("Exploit_*.t.sol")))
            self.assertFalse(pathlib.Path(generated).exists())
            commands = [event[0] for event in events]
            self.assertEqual(commands, [
                "lk test-gen",
                "lk lab generated test write",
                "lk lab generated test cleanup",
            ])
            self.assertTrue(all(event[2]["boundary"] == "LOCAL_FILESYSTEM" for event in events))

    def test_temporary_chisel_prelude_and_call_helpers_emit_file_impacts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            events = []
            contract = {
                "source": "src/Vault.sol",
                "name": "Vault",
                "constructor_inputs": [],
                "constructor_payable": False,
                "has_linked_libraries": False,
            }
            with patch.object(
                lk, "_record_operation_impact",
                side_effect=lambda c, op, **kw: events.append((c, op, kw)),
            ), patch.object(
                lk, "_chisel_sender_call_helpers",
                return_value={"helpers": [{"source": "function lowkeySend() public {}"}], "skipped": []},
            ):
                prepared = lk._write_chisel_prelude(contract, str(root / "prelude"))
                helpers = lk._write_chisel_call_helpers(contract, str(root / "prelude"))

            self.assertTrue((root / "prelude" / "00-lowkey-import.sol").is_file())
            self.assertTrue((root / "prelude" / "05-lowkey-vm.sol").is_file())
            self.assertTrue((root / "prelude" / "10-lowkey-instance.sol").is_file())
            self.assertTrue(pathlib.Path(helpers["path"]).is_file())
            self.assertEqual(len(events), 3)
            self.assertTrue(any(event[0] == "lk chisel prepare temporary prelude" for event in events))
            self.assertTrue(any(event[0] == "lk chisel generate call helpers" for event in events))
            self.assertTrue(all(event[2]["boundary"] == "LOCAL_FILESYSTEM" for event in events))
            self.assertTrue(all("FILESYSTEM_MUTATION" in event[2]["impacts"] for event in events))

    def test_poc_generation_and_external_audit_pipeline_record_local_effects(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            events = []
            config = {"target": "0x" + "1" * 40}
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "save_config"), \
                 patch.object(lk, "_record_operation_impact", side_effect=lambda c, op, **kw: events.append((c, op, kw))), \
                 patch.object(lk, "audit_generate_poc", return_value=(0, [])):
                self.assertEqual(
                    lk.run_audit_poc(config, ["--calldata", "0x12345678", "--impact-assertion", "true"]),
                    0,
                )

            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "save_config"), \
                 patch.object(lk, "_sync_security_patterns", return_value=[]), \
                 patch.object(lk, "_record_operation_impact", side_effect=lambda c, op, **kw: events.append((c, op, kw))), \
                 patch.object(lk, "audit_run_pipeline", return_value=0):
                self.assertEqual(lk.run_external_audit(config, []), 0)

            self.assertEqual([event[0] for event in events], [
                "lk poc generate",
                "lk audit pipeline",
            ])
            self.assertTrue(all(event[2]["boundary"] == "LOCAL_FILESYSTEM" for event in events))
            self.assertTrue(all("FILESYSTEM_MUTATION" in event[2]["impacts"] for event in events))


    def test_managed_network_actor_registration_and_selection_record_registry_writes(self):
        class FakeManager:
            def __init__(self):
                self.register_calls = []
                self.set_calls = []

            def register_actor(self, session_id, account_index, alias):
                self.register_calls.append((session_id, account_index, alias))
                return {
                    "session_id": session_id, "actor": alias,
                    "address": "0x" + "2" * 40, "created": True,
                }

            def set_actor(self, session_id, actor):
                self.set_calls.append((session_id, actor))
                return {"session_id": session_id, "actor": actor}

        manager = FakeManager()
        config = {
            "_active_network_session": {
                "id": "session-1", "name": "devnet",
                "actors": {"anvil-1": "0x" + "2" * 40},
                "active_actor": "lab-deployer",
            }
        }
        events = []
        with patch.object(lk, "NetworkManager", return_value=manager), \
             patch.object(lk, "tool_path", return_value="/usr/bin/anvil"), \
             patch.object(lk.audit_context, "foundry_project_root", return_value="/tmp/project"), \
             patch.object(
                 lk, "_record_operation_impact",
                 side_effect=lambda command, operation, **kwargs: events.append((command, operation, kwargs)),
             ), patch("builtins.print"):
            self.assertEqual(lk.register_managed_network_actor(config, 1, "Alice"), 0)

        self.assertEqual(manager.register_calls, [("session-1", 1, "Alice")])
        self.assertEqual(manager.set_calls, [("session-1", "Alice")])
        self.assertEqual(config["actor"], "Alice")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "lk actor register managed-network alias")
        self.assertEqual(events[0][2]["boundary"], "LOCAL_FILESYSTEM")
        self.assertEqual(set(events[0][2]["impacts"]), {"FILESYSTEM_MUTATION", "CONFIGURATION_MUTATION"})

        events.clear()
        with patch.object(lk, "NetworkManager", return_value=manager), \
             patch.object(lk, "tool_path", return_value="/usr/bin/anvil"), \
             patch.object(lk.audit_context, "foundry_project_root", return_value="/tmp/project"), \
             patch.object(
                 lk, "_record_operation_impact",
                 side_effect=lambda command, operation, **kwargs: events.append((command, operation, kwargs)),
             ), patch("builtins.print"):
            self.assertEqual(lk.select_managed_network_actor(config, "Alice"), 0)

        self.assertEqual(events, [])
        self.assertEqual(config["actor"], "Alice")
        self.assertEqual(manager.set_calls, [("session-1", "Alice"), ("session-1", "Alice")])

    def test_managed_network_actor_switch_records_registry_mutation(self):
        class FakeManager:
            def __init__(self):
                self.set_calls = []

            def set_actor(self, session_id, actor):
                self.set_calls.append((session_id, actor))
                return {"session_id": session_id, "actor": actor}

        manager = FakeManager()
        config = {
            "_active_network_session": {
                "id": "session-1", "name": "devnet",
                "actors": {"Alice": "0x" + "2" * 40, "Bob": "0x" + "3" * 40},
                "active_actor": "Alice",
            }
        }
        events = []
        with patch.object(lk, "NetworkManager", return_value=manager), \
             patch.object(lk, "tool_path", return_value="/usr/bin/anvil"), \
             patch.object(lk.audit_context, "foundry_project_root", return_value="/tmp/project"), \
             patch.object(
                 lk, "_record_operation_impact",
                 side_effect=lambda command, operation, **kwargs: events.append((command, operation, kwargs)),
             ), patch("builtins.print"):
            self.assertEqual(lk.select_managed_network_actor(config, "Bob"), 0)

        self.assertEqual(manager.set_calls, [("session-1", "Bob")])
        self.assertEqual(config["actor"], "Bob")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "lk actor select managed-network session actor")
        self.assertEqual(events[0][2]["boundary"], "LOCAL_FILESYSTEM")

    def test_network_create_use_stop_record_only_validated_mutations(self):
        class FakeManager:
            def __init__(self):
                self.calls = []

            def create(self, name, **kwargs):
                self.calls.append(("create", name, kwargs))
                return {
                    "name": name, "id": "session-1", "chain_id": 31337,
                    "rpc": "http://127.0.0.1:8545", "genesis_hash": "0x" + "1" * 64,
                    "actors": {"lab-deployer": "0x" + "2" * 40},
                }

            def use(self, name):
                self.calls.append(("use", name))
                return {"name": name, "id": "session-1", "rpc": "http://127.0.0.1:8545"}

            def stop(self, name):
                self.calls.append(("stop", name))
                return {"name": name, "id": "session-1"}

        manager = FakeManager()
        events = []
        with patch.object(lk, "_project_network_manager", return_value=manager), \
             patch.object(
                 lk, "_record_operation_impact",
                 side_effect=lambda command, operation, **kwargs: events.append((command, operation, kwargs)),
             ), patch("builtins.print"):
            invalid = lk._run_lab_network_command("/tmp/project", ["create", "--unknown"])
            self.assertEqual(invalid, 2)
            self.assertEqual(events, [])

            self.assertEqual(
                lk._run_lab_network_command("/tmp/project", ["create", "--name", "devnet"]), 0
            )
            self.assertEqual(
                lk._run_lab_network_command("/tmp/project", ["use", "devnet"]), 0
            )
            self.assertEqual(
                lk._run_lab_network_command("/tmp/project", ["stop", "devnet"]), 0
            )

        self.assertEqual([item[0] for item in manager.calls], ["create", "use", "stop"])
        self.assertEqual(
            [item[0] for item in events],
            ["lk lab network create", "lk lab network use", "lk lab network stop"],
        )
        self.assertTrue(all(item[2]["boundary"] in {"LOCAL_PROCESS", "LOCAL_FILESYSTEM"} for item in events))


if __name__ == "__main__":
    unittest.main()
