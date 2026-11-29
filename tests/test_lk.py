import importlib.util
import json
import os
import pathlib
from pathlib import Path
import subprocess
import sys
import tempfile
import types
from contextlib import ExitStack, redirect_stdout, redirect_stderr
import io
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "lk.py"

spec = importlib.util.spec_from_file_location("lowkeycast", MODULE)
lk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lk)


class LowkeyCastTests(unittest.TestCase):
    def test_low_level_rpc_blocks_unknown_and_mutating_methods_without_capability(self):
        with patch.object(lk.urllib_request, "urlopen") as request:
            self.assertIsNone(lk.rpc_json(
                "http://127.0.0.1:8545", "vendor_mutateState", [{"x": 1}]
            ))
            self.assertIsNone(lk.rpc_json(
                "http://127.0.0.1:8545", "anvil_loadState", ["0x1234"]
            ))
            self.assertIsNone(lk.rpc_json(
                "http://127.0.0.1:8545", "eth_sendTransaction", [{"to": "0x" + "11" * 20}]
            ))
        request.assert_not_called()

    def test_low_level_rpc_allows_an_allowlisted_read_method(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"jsonrpc":"2.0","id":1,"result":"0x539"}'

        with patch.object(lk.urllib_request, "urlopen", return_value=Response()) as request:
            result = lk.rpc_json("http://127.0.0.1:8545", "eth_chainId", [])
        self.assertEqual(result, "0x539")
        request.assert_called_once()

    def test_rpc_json_ok_refuses_unmanaged_mutation_before_network_request(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(
                lk.operation_safety, "require_managed_local_evm",
                return_value=(False, {}, "not a managed session"),
            ), patch.object(lk.urllib_request, "urlopen") as request:
                ok, detail = lk.rpc_json_ok(
                    "http://127.0.0.1:8545", "anvil_setCode",
                    ["0x" + "11" * 20, "0x6000"], project_root=temp,
                )
        self.assertFalse(ok)
        self.assertIn("not a managed session", detail)
        request.assert_not_called()

    def test_rpc_json_ok_journals_attempt_before_managed_mutation(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self):
                return b'{"jsonrpc":"2.0","id":1,"result":null}'

        with tempfile.TemporaryDirectory() as temp:
            with patch.object(
                lk.operation_safety, "require_managed_local_evm",
                return_value=(True, {"managed_session_id": "fixture-session"}, None),
            ), patch.object(lk.audit_context, "emit") as emit, patch.object(
                lk.urllib_request, "urlopen", return_value=Response()
            ) as request:
                ok, result = lk.rpc_json_ok(
                    "http://127.0.0.1:8545", "anvil_setCode",
                    ["0x" + "11" * 20, "0x6000"], project_root=temp,
                )
        self.assertTrue(ok)
        self.assertIsNone(result)
        self.assertEqual(request.call_count, 1)
        self.assertEqual(emit.call_count, 2)
        self.assertEqual(emit.call_args_list[0].kwargs["status"], "attempted")
        self.assertEqual(emit.call_args_list[1].kwargs["status"], "completed")

    def test_rpc_json_ok_journal_failure_blocks_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(
                lk.operation_safety, "require_managed_local_evm",
                return_value=(True, {"managed_session_id": "fixture-session"}, None),
            ), patch.object(
                lk.audit_context, "emit", side_effect=RuntimeError("journal corrupt")
            ), patch.object(lk.urllib_request, "urlopen") as request:
                ok, detail = lk.rpc_json_ok(
                    "http://127.0.0.1:8545", "anvil_setCode",
                    ["0x" + "11" * 20, "0x6000"], project_root=temp,
                )
        self.assertFalse(ok)
        self.assertIn("no RPC request was sent", detail)
        request.assert_not_called()

    def test_save_config_keeps_fixture_rpc_out_of_global_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = pathlib.Path(tmp) / "config.json"
            original_config_file = lk.CONFIG_FILE
            original_config_dir = lk.CONFIG_DIR
            try:
                lk.CONFIG_FILE = str(config_path)
                lk.CONFIG_DIR = tmp
                config = {
                    "rpc": "http://127.0.0.1:8546",
                    "_fixture_rpc_scope": {
                        "runtime_rpc": "http://127.0.0.1:8546",
                        "previous_rpc_present": True,
                        "previous_rpc": None,
                    },
                    "target": "0x" + "1" * 40,
                }
                lk.save_config(config)
                persisted = json.loads(config_path.read_text(encoding="utf-8"))
                self.assertIsNone(persisted["rpc"])
                self.assertEqual(persisted["target"], "0x" + "1" * 40)
            finally:
                lk.CONFIG_FILE = original_config_file
                lk.CONFIG_DIR = original_config_dir

    def test_project_fixture_rpc_is_scoped_to_matching_project_and_original_rpc(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lk.write_project_anvil_state(root, {
                "auto_started": True,
                "purpose": "project-fixture-block-context",
                "rpc": "http://127.0.0.1:8546",
                "previous_rpc_present": True,
                "previous_rpc": None,
            })
            config = {"rpc": None}
            info = {
                "url": "http://127.0.0.1:8546",
                "client": "anvil/test",
                "accounts": [],
            }
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "detect_anvil_rpc", return_value=info):
                self.assertEqual(lk.project_fixture_rpc_info(config), info)
                self.assertEqual(lk.effective_rpc(config), "http://127.0.0.1:8546")
                changed = {"rpc": "http://127.0.0.1:8545"}
                self.assertIsNone(lk.project_fixture_rpc_info(changed))

    def test_fixture_node_lineage_retains_original_managed_anvil(self):
        managed = {
            "auto_started": True,
            "pid": 111,
            "rpc": "http://127.0.0.1:8545",
            "started": "2026-11-04T00:00:00",
        }
        old_fixture_pid, base = lk._fixture_anvil_lineage(
            managed, "http://127.0.0.1:8545"
        )
        self.assertIsNone(old_fixture_pid)
        self.assertEqual(base["pid"], 111)
        self.assertEqual(base["rpc"], "http://127.0.0.1:8545")

    def test_replacing_fixture_node_requires_registered_session_identity(self):
        managed = {
            "auto_started": True,
            "purpose": "project-fixture-block-context",
            "pid": 222,
            "rpc": "http://127.0.0.1:8546",
            "fixture_session_id": "fixture-session-uuid",
            "base_anvil": {
                "auto_started": True,
                "pid": 111,
                "rpc": "http://127.0.0.1:8545",
            },
        }
        old_fixture_session_id, base = lk._fixture_anvil_lineage(
            managed, "http://127.0.0.1:8546"
        )
        self.assertEqual(old_fixture_session_id, "fixture-session-uuid")
        self.assertEqual(base["pid"], 111)

        # PID-only legacy records are not process ownership proof and are never
        # returned as signal targets.
        managed.pop("fixture_session_id")
        old_fixture_session_id, _base = lk._fixture_anvil_lineage(
            managed, "http://127.0.0.1:8546"
        )
        self.assertIsNone(old_fixture_session_id)

    def test_repeated_fixture_promotion_preserves_original_global_rpc(self):
        current_rpc = "http://127.0.0.1:8546"
        managed_state = {
            "purpose": "project-fixture-block-context",
            "rpc": current_rpc,
            "previous_rpc_present": True,
            "previous_rpc": "http://127.0.0.1:8545",
        }
        config = {"rpc": current_rpc}
        self.assertEqual(
            lk._fixture_rpc_origin(config, current_rpc, managed_state),
            (True, "http://127.0.0.1:8545"),
        )
        # A different current node means the user's newly selected RPC is the origin.
        self.assertEqual(
            lk._fixture_rpc_origin(
                {"rpc": "http://127.0.0.1:8547"},
                "http://127.0.0.1:8547",
                managed_state,
            ),
            (True, "http://127.0.0.1:8547"),
        )

    def test_project_fixture_rpc_does_not_leak_into_another_project(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            lk.write_project_anvil_state(Path(first), {
                "auto_started": True,
                "purpose": "project-fixture-block-context",
                "rpc": "http://127.0.0.1:8546",
                "previous_rpc_present": True,
                "previous_rpc": None,
            })
            config = {"rpc": None}
            info = {"url": "http://127.0.0.1:8546", "client": "anvil/test", "accounts": []}
            fallback_info = {
                "url": "http://127.0.0.1:8545",
                "client": "anvil/fallback",
                "accounts": [],
            }
            with patch.object(lk.audit_context, "foundry_project_root", return_value=Path(second)), \
                 patch.object(lk, "detect_anvil_rpc", return_value=fallback_info):
                self.assertIsNone(lk.project_fixture_rpc_info(config))
                self.assertEqual(lk.effective_rpc(config), "http://127.0.0.1:8545")

    def test_inspect_clone_reports_eip1167_implementation(self):
        target = "0x" + "1" * 40
        implementation = "0x" + "2" * 40
        runtime = (
            "0x363d3d373d3d3d363d73"
            + implementation[2:]
            + "5af43d82803e903d91602b57fd5bf3"
        )
        with patch.object(lk, "run_cast", return_value=runtime):
            self.assertEqual(
                lk.inspect_clone({"target": target}),
                implementation,
            )

    def test_fixture_context_parser_reads_captured_values(self):
        context, error = lk.fixture_context.parse_context("""
            LOWKEY_CONTEXT_TIMESTAMP: 1752678400
            LOWKEY_CONTEXT_BLOCK_NUMBER: 1
            LOWKEY_CONTEXT_CHAIN_ID: 31337
            LOWKEY_CONTEXT_BASE_FEE_PER_GAS: 1000000000
            LOWKEY_CONTEXT_GAS_LIMIT: 30000000
        """)
        self.assertIsNone(error)
        self.assertEqual(context, {
            "timestamp": 1752678400,
            "blockNumber": 1,
            "chainId": 31337,
            "baseFeePerGas": 1000000000,
            "gasLimit": 30000000,
        })

    def test_fixture_context_parser_refuses_incomplete_capture(self):
        context, error = lk.fixture_context.parse_context(
            "LOWKEY_CONTEXT_TIMESTAMP: 1752678400"
        )
        self.assertIsNone(context)
        self.assertIn("LOWKEY_CONTEXT_BLOCK_NUMBER", error)

    def test_fixture_context_matches_actual_rpc_header(self):
        context = {
            "timestamp": 1752678400,
            "blockNumber": 1,
            "chainId": 31337,
            "baseFeePerGas": 1000000000,
            "gasLimit": 30000000,
        }
        block = {
            "timestamp": hex(context["timestamp"]),
            "number": hex(context["blockNumber"]),
            "baseFeePerGas": hex(context["baseFeePerGas"]),
            "gasLimit": hex(context["gasLimit"]),
        }
        self.assertTrue(lk.fixture_context.matches(block, hex(31337), context))
        block["timestamp"] = hex(context["timestamp"] + 1)
        self.assertFalse(lk.fixture_context.matches(block, hex(31337), context))

    def test_fixture_context_anvil_command_uses_explicit_genesis_fields(self):
        context = {
            "timestamp": 1752678400,
            "blockNumber": 1,
            "chainId": 31337,
            "baseFeePerGas": 1000000000,
            "gasLimit": 30000000,
        }
        command = lk.fixture_context.anvil_command("/usr/bin/anvil", 8546, context)
        self.assertEqual(command[0], "/usr/bin/anvil")
        for flag, value in (
            ("--timestamp", "1752678400"),
            ("--number", "1"),
            ("--chain-id", "31337"),
            ("--block-base-fee-per-gas", "1000000000"),
            ("--gas-limit", "30000000"),
        ):
            self.assertEqual(command[command.index(flag) + 1], value)

    def test_promoted_fixture_harness_exports_block_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "test" / "Fixture.t.sol"
            source.parent.mkdir(parents=True)
            source.write_text(
                "pragma solidity ^0.8.20; contract Fixture { "
                "function setUp() public {} "
                "function createThing() internal returns (address) { "
                "return address(new Thing()); } } contract Thing {}",
                encoding="utf-8",
            )
            fixture = lk.discover_local_lab_fixture(root, "Thing")
            self.assertIsNotNone(fixture)
            generated = lk._generate_test_fixture_lab_script(root, fixture)
            content = pathlib.Path(generated).read_text(encoding="utf-8")
            self.assertIn("LOWKEY_CONTEXT_TIMESTAMP", content)
            self.assertIn("block.timestamp", content)
            self.assertIn("block.number", content)
            self.assertIn("block.chainid", content)
            test_body = content.split("function testLowkeyLabStateDump() public {", 1)[1]
            self.assertIn("LOWKEY_CONTEXT_TIMESTAMP", test_body)



    def test_audit_run_poc_records_request_before_pipeline_and_forwards_flag(self):
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            calls = []
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), patch.object(
                lk, "_sync_security_patterns"
            ), patch.object(lk, "save_config"), patch.object(
                lk, "audit_run_pipeline", side_effect=lambda *args, **kwargs: calls.append((args, kwargs)) or 2
            ), patch.object(lk, "audit_record_evidence", wraps=lk.audit_record_evidence):
                output = io.StringIO()
                with redirect_stdout(output):
                    code = lk.run_external_audit({}, ["run", "--poc"])

            self.assertEqual(code, 2)
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0][1]["generate"])
            self.assertIsNone(calls[0][1]["poc_request"])
            evidence = root / ".audit" / "evidence" / "poc_generation.json"
            self.assertTrue(evidence.is_file())
            payload = json.loads(evidence.read_text(encoding="utf-8"))
            self.assertEqual(payload["data"]["status"], "requested")
            self.assertIn("PoC request evidence:", output.getvalue())

    def test_generate_command_routes_to_generator_with_all_arguments(self):
        target = "0x" + "1" * 40
        arguments = [
            "poc",
            "withdraw",
            "--calldata",
            "0xdeadbeef",
            "--impact-assertion",
            "attackerAfter > attackerBefore",
        ]
        fake_generator = types.ModuleType("generator")
        calls = []

        def fake_run_generate(config, args):
            calls.append((config, args))
            return 0

        fake_generator.run_generate = fake_run_generate
        config = {"target": target, "target_contract": "Fixture"}
        with patch.dict("sys.modules", {"generator": fake_generator}), patch.object(
            lk, "activate_project_target", return_value=None
        ), patch.object(lk, "_COMMAND_STATUS", 0):
            result = lk.dispatch_command("generate", arguments, config)

        self.assertEqual(result, 0)
        self.assertEqual(calls, [(config, arguments)])

    def test_select_project_target_rejects_stale_no_code_address(self):
        address = "0x" + "1" * 40
        config = {"rpc": "http://127.0.0.1:8545"}
        entry = {
            "name": "Fallback",
            "contract": "Fallback",
            "address": address,
            "artifact": "out/Fallback.sol/Fallback.json",
        }

        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"):
            with patch.object(
                lk,
                "_live_target_state",
                return_value={"status": "NOT_DEPLOYED", "verification": "UNVERIFIED"},
            ):
                code = lk._select_project_target(config, entry, pathlib.Path("/tmp/testi"))

        self.assertEqual(code, 1)
        self.assertNotIn("target", config)

    def test_select_project_target_rejects_stale_no_code_on_auto_anvil(self):
        address = "0x" + "2" * 40
        config = {"target": None}
        entry = {
            "name": "Fallback",
            "contract": "Fallback",
            "address": address,
            "artifact": "out/Fallback.sol/Fallback.json",
        }
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"):
            with patch.object(
                lk,
                "_live_target_state",
                return_value={"status": "NOT_DEPLOYED", "verification": "UNVERIFIED"},
            ):
                code = lk._select_project_target(
                    config, entry, pathlib.Path("/tmp/testi")
                )
        self.assertEqual(code, 1)
        self.assertIsNone(config.get("target"))

    def test_status_shows_linked_address_getters_and_code_presence(self):
        target = "0x" + "1" * 40
        linked = "0x" + "2" * 40
        controller = "0x" + "3" * 40
        abi = [
            {
                "type": "function", "name": "target", "inputs": [],
                "outputs": [{"type": "address"}], "stateMutability": "view",
            },
            {
                "type": "function", "name": "controller", "inputs": [],
                "outputs": [{"type": "address"}], "stateMutability": "view",
            },
            {
                "type": "function", "name": "withdraw", "inputs": [],
                "outputs": [{"type": "address"}], "stateMutability": "nonpayable",
            },
            {
                "type": "function", "name": "lookup", "inputs": [{"type": "uint256"}],
                "outputs": [{"type": "address"}], "stateMutability": "view",
            },
        ]
        config = {
            "target": target,
            "target_contract": "TargetHolder",
            "abi_paths": {target: "/tmp/TargetHolder.json"},
            "last_tx": None,
        }

        def fake_cast(command, **_kwargs):
            signature = command[3]
            if signature == "target()(address)":
                return 0, linked, ""
            if signature == "controller()(address)":
                return 0, controller, ""
            raise AssertionError(f"Unexpected status call: {signature}")

        def fake_rpc(_rpc, method, params):
            if method != "eth_getCode":
                raise AssertionError(f"Unexpected RPC method: {method}")
            if params[0].lower() == linked.lower():
                return "0x60016001"
            return "0x"

        with ExitStack() as stack:
            stack.enter_context(patch.object(lk, "load_abi", return_value=abi))
            stack.enter_context(patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"))
            stack.enter_context(patch.object(lk, "anvil_rpc_info", return_value=None))
            stack.enter_context(patch.object(lk, "_sync_current_anvil_actor"))
            stack.enter_context(patch.object(lk, "cast_output", side_effect=fake_cast))
            stack.enter_context(patch.object(lk, "rpc_json", side_effect=fake_rpc))
            stack.enter_context(patch.object(lk, "apply_labels", side_effect=lambda address, _config: (
                f"Fallout ({address})" if address.lower() == linked.lower()
                else f"lab-deployer ({address})" if address.lower() == controller.lower()
                else address
            )))
            stack.enter_context(patch.object(lk, "_live_target_state", return_value={
                "status": "DEPLOYED", "verification": "MATCHED", "code_size": 2029,
                "chain_id": "31337", "block_number": "11",
            }))
            stack.enter_context(patch.object(
                lk.audit_context, "foundry_project_root",
                return_value=pathlib.Path("/tmp/status-links"),
            ))
            stack.enter_context(patch.object(lk, "_sync_security_patterns"))
            stack.enter_context(patch.object(
                lk.audit_context, "load", return_value={"focus": {}, "tools": {}},
            ))
            stack.enter_context(patch.object(lk.audit_context, "signals", return_value=[]))
            stack.enter_context(patch.object(lk, "_security_pattern_summary", return_value={
                "total": 0, "reviews": 0, "confirmed": 0, "candidates": 0,
            }))
            output = io.StringIO()
            with redirect_stdout(output):
                lk.run_status(config)

        rendered = output.getvalue()
        self.assertIn("Address references (read-only getters):", rendered)
        self.assertIn(f"target()                 Fallout ({linked}) [contract (4 bytes)]", rendered)
        self.assertIn(f"controller()             lab-deployer ({controller}) [no code (likely an EOA)]", rendered)
        self.assertNotIn("withdraw()", rendered)
        self.assertNotIn("lookup(", rendered)

    def test_status_reports_not_deployed_target_and_recovery(self):
        address = "0x" + "3" * 40
        config = {
            "target": address,
            "target_contract": "Fallback",
            "abi_paths": {},
            "last_tx": None,
        }
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"):
            with patch.object(lk, "anvil_rpc_info", return_value=None):
                with patch.object(lk, "_live_target_state", return_value={
                    "status": "NOT_DEPLOYED",
                    "verification": "UNVERIFIED",
                }):
                    with patch.object(lk.audit_context, "foundry_project_root", return_value=pathlib.Path("/tmp/testi")):
                        with patch.object(lk, "_sync_security_patterns"):
                            with patch.object(lk.audit_context, "load", return_value={
                                "focus": {},
                                "tools": {},
                            }):
                                output = io.StringIO()
                                with redirect_stdout(output):
                                    code = lk.run_status(config)
        rendered = output.getvalue()
        self.assertIsNone(code)
        self.assertIn("Deployment: NOT DEPLOYED", rendered)
        self.assertIn("current RPC reports no contract bytecode", rendered)
        self.assertIn("lk lab", rendered)
        self.assertIn("lk target reset", rendered)

    def test_cast_send_blocks_undeployed_target_before_cast(self):
        address = "0x" + "4" * 40
        config = {
            "target": address,
            "target_contract": "Fallback",
            "abi_paths": {},
            "actor": "lab-deployer",
            "wallets": {},
        }
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"):
            with patch.object(lk, "rpc_json", return_value="0x"):
                with patch.object(
                    lk,
                    "cast_output",
                    side_effect=AssertionError("cast must not execute"),
                ):
                    with redirect_stderr(io.StringIO()):
                        result = lk.run_cast(
                            ["send", "withdraw", "--eth", "0.1"],
                            config,
                            capture=False,
                        )
        self.assertEqual(result, 2)

    def test_auto_target_does_not_revive_stale_remembered_target(self):
        address = "0x" + "5" * 40
        config = {"target": address}
        remembered = {
            "contract": "Fallback",
            "address": address,
            "artifact": "out/Fallback.sol/Fallback.json",
        }
        with patch.object(lk, "discover_deployments", return_value=[]):
            with patch.object(lk, "project_context_target", return_value=remembered):
                with patch.object(lk, "_live_target_state", return_value={
                    "status": "NOT_DEPLOYED",
                    "verification": "UNVERIFIED",
                }):
                    code = lk.run_auto_target(config)
        self.assertEqual(code, 2)

    def test_auto_target_restores_project_lab_deployment_from_matching_active_session(self):
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).resolve()
            (root / "foundry.toml").write_text("[profile.default]" + chr(10) + "src = 'src'" + chr(10), encoding="utf-8")
            source = root / "src" / "Force.sol"
            source.parent.mkdir(parents=True)
            source.write_text("pragma solidity ^0.8.20; contract Force {}", encoding="utf-8")
            artifact_path = root / "out" / "Force.sol" / "Force.json"
            artifact_path.parent.mkdir(parents=True)
            artifact_path.write_text(json.dumps({
                "contractName": "Force",
                "sourceName": "src/Force.sol",
                "abi": [],
                "bytecode": {"object": "0x6000"},
                "deployedBytecode": {"object": "0x6000"},
            }), encoding="utf-8")

            address = "0x" + "a" * 40
            session_id = "session-force-1"
            rpc = "http://127.0.0.1:8545"
            genesis = "0x" + "b" * 64
            runtime_hash = "0x" + "c" * 64
            project_id = hashlib.sha256(str(root).encode("utf-8")).hexdigest()
            rpc_fingerprint = lk._rpc_identity_fingerprint(rpc)["rpc_fingerprint"]
            network = {
                "network_session_id": session_id,
                "project_id": project_id,
                "chain_id": 31337,
                "genesis_hash": genesis,
                "identity_block_hash": genesis,
                "identity_block_number": 0,
                "rpc_fingerprint": rpc_fingerprint,
                "project_root": str(root),
            }
            deployment = {
                "address": address,
                "artifact": str(artifact_path),
                "qualified_identity": "src/Force.sol:Force",
                "reuse_permitted": True,
                "runtime_verification": "MATCHED",
                "runtime_code_hash": runtime_hash,
                "network": network,
            }
            session = {
                "id": session_id,
                "project_id": project_id,
                "chain_id": 31337,
                "genesis_hash": genesis,
                "identity_block_hash": genesis,
                "rpc": rpc,
                "status": "running",
                "process_owned": True,
                "deployments": {"operation:force": deployment},
            }
            existing = {
                "address": address,
                "contract": "Force",
                "artifact": str(artifact_path),
                "source": "project-lab",
            }
            runtime_state = {
                "status": "DEPLOYED",
                "verification": "MATCHED",
                "chain_id": "31337",
                "rpc_fingerprint": rpc_fingerprint,
                "runtime_code_hash": runtime_hash,
                "code_size": 62,
            }
            # Command hydration exposes an identity-only session snapshot;
            # the deployment registry must be loaded by exact session ID.
            config = {"_active_network_session": {
                "id": session_id,
                "name": "default",
                "project_id": project_id,
                "chain_id": 31337,
                "genesis_hash": genesis,
                "rpc": rpc,
            }, "abi_paths": {}}

            class Manager:
                def get_by_id(self, requested_id):
                    self.requested_id = requested_id
                    return session

            manager = Manager()
            selected = []
            old = os.getcwd()
            os.chdir(root)
            try:
                with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                     patch.object(lk.audit_context, "set_target", side_effect=lambda *a, **kw: selected.append((a, kw))), \
                     patch.object(lk, "discover_deployments", return_value=[]), \
                     patch.object(lk, "_project_network_manager", return_value=manager), \
                     patch.object(lk, "project_context_target", return_value=existing), \
                     patch.object(lk, "artifact_is_project_application", return_value=True), \
                     patch.object(lk, "_live_target_state", return_value=runtime_state), \
                     patch.object(lk, "save_config"):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        result = lk.run_auto_target(config)
            finally:
                os.chdir(old)

        self.assertEqual(result, 0)
        self.assertEqual(manager.requested_id, session_id)
        self.assertEqual(config["target"], address)
        self.assertEqual(config["target_contract"], "Force")
        self.assertEqual(config["abi_paths"][address], str(artifact_path))
        self.assertEqual(config["project_target_registry"][str(root)]["Force"]["network"]["network_session_id"], session_id)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0][1]["source"], "auto")
        self.assertIn("TARGET RESTORED FROM ACTIVE LOWKEY SESSION", output.getvalue())
        self.assertIn("runtime hash", output.getvalue())

    def test_activate_project_context_restores_managed_target_for_ordinary_commands(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            address = "0x" + "9" * 40
            artifact = str(root / "out" / "Force.sol" / "Force.json")
            remembered = {"address": address, "contract": "Force", "artifact": None}
            recovered = {
                "address": address,
                "contract": "Force",
                "artifact": artifact,
                "runtime_state": {"status": "DEPLOYED", "verification": "MATCHED", "code_size": 62},
            }
            resolved = {
                "project_root": str(root),
                "target": None,
                "target_selection_error": "remembered target needs revalidation",
                "network_session": {
                    "id": "active-session",
                    "name": "default",
                    "rpc": "http://127.0.0.1:8545",
                    "chain_id": 31337,
                },
                "network_selection_error": None,
                "rpc": "http://127.0.0.1:8545",
                "rpc_source": "managed-network",
                "actor": "lab-deployer",
            }
            config = {}
            with patch.object(lk, "resolve_runtime_context", return_value=resolved), \
                 patch.object(lk, "project_context_target", return_value=remembered), \
                 patch.object(lk, "_recover_managed_session_target", return_value=recovered) as recover, \
                 patch.object(lk, "remember_project_target") as remember, \
                 patch.object(lk, "save_config") as save, \
                 patch.object(lk.audit_context, "set_target") as set_target:
                result = lk.activate_project_context(config, root)

        self.assertEqual(config["target"], address)
        self.assertEqual(config["target_contract"], "Force")
        self.assertEqual(config["abi_paths"][address], artifact)
        self.assertEqual(result["target"]["source"], "auto")
        self.assertNotIn("target_selection_error", result)
        self.assertNotIn("_target_selection_error", config)
        recover.assert_called_once_with(config, root, remembered)
        remember.assert_called_once()
        save.assert_called_once_with(config)
        self.assertEqual(set_target.call_args.kwargs["source"], "auto")

    def test_auto_target_does_not_rebind_from_a_different_managed_session(self):
        address = "0x" + "d" * 40
        config = {
            "_active_network_session": {
                "id": "current-session",
                "project_id": "current-project",
                "chain_id": 31337,
                "genesis_hash": "0x" + "e" * 64,
                "identity_block_hash": "0x" + "e" * 64,
                "rpc": "http://127.0.0.1:8545",
                "status": "running",
                "process_owned": True,
                "deployments": {
                    "old-session-deployment": {
                        "address": address,
                        "reuse_permitted": True,
                        "runtime_verification": "MATCHED",
                        "runtime_code_hash": "0x" + "f" * 64,
                        "network": {
                            "network_session_id": "old-session",
                            "project_id": "current-project",
                            "chain_id": 31337,
                            "genesis_hash": "0x" + "e" * 64,
                            "identity_block_hash": "0x" + "e" * 64,
                            "rpc_fingerprint": lk._rpc_identity_fingerprint("http://127.0.0.1:8545")["rpc_fingerprint"],
                        },
                    },
                },
            }
        }
        remembered = {"contract": "Force", "address": address, "artifact": "out/Force.sol/Force.json"}
        with patch.object(lk, "discover_deployments", return_value=[]), \
             patch.object(lk, "project_context_target", return_value=remembered), \
             patch.object(lk, "_live_target_state", return_value={
                 "status": "DEPLOYED", "verification": "MATCHED", "chain_id": "31337",
                 "rpc_fingerprint": lk._rpc_identity_fingerprint("http://127.0.0.1:8545")["rpc_fingerprint"],
             }), \
             patch.object(lk, "save_config"):
            with redirect_stderr(io.StringIO()):
                result = lk.run_auto_target(config)
        self.assertEqual(result, 2)
        self.assertNotIn("target", config)

    def test_state_variable_records_resolve_struct_fields_nested_in_mapping_values(self):
        types = {
            "t_mapping": {
                "encoding": "mapping",
                "label": "mapping(bytes32 => struct VotingContract.Proposal)",
                "key": "t_bytes32",
                "value": "t_struct",
                "numberOfBytes": "32",
            },
            "t_struct": {
                "encoding": "inplace",
                "label": "struct VotingContract.Proposal",
                "numberOfBytes": "96",
                "members": [
                    {"label": "title", "type": "t_string", "slot": "0", "offset": 0},
                    {"label": "deadline", "type": "t_uint256", "slot": "1", "offset": 0},
                    {"label": "options", "type": "t_array", "slot": "2", "offset": 0},
                ],
            },
            "t_string": {"encoding": "bytes", "label": "string", "numberOfBytes": "32"},
            "t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"},
            "t_array": {"encoding": "dynamic_array", "label": "string[]", "base": "t_string", "numberOfBytes": "32"},
            "t_bytes32": {"encoding": "inplace", "label": "bytes32", "numberOfBytes": "32"},
        }
        artifact = {"storageLayout": {"types": types, "storage": [
            {"label": "IDs", "type": "t_mapping", "slot": "4", "offset": 0},
        ]}}
        with patch.object(lk, "_state_variable_layout_data", return_value=(types, artifact["storageLayout"]["storage"])):
            records = lk._function_state_variable_records({}, artifact, None, "VotingContract", set())
        self.assertEqual(records[0]["type"], "mapping(bytes32 => struct VotingContract.Proposal)")
        self.assertEqual(
            [(field["name"], field["type"], field["slot"]) for field in records[0]["struct_members"]],
            [("title", "string", "0"), ("deadline", "uint256", "1"), ("options", "string[]", "2")],
        )

    def test_state_variable_inventory_wraps_full_mapping_type_and_struct_fields(self):
        records = [{
            "name": "IDs",
            "type": "mapping(bytes32 => struct VotingContract.Proposal)",
            "visibility": "public",
            "slot": "4",
            "offset": 0,
            "access": "ABI GETTER",
            "storage": True,
            "source": "VotingContract.sol:12",
            "struct_members": [
                {"name": "title", "type": "string", "slot": "0", "offset": 0},
                {"name": "deadline", "type": "uint256", "slot": "1", "offset": 0},
                {"name": "options", "type": "string[]", "slot": "2", "offset": 0},
            ],
        }]
        output = io.StringIO()
        with redirect_stdout(output):
            lk._print_state_variable_inventory(records)
            lk._print_state_variable_inventory(records, verbose=True)
        rendered = output.getvalue()
        self.assertIn("IDs", rendered)
        self.assertIn("mapping(bytes32", rendered)
        self.assertIn("struct VotingContract.Proposal", rendered)
        self.assertIn("struct field: title : string", rendered)
        self.assertIn("struct field: deadline : uint256", rendered)
        self.assertIn("struct field: options : string[]", rendered)
        self.assertNotIn("Proposal...", rendered)

    def test_state_diff_blocks_undeployed_target(self):
        config = {
            "target": "0x" + "6" * 40,
            "target_contract": "Fallback",
            "actor": "Alice",
            "wallets": {},
        }
        with patch.object(lk, "split_lab_options", return_value=(["withdraw"], None, 0, False, 1)):
            with patch.object(lk, "encode_target_call", return_value=("withdraw()", "3cc50d")):
                with patch.object(lk, "resolve_lab_value", return_value=0):
                    with patch.object(lk, "validate_solidity_value", return_value=0):
                        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"):
                            with patch.object(lk, "rpc_json", return_value="0x"):
                                with patch.object(lk, "run_foundry", side_effect=AssertionError("forge must not run")):
                                    code = lk.run_state_diff(config, ["withdraw"])
        self.assertEqual(code, 2)

    def test_probe_blocks_undeployed_target(self):
        config = {
            "target": "0x" + "7" * 40,
            "target_contract": "Fallback",
            "wallets": {"Alice": {"address": "0x" + "8" * 40}},
            "actor": "Alice",
        }
        with patch.object(lk, "split_lab_options", return_value=(["withdraw"], None, 0, False, 1)):
            with patch.object(lk, "encode_target_call", return_value=("withdraw()", "3cc50d")):
                with patch.object(lk, "resolve_lab_value", return_value=0):
                    with patch.object(lk, "validate_solidity_value", return_value=0):
                        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"):
                            with patch.object(lk, "rpc_json", return_value="0x"):
                                with patch.object(lk, "run_foundry", side_effect=AssertionError("forge must not run")):
                                    code = lk.run_probe(config, ["withdraw"])
        self.assertEqual(code, 2)

    def test_direct_target_rejects_undeployed_address_on_live_rpc(self):
        address = "0x" + "9" * 40
        config = {
            "target": None,
            "target_contract": None,
            "abi_paths": {},
            "aliases": {},
            "targets": {},
        }
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"):
            with patch.object(lk, "_live_target_state", return_value={
                "status": "NOT_DEPLOYED",
                "verification": "UNVERIFIED",
            }):
                code = lk.dispatch_command("target", [address], config)
        self.assertEqual(code, 1)
        self.assertIsNone(config.get("target"))

    def test_named_manual_target_rejects_undeployed_address_on_live_rpc(self):
        address = "0x" + "a" * 40
        config = {
            "target": None,
            "target_contract": None,
            "abi_paths": {},
            "aliases": {},
            "targets": {},
        }
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"):
            with patch.object(lk, "_live_target_state", return_value={
                "status": "NOT_DEPLOYED",
                "verification": "UNVERIFIED",
            }):
                code = lk.dispatch_command("target", ["Fallback", address], config)
        self.assertEqual(code, 1)
        self.assertIsNone(config.get("target"))

    def test_target_reset_clears_contract_metadata(self):
        config = {
            "target": "0x" + "b" * 40,
            "target_contract": "Fallback",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root):
                with patch.object(lk.audit_context, "set_target"), patch.object(lk, "save_config"):
                    code = lk.dispatch_command("target", ["reset"], config)
        self.assertIsNone(code)
        self.assertIsNone(config.get("target"))
        self.assertIsNone(config.get("target_contract"))

    def test_parse_lab_marker_preserves_default_and_custom_marker_contract(self):
        target = "0x" + "4" * 40
        created = "0x" + "5" * 40

        self.assertEqual(
            lk.parse_lab_marker(f"LOWKEY_TARGET {target}"),
            target,
        )
        self.assertEqual(
            lk.parse_lab_marker(f"LOWKEY_CREATE {created}", "LOWKEY_CREATE"),
            created,
        )
        self.assertIsNone(lk.parse_lab_marker("no lab target here"))

    def test_parse_lab_marker_accepts_forge_prefixed_console_output(self):
        target = "0x" + "6" * 40
        output = "\n".join([
            "  [123] 0x0000000000000000000000000000000000000000",
            f"  LOWKEY_TARGET {target} (script console)",
            "  return value: done",
        ])

        self.assertEqual(lk.parse_lab_marker(output), target)
        self.assertEqual(lk.parse_lab_system(output)["target"], target)

    def test_tracked_scarb_manifest_drift_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nested = root / "workspace" / "app"
            nested.mkdir(parents=True)
            manifest = root / "Scarb.toml"
            manifest.write_text('[workspace]\n[workspace.dependencies]\nsnforge_std = "0.34.0"\n', encoding="utf-8")

            subprocess.run(["git", "init"], cwd=root, capture_output=True, text=True, check=True)
            subprocess.run(
                ["git", "config", "user.name", "Lowkey Tests"],
                cwd=root, capture_output=True, text=True, check=True,
            )
            subprocess.run(
                ["git", "config", "user.email", "lowkey-tests@example.invalid"],
                cwd=root, capture_output=True, text=True, check=True,
            )
            subprocess.run(["git", "add", "Scarb.toml"], cwd=root, capture_output=True, text=True, check=True)
            subprocess.run(
                ["git", "commit", "-m", "initial"],
                cwd=root, capture_output=True, text=True, check=True,
            )

            manifest.write_text('[workspace]\n[workspace.dependencies]\nsnforge_std = "0.64.0"\n', encoding="utf-8")

            self.assertEqual(
                lk._tracked_scarb_manifest_drift(nested),
                ["Scarb.toml"],
            )

    def run_cli(self, *args):
        with tempfile.TemporaryDirectory() as home:
            env = os.environ.copy()
            env["HOME"] = home
            return subprocess.run(
                [sys.executable, str(MODULE), *args],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )

    def test_pnpm_lockfile_v6_uses_compatible_corepack_pnpm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text('{"devDependencies":{"@openzeppelin/contracts":"^5.0.2"}}\n', encoding="utf-8")
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: 6.0\n", encoding="utf-8")
            with patch.object(lk.shutil, "which", side_effect=lambda name: name == "corepack"):
                command = lk._node_package_bootstrap_command(root)
        self.assertEqual(command, ["corepack", "pnpm@8", "install", "--frozen-lockfile"])

    def test_explicit_package_manager_pin_wins_over_lockfile_inference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(
                '{"packageManager":"pnpm@9.15.0","devDependencies":{}}\n',
                encoding="utf-8",
            )
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: 6.0\n", encoding="utf-8")
            with patch.object(lk.shutil, "which", side_effect=lambda name: name == "corepack"):
                command = lk._node_package_bootstrap_command(root)
        self.assertEqual(command, ["corepack", "pnpm@9.15.0", "install", "--frozen-lockfile"])
    def test_foundry_dependency_recovery_repairs_partial_node_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".gitmodules").write_text(
                '[submodule "contracts/lib/forge-std"]\n'
                '\tpath = contracts/lib/forge-std\n'
                '\turl = https://github.com/foundry-rs/forge-std.git\n',
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                '{"devDependencies":{"@openzeppelin/contracts":"^5.0.2"}}\n',
                encoding="utf-8",
            )
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: 9.0\n", encoding="utf-8")
            (root / "node_modules").mkdir()

            build_output = (
                'Source "node_modules/@openzeppelin/contracts/access/Ownable.sol" not found\n'
            )
            with patch.object(
                lk.shutil,
                "which",
                side_effect=lambda name: name in {"git", "pnpm"},
            ):
                commands = lk._foundry_native_bootstrap_commands(root, build_output)

        self.assertEqual(
            commands,
            [
                # This fixture has .gitmodules metadata but no tracked gitlink,
                # so Lowkey should recover the orphaned entry directly.
                ["git", "clone", "--depth", "1", "https://github.com/foundry-rs/forge-std.git", "contracts/lib/forge-std"],
                ["pnpm", "install", "--frozen-lockfile"],
            ],
        )

    def test_foundry_dependency_recovery_uses_package_manager_only_when_dependency_failure_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(
                '{"devDependencies":{"@openzeppelin/contracts":"^5.0.2"}}\n',
                encoding="utf-8",
            )
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: 9.0\n", encoding="utf-8")
            (root / "node_modules").mkdir()

            unrelated = 'Source "contracts/src/Missing.sol" not found'
            with patch.object(
                lk.shutil,
                "which",
                side_effect=lambda name: name == "pnpm",
            ):
                commands = lk._foundry_native_bootstrap_commands(root, unrelated)

        self.assertEqual(commands, [])

    def test_declared_submodule_health_detects_successful_command_with_empty_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / ".gitmodules").write_text(
                '[submodule "forge-std"]\n\tpath = contracts/lib/forge-std\n'
                '\turl = https://github.com/foundry-rs/forge-std.git\n',
                encoding="utf-8",
            )
            (root / "contracts" / "lib" / "forge-std").mkdir(parents=True)

            self.assertEqual(
                lk._submodule_bootstrap_health(root),
                ["contracts/lib/forge-std"],
            )
    def test_source_walker_prunes_dependency_and_generated_trees(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "node_modules" / "huge").mkdir(parents=True)
            (root / "lib" / "vendor").mkdir(parents=True)
            (root / ".git" / "objects").mkdir(parents=True)
            (root / "dist").mkdir()
            (root / "src" / "App.sol").write_text("contract App {}", encoding="utf-8")
            (root / "node_modules" / "huge" / "Bad.sol").write_text("contract Bad {}", encoding="utf-8")
            (root / "lib" / "vendor" / "Lib.sol").write_text("library Lib {}", encoding="utf-8")
            (root / "dist" / "Generated.sol").write_text("contract Generated {}", encoding="utf-8")

            files = lk.project_tools.project_source_files(root, {"sol"})

        self.assertEqual(files, [root / "src" / "App.sol"])
    def test_address_validation(self):
        self.assertTrue(lk.is_address("0x" + "1" * 40))
        self.assertFalse(lk.is_address("0x" + "1" * 64))
        self.assertFalse(lk.is_address(None))

    def test_abi_is_materialized_as_pretty_project_local_json(self):
        target = "0x" + "1" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text(
                "[profile.default]\nsrc = \"src\"\nout = \"out\"\n",
                encoding="utf-8",
            )
            artifact = root / "out" / "BountyArena.sol" / "BountyArena.json"
            artifact.parent.mkdir(parents=True)
            abi = [
                {
                    "type": "function",
                    "name": "createbounty",
                    "inputs": [
                        {"name": "addr", "type": "address", "internalType": "address"},
                        {"name": "amount", "type": "uint256", "internalType": "uint256"},
                    ],
                    "outputs": [{"name": "", "type": "bytes32", "internalType": "bytes32"}],
                    "stateMutability": "payable",
                }
            ]
            artifact.write_text(
                json.dumps(
                    {
                        "contractName": "BountyArena",
                        "abi": abi,
                        "bytecode": {"object": "0x6000"},
                    }
                ),
                encoding="utf-8",
            )
            config = {
                "target": target,
                "target_contract": "BountyArena",
                "abi_paths": {},
                "project_roots": {target: str(root)},
            }

            remembered = lk.remember_abi_path(config, target, str(artifact))
            audit_file = root / ".audit" / "abi" / "BountyArena.json"

            self.assertEqual(remembered, str(artifact.resolve()))
            self.assertEqual(config["abi_paths"][target], str(artifact.resolve()))
            self.assertTrue(audit_file.is_file())

            rendered = audit_file.read_text(encoding="utf-8")
            payload = json.loads(rendered)
            self.assertEqual(payload["contractName"], "BountyArena")
            self.assertEqual(payload["abi"], abi)
            self.assertIn("\n  \"abi\": [", rendered)
            self.assertTrue(rendered.endswith("\n"))

    def test_transaction_send_summary_exposes_clickable_evidence(self):
        tx_hash = "0x" + "1" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            evidence = lk.walkthrough._transaction_evidence_path(root, tx_hash)
            evidence.parent.mkdir(parents=True, exist_ok=True)
            evidence.write_text("<html>transaction</html>", encoding="utf-8")
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root):
                rendered = lk.format_send_summary(
                    "transactionHash " + tx_hash + "\nstatus 1\n",
                    {"wallets": {}, "labels": {}, "aliases": {}, "targets": {}},
                    "ping()",
                )
        self.assertIn("Ctrl+Click", rendered)
        self.assertIn(tx_hash, rendered)
        self.assertIn("\x1b]8;;file://", rendered)

    def test_receipt_records_audit_evidence(self):
        tx_hash = "0x" + "1" * 64
        endpoint = "http://127.0.0.1:8545"
        config = {"last_tx": tx_hash}
        with patch.object(lk, "effective_rpc", return_value=endpoint), \
             patch.object(lk, "rpc_json", return_value=None), \
             patch.object(lk, "run_cast", return_value=0) as run_cast, \
             patch.object(lk, "audit_context") as ctx:
            result = lk.run_receipt(config, tx_hash=tx_hash)
        self.assertEqual(result, 0)
        run_cast.assert_called_once_with(["receipt", tx_hash, "--async", "--rpc-url", endpoint], config)
        ctx.update.assert_not_called()
        ctx.record_tool.assert_called_once()
        self.assertEqual(ctx.record_tool.call_args.args[0], "receipt")

    def _error_string_payload(self, reason):
        message = reason.encode("utf-8")
        padded = message.hex().ljust(((len(message) + 31) // 32) * 64, "0")
        return "0x08c379a0" + f"{32:064x}" + f"{len(message):064x}" + padded

    def test_solidity_error_string_is_decoded_from_rpc_estimation_failure(self):
        payload = self._error_string_payload("invalid number")
        error = (
            "Error: Failed to estimate gas: server returned an error response: "
            f'error code 3: execution reverted: invalid number, data: "{payload}": '
            'Error("invalid number")'
        )

        self.assertEqual(lk._decode_solidity_revert_reason(error), "invalid number")
        self.assertEqual(
            lk._format_revert_error(error),
            "Error: Transaction not sent\n"
            "  Reason: invalid number\n"
            "  What happened: The contract rejected the call while Lowkey checked whether it could run. No transaction was submitted.\n"
            "  Next step: Check the number you passed and the function's input checks.",
        )

    def test_cast_argument_parser_error_is_reported_as_not_sent_input_error(self):
        rendered = lk._format_cli_error(
            "parser error:\n  Bob\n  ^\n  odd number of digits",
            code=1,
            command="send",
            source="cast",
        )

        self.assertIn("Invalid command input", rendered)
        self.assertIn("odd number of digits", rendered.lower())
        self.assertIn("no transaction was broadcast", rendered.lower())
        self.assertIn("Not sent; Cast rejected the arguments before broadcasting.", rendered)
        self.assertNotIn("sender nonce", rendered.lower())

    def test_legacy_machine_style_revert_is_reformatted_for_people(self):
        legacy = (
            "ERROR [REVERT]\n"
            "  Operation: lk send\n"
            "  Exit code: 1\n"
            "  Reason: invalid number\n"
            "  Transaction broadcast: no (gas estimation failed)."
        )
        rendered = lk._format_cli_error(legacy, code=1, command="send", source="cast")
        self.assertTrue(rendered.startswith("Error: Transaction not sent"))
        self.assertIn("Reason: invalid number", rendered)
        self.assertIn("Next step:", rendered)
        self.assertNotIn("ERROR [REVERT]", rendered)
        self.assertNotIn("Operation: lk send", rendered)
        self.assertNotIn("Exit code: 1", rendered)
        self.assertNotIn("Transaction broadcast:", rendered)

    def test_solidity_panic_is_decoded(self):
        payload = "0x4e487b71" + f"{0x11:064x}"
        rendered = lk._format_cli_error(
            f'execution reverted, data: "{payload}"',
            command="send",
            source="cast",
        )
        self.assertIn("Contract hit a Solidity panic", rendered)
        self.assertIn("arithmetic overflow or underflow", rendered)
        self.assertIn("panic code 0x11", rendered)

    def test_solidity_panic_is_decoded_when_provider_only_returns_text(self):
        rendered = lk._format_cli_error(
            "execution reverted: Panic(0x11)",
            command="send",
            source="cast",
        )
        self.assertIn("Contract hit a Solidity panic", rendered)
        self.assertIn("arithmetic overflow or underflow", rendered)
        self.assertIn("panic code 0x11", rendered)

    def test_custom_error_is_decoded_against_selected_abi(self):
        payload = "0x12345678" + f"{500:064x}"
        abi = [{
            "type": "error",
            "name": "LimitExceeded",
            "inputs": [{"name": "attempted", "type": "uint256"}],
        }]
        with patch.object(lk, "load_abi", return_value=abi), patch.object(
            lk, "abi_selector", return_value="0x12345678"
        ), patch.object(lk, "decode_abi_input", return_value="attempted: 500"):
            rendered = lk._format_cli_error(
                f'execution reverted, data: "{payload}"',
                config={"target": "0x" + "1" * 40},
                target="0x" + "1" * 40,
                command="send",
                source="cast",
            )
        self.assertIn("Contract rejected the send request", rendered)
        self.assertIn("LimitExceeded(uint256)", rendered)
        self.assertIn("attempted: 500", rendered)
        self.assertIn("0x12345678", rendered)

    def test_unknown_custom_error_preserves_selector_data_and_missing_abi_context(self):
        payload = "0xdeadbeef" + f"{7:064x}"
        rendered = lk._format_cli_error(
            f'execution reverted, data: "{payload}"',
            command="send",
            source="cast",
        )
        self.assertIn("Contract rejected the send request", rendered)
        self.assertIn("0xdeadbeef", rendered)
        self.assertIn("no contract ABI was available to resolve it", rendered)
        self.assertIn(f"revert data {payload}", rendered)

    def test_empty_revert_is_not_reported_as_a_known_reason(self):
        rendered = lk._format_cli_error(
            'execution reverted, data: "0x"',
            command="send",
            source="cast",
        )
        self.assertIn("without providing an error message", rendered)
        self.assertIn("Contract rejected the send request", rendered)

    def test_revert_formatter_preserves_plain_text_reason(self):
        error = "execution reverted: custom error payload unavailable"
        rendered = lk._format_cli_error(error, command="call", source="cast")
        self.assertIn("Contract call reverted", rendered)
        self.assertIn("Reason: custom error payload unavailable", rendered)

    def test_missing_saved_identifier_gets_a_specific_recovery_hint(self):
        rendered = lk._format_cli_error(
            "Error: saved identifier '@firstEscrow' was not found; run lk ids or lk id alias",
            code=2,
            command="read",
            source="lowkey",
        )
        self.assertIn("Saved contract identifier wasn't found", rendered)
        self.assertIn("Run lk ids to list saved IDs", rendered)
        self.assertIn("lk trace <tx>", rendered)
        self.assertIn("No transaction was sent", rendered)

    def test_lowkey_validation_errors_use_shared_error_shape_and_keep_hints(self):
        message = "Error: No RPC is configured. Start Anvil or set an RPC with lk rpc <url>."
        rendered = lk._format_cli_error(message, code=2, command="balance", source="lowkey")
        self.assertIn("Error: Lowkey needs configuration before it can continue", rendered)
        self.assertNotIn("Operation: lk balance", rendered)
        self.assertIn("No RPC is configured", rendered)
        self.assertIn("lk rpc <url>", rendered)

        output = io.StringIO()
        with redirect_stderr(output):
            lk.fail("Usage: lk read <function> [args]", code=2)
        self.assertIn("Error: Check the command syntax", output.getvalue())
        self.assertIn("Usage: lk read <function> [args]", output.getvalue())

    def test_shared_error_formatter_classifies_non_contract_failures(self):
        rpc_error = lk._format_cli_error(
            "connection refused while connecting to RPC",
            command="call",
            source="cast",
        )
        self.assertIn("Error: Couldn't connect to the RPC node", rpc_error)
        self.assertIn("lk rpc", rpc_error)

        timeout_error = lk._format_cli_error(
            "timed out after 120s while waiting for cast",
            command="read",
            source="cast",
        )
        self.assertIn("Error: The command timed out", timeout_error)

        invalid_input = lk._format_cli_error(
            "unexpected argument --mystery",
            command="send",
            source="cast",
        )
        self.assertIn("Error: Invalid command input", invalid_input)
        self.assertIn("lk send --h", invalid_input)

        generic = lk._format_cli_error(
            "provider rejected an unknown request",
            code=1,
            command="send",
            source="cast",
        )
        self.assertIn("Error: The command failed", generic)
        self.assertIn("provider rejected an unknown request", generic)
        self.assertNotIn("Exit code: 1", generic)

    def test_unknown_command_error_points_to_general_help(self):
        rendered = lk._format_cli_error(
            "unknown Lowkey command 'no-such-command'",
            code=2,
            command="no-such-command",
            source="lowkey",
        )
        self.assertIn("Run lk --help for the command list.", rendered)
        self.assertNotIn("Run lk no-such-command --h", rendered)

    def test_unknown_command_does_not_print_stale_generic_help_hint(self):
        config = lk.fresh_config()
        stream = io.StringIO()
        with patch("sys.stderr", stream):
            result = lk.dispatch_command("no-such-command", [], config)
        self.assertEqual(result, 2)
        self.assertIn("unknown Lowkey command", stream.getvalue())
        self.assertNotIn("lk <command> --h", stream.getvalue())

    def test_unknown_command_skips_duplicate_error_ai_when_learning_note_is_ready(self):
        fake_context = types.ModuleType("error_context")
        fake_context.auto_error_explain_enabled = lambda: True
        fake_advisor = types.ModuleType("error_advisor")
        fake_advisor.maybe_auto_explain = unittest.mock.Mock(return_value="duplicate diagnosis")
        fake_ai = types.ModuleType("ai_harness")
        fake_ai.status = lambda: {
            "auto_recommendations": True,
            "enabled": True,
            "usable": True,
        }
        output = io.StringIO()
        with patch.dict(
            sys.modules,
            {
                "error_context": fake_context,
                "error_advisor": fake_advisor,
                "ai_harness": fake_ai,
            },
        ), redirect_stderr(output):
            lk._maybe_explain_error({"error": "unknown Lowkey command 'no-such-command'"})

        self.assertEqual(output.getvalue(), "")
        fake_advisor.maybe_auto_explain.assert_not_called()

    def test_optional_auto_error_explanation_skips_unusable_ai_provider(self):
        fake_context = types.ModuleType("error_context")
        fake_context.auto_error_explain_enabled = lambda: True
        fake_advisor = types.ModuleType("error_advisor")
        fake_advisor.maybe_auto_explain = unittest.mock.Mock(return_value="should not run")
        fake_ai = types.ModuleType("ai_harness")
        fake_ai.status = lambda: {"enabled": True, "usable": False}
        output = io.StringIO()

        with patch.dict(
            sys.modules,
            {
                "error_context": fake_context,
                "error_advisor": fake_advisor,
                "ai_harness": fake_ai,
            },
        ), redirect_stderr(output):
            lk._maybe_explain_error({"error": "no saved transaction"})

        self.assertEqual(output.getvalue(), "")
        fake_advisor.maybe_auto_explain.assert_not_called()

    def test_unavailable_optional_ai_explanation_does_not_pollute_native_error(self):
        fake_context = types.ModuleType("error_context")
        fake_context.auto_error_explain_enabled = lambda: True
        fake_advisor = types.ModuleType("error_advisor")
        fake_advisor.maybe_auto_explain = unittest.mock.Mock(
            return_value=(
                "Optional AI error explanation unavailable (AIUnavailable). "
                "Run 'lk ai explain-error --last' after fixing the provider."
            )
        )
        fake_ai = types.ModuleType("ai_harness")
        fake_ai.status = lambda: {"enabled": True, "usable": True}
        output = io.StringIO()

        with patch.dict(
            sys.modules,
            {
                "error_context": fake_context,
                "error_advisor": fake_advisor,
                "ai_harness": fake_ai,
            },
        ), redirect_stderr(output):
            lk._maybe_explain_error({"error": "no saved transaction"})

        self.assertEqual(output.getvalue(), "")
        fake_advisor.maybe_auto_explain.assert_called_once()

    def test_available_optional_ai_explanation_is_rendered_after_native_error(self):
        fake_context = types.ModuleType("error_context")
        fake_context.auto_error_explain_enabled = lambda: True
        fake_advisor = types.ModuleType("error_advisor")
        fake_advisor.maybe_auto_explain = unittest.mock.Mock(
            return_value="Likely cause: the selected target has no saved transaction."
        )
        fake_ai = types.ModuleType("ai_harness")
        fake_ai.status = lambda: {"enabled": True, "usable": True}
        output = io.StringIO()

        with patch.dict(
            sys.modules,
            {
                "error_context": fake_context,
                "error_advisor": fake_advisor,
                "ai_harness": fake_ai,
            },
        ), redirect_stderr(output):
            lk._maybe_explain_error({"error": "no saved transaction"})

        rendered = output.getvalue()
        self.assertIn("@ AI OUTPUT — OPTIONAL ERROR EXPLANATION", rendered)
        self.assertIn("Likely cause:", rendered)

    def test_dispatcher_normalizes_direct_stderr_errors_and_sets_failure_status(self):
        output = io.StringIO()

        def legacy_handler(cmd, args, config, from_batch=False):
            print("Error: required input was missing", file=sys.stderr)
            return None

        with patch.object(lk, "_dispatch_command_impl", side_effect=legacy_handler):
            with redirect_stderr(output):
                result = lk.dispatch_command("sample", [], {})

        self.assertEqual(result, 2)
        rendered = output.getvalue()
        self.assertTrue(rendered.startswith("Error:"))
        self.assertNotIn("Operation: lk sample", rendered)
        self.assertIn("required input was missing", rendered)

    def test_dispatcher_prints_primary_error_before_optional_ai_explanation(self):
        output = io.StringIO()

        def legacy_handler(cmd, args, config, from_batch=False):
            print("Error: required input was missing", file=sys.stderr)
            return None

        def optional_explanation(record):
            print("@ AI OUTPUT — OPTIONAL ERROR EXPLANATION", file=sys.stderr)

        with patch.object(lk, "_dispatch_command_impl", side_effect=legacy_handler), patch.object(
            lk, "_maybe_explain_error", side_effect=optional_explanation
        ):
            with redirect_stderr(output):
                result = lk.dispatch_command("sample", [], {})

        self.assertEqual(result, 2)
        rendered = output.getvalue()
        self.assertTrue(rendered.startswith("Error:"))
        self.assertLess(
            rendered.index("Error:"),
            rendered.index("@ AI OUTPUT — OPTIONAL ERROR EXPLANATION"),
        )

    def test_dispatcher_does_not_double_wrap_a_formatted_error(self):
        output = io.StringIO()
        formatted = lk._format_cli_error(
            "execution reverted: invalid state",
            command="send",
            source="cast",
        )

        def legacy_handler(cmd, args, config, from_batch=False):
            print(formatted, file=sys.stderr)
            return 1

        with patch.object(lk, "_dispatch_command_impl", side_effect=legacy_handler):
            with redirect_stderr(output):
                result = lk.dispatch_command("send", [], {})

        self.assertEqual(result, 1)
        rendered = output.getvalue()
        self.assertEqual(rendered.count("Error:"), 1)
        self.assertNotIn("Operation: lk send", rendered)
        self.assertNotIn("Exit code: 1", rendered)

    def test_dispatcher_explains_when_external_tool_diagnostic_bypassed_stderr(self):
        output = io.StringIO()

        def legacy_handler(cmd, args, config, from_batch=False):
            # External tools can write straight to the terminal file descriptor.
            return 1

        with patch.object(lk, "_dispatch_command_impl", side_effect=legacy_handler):
            with redirect_stderr(output):
                result = lk.dispatch_command("forge", ["test"], {})

        self.assertEqual(result, 1)
        rendered = output.getvalue()
        self.assertTrue(rendered.startswith("Error:"))
        self.assertNotIn("Operation: lk forge", rendered)
        self.assertNotIn("Exit code: 1", rendered)
        self.assertIn("no Python-level stderr was captured", rendered)
        self.assertIn("external tool may have written its detailed diagnostic", rendered)

    def test_dispatcher_preserves_non_error_warnings(self):
        output = io.StringIO()

        def legacy_handler(cmd, args, config, from_batch=False):
            print("Warning: optional metadata was unavailable", file=sys.stderr)
            return 0

        with patch.object(lk, "_dispatch_command_impl", side_effect=legacy_handler):
            with redirect_stderr(output):
                result = lk.dispatch_command("sample", [], {})

        self.assertEqual(result, 0)
        self.assertEqual(output.getvalue(), "Warning: optional metadata was unavailable\n")

    def test_runtime_failures_use_the_shared_error_heading(self):
        rendered = lk._format_cli_error(
            "TypeError: unexpected runtime state",
            command="run",
            code=2,
            source="runtime",
        )
        self.assertTrue(rendered.startswith("Error: Lowkey encountered an internal error"))
        self.assertNotIn("Operation: lk run", rendered)
        self.assertNotIn("Exit code: 2", rendered)
        self.assertIn("TypeError: unexpected runtime state", rendered)

    def test_insufficient_funds_is_not_hidden_by_gas_estimation_wrapper(self):
        rendered = lk._format_cli_error(
            "Failed to estimate gas: insufficient funds for gas * price + value",
            code=1,
            command="send",
            source="cast",
        )
        self.assertIn("Error: Not enough funds to send this transaction", rendered)
        self.assertIn("What happened: The node rejected the request", rendered)
        self.assertNotIn("Transaction: Not sent", rendered)

    def test_run_cast_returns_formatted_failure_without_treating_error_as_success(self):
        target = "0x" + "1" * 40
        payload = self._error_string_payload("invalid number")
        error = f'Failed to estimate gas: execution reverted, data: "{payload}"'
        config = {
            "target": target,
            "target_contract": "Example",
            "rpc": "http://127.0.0.1:8545",
            "wallets": {},
            "labels": {},
            "aliases": {},
            "project_roots": {},
            "abi_paths": {},
        }
        with patch.object(lk, "load_abi", return_value=[]), patch.object(
            lk, "resolve_wallet_key", return_value=None
        ), patch.object(
            lk, "_cast_rpc_network_identity",
            return_value={"identity_verified": True, "managed_session_verified": True, "execution_boundary": "MANAGED_LOCAL_EVM", "identity_fingerprint": "f" * 64, "chain_id": 31337, "genesis_hash": "0x" + "aa" * 32, "endpoint_fingerprint": "e" * 64, "managed_session_id": "unit-session"},
        ), patch.object(lk, "cast_output", return_value=(1, "", error)):
            result = lk.run_cast(["send", "setNumber(uint256)", "53", "--from", "0x2222222222222222222222222222222222222222", "--yes", "--rpc-url", "http://127.0.0.1:8545"], config, capture=True)

        self.assertEqual(result.code, 1)
        self.assertIn("Error: Transaction not sent", result.text)
        self.assertIn("Reason: invalid number", result.text)
        self.assertIn("No transaction was submitted", result.text)
        self.assertNotIn("Failed to estimate gas:", result.text)

    def test_external_interactive_send_requires_network_target_bound_confirmation(self):
        target = "0x" + "1" * 40
        rpc = "https://rpc.example.invalid"
        config = {
            "target": target,
            "target_contract": "Example",
            "rpc": "http://127.0.0.1:8545",
            "wallets": {},
            "labels": {},
            "aliases": {},
            "project_roots": {},
            "abi_paths": {},
            "_ephemeral": True,
        }
        network = lk.operation_safety.identify_network(
            rpc, chain_id=1, genesis_hash="0x" + "aa" * 32
        )
        intent = lk.operation_safety.build_transaction_intent(
            network_identity=network,
            sender="0x" + "2" * 40,
            destination=target,
            value_wei=0,
            calldata="0x12345678",
            function_signature="ping()",
        )
        phrase = lk.operation_safety.external_confirmation_phrase(
            target, 1, "rpc.example.invalid", intent["intent_sha256"]
        )
        answers = iter(["wrong confirmation"])
        output = io.StringIO()
        with patch.object(lk, "load_abi", return_value=[]), \
             patch.object(lk, "resolve_wallet_key", return_value=None), \
             patch.object(lk, "effective_rpc", return_value=rpc), \
             patch.object(lk, "_print_transaction_preview", return_value=None), \
             patch.object(lk, "_cast_rpc_network_identity", return_value=network), \
             patch.object(lk, "_pin_cast_automatic_transaction_parameters", return_value={"nonce": 7}) as pin_parameters, \
             patch.object(lk, "_verify_pinned_cast_automatic_parameters") as verify_parameters, \
             patch.object(lk, "_cast_transaction_intent", return_value=intent), \
             patch("builtins.input", side_effect=lambda prompt: next(answers)), \
             patch.object(lk, "cast_output") as cast_output, \
             redirect_stdout(output):
            result = lk.run_cast(
                ["send", "ping()", "--from", "0x" + "2" * 40, "--rpc-url", rpc],
                config,
                capture=False,
            )
        self.assertEqual(result, 1)
        self.assertIn("External broadcast cancelled", output.getvalue())
        self.assertIn(intent["intent_sha256"], output.getvalue())
        pin_parameters.assert_called_once()
        verify_parameters.assert_not_called()
        cast_output.assert_not_called()

    def test_external_send_confirmation_is_invalidated_when_intent_changes(self):
        target = "0x" + "1" * 40
        rpc = "https://rpc.example.invalid"
        sender = "0x" + "2" * 40
        network = lk.operation_safety.identify_network(
            rpc, chain_id=1, genesis_hash="0x" + "aa" * 32
        )
        original = lk.operation_safety.build_transaction_intent(
            network_identity=network, sender=sender, destination=target,
            value_wei=0, calldata="0x12345678", function_signature="ping()",
        )
        changed = lk.operation_safety.build_transaction_intent(
            network_identity=network, sender=sender, destination=target,
            value_wei=1, calldata="0x12345678", function_signature="ping()",
        )
        phrase = lk.operation_safety.external_confirmation_phrase(
            target, 1, "rpc.example.invalid", original["intent_sha256"]
        )
        output = io.StringIO()
        config = {
            "target": target, "target_contract": "Example", "rpc": "http://127.0.0.1:8545",
            "wallets": {}, "labels": {}, "aliases": {}, "project_roots": {},
            "abi_paths": {}, "_ephemeral": True,
        }
        with patch.object(lk, "load_abi", return_value=[]), \
             patch.object(lk, "resolve_wallet_key", return_value=None), \
             patch.object(lk, "effective_rpc", return_value=rpc), \
             patch.object(lk, "_print_transaction_preview", return_value=None), \
             patch.object(lk, "_cast_rpc_network_identity", return_value=network), \
             patch.object(lk, "_pin_cast_automatic_transaction_parameters", return_value={"nonce": 7}) as pin_parameters, \
             patch.object(lk, "_verify_pinned_cast_automatic_parameters") as verify_parameters, \
             patch.object(lk, "_cast_transaction_intent", side_effect=[original, changed]), \
             patch("builtins.input", return_value=phrase), \
             patch.object(lk, "cast_output") as cast_output, \
             redirect_stdout(output), \
             redirect_stderr(output):
            result = lk.run_cast(
                ["send", "ping()", "--from", sender, "--rpc-url", rpc],
                config,
                capture=False,
            )
        self.assertEqual(result, 1)
        self.assertIn("transaction intent changed after confirmation", output.getvalue().lower())
        pin_parameters.assert_called_once()
        verify_parameters.assert_called_once()
        cast_output.assert_not_called()

    def test_yes_does_not_bypass_interactive_external_intent_confirmation(self):
        target = "0x" + "1" * 40
        rpc = "https://rpc.example.invalid"
        sender = "0x" + "2" * 40
        network = lk.operation_safety.identify_network(
            rpc, chain_id=1, genesis_hash="0x" + "aa" * 32
        )
        intent = lk.operation_safety.build_transaction_intent(
            network_identity=network, sender=sender, destination=target,
            value_wei=0, calldata="0x12345678", function_signature="ping()",
        )
        output = io.StringIO()
        config = {
            "target": target, "target_contract": "Example", "rpc": "http://127.0.0.1:8545",
            "wallets": {}, "labels": {}, "aliases": {}, "project_roots": {},
            "abi_paths": {}, "_ephemeral": True,
        }
        with patch.object(lk, "load_abi", return_value=[]), \
             patch.object(lk, "resolve_wallet_key", return_value=None), \
             patch.object(lk, "effective_rpc", return_value=rpc), \
             patch.object(lk, "_transaction_preview_gas", return_value={"status": "ok", "sender_resolved": True}), \
             patch.object(lk, "_print_transaction_preview", return_value=None), \
             patch.object(lk, "_cast_rpc_network_identity", return_value=network), \
             patch.object(lk, "_pin_cast_automatic_transaction_parameters", return_value={"nonce": 7}) as pin_parameters, \
             patch.object(lk, "_verify_pinned_cast_automatic_parameters") as verify_parameters, \
             patch.object(lk, "_cast_transaction_intent", return_value=intent), \
             patch("builtins.input", return_value="not the typed phrase"), \
             patch.object(lk, "cast_output") as cast_output, \
             redirect_stdout(output):
            result = lk.run_cast(
                ["send", "ping()", "--from", sender, "--yes", "--rpc-url", rpc],
                config,
                capture=False,
            )
        self.assertEqual(result, 1)
        self.assertIn("External broadcast cancelled", output.getvalue())
        pin_parameters.assert_called_once()
        verify_parameters.assert_not_called()
        cast_output.assert_not_called()

    def test_external_rpc_send_with_yes_is_still_blocked_in_capture_mode(self):
        target = "0x" + "1" * 40
        rpc = "https://rpc.example.invalid"
        config = {
            "target": target,
            "target_contract": "Example",
            "rpc": "http://127.0.0.1:8545",
            "wallets": {},
            "labels": {},
            "aliases": {},
            "project_roots": {},
            "abi_paths": {},
            "_ephemeral": True,
        }
        with patch.object(lk, "load_abi", return_value=[]), \
             patch.object(lk, "resolve_wallet_key", return_value=None), \
             patch.object(lk, "effective_rpc", return_value=rpc), \
             patch.object(lk, "_transaction_preview_gas", return_value={"status": "ok", "sender_resolved": True}), \
             patch.object(lk, "rpc_json", return_value="0x1"), \
             patch.object(lk, "cast_output") as cast_output:
            result = lk.run_cast(
                ["send", "ping()", "--from", "0x" + "2" * 40, "--yes", "--rpc-url", rpc],
                config,
                capture=True,
            )
        self.assertEqual(result.code, 1)
        self.assertIn("External broadcast blocked", result.text)
        cast_output.assert_not_called()

    def test_failed_send_preserves_transaction_hash_when_cast_returns_one(self):
        target = "0x" + "1" * 40
        tx_hash = "0x" + "a" * 64
        config = {
            "target": target,
            "target_contract": "Example",
            "rpc": "http://127.0.0.1:8545",
            "wallets": {},
            "labels": {},
            "aliases": {},
            "project_roots": {},
            "abi_paths": {},
            "_ephemeral": True,
        }
        with patch.object(lk, "load_abi", return_value=[]), patch.object(
            lk, "resolve_wallet_key", return_value=None
        ), patch.object(
            lk, "_cast_rpc_network_identity",
            return_value={"identity_verified": True, "managed_session_verified": True, "execution_boundary": "MANAGED_LOCAL_EVM", "identity_fingerprint": "f" * 64, "chain_id": 31337, "genesis_hash": "0x" + "aa" * 32, "endpoint_fingerprint": "e" * 64, "managed_session_id": "unit-session"},
        ), patch.object(
            lk, "cast_output",
            return_value=(1, f"transactionHash: {tx_hash}", "execution reverted: invalid number"),
        ):
            result = lk.run_cast(["send", "setNumber(uint256)", "53", "--from", "0x2222222222222222222222222222222222222222", "--yes", "--rpc-url", "http://127.0.0.1:8545"], config, capture=True)

        self.assertEqual(result.code, 1)
        self.assertEqual(config["last_tx"], tx_hash)
        self.assertIn("Reason: invalid number", result.text)
        self.assertIn(f"Transaction: Submitted; transaction hash {tx_hash}", result.text)

    def test_lab_numeric_grouping_is_normalized(self):
        self.assertEqual(
            lk._normalize_human_numeric_input("1,000,000", "uint256", "limit"),
            "1000000",
        )
        self.assertEqual(
            lk._normalize_human_numeric_input("1 ETH", "uint256", "amount"),
            "1000000000000000000",
        )

    def test_numeric_constructor_guidance_offers_raw_integer_without_assuming_eth(self):
        raw_output = io.StringIO()
        with redirect_stdout(raw_output):
            lk._print_numeric_unit_reference("count", "uint256")
        raw_text = raw_output.getvalue()
        self.assertIn("NUMERIC INPUT OPTIONS", raw_text)
        self.assertIn("Raw integer", raw_text)
        self.assertIn("1000000", raw_text)
        self.assertIn("uint/int types do not specify", raw_text)
        self.assertIn("does not suggest an ETH amount", raw_text)
        self.assertNotIn("Optional ETH units", raw_text)

        amount_output = io.StringIO()
        with redirect_stdout(amount_output):
            lk._print_numeric_unit_reference("amount", "uint256")
        amount_text = amount_output.getvalue()
        self.assertIn("Raw integer", amount_text)
        self.assertIn("Optional ETH units", amount_text)
        self.assertIn("only if the contract expects", amount_text)
        self.assertNotIn("ETH-denominated input detected", amount_text)

    def test_constructor_meaning_explains_common_abi_types_without_guessing_units(self):
        self.assertEqual(
            lk._lab_constructor_meaning("recipient", "address", {"internalType": "address"}),
            "Ethereum address. Lowkey shows known local actor addresses.",
        )
        self.assertEqual(
            lk._lab_constructor_meaning("recipient", "address", {"internalType": "address payable"}),
            "Ethereum address allowed to receive ETH.",
        )
        self.assertIn(
            "requires deployed bytecode",
            lk._lab_constructor_meaning("vault", "address", {"internalType": "contract Vault"}),
        )
        self.assertEqual(
            lk._lab_constructor_meaning("enabled", "bool"),
            "Boolean flag: true or false.",
        )
        self.assertEqual(lk._lab_constructor_meaning("name", "string"), "Text value.")
        self.assertIn(
            "ABI does not specify its unit",
            lk._lab_constructor_meaning("amount", "uint256"),
        )
        self.assertEqual(
            lk._lab_constructor_meaning("payload", "bytes"),
            "Dynamic bytes. Enter hex, for example 0x1234.",
        )
        self.assertEqual(
            lk._lab_constructor_meaning("digest", "bytes32"),
            "Fixed-size bytes value. Enter hex with the required byte length.",
        )
        self.assertEqual(
            lk._lab_constructor_meaning("config", "(uint256,address)"),
            "Structured tuple. Lowkey expands its named fields below.",
        )
        self.assertEqual(
            lk._lab_constructor_meaning("members", "address[]", {"type": "address[]"}),
            "Dynamic array of address values.",
        )
        self.assertEqual(
            lk._lab_constructor_meaning("weights", "uint256[3]", {"type": "uint256[3]"}),
            "Fixed array of uint256 values with exactly 3 item(s).",
        )
        self.assertEqual(
            lk._lab_constructor_meaning("opaque", "function"),
            "ABI value of type function.",
        )

    def test_constructor_defaults_are_generic_and_respect_abi_integer_widths(self):
        self.assertEqual(lk._lab_constructor_default("Vault", "enabled", "bool"), "false")
        self.assertEqual(lk._lab_constructor_default("Vault", "name", "string"), "Vault Lab")
        self.assertEqual(lk._lab_constructor_default("Vault", "symbol", "string"), "LKL")
        self.assertEqual(lk._lab_constructor_default("Vault", "version", "string"), "v1")
        self.assertEqual(lk._lab_constructor_default("Vault", "amount", "uint256"), "1000000")
        self.assertEqual(lk._lab_constructor_default("Vault", "amount", "int256"), "1000000")
        self.assertEqual(lk._lab_constructor_default("Vault", "count", "uint8"), "1")
        self.assertEqual(lk._lab_constructor_default("Vault", "count", "int8"), "1")
        self.assertIsNone(lk._lab_constructor_default("Vault", "recipient", "address"))

    def test_constructor_numeric_prompt_keeps_generic_suggestion_and_accepts_enter(self):
        output = io.StringIO()
        with redirect_stdout(output), patch("builtins.input", return_value=""):
            value = lk._lab_prompt_value(
                {},
                [],
                "ExampleContract",
                {"name": "count", "type": "uint256"},
                path="params[1]",
            )
        self.assertEqual(value, "1000000")
        self.assertIn("Suggested : 1000000", output.getvalue())
        self.assertIn("generic raw integer", output.getvalue())
        self.assertIn("Raw integer", output.getvalue())

        # A small integer type must not receive an overflowing suggestion.
        self.assertEqual(lk._lab_constructor_default("ExampleContract", "count", "uint8"), "1")
        self.assertEqual(lk._lab_constructor_default("ExampleContract", "count", "int8"), "1")

    def test_lab_address_choices_include_cross_project_contracts_only_after_explicit_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            active_root = pathlib.Path(tmp) / "TargetHolder"
            fallout_root = pathlib.Path(tmp) / "Ethernaut CTFs" / "Fallout"
            active_root.mkdir()
            fallout_root.mkdir(parents=True)
            (active_root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            live_contract = "0x" + "a" * 40
            stale_contract = "0x" + "b" * 40
            actor = "0x" + "1" * 40
            config = {
                "_lab_system_root": str(active_root),
                "_lab_rpc": "http://127.0.0.1:8545",
                "wallets": {},
                "targets": {
                    "Fallout": live_contract,
                    "OldTarget": stale_contract,
                },
                "aliases": {
                    "Fallout": live_contract,
                    "OldTarget": stale_contract,
                },
                "project_roots": {
                    live_contract: str(fallout_root),
                    stale_contract: str(fallout_root),
                },
                "project_target_registry": {
                    str(active_root): {
                        "Fallout": {
                            "address": live_contract,
                            "artifact": None,
                            "explicit": True,
                        }
                    }
                },
            }

            def fake_run_cast(args, config=None, capture=False):
                address = args[1]
                code = "0x6000" if address.lower() == live_contract.lower() else "0x"
                return lk.CommandResult(code, 0)

            with patch.object(lk, "run_cast", side_effect=fake_run_cast):
                choices = lk._lab_address_choices(config, [actor])

            self.assertIn(("anvil:0", actor), choices)
            # This external dependency is available because the user explicitly
            # registered it in the active project's target registry.
            self.assertIn((f"Unverified target #{live_contract[-6:]} (label: Fallout)", live_contract), choices)
            self.assertNotIn(("OldTarget", stale_contract), choices)
            self.assertEqual(
                sum(1 for _name, address in choices if address.lower() == live_contract.lower()),
                1,
            )

    def test_lab_address_choices_prefer_project_context_name_over_stale_global_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            active_root = pathlib.Path(tmp) / "telephone" / "Attack"
            telephone_root = active_root.parent
            active_root.mkdir(parents=True)
            telephone_root.mkdir(parents=True, exist_ok=True)
            (telephone_root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            address = "0x" + "a" * 40
            config = {
                "_lab_system_root": str(active_root),
                "_lab_rpc": "http://127.0.0.1:8545",
                "wallets": {},
                "targets": {"CoinFlip": address},
                "aliases": {"CoinFlip": address},
                "project_roots": {address: str(telephone_root)},
            }

            def project_target(root):
                if pathlib.Path(root).resolve() == telephone_root.resolve():
                    return {
                        "contract": "Telephone",
                        "address": address,
                        "artifact": None,
                        "source": "project-lab",
                    }
                return None

            with patch.object(lk, "project_context_target", side_effect=project_target), \
                 patch.object(lk, "_lab_workspace_remembered_targets", return_value=[]), \
                 patch.object(lk, "run_cast", return_value=lk.CommandResult("0x6000", 0)):
                choices = lk._lab_address_choices(config, [])

            self.assertIn((f"Unverified target #{address[-6:]} (label: Telephone)", address), choices)
            self.assertNotIn(("CoinFlip", address), choices)
            self.assertEqual(
                sum(1 for _name, candidate in choices if candidate.lower() == address.lower()),
                1,
            )

    def test_lab_address_choices_use_project_inventory_when_context_target_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            active_root = pathlib.Path(tmp) / "telephone" / "Attack"
            telephone_root = active_root.parent
            active_root.mkdir(parents=True)
            (telephone_root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            source = telephone_root / "src" / "Telephone.sol"
            source.parent.mkdir(parents=True)
            source.write_text("pragma solidity ^0.8.20; contract Telephone {}", encoding="utf-8")
            artifact = telephone_root / "out" / "telephone.sol" / "Telephone.json"
            artifact.parent.mkdir(parents=True)
            artifact.write_text(
                json.dumps({
                    "contractName": "Telephone",
                    "sourceName": "src/Telephone.sol",
                    "bytecode": {"object": "0x6001"},
                    "deployedBytecode": {"object": "0x6001"},
                    "abi": [],
                }),
                encoding="utf-8",
            )
            address = "0x" + "b" * 40
            config = {
                "_lab_system_root": str(active_root),
                "_lab_rpc": "http://127.0.0.1:8545",
                "wallets": {},
                "targets": {"CoinFlip": address},
                "aliases": {"CoinFlip": address},
                "project_roots": {address: str(telephone_root)},
            }

            with patch.object(lk, "project_context_target", return_value=None), \
                 patch.object(
                     lk,
                     "_project_target_entries",
                     return_value=[{
                         "name": "Telephone",
                         "contract": "Telephone",
                         "address": address,
                         "artifact": str(artifact),
                     }],
                 ), \
                 patch.object(lk, "_target_entry_is_protocol", return_value=True), \
                 patch.object(lk, "_lab_workspace_remembered_targets", return_value=[]), \
                 patch.object(lk, "_live_target_state", return_value={
                     "status": "DEPLOYED", "verification": "MATCHED"
                 }):
                choices = lk._lab_address_choices(config, [])

            self.assertIn(("Telephone", address), choices)
            self.assertNotIn(("CoinFlip", address), choices)
            self.assertEqual(
                sum(1 for _name, candidate in choices if candidate.lower() == address.lower()),
                1,
            )

    def test_lab_address_choices_discover_targets_saved_only_in_sibling_project_contexts(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = pathlib.Path(tmp) / "Smart-contract-development-journey"
            active_root = workspace / "TargetHolder"
            fallout_root = workspace / "Ethernaut CTFs" / "Fallout"
            active_root.mkdir(parents=True)
            fallout_root.mkdir(parents=True)
            (active_root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            (fallout_root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            address = "0x" + "c" * 40
            actor = "0x" + "1" * 40
            config = {
                "_lab_system_root": str(active_root),
                "_lab_rpc": "http://127.0.0.1:8545",
                "wallets": {},
                "targets": {},
                "aliases": {},
                "project_roots": {},
            }

            def fake_target(project):
                if pathlib.Path(project).resolve() == fallout_root.resolve():
                    return {
                        "contract": "Fallout",
                        "address": address,
                        "artifact": None,
                    }
                return None

            discovered = [
                {"root": str(active_root)},
                {"root": str(fallout_root)},
            ]
            with patch.object(
                lk, "discover_nested_projects", return_value=discovered
            ), patch.object(
                lk, "project_context_target", side_effect=fake_target
            ), patch.object(
                lk, "run_cast", return_value=lk.CommandResult("0x6000", 0)
            ):
                choices = lk._lab_address_choices(config, [actor])

            self.assertNotIn(("Fallout", address), choices)
            self.assertIn(("anvil:0", actor), choices)

    def test_constructor_contract_address_prompt_resolves_remembered_project_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            project_root = pathlib.Path(tmp) / "Ethernaut CTFs" / "Fallout"
            project_root.mkdir(parents=True)
            (project_root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            source = project_root / "src" / "Fallout.sol"
            source.parent.mkdir(parents=True)
            source.write_text("pragma solidity ^0.8.20; contract Fallout {}", encoding="utf-8")
            artifact = project_root / "out" / "Fallout.sol" / "Fallout.json"
            artifact.parent.mkdir(parents=True)
            artifact.write_text(json.dumps({
                "contractName": "Fallout",
                "sourceName": "src/Fallout.sol",
                "bytecode": {"object": "0x6005"},
                "deployedBytecode": {"object": "0x6005"},
                "abi": [{"type": "constructor", "inputs": []}],
            }), encoding="utf-8")
            address = "0x" + "5" * 40
            actor = "0x" + "1" * 40
            config = {
                "_lab_system_root": str(project_root),
                "_lab_rpc": "http://127.0.0.1:8545",
                "wallets": {},
                "targets": {"Fallout": address},
                "aliases": {"Fallout": address},
                "project_roots": {address: str(project_root)},
                "project_target_registry": {
                    str(project_root): {
                        "Fallout": {
                            "address": address,
                            "artifact": str(artifact),
                            "explicit": True,
                        }
                    }
                },
            }
            output = io.StringIO()
            with redirect_stdout(output), patch.object(
                lk, "run_cast", return_value=lk.CommandResult("0x6000", 0)
            ), patch.object(lk, "_live_target_state", return_value={
                "status": "DEPLOYED", "verification": "MATCHED"
            }), patch("builtins.input", return_value="Fallout"):
                value = lk._lab_prompt_value(
                    config,
                    [actor],
                    "TargetHolder",
                    {
                        "name": "one",
                        "type": "address",
                        "internalType": "contract Fallout",
                    },
                    path="params[1]",
                )

            self.assertEqual(value, address)
            rendered = output.getvalue()
            self.assertIn("Fallout", rendered)
            self.assertIn("VERIFIED CONTRACTS ON THIS ANVIL", rendered)
            self.assertIn("first-party contract whose artifact matches this Anvil runtime", rendered)

    def test_constructor_address_picker_groups_all_choices_and_shows_workspace_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = pathlib.Path(tmp) / "Smart-contract-development-journey" / "Ethernaut CTFs" / "Fallout"
            project.mkdir(parents=True)
            actor = "0x" + "1" * 40
            wallet = "0x" + "2" * 40
            contracts = [("Contract" + str(index), "0x" + format(index + 10, "040x")) for index in range(14)]
            config = {
                "wallets": {"Alice": {"address": wallet}},
                "project_roots": {address: str(project) for _name, address in contracts},
                "_lab_system_root": str(project),
                "_lab_rpc": "http://127.0.0.1:8545",
            }
            remembered = [
                {"name": name, "address": address, "root": project}
                for name, address in contracts
            ]
            choices = [("anvil:0", actor), ("Alice", wallet)] + contracts
            entries = lk._lab_address_picker_entries(config, [actor], choices)
            output = io.StringIO()
            with redirect_stdout(output):
                lk._lab_print_address_picker(entries)

        self.assertEqual(entries[0]["category"], "unverified")
        self.assertEqual(entries[-1]["category"], "actors")
        self.assertEqual(len(entries), 16)
        rendered = output.getvalue()
        self.assertIn("UNVERIFIED CODE ADDRESSES (14)", rendered)
        self.assertIn("SAVED WALLETS (1)", rendered)
        self.assertIn("ANVIL ACCOUNTS (1)", rendered)
        self.assertIn("contract identity not proven", rendered)
        self.assertIn("Contract13", rendered)
        self.assertNotIn("more; enter a contract name", rendered)

    def test_constructor_address_picker_supports_partial_names_and_guided_search(self):
        address = "0x" + "a" * 40
        entries = [{
            "name": "Fallout",
            "address": address,
            "category": "contracts",
            "origin": "Smart-contract-development-journey/Ethernaut CTFs/Fallout",
        }]
        with patch("builtins.input", return_value="Fall"):
            selected = lk._lab_prompt_address_selection(entries, "one")
        self.assertEqual(selected, address)

        with patch("builtins.input", side_effect=["?", "Ethernaut"]):
            selected = lk._lab_prompt_address_selection(entries, "one")
        self.assertEqual(selected, address)

    def test_contract_typed_address_picker_excludes_actors_and_wallets_without_bytecode(self):
        actor = "0x" + "1" * 40
        wallet = "0x" + "2" * 40
        contract = "0x" + "3" * 40
        project = pathlib.Path("/tmp/Fallout")
        config = {
            "_lab_rpc": "http://127.0.0.1:8545",
            "wallets": {"Alice": {"address": wallet}},
            "project_roots": {},
        }
        choices = [
            ("anvil:0", actor),
            ("Alice", wallet),
            ("Fallout", contract),
        ]
        with patch.object(
            lk, "_lab_workspace_remembered_targets",
            return_value=[{"name": "Fallout", "address": contract, "root": project}],
        ), patch.object(
            lk, "run_cast", return_value=lk.CommandResult("0x", 0)
        ):
            entries = lk._lab_address_picker_entries(
                config, [actor], choices, requires_contract=True
            )

        self.assertEqual(entries, [])

    def test_deployment_review_resolves_known_constructor_address_and_supports_edit(self):
        address = "0x" + "5" * 40
        config = {
            "targets": {"Fallout": address},
            "aliases": {"Fallout": address},
            "wallets": {},
        }
        output = io.StringIO()
        tty = type("TestTTY", (), {"isatty": lambda self: True})()
        with redirect_stdout(output), patch.object(
            lk.sys, "stdin", new=tty
        ), patch("builtins.input", return_value="2"):
            action = lk._lab_review_deployment(
                config,
                pathlib.Path("/tmp/TargetHolder"),
                "http://127.0.0.1:8545",
                ["0x" + "1" * 40],
                "TargetHolder",
                [{"name": "one", "type": "address"}],
                [address],
            )

        self.assertEqual(action, "edit")
        rendered = output.getvalue()
        self.assertIn("DEPLOYMENT REVIEW", rendered)
        self.assertNotIn("Fallout · " + address, rendered)
        self.assertIn(address, rendered)
        self.assertIn("Change constructor values", rendered)
        self.assertIn("Cancel deployment", rendered)

    def test_read_warns_for_state_changing_abi_function_without_contract_specific_names(self):
        target = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "updateCount",
            "stateMutability": "nonpayable",
            "inputs": [{"name": "nextCount", "type": "uint256"}],
            "outputs": [],
        }]
        with patch.object(lk, "resolve_target_ref", return_value=None), patch.object(
            lk, "load_abi", return_value=abi
        ):
            warning = lk._read_state_change_warning(
                ["updateCount", "5"],
                {"target": target},
            )
        self.assertIn("updateCount(uint256)", warning)
        self.assertIn("state-changing", warning)
        self.assertIn("state changes are discarded", warning)
        self.assertIn("may print 0x", warning)
        self.assertIn("lk send updateCount(uint256)", warning)
        self.assertIn("lk changes updateCount(uint256)", warning)

    def test_read_does_not_warn_for_view_or_pure_abi_functions(self):
        target = "0x" + "1" * 40
        abi = [
            {
                "type": "function",
                "name": "count",
                "stateMutability": "view",
                "inputs": [],
                "outputs": [{"name": "", "type": "uint256"}],
            },
            {
                "type": "function",
                "name": "calculate",
                "stateMutability": "pure",
                "inputs": [{"name": "left", "type": "uint256"}],
                "outputs": [{"name": "", "type": "uint256"}],
            },
        ]
        with patch.object(lk, "resolve_target_ref", return_value=None), patch.object(
            lk, "load_abi", return_value=abi
        ):
            self.assertIsNone(lk._read_state_change_warning(["count"], {"target": target}))
            self.assertIsNone(
                lk._read_state_change_warning(["calculate", "3"], {"target": target})
            )

    def test_wizard_keeps_positional_values_visible_for_encode_mode(self):
        target = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "buyNft",
            "stateMutability": "nonpayable",
            "inputs": [{"name": "amount", "type": "uint256"}],
            "outputs": [],
        }]
        config = {"target": target}
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "run_cast", return_value=0) as encode, \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_wizard(config, ["buyNft", "encode", "5"])

        self.assertEqual(result, 0)
        self.assertIn("amount (uint256): 5", output.getvalue())
        encode.assert_called_once_with(
            ["calldata", "buyNft(uint256)", "5"],
            config,
        )

    def test_wizard_treats_positional_value_as_argument_and_infers_send(self):
        target = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "buyNft",
            "stateMutability": "nonpayable",
            "inputs": [{"name": "amount", "type": "uint256"}],
            "outputs": [],
        }]
        config = {"target": target}

        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "cast_output", return_value=(0, "0x1234", "")) as encode, \
             patch.object(lk, "run_cast", return_value=0) as run_cast, \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_wizard(config, ["buyNft", "5"])

        self.assertEqual(result, 0)
        self.assertIn("LOWKEY / WIZARD", output.getvalue())
        self.assertNotIn("amount (uint256): 5", output.getvalue())
        encode.assert_called_once_with(
            ["cast", "calldata", "buyNft(uint256)", "5"],
            timeout=30,
        )
        run_cast.assert_called_once_with(
            ["send", "buyNft(uint256)", "5", "--confirm"],
            config,
        )

    def test_wizard_infers_call_for_view_function_with_positional_value(self):
        target = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "balanceOf",
            "stateMutability": "view",
            "inputs": [{"name": "owner", "type": "address"}],
            "outputs": [{"name": "", "type": "uint256"}],
        }]
        owner = "0x" + "2" * 40
        config = {"target": target}

        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "cast_output", return_value=(0, "0x1234", "")) as encode, \
             patch.object(lk, "run_cast", return_value=0) as run_cast:
            result = lk.run_wizard(config, ["balanceOf", owner])

        self.assertEqual(result, 0)
        encode.assert_called_once_with(
            ["cast", "calldata", "balanceOf(address)", owner],
            timeout=30,
        )
        run_cast.assert_called_once_with(
            ["call", "balanceOf(address)", owner],
            config,
        )

    def test_wizard_shows_array_example_and_reprompts_before_send(self):
        target = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "createProposal",
            "stateMutability": "nonpayable",
            "inputs": [
                {"name": "title", "type": "string"},
                {"name": "deadline", "type": "uint256"},
                {"name": "ProposalOptions", "type": "string[]"},
            ],
            "outputs": [],
        }]
        config = {"target": target}
        valid_options = '["Yes","No","Abstain"]'
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "cast_output", return_value=(0, "0x1234", "")) as encode, \
             patch.object(lk, "run_cast", return_value=0) as send, \
             patch("builtins.input", side_effect=["hi", "2", "you", valid_options]) as prompt, \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_wizard(config, ["createProposal"])

        self.assertEqual(result, 0)
        self.assertIn('[example: ["Yes","No","Abstain"]]', prompt.call_args_list[2].args[0])
        self.assertIn("Invalid ProposalOptions (string[]): expected an array value", output.getvalue())
        self.assertEqual(
            encode.call_args.args[0],
            ["cast", "calldata", "createProposal(string,uint256,string[])", "hi", "2", valid_options],
        )
        send.assert_called_once_with(
            ["send", "createProposal(string,uint256,string[])", "hi", "2", valid_options, "--confirm"],
            config,
        )

    def test_wizard_rejects_bad_array_argument_without_preparing_transaction(self):
        target = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "createProposal",
            "stateMutability": "nonpayable",
            "inputs": [
                {"name": "title", "type": "string"},
                {"name": "deadline", "type": "uint256"},
                {"name": "ProposalOptions", "type": "string[]"},
            ],
            "outputs": [],
        }]
        config = {"target": target}
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "cast_output") as encode, \
             patch.object(lk, "run_cast") as send, \
             redirect_stderr(io.StringIO()) as errors:
            result = lk.run_wizard(
                config,
                ["createProposal", "hi", "2", "you"],
            )

        self.assertNotEqual(result, 0)
        encode.assert_not_called()
        send.assert_not_called()
        self.assertIn("ProposalOptions (string[])", errors.getvalue())
        self.assertIn('Example: ["Yes","No","Abstain"]', errors.getvalue())
        self.assertIn("No transaction was prepared or broadcast.", errors.getvalue())

    def test_wizard_cast_preflight_failure_stops_before_send_confirmation(self):
        target = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "setValue",
            "stateMutability": "nonpayable",
            "inputs": [{"name": "value", "type": "uint256"}],
            "outputs": [],
        }]
        config = {"target": target}
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "cast_output", return_value=(1, "", "parser error: invalid uint")) as encode, \
             patch.object(lk, "run_cast") as send, \
             redirect_stderr(io.StringIO()) as errors:
            result = lk.run_wizard(config, ["setValue", "5"])

        self.assertNotEqual(result, 0)
        encode.assert_called_once()
        send.assert_not_called()
        self.assertIn("Cast could not ABI-encode", errors.getvalue())
        self.assertIn("No transaction was prepared or broadcast.", errors.getvalue())

    def test_lab_array_parts_parses_one_outer_dimension_and_rejects_invalid_fixed_lengths(self):
        self.assertEqual(lk._lab_array_parts({"type": "uint256[2]"}), ("uint256", 2))
        self.assertEqual(lk._lab_array_parts({"type": "string[][]"}), ("string[]", None))
        self.assertEqual(lk._lab_array_parts({"type": "tuple[][3]"}), ("tuple[]", 3))
        self.assertEqual(lk._lab_array_parts({"type": "address"}), (None, None))
        with self.assertRaisesRegex(ValueError, "at least one"):
            lk._lab_array_parts({"type": "uint256[0]"})

    def test_lab_wizard_handles_fixed_and_nested_arrays_generically(self):
        config = {"wallets": {}}
        accounts = ["0x" + "1" * 40]

        fixed = {"name": "values", "type": "uint256[2]"}
        with patch("builtins.input", side_effect=["1,000", "2_000"]):
            rendered = lk._lab_prompt_value(
                config, accounts, "Example", fixed, path="params[1]"
            )
        self.assertEqual(rendered, "[1000,2000]")

        nested = {"name": "matrix", "type": "string[][]"}
        with patch("builtins.input", side_effect=["1", "2", "alpha", "beta"]):
            rendered = lk._lab_prompt_value(
                config, accounts, "Example", nested, path="params[2]"
            )
        self.assertEqual(rendered, '[["alpha","beta"]]')



    def test_transaction_return_report_decodes_generic_multiple_outputs(self):
        tx_hash = "0x" + "1" * 64
        item = {
            "type": "function",
            "name": "registerInvoice",
            "inputs": [{"name": "payload", "type": "bytes"}],
            "outputs": [
                {"name": "invoiceKey", "type": "bytes32"},
                {"name": "sequence", "type": "uint256"},
            ],
        }
        raw = "0x" + "ab" * 32 + "0" * 63 + "7"
        with patch.object(
            lk,
            "_wizard_transaction_return",
            return_value={
                "raw": raw,
                "decoded": "0x" + "ab" * 32 + "\n7",
                "decode_error": None,
            },
        ):
            rendered = "\n".join(
                lk._transaction_return_report(
                    {"labels": {}},
                    tx_hash,
                    item,
                    [item],
                )
            )

        self.assertIn("CONTRACT RETURN VALUES", rendered)
        self.assertIn("Function: registerInvoice(bytes)", rendered)
        self.assertIn("invoice key = 0x" + "ab" * 32, rendered)
        self.assertIn("sequence = 7", rendered)
        self.assertNotIn("Escrow", rendered)

    def test_transaction_return_report_explains_unavailable_tracing(self):
        item = {
            "type": "function",
            "name": "createRecord",
            "inputs": [],
            "outputs": [{"name": "recordId", "type": "bytes32"}],
        }
        with patch.object(lk, "_wizard_transaction_return", return_value=None):
            rendered = "\n".join(
                lk._transaction_return_report(
                    {},
                    "0x" + "1" * 64,
                    item,
                    [item],
                )
            )
        self.assertIn("Return data unavailable", rendered)
        self.assertIn("debug_traceTransaction", rendered)


    def test_auto_abi_path_does_not_reuse_selected_contract_for_other_emitter(self):
        selected_target = "0x" + "1" * 40
        emitter = "0x" + "2" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "Main.sol").write_text(
                "pragma solidity ^0.8.20; contract Main {}",
                encoding="utf-8",
            )
            (root / "src" / "Emitter.sol").write_text(
                "pragma solidity ^0.8.20; contract Emitter {}",
                encoding="utf-8",
            )
            selected_artifact = root / "Main.json"
            emitter_artifact = root / "Emitter.json"
            selected_artifact.write_text(
                json.dumps({
                    "contractName": "Main",
                    "sourceName": "src/Main.sol",
                    "abi": [],
                    "bytecode": {"object": "0x6000"},
                }),
                encoding="utf-8",
            )
            emitter_artifact.write_text(
                json.dumps({
                    "contractName": "Emitter",
                    "sourceName": "src/Emitter.sol",
                    "abi": [],
                    "bytecode": {"object": "0x6001"},
                }),
                encoding="utf-8",
            )
            config = {
                "target": selected_target,
                "target_contract": "Main",
                "abi_paths": {},
                "rpc": None,
            }
            deployments = [
                {"address": selected_target, "contract": "Main"},
                {"address": emitter, "contract": "Emitter"},
            ]
            with patch.object(
                lk, "local_artifact_paths",
                return_value=[str(selected_artifact), str(emitter_artifact)],
            ), patch.object(
                lk, "discover_deployments", return_value=deployments
            ), patch.object(lk, "effective_rpc", return_value=None):
                resolved = lk.auto_abi_path(emitter, config, root=root)

        self.assertEqual(resolved, str(emitter_artifact))
        self.assertEqual(config["target_contract"], "Main")
        self.assertEqual(config["abi_paths"].get(emitter), str(emitter_artifact))

    def test_event_decoder_uses_the_log_emitter_abi_not_selected_target(self):
        selected_target = "0x" + "1" * 40
        emitter = "0x" + "2" * 40
        topic0 = "0x" + "a" * 64
        event = {
            "type": "event",
            "name": "InvoiceRegistered",
            "inputs": [
                {"name": "invoiceKey", "type": "bytes32", "indexed": True},
            ],
        }
        log = {
            "address": emitter,
            "topics": [topic0, "0x" + "b" * 64],
            "data": "0x",
        }
        config = {"target": selected_target}
        with patch.object(lk, "load_abi", return_value=[event]) as load_abi, patch.object(
            lk,
            "cast_output",
            return_value=(0, topic0, ""),
        ):
            decoded = lk.decode_event_log(config, log)

        self.assertIsNotNone(decoded)
        self.assertEqual(decoded[0], "InvoiceRegistered(bytes32)")
        self.assertEqual(load_abi.call_args.args[0], emitter)
        self.assertNotEqual(load_abi.call_args.args[0], selected_target)


    def test_event_decoder_identifies_generic_identifier_fields(self):
        event = {
            "type": "event",
            "name": "RecordRegistered",
            "inputs": [
                {"name": "recordKey", "type": "bytes32", "indexed": False},
                {"name": "owner", "type": "address", "indexed": False},
            ],
        }
        topic0 = "0x" + "a" * 64
        record_key = "0x" + "b" * 64
        owner = "0x" + "2" * 40
        with tempfile.TemporaryDirectory() as tmp:
            abi_path = pathlib.Path(tmp) / "abi.json"
            abi_path.write_text(json.dumps({"abi": [event]}), encoding="utf-8")
            config = {"target": "0x" + "1" * 40, "abi_paths": {"0x" + "1" * 40: str(abi_path)}}
            def fake_cast(args, input_text=None):
                if args[1] == "sig-event":
                    return 0, topic0, ""
                return 0, record_key + "\n" + owner, ""
            output = io.StringIO()
            with patch.object(lk, "cast_output", side_effect=fake_cast):
                with redirect_stdout(output):
                    result = lk.decode_event_log(
                        config,
                        {"address": config["target"], "topics": [topic0], "data": "0x" + "00" * 64},
                    )

        self.assertEqual(result[0], "RecordRegistered(bytes32,address)")
        rendered = result[1]
        self.assertIn("Field recordKey: " + record_key, rendered)
        self.assertIn("Field owner: " + owner, rendered)
        self.assertIn("Identifier field (recordKey): " + record_key, rendered)


    def test_identifier_book_persists_generic_returned_ids_and_aliases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            candidates = [{
                "value": "0x" + "a" * 64,
                "type": "bytes32",
                "label": "Invoice ID",
                "field": "invoiceId",
                "function": "registerInvoice(bytes)",
                "target": "0x" + "1" * 40,
                "contract": "InvoiceRegistry",
            }]
            lk._record_identifier_candidates(root, "0x" + "2" * 64, candidates)
            payload = lk.read_json_file(root / ".audit" / "evidence" / "identifier-book.json", {})
            self.assertEqual(payload["items"][0]["label"], "Invoice ID")
            self.assertEqual(payload["items"][0]["target"], "0x" + "1" * 40)

    def test_identifier_alias_resolution_is_target_scoped_and_type_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = lk.audit_context.foundry_project_root
            lk.audit_context.foundry_project_root = lambda: pathlib.Path(tmp)
            try:
                lk._record_identifier_candidates(
                    pathlib.Path(tmp),
                    "0x" + "2" * 64,
                    [{
                        "value": "0x" + "a" * 64,
                        "type": "bytes32",
                        "label": "Invoice ID",
                        "function": "registerInvoice(bytes)",
                        "target": "0x" + "1" * 40,
                    }],
                )
                config = {"target": "0x" + "1" * 40}
                self.assertEqual(
                    lk._resolve_identifier_reference(config, "@last", "bytes32"),
                    "0x" + "a" * 64,
                )
                with self.assertRaisesRegex(ValueError, "expects address"):
                    lk._resolve_identifier_reference(config, "@last", "address")
            finally:
                lk.audit_context.foundry_project_root = old

    def test_cast_call_argument_positions_detect_missing_and_extra_values(self):
        item = {
            "type": "function",
            "name": "acceptRecord",
            "inputs": [{"name": "recordId", "type": "bytes32"}],
        }
        self.assertEqual(lk._cast_call_argument_positions(item, []), ([], []))
        self.assertEqual(lk._cast_call_argument_positions(item, ["0x" + "a" * 64, "lk", "receipt"]),
                         ([0], ["lk", "receipt"]))
        message = lk._function_argument_error(item, [0], ["lk", "receipt"])
        self.assertIn("second command may have been pasted", message)

    def test_as_accepts_direct_state_changing_function_shorthand(self):
        address = "0x" + "1" * 40
        identifier = "0x" + "a" * 64
        item = {
            "type": "function",
            "name": "acceptEscrow",
            "inputs": [{"name": "escrowId", "type": "bytes32"}],
            "outputs": [],
            "stateMutability": "nonpayable",
        }
        config = {
            "actor": "Alice",
            "target": address,
            "wallets": {"Alice": {"address": address}, "Bob": {"address": "0x" + "2" * 40}},
        }
        with patch.object(lk, "load_abi", return_value=[item]), patch.object(
            lk, "run_cast", return_value=0
        ) as run_cast:
            result = lk.run_as(config, ["Bob", "acceptEscrow", identifier])
        self.assertEqual(result, 0)
        run_cast.assert_called_once_with(
            ["send", "acceptEscrow(bytes32)", identifier],
            config,
        )
        self.assertEqual(config["actor"], "Alice")

    def test_as_direct_send_restores_and_persists_previous_actor(self):
        target = "0x" + "1" * 40
        tx_hash = "0x" + "a" * 64
        item = {
            "type": "function",
            "name": "contribute",
            "inputs": [],
            "outputs": [],
            "stateMutability": "payable",
        }
        config = {
            "actor": "Alice",
            "target": target,
            "wallets": {
                "Alice": {"address": "0x" + "2" * 40},
                "Bob": {"address": "0x" + "3" * 40},
            },
        }

        with tempfile.TemporaryDirectory() as raw:
            config_dir = pathlib.Path(raw) / "config"
            config_file = config_dir / "config.json"

            def send_as_temporary_actor(command, execution_config):
                self.assertEqual(execution_config["actor"], "Bob")
                self.assertTrue(execution_config["_ephemeral"])
                execution_config["last_tx"] = tx_hash
                # This is the persistence attempted by a successful lk send.
                # It must be suppressed until run_as restores Alice.
                lk.save_config(execution_config)
                return 0

            with patch.object(lk, "CONFIG_DIR", str(config_dir)), patch.object(
                lk, "CONFIG_FILE", str(config_file)
            ), patch.object(lk, "load_abi", return_value=[item]), patch.object(
                lk, "run_cast", side_effect=send_as_temporary_actor
            ):
                result = lk.run_as(config, ["Bob", "contribute", "--eth", "0.0009"])

            self.assertEqual(result, 0)
            self.assertEqual(config["actor"], "Alice")
            self.assertNotIn("_ephemeral", config)
            self.assertTrue(config_file.is_file())
            persisted = json.loads(config_file.read_text(encoding="utf-8"))
            self.assertEqual(persisted["actor"], "Alice")
            self.assertEqual(persisted["last_tx"], tx_hash)
            self.assertNotIn("_ephemeral", persisted)

    def test_cast_call_defaults_from_to_selected_actor_and_respects_override(self):
        target = "0x" + "1" * 40
        alice = "0x" + "2" * 40
        explicit = "0x" + "3" * 40
        item = {
            "type": "function",
            "name": "getContribution",
            "inputs": [],
            "outputs": [{"name": "", "type": "uint256"}],
            "stateMutability": "view",
        }
        config = {
            "target": target,
            "rpc": "http://127.0.0.1:8545",
            "actor": "Alice",
            "wallets": {"Alice": {"address": alice}},
        }

        with patch.object(lk, "load_abi", return_value=[item]), patch.object(
            lk, "effective_rpc", return_value=config["rpc"]
        ), patch.object(lk, "actor_address", return_value=alice), patch.object(
            lk, "cast_output", return_value=(0, "0x" + f"{17:064x}", "")
        ) as cast_output:
            result = lk.run_cast(["call", "getContribution()"], config, capture=True)

        self.assertEqual(result.code, 0)
        args = cast_output.call_args.args[0]
        self.assertIn("--from", args)
        self.assertEqual(args[args.index("--from") + 1], alice)

        with patch.object(lk, "load_abi", return_value=[item]), patch.object(
            lk, "effective_rpc", return_value=config["rpc"]
        ), patch.object(lk, "actor_address", return_value=alice), patch.object(
            lk, "cast_output", return_value=(0, "0x" + f"{17:064x}", "")
        ) as cast_output:
            result = lk.run_cast(
                ["call", "getContribution()", "--from", explicit],
                config,
                capture=True,
            )

        self.assertEqual(result.code, 0)
        args = cast_output.call_args.args[0]
        self.assertEqual(args.count("--from"), 1)
        self.assertEqual(args[args.index("--from") + 1], explicit)

    def test_storage_slot_range_expands_and_reads_each_slot(self):
        config = {"target": "0x" + "1" * 40}
        results = [
            lk.CommandResult("0x" + format(value, "064x"), 0)
            for value in (1, 2, 3)
        ]
        with patch.object(lk, "run_cast", side_effect=results) as run_cast, patch.object(
            lk, "format_storage_read", return_value=None
        ), patch(
            "builtins.print"
        ) as printed:
            result = lk.run_storage_slots(config, ["0..2"])
        self.assertEqual(result, 0)
        self.assertEqual(run_cast.call_count, 3)
        self.assertIn("Slot 2:", "\n".join(str(c.args[0]) for c in printed.call_args_list if c.args))



    def test_send_value_as_wei_parses_decimal_eth_and_gwei_without_assuming_units(self):
        self.assertEqual(lk._send_value_as_wei(["send", "--value", "2 ether"]), 2 * 10**18)
        self.assertEqual(lk._send_value_as_wei(["send", "--value", "0.25 ETH"]), 25 * 10**16)
        self.assertEqual(lk._send_value_as_wei(["send", "--value=150 gwei"]), 150 * 10**9)
        self.assertEqual(lk._send_value_as_wei(["send", "--value", "200"]), 200)
        self.assertIsNone(lk._send_value_as_wei(["send", "--value", "0.1 wei"]))

    def test_rpc_error_hex_values_recovers_nested_custom_error_data(self):
        payload = "0x" + "12345678" + f"{17:064x}"
        error = {
            "code": 3,
            "message": "execution reverted",
            "data": {"originalError": {"data": payload}},
        }
        self.assertEqual(lk._rpc_error_hex_values(error), [payload])

    def test_send_revert_guidance_separates_observation_and_builds_expected_revert_probe(self):
        target = "0x" + "1" * 40
        caller = "0x" + "2" * 40
        argument = "0x" + "3" * 64
        item = {
            "type": "function",
            "name": "upgradeTo",
            "inputs": [{"name": "implementation", "type": "address"}],
        }
        command = ["cast", "send", "--value", "1ether"]
        remaining = ["send", "upgradeTo(address)", argument]
        output = io.StringIO()
        with patch.object(lk, "_cast_call_argument_positions", return_value=([0], [])), redirect_stdout(output):
            lk._print_preflight_revert_outcome(
                {"target": target}, command, remaining, item, "Mallory", True
            )
        rendered = output.getvalue()
        self.assertIn("SIMULATION RESULT: REVERTED", rendered)
        self.assertIn("SECURITY EXPECTATION: NOT ASSERTED", rendered)
        self.assertIn("lk probe 'upgradeTo(address)'", rendered)
        self.assertIn(argument, rendered)
        self.assertIn("--actor Mallory", rendered)
        self.assertIn("--value 1ether", rendered)
        self.assertIn("--expect-revert", rendered)
        self.assertIn("TRANSACTION: NOT BROADCAST", rendered)
        self.assertIn("STATE: unchanged", rendered)

    def test_send_revert_guidance_does_not_drop_explicit_rpc_or_sender_overrides(self):
        item = {
            "type": "function",
            "name": "upgradeTo",
            "inputs": [{"name": "implementation", "type": "address"}],
        }
        remaining = ["send", "upgradeTo(address)", "0x" + "3" * 64]
        with patch.object(lk, "_cast_call_argument_positions", return_value=([0], [])):
             rpc_command = ["cast", "send", "--rpc-url", "http://127.0.0.1:8546"]
             sender_command = ["cast", "send", "--from", "0x" + "2" * 40]
             self.assertIsNone(lk._preflight_expected_revert_command({}, rpc_command, remaining, item, "Mallory"))
             self.assertIsNone(lk._preflight_expected_revert_command({}, sender_command, remaining, item, "Mallory"))

    def test_send_revert_guidance_marks_unresolved_signer_as_inconclusive(self):
        output = io.StringIO()
        with redirect_stdout(output):
            lk._print_preflight_revert_outcome({}, [], [], None, None, False)
        rendered = output.getvalue()
        self.assertIn("SECURITY EVIDENCE: INCONCLUSIVE", rendered)
        self.assertNotIn("SECURITY EXPECTATION: NOT ASSERTED", rendered)
        self.assertIn("TRANSACTION: NOT BROADCAST", rendered)

    def test_failed_send_simulation_recovers_custom_error_payload_without_broadcast(self):
        target = "0x" + "1" * 40
        caller = "0x" + "2" * 40
        payload = "0x" + "12345678" + f"{17:064x}"
        item = {
            "type": "function",
            "name": "release",
            "inputs": [{"name": "recordId", "type": "bytes32"}],
            "outputs": [],
        }
        config = {"target": target, "rpc": "http://127.0.0.1:8545", "actor": "Alice"}
        command = ["cast", "send", target, "release(bytes32)", "0x" + "a" * 64]
        with patch.object(lk, "effective_rpc", return_value=config["rpc"]), patch.object(
            lk, "actor_address", return_value=caller
        ), patch.object(
            lk, "cast_output", return_value=(0, "0x" + "ab" * 4, "")
        ) as cast_output, patch.object(
            lk,
            "_rpc_json_response",
            return_value={"error": {"code": 3, "message": "execution reverted", "data": payload}},
        ) as rpc:
            diagnostic = lk._simulate_failed_send_revert(
                config,
                target,
                item,
                ["0x" + "a" * 64],
                command,
            )
        self.assertIn(payload, diagnostic)
        self.assertEqual(cast_output.call_args.args[0][:3], [
            "cast", "calldata", "release(bytes32)"
        ])
        self.assertEqual(rpc.call_args.args[1], "eth_call")
        self.assertEqual(rpc.call_args.args[2][0]["from"], caller)
        self.assertEqual(rpc.call_args.args[2][0]["to"], target)


    def test_post_transaction_state_report_reads_generic_enum_getter(self):
        target = "0x" + "1" * 40
        sender = "0x" + "2" * 40
        record_id = "0x" + "a" * 64
        write_item = {
            "type": "function",
            "name": "registerRecord",
            "inputs": [{"name": "recordId", "type": "bytes32"}],
            "outputs": [],
            "stateMutability": "nonpayable",
        }
        getter = {
            "type": "function",
            "name": "records",
            "inputs": [{"name": "recordId", "type": "bytes32"}],
            "outputs": [
                {
                    "name": "currentState",
                    "type": "uint8",
                    "internalType": "enum Registry.RecordState",
                },
                {"name": "owner", "type": "address"},
            ],
            "stateMutability": "view",
        }
        config = {"target": target, "rpc": "http://127.0.0.1:8545"}
        with patch.object(lk, "effective_rpc", return_value=config["rpc"]), patch.object(
            lk, "cast_output", return_value=(0, "0x" + "01" * 64, "")
        ) as cast, patch.object(
            lk, "decode_abi_output", return_value=("1\n" + sender, None)
        ), patch.object(
            lk, "format_human_abi_return",
            return_value="Returns:\n  current state = accepted (enum value 1) [uint8]\n  owner = " + sender + " [address]",
        ):
            report = lk._post_transaction_state_report(
                config,
                target,
                [write_item, getter],
                write_item,
                [record_id],
                None,
                sender=sender,
                block_number="0x64",
            )

        rendered = "\n".join(report)
        self.assertIn("POST-TRANSACTION STATE", rendered)
        self.assertIn("accepted (enum value 1)", rendered)
        self.assertEqual(cast.call_args.args[0][:5], [
            "cast", "call", target, "records(bytes32)", record_id,
        ])
        self.assertIn("--from", cast.call_args.args[0])
        self.assertIn("--block", cast.call_args.args[0])
        self.assertIn("100", cast.call_args.args[0])
        self.assertIn("--rpc-url", cast.call_args.args[0])

    def test_creation_send_recommends_saved_identifier_lookup(self):
        create = {
            "type": "function",
            "name": "createEscrow",
            "inputs": [{"name": "recipient", "type": "address"}],
            "outputs": [{"name": "escrowId", "type": "bytes32"}],
            "stateMutability": "payable",
        }
        getter = {
            "type": "function",
            "name": "EscrowID",
            "inputs": [{"name": "escrowId", "type": "bytes32"}],
            "outputs": [{"name": "currentstatus", "type": "uint8", "internalType": "enum Escrow.Status"}],
            "stateMutability": "view",
        }
        config = {"target": "0x" + "1" * 40}
        with patch.object(
            lk, "_function_item_for_command", return_value=(create, [create, getter])
        ), patch.object(
            lk, "_related_read_functions", return_value=[getter]
        ):
            recommendations = lk._function_interaction_recommendations(
                "send", ["createEscrow", "0x" + "2" * 40, "--eth", "2"], config
            )

        commands = [command for command, _reason in recommendations]
        self.assertEqual(commands[:3], ["lk receipt", "lk trace", "lk ids"])
        self.assertIn("lk read EscrowID @last", commands)

    def test_transaction_argument_values_decode_receipt_calldata(self):
        item = {
            "type": "function",
            "name": "acceptRecord",
            "inputs": [{"name": "recordId", "type": "bytes32"}],
            "outputs": [],
        }
        tx = {"input": "0x" + "12345678" + "a" * 64}
        with patch.object(lk, "decode_abi_input", return_value="0x" + "a" * 64):
            self.assertEqual(
                lk._transaction_argument_values(item, tx),
                ["0x" + "a" * 64],
            )


    def test_id_alias_can_name_the_latest_saved_identifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            old_root = lk.audit_context.foundry_project_root
            lk.audit_context.foundry_project_root = lambda: root
            try:
                target = "0x" + "1" * 40
                first = "0x" + "a" * 64
                second = "0x" + "b" * 64
                lk._record_identifier_candidates(
                    root,
                    "0x" + "2" * 64,
                    [{"value": first, "type": "bytes32", "label": "Escrow ID", "target": target}],
                )
                lk._record_identifier_candidates(
                    root,
                    "0x" + "3" * 64,
                    [{"value": second, "type": "bytes32", "label": "Escrow ID", "target": target}],
                )
                output = io.StringIO()
                with redirect_stdout(output):
                    result = lk.run_id({"target": target}, ["alias", "@last", "latestEscrow"])

                self.assertEqual(result, 0)
                entries = lk._identifier_book_entries({"target": target})
                self.assertEqual(entries[-1]["value"], second)
                self.assertEqual(entries[-1]["alias"], "latestEscrow")
                self.assertIn("@latestEscrow", output.getvalue())
            finally:
                lk.audit_context.foundry_project_root = old_root

    def test_trace_identifier_is_saved_and_visible_to_lk_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = "0x" + "1" * 40
            tx_hash = "0x" + "2" * 64
            identifier = "0x" + "a" * 64
            config = {"target": target, "wallets": {}, "labels": {}}
            item = {
                "type": "function",
                "name": "createEscrow",
                "stateMutability": "payable",
                "inputs": [{"name": "recipient", "type": "address"}],
                "outputs": [{"name": "escrowId", "type": "bytes32"}],
            }
            trace_result = lk.CommandResult(
                f"    └─ ← [Return] {identifier}",
                0,
            )
            old_root = lk.audit_context.foundry_project_root
            lk.audit_context.foundry_project_root = lambda: root
            try:
                with patch.object(lk, "run_cast", return_value=trace_result), patch.object(
                    lk, "effective_rpc", return_value="http://127.0.0.1:8545"
                ), patch.object(
                    lk, "rpc_json", return_value={
                        "to": target,
                        "from": "0x" + "3" * 40,
                        "input": "0x12345678" + "0" * 64,
                    }
                ), patch.object(
                    lk, "_trace_function_item", return_value=(item, [item])
                ), patch.object(
                    lk.audit_context, "set_latest"
                ), patch.object(
                    lk.audit_context, "record_tool"
                ), patch.object(
                    lk.walkthrough, "_transaction_link", return_value=tx_hash
                ):
                    trace_output = io.StringIO()
                    with redirect_stdout(trace_output):
                        result = lk.run_trace(config, [tx_hash])

                self.assertEqual(result, 0)
                self.assertTrue((root / ".audit" / "evidence" / "identifier-book.json").is_file())
                ids_output = io.StringIO()
                with redirect_stdout(ids_output):
                    ids_result = lk.run_ids(config)
                self.assertEqual(ids_result, 0)
                self.assertIn(identifier, ids_output.getvalue())
                self.assertIn("Escrow ID", ids_output.getvalue())
            finally:
                lk.audit_context.foundry_project_root = old_root

    def test_mapping_accepts_saved_identifier_alias_as_bytes32_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_root = lk.audit_context.foundry_project_root
            lk.audit_context.foundry_project_root = lambda: pathlib.Path(tmp)
            try:
                identifier = "0x" + "a" * 64
                target = "0x" + "1" * 40
                lk._record_identifier_candidates(
                    pathlib.Path(tmp),
                    "0x" + "2" * 64,
                    [{
                        "value": identifier,
                        "type": "bytes32",
                        "label": "Record ID",
                        "function": "createRecord()",
                        "target": target,
                        "alias": "firstRecord",
                    }],
                )
                config = {"target": target}
                computed_slot = "0x" + "b" * 64
                with patch.object(
                    lk, "run_cast",
                    side_effect=[lk.CommandResult(computed_slot, 0), 0],
                ) as run_cast, patch.object(lk, "run_mapping_human_view", return_value=False):
                    result = lk.run_mapping(config, "5", "@firstRecord")
                self.assertEqual(result, 0)
                self.assertEqual(
                    run_cast.call_args_list[0].args[0],
                    ["index", "bytes32", identifier, "5"],
                )
            finally:
                lk.audit_context.foundry_project_root = old_root


    def test_indexed_bytes32_identifier_is_not_mislabelled_as_topic_hash(self):
        event = {
            "type": "event",
            "name": "RecordCreated",
            "inputs": [
                {"name": "recordId", "type": "bytes32", "indexed": True},
            ],
        }
        topic0 = "0x" + "a" * 64
        record_id = "0x" + "b" * 64
        def fake_cast(args, input_text=None):
            if len(args) > 1 and args[1] == "sig-event":
                return 0, topic0, ""
            return 0, record_id, ""
        with patch.object(lk, "cast_output", side_effect=fake_cast):
            with patch("builtins.print") as printed:
                result = lk.decode_event_values(event, "0x", [topic0, record_id])
        rendered = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertEqual(result, 0)
        self.assertIn("Identifier field (recordId): " + record_id, rendered)
        self.assertNotIn("Identifier topic hash", rendered)

    def test_event_identifier_values_are_saved_for_alias_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = "0x" + "1" * 40
            tx_hash = "0x" + "2" * 64
            record_id = "0x" + "b" * 64
            event = {
                "type": "event",
                "name": "RecordCreated",
                "inputs": [{"name": "recordId", "type": "bytes32", "indexed": True}],
            }
            config = {
                "target": target,
                "target_contract": "RecordRegistry",
                "abi_paths": {target: str(root / "abi.json")},
            }
            (root / "abi.json").write_text(json.dumps({"abi": [event]}), encoding="utf-8")
            details = "Indexed recordId: " + record_id + "\nIdentifier field (recordId): " + record_id
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), patch.object(
                lk, "load_abi", return_value=[event]
            ):
                warnings = lk._record_event_identifiers(
                    config,
                    tx_hash,
                    {"address": target},
                    "RecordCreated(bytes32)",
                    details,
                )
                self.assertEqual(warnings, [])
                self.assertEqual(
                    lk._resolve_identifier_reference(config, "@last", "bytes32"),
                    record_id,
                )

    def test_wizard_extracts_and_decodes_transaction_return_value(self):
        config = {
            "target": "0x" + "1" * 40,
            "target_contract": "Example",
            "rpc": "http://127.0.0.1:8545",
            "last_tx": "0x" + "2" * 64,
            "wallets": {},
        }
        item = {
            "type": "function",
            "name": "createEscrow",
            "inputs": [
                {"name": "amount", "type": "uint256"},
                {"name": "recipient", "type": "address"},
            ],
            "outputs": [{"name": "id", "type": "bytes32"}],
        }
        trace = json.dumps({
            "failed": False,
            "returnValue": "aa" * 32,
        })
        decoded = "0x" + "aa" * 32
        with patch.object(lk, "effective_rpc", return_value=config["rpc"]), \
             patch.object(
                 lk,
                 "cast_output",
                 side_effect=[(0, trace, ""), (0, decoded, "")],
             ) as cast:
            result = lk._wizard_transaction_return(config, config["last_tx"], item)

        self.assertEqual(result["raw"], "0x" + "aa" * 32)
        self.assertEqual(result["decoded"], decoded)
        self.assertEqual(cast.call_args_list[0].args[0], [
            "cast", "rpc", "debug_traceTransaction", config["last_tx"],
            "--rpc-url", config["rpc"],
        ])
        self.assertEqual(cast.call_count, 2)

    def test_wizard_delegates_return_reporting_to_the_standard_send_summary(self):
        target = "0x" + "1" * 40
        config = {
            "target": target,
            "target_contract": "Example",
            "rpc": "http://127.0.0.1:8545",
            "wallets": {},
        }
        abi = [{
            "type": "function",
            "name": "createEscrow",
            "inputs": [{"name": "recipient", "type": "address"}],
            "outputs": [{"name": "id", "type": "bytes32"}],
            "stateMutability": "nonpayable",
        }]
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "cast_output", return_value=(0, "0x1234", "")), \
             patch.object(lk, "run_cast", return_value=0) as send, \
             patch.object(lk, "_wizard_transaction_return") as wizard_return, \
             redirect_stdout(io.StringIO()) as output:
            code = lk.run_wizard(
                config,
                ["createEscrow", "0x" + "3" * 40],
            )

        self.assertEqual(code, 0)
        send.assert_called_once_with(
            ["send", "createEscrow(address)", "0x" + "3" * 40, "--confirm"],
            config,
        )
        wizard_return.assert_not_called()
        self.assertIn("LOWKEY / WIZARD", output.getvalue())
        self.assertNotIn("RETURN VALUES", output.getvalue())

    def test_tuple_canonicalization(self):
        self.assertEqual(
            lk.canonical_type({
                "type": "tuple",
                "components": [{"type": "address"}, {"type": "uint256"}],
            }),
            "(address,uint256)",
        )
        self.assertEqual(
            lk.canonical_type({
                "type": "tuple[]",
                "components": [{"type": "address"}, {"type": "uint256[]"}],
            }),
            "(address,uint256[])[]",
        )

    def test_output_signature(self):
        item = {
            "name": "quote",
            "inputs": [{"type": "address"}],
            "outputs": [{"type": "uint256"}, {"type": "bool"}],
        }
        self.assertEqual(
            lk.format_output_signature(item),
            "quote(address)(uint256,bool)",
        )

    def test_overload_matching(self):
        abi = [
            {"type": "function", "name": "foo", "inputs": [{"type": "uint256"}]},
            {"type": "function", "name": "foo", "inputs": [{"type": "address"}]},
        ]
        self.assertEqual(len(lk.matching_functions(abi, "foo")), 2)
        self.assertEqual(len(lk.matching_functions(abi, "foo(uint256)")), 1)

    def test_target_resolution(self):
        first = "0x" + "1" * 40
        second = "0x" + "2" * 40
        config = {
            "target": None,
            "aliases": {"alpha": first, "beta": second},
            "targets": {},
        }
        self.assertEqual(lk.resolve_target_ref(config, "alpha"), first)
        self.assertEqual(lk.resolve_target_ref(config, "1"), first)

    def test_artifact_discovery_honors_configured_foundry_output_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text(
                '[profile.default]\nsrc = "contracts/src"\nout = "forge-artifacts"\n',
                encoding="utf-8",
            )
            artifact_dir = root / "forge-artifacts" / "AaveDIVAWrapper.sol"
            artifact_dir.mkdir(parents=True)
            (artifact_dir / "AaveDIVAWrapper.json").write_text(
                json.dumps({
                    "abi": [],
                    "bytecode": {"object": "0x6000"},
                    "contractName": "AaveDIVAWrapper",
                    "sourceName": "contracts/src/AaveDIVAWrapper.sol",
                }),
                encoding="utf-8",
            )
            paths = lk.artifact_json_files(root)

        self.assertIn(str(artifact_dir / "AaveDIVAWrapper.json"), paths)

    def test_artifact_discovery_keeps_common_defaults_with_custom_foundry_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text(
                '[profile.default]\nout = "forge-artifacts"\n',
                encoding="utf-8",
            )
            default_dir = root / "out" / "Legacy.sol"
            custom_dir = root / "forge-artifacts" / "Current.sol"
            default_dir.mkdir(parents=True)
            custom_dir.mkdir(parents=True)
            (default_dir / "Legacy.json").write_text('{"abi":[]}\n', encoding="utf-8")
            (custom_dir / "Current.json").write_text('{"abi":[]}\n', encoding="utf-8")
            paths = lk.artifact_json_files(root)

        self.assertIn(str(default_dir / "Legacy.json"), paths)
        self.assertIn(str(custom_dir / "Current.json"), paths)
    def test_artifact_discovery_honors_configured_foundry_output_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text(
                '[profile.default]\nsrc = "contracts/src"\nout = "forge-artifacts"\n',
                encoding="utf-8",
            )
            artifact_dir = root / "forge-artifacts" / "AaveDIVAWrapper.sol"
            artifact_dir.mkdir(parents=True)
            (artifact_dir / "AaveDIVAWrapper.json").write_text(
                json.dumps({
                    "abi": [],
                    "bytecode": {"object": "0x6000"},
                    "contractName": "AaveDIVAWrapper",
                    "sourceName": "contracts/src/AaveDIVAWrapper.sol",
                }),
                encoding="utf-8",
            )
            paths = lk.artifact_json_files(root)
        self.assertIn(str(artifact_dir / "AaveDIVAWrapper.json"), paths)
    def test_auto_lab_ignores_dependency_library_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "lib").mkdir()
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")

            (root / "src" / "ConfidencePoolFactory.sol").write_text(
                "pragma solidity ^0.8.20; contract ConfidencePoolFactory { }",
                encoding="utf-8",
            )
            (root / "lib" / "Address.sol").write_text(
                "pragma solidity ^0.8.20; library Address { }",
                encoding="utf-8",
            )

            app_out = root / "out" / "ConfidencePoolFactory.sol"
            lib_out = root / "out" / "Address.sol"
            app_out.mkdir(parents=True)
            lib_out.mkdir(parents=True)
            common_abi = {"abi": [], "bytecode": {"object": "0x6000"}}
            app_artifact = {
                **common_abi,
                "contractName": "ConfidencePoolFactory",
                "sourceName": "src/ConfidencePoolFactory.sol",
            }
            lib_artifact = {
                **common_abi,
                "contractName": "Address",
                "sourceName": "lib/openzeppelin-contracts/contracts/utils/Address.sol",
            }
            (app_out / "ConfidencePoolFactory.json").write_text(json.dumps(app_artifact), encoding="utf-8")
            (lib_out / "Address.json").write_text(json.dumps(lib_artifact), encoding="utf-8")

            chosen = lk.discover_generic_lab_contract(root)

        self.assertIsNotNone(chosen)
        self.assertEqual(chosen[1], "ConfidencePoolFactory")

    def test_artifact_source_name_never_fabricates_src_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "out" / "Address.sol").mkdir(parents=True)
            artifact = {
                "abi": [],
                "bytecode": {"object": "0x6000"},
                "contractName": "Address",
            }
            path = str(root / "out" / "Address.sol" / "Address.json")
            self.assertIsNone(lk.artifact_source_name(artifact, path))

    def test_application_artifact_recovers_missing_source_name_from_project_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "ConfidencePoolFactory.sol").write_text(
                "pragma solidity ^0.8.20; contract ConfidencePoolFactory { }",
                encoding="utf-8",
            )
            (root / "foundry.toml").write_text(
                '[profile.default]\\nsrc = "src"\\n',
                encoding="utf-8",
            )
            artifact = {
                "abi": [],
                "bytecode": {"object": "0x6000"},
                "contractName": "ConfidencePoolFactory",
            }
            path = root / "out" / "ConfidencePoolFactory.sol" / "ConfidencePoolFactory.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(artifact), encoding="utf-8")

            self.assertEqual(
                lk.artifact_source_name(artifact, str(path), root),
                "src/ConfidencePoolFactory.sol",
            )
            self.assertTrue(lk.artifact_is_project_application(root, str(path), artifact))

    def test_application_artifact_requires_existing_source_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "foundry.toml").write_text('[profile.default]\\nsrc = "src"\\n', encoding="utf-8")
            artifact = {
                "abi": [],
                "bytecode": {"object": "0x6000"},
                "contractName": "Address",
                "sourceName": "src/Address.sol",
            }
            path = root / "out" / "Address.sol" / "Address.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(artifact), encoding="utf-8")
            self.assertFalse(lk.artifact_is_project_application(root, str(path), artifact))

    def test_project_context_rejects_stale_dependency_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "lib").mkdir()
            (root / "out" / "ConfidencePoolFactory.sol").mkdir(parents=True)
            (root / "out" / "Address.sol").mkdir(parents=True)
            (root / "foundry.toml").write_text('[profile.default]\\nsrc = "src"\\n', encoding="utf-8")

            (root / "src" / "ConfidencePoolFactory.sol").write_text(
                "pragma solidity ^0.8.20; contract ConfidencePoolFactory { }",
                encoding="utf-8",
            )
            (root / "lib" / "Address.sol").write_text(
                "pragma solidity ^0.8.20; library Address { }",
                encoding="utf-8",
            )

            app_artifact = {
                "abi": [],
                "bytecode": {"object": "0x6000"},
                "contractName": "ConfidencePoolFactory",
                "sourceName": "src/ConfidencePoolFactory.sol",
            }
            lib_artifact = {
                "abi": [],
                "bytecode": {"object": "0x6000"},
                "contractName": "Address",
                "sourceName": "lib/openzeppelin-contracts/contracts/utils/Address.sol",
            }
            (root / "out" / "ConfidencePoolFactory.sol" / "ConfidencePoolFactory.json").write_text(
                json.dumps(app_artifact), encoding="utf-8"
            )
            (root / "out" / "Address.sol" / "Address.json").write_text(
                json.dumps(lib_artifact), encoding="utf-8"
            )

            stale = "0x" + "a" * 40
            lk.audit_context.set_target(
                root,
                address=stale,
                contract="Address",
                artifact=str(root / "out" / "Address.sol" / "Address.json"),
                source="project-lab",
            )

            self.assertIsNone(lk.project_context_target(root))
            config = {"target": stale, "target_contract": "Address", "aliases": {}, "targets": {}, "abi_paths": {}, "rpc": None}
            with patch.object(lk, "discover_audit_target_contract", return_value=None),                  patch.object(lk, "_live_target_candidate", return_value=None),                  patch.object(lk, "discover_deployments", return_value=[]):
                self.assertIsNone(lk._bootstrap_audit_target(config, root, allow_deploy=False))

    def test_live_target_candidate_ignores_dependency_aliases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "lib").mkdir()
            (root / "out" / "ConfidencePoolFactory.sol").mkdir(parents=True)
            (root / "out" / "Address.sol").mkdir(parents=True)
            (root / "foundry.toml").write_text('[profile.default]\\nsrc = "src"\\n', encoding="utf-8")
            (root / "src" / "ConfidencePoolFactory.sol").write_text(
                "pragma solidity ^0.8.20; contract ConfidencePoolFactory { }",
                encoding="utf-8",
            )
            (root / "lib" / "Address.sol").write_text(
                "pragma solidity ^0.8.20; library Address { }",
                encoding="utf-8",
            )

            app = {
                "abi": [], "bytecode": {"object": "0x6000"},
                "contractName": "ConfidencePoolFactory",
                "sourceName": "src/ConfidencePoolFactory.sol",
            }
            dep = {
                "abi": [], "bytecode": {"object": "0x6000"},
                "contractName": "Address",
                "sourceName": "lib/openzeppelin-contracts/contracts/utils/Address.sol",
            }
            (root / "out" / "ConfidencePoolFactory.sol" / "ConfidencePoolFactory.json").write_text(
                json.dumps(app), encoding="utf-8"
            )
            (root / "out" / "Address.sol" / "Address.json").write_text(
                json.dumps(dep), encoding="utf-8"
            )

            config = {
                "aliases": {
                    "Address": "0x" + "1" * 40,
                    "ConfidencePoolFactory": "0x" + "2" * 40,
                },
                "targets": {},
                "abi_paths": {
                    "0x" + "2" * 40: str(root / "out" / "ConfidencePoolFactory.sol" / "ConfidencePoolFactory.json"),
                },
                "project_target_registry": {
                    str(root): {
                        "ConfidencePoolFactory": {
                            "address": "0x" + "2" * 40,
                            "artifact": str(root / "out" / "ConfidencePoolFactory.sol" / "ConfidencePoolFactory.json"),
                            "explicit": True,
                        }
                    }
                },
            }
            with patch.object(lk, "anvil_rpc_info", return_value={"url": "http://127.0.0.1:8545"}), \
                 patch.object(
                     lk,
                     "cast_output",
                     side_effect=lambda args: (0, "0x6000", "") if len(args) > 2 and args[2] in config["aliases"].values() else (1, "", ""),
                 ):
                candidate = lk._live_target_candidate(
                    config,
                    root,
                    "ConfidencePoolFactory",
                )

            self.assertIsNotNone(candidate)
            self.assertEqual(candidate["contract"], "ConfidencePoolFactory")


    @patch.object(lk, "_validate_project_lab_target", return_value=("CanonicalTarget", "/tmp/CanonicalTarget.json", None))
    @patch.object(lk, "run_foundry")
    def test_project_lab_lowkey_target_wins_over_system_markers(
        self,
        run_foundry,
        validate_target,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            script = root / "script" / "LocalAudit.s.sol"
            script.parent.mkdir(parents=True, exist_ok=True)
            script.write_text(
                "pragma solidity ^0.8.20; contract LocalAudit { function run() external {} }",
                encoding="utf-8",
            )

            canonical = "0x" + "1" * 40
            factory = "0x" + "2" * 40
            pool = "0x" + "3" * 40
            run_foundry.return_value = lk.CommandResult(
                "\n".join([
                    f"LOWKEY_TARGET {canonical}",
                    f"LOWKEY_FACTORY {factory}",
                    f"LOWKEY_POOL {pool}",
                ]),
                0,
            )

            config = {
                "actor": None,
                "wallets": {},
                "labels": {},
                "aliases": {},
                "targets": {},
                "abi_paths": {},
            }

            with patch.object(
                lk, "anvil_rpc_info",
                return_value={"url": "http://127.0.0.1:8545", "chain_id": 31337},
            ), patch.dict(lk.os.environ, {"LOWKEY_NONINTERACTIVE_DEPLOY": "1"}), patch.object(
                lk, "auto_abi_path", return_value=None
            ), patch.object(
                lk, "_current_deployment_network_identity", return_value={
                    "project_id": "unit-test-project",
                    "project_root": str(root.resolve()),
                    "network_session_id": "unit-test-managed-session",
                    "session_kind": "managed-anvil",
                    "reuse_permitted": True,
                    "chain_id": 31337,
                    "genesis_hash": "0x" + "ab" * 32,
                    "identity_block_hash": "0x" + "ab" * 32,
                    "identity_block_number": 0,
                    "rpc_fingerprint": "sha256:unit-test",
                    "rpc_origin": "http://127.0.0.1:8545",
                }
            ):
                with patch.object(
                    lk,
                    "derive_default_anvil_key",
                    return_value="0x" + "4" * 64,
                ):
                    with patch.object(lk, "set_lab_target"):
                        result = lk.run_project_lab_script(
                            config,
                            root,
                            str(script),
                            "http://127.0.0.1:8545",
                            ["0x" + "5" * 40],
                            "0x" + "4" * 64,
                        )

            self.assertEqual(result, 0)
            self.assertEqual(validate_target.call_args.args[3], canonical)
            self.assertEqual(config["lab_system"]["factory"], factory)
            self.assertEqual(config["lab_system"]["pool"], pool)
            self.assertEqual(config["lab_system"]["target"], canonical)

    @patch.object(lk, "run_cast")
    @patch.object(lk, "run_foundry")
    @patch.object(lk, "derive_default_anvil_key", return_value="0x" + "1" * 64)
    @patch.object(
        lk,
        "anvil_rpc_info",
        return_value={
            "url": "http://127.0.0.1:8545",
            "chain_id": 31337,
            "accounts": [
                "0x" + "2" * 40,
                "0x" + "3" * 40,
            ],
        },
    )
    @patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545")
    @patch.object(lk, "actor_display", return_value="lab-deployer")
    def test_project_lab_script_lets_forge_auto_select_single_script(
        self,
        _actor_display,
        _rpc,
        _anvil,
        _key,
        run_foundry,
        run_cast,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text(
                '[profile.default]\nsrc = "src"\n',
                encoding="utf-8",
            )
            script = root / "script" / "LowkeyAutoConfidencePoolLab.s.sol"
            script.parent.mkdir(parents=True)
            script.write_text("contract LowkeyAutoConfidencePoolLab {}", encoding="utf-8")

            run_foundry.return_value = lk.CommandResult(
                "LOWKEY_TARGET 0x" + "4" * 40,
                0,
            )
            run_cast.return_value = lk.CommandResult("0x6000", 0)

            config = {
                "actor": None,
                "wallets": {},
                "labels": {},
                "aliases": {},
                "targets": {},
                "abi_paths": {},
            }
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "auto_abi_path", return_value=None), \
                 patch.dict(lk.os.environ, {"LOWKEY_NONINTERACTIVE_DEPLOY": "1"}), \
                 patch.object(lk, "_current_deployment_network_identity", return_value={
                    "project_id": "unit-test-project",
                    "project_root": str(root.resolve()),
                    "network_session_id": "unit-test-managed-session",
                    "session_kind": "managed-anvil",
                    "reuse_permitted": True,
                    "chain_id": 31337,
                    "genesis_hash": "0x" + "ab" * 32,
                    "identity_block_hash": "0x" + "ab" * 32,
                    "identity_block_number": 0,
                    "rpc_fingerprint": "sha256:unit-test",
                    "rpc_origin": "http://127.0.0.1:8545",
                }), \
                 patch.object(lk, "set_lab_target"):
                result = lk.run_project_lab_script(
                    config,
                    root,
                    str(script),
                    "http://127.0.0.1:8545",
                    [
                        "0x" + "2" * 40,
                        "0x" + "3" * 40,
                    ],
                    "0x" + "1" * 64,
                )

        self.assertEqual(result, 0)
        command = run_foundry.call_args.args[0]
        self.assertEqual(command[:2], ["script", "script/LowkeyAutoConfidencePoolLab.s.sol"])
        self.assertNotIn("script/LowkeyAutoConfidencePoolLab.s.sol:LowkeyAutoConfidencePoolLab", command)

    def test_promoted_test_fixture_is_generated_from_project_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            test_path = root / "test" / "PoolHarness.t.sol"
            test_path.parent.mkdir(parents=True, exist_ok=True)
            test_path.write_text(
                """
pragma solidity ^0.8.20;
contract PoolHarness {
    function setUp() public {}
    function createPool() internal returns (address newPool, bytes memory args) {
        newPool = address(new Pool());
        args = "";
    }
}
contract Pool {
    uint256 public value = 1;
}
""",
                encoding="utf-8",
            )
            fixture = lk.discover_local_lab_fixture(root, "Pool")
            self.assertIsNotNone(fixture)
            self.assertEqual(fixture["contract"], "PoolHarness")
            self.assertEqual(fixture["create_function"], "createPool")
            self.assertTrue(fixture["tuple_return"])

            script = lk._generate_test_fixture_lab_script(root, fixture)
            self.assertTrue(pathlib.Path(script).is_file())
            content = pathlib.Path(script).read_text(encoding="utf-8")
            self.assertIn("is PoolHarness", content)
            self.assertIn("(target, ) = createPool();", content)
            self.assertIn("LOWKEY_TARGET", content)

    def test_walkthrough_failure_diagnosis_is_crash_safe(self):
        import pathlib
        model = lk.walkthrough.ContractModel(
            name="Fixture",
            source="src/Fixture.sol",
            artifact="out/Fixture.sol/Fixture.json",
            abi=[],
        )
        step = lk.walkthrough.Step(
            1, "Alice", "Fixture", "0x" + "1" * 40,
            "ping()", [],
        )
        with patch.object(
            lk.walkthrough,
            "_diagnose_argument_contracts",
            side_effect=TypeError("unexpected keyword argument"),
        ), patch.object(
            lk.walkthrough,
            "_probe_source_guards",
            return_value=(None, ["source guard: none"]),
        ), patch.object(
            lk.walkthrough,
            "_read_zero_address_diagnostics",
            return_value=(None, []),
        ), patch.object(
            lk.walkthrough,
            "_source_guard_lines",
            return_value=["source guard: none"],
        ), patch.object(
            lk.walkthrough,
            "_cmd",
            return_value=(1, "", "cannot encode"),
        ):
            origin, diagnostics = lk.walkthrough._diagnose_failed_call(
                pathlib.Path("/tmp"),
                "http://127.0.0.1:8545",
                step,
                model,
                [model],
                "0x" + "2" * 40,
            )
        self.assertIsNone(origin)
        self.assertTrue(any("dependency diagnosis unavailable" in item for item in diagnostics))
        self.assertTrue(any("could not encode" in item for item in diagnostics))

    def test_walkthrough_vyper_layout_normalization(self):
        layout = {
            "storage_layout": {
                "owner": {"type": "address", "slot": 0},
                "count": {"type": "uint256", "slot": 1},
            }
        }
        normalized = lk.walkthrough._normalize_vyper_layout(layout)
        self.assertEqual(
            normalized["storage"],
            [
                {"label": "owner", "slot": "0", "type": "address", "offset": 0},
                {"label": "count", "slot": "1", "type": "uint256", "offset": 0},
            ],
        )

    def test_walkthrough_maps_source_name_less_foundry_artifact_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "out" / "EthEscrow.sol").mkdir(parents=True)
            (root / "src" / "EthEscrow.sol").write_text(
                "pragma solidity ^0.8.20; contract Escrow { function ping() external {} }",
                encoding="utf-8",
            )
            artifact = {
                "contractName": "Escrow",
                "abi": [
                    {
                        "type": "function",
                        "name": "ping",
                        "inputs": [],
                        "outputs": [],
                        "stateMutability": "nonpayable",
                    }
                ],
                "bytecode": "0x6000",
                "deployedBytecode": "0x6000",
            }
            (root / "out" / "EthEscrow.sol" / "Escrow.json").write_text(
                json.dumps(artifact), encoding="utf-8"
            )
            models = lk.walkthrough._artifact_models(root)
        self.assertEqual(len(models), 1)
        self.assertEqual(models[0].name, "Escrow")
        self.assertEqual(models[0].source, "src/EthEscrow.sol")

    def test_walkthrough_accepts_hardhat_style_artifact_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "contracts").mkdir()
            (root / "artifacts" / "contracts" / "Vault.sol").mkdir(parents=True)
            (root / "contracts" / "Vault.sol").write_text(
                "pragma solidity ^0.8.20; contract Vault { uint256 public value; function ping(uint256 x) external { value=x; } }",
                encoding="utf-8",
            )
            artifact = {
                "_format": "hh-sol-artifact-1",
                "contractName": "Vault",
                "sourceName": "contracts/Vault.sol",
                "abi": [
                    {
                        "type": "function",
                        "name": "ping",
                        "inputs": [{"name": "x", "type": "uint256"}],
                        "outputs": [],
                        "stateMutability": "nonpayable",
                    }
                ],
                "bytecode": "0x6000",
                "deployedBytecode": "0x6000",
            }
            path = root / "artifacts" / "contracts" / "Vault.sol" / "Vault.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            models = lk.walkthrough._artifact_models(root)
        self.assertEqual(len(models), 1)
        self.assertEqual(models[0].name, "Vault")
        self.assertEqual(models[0].source, "contracts/Vault.sol")

    def test_walkthrough_generic_deploy_uses_cast_create_option_order(self):
        model = lk.walkthrough.ContractModel(
            name="Counter",
            source="contracts/Counter.vy",
            artifact=".audit/walkthrough/vyper/Counter.json",
            abi=[],
            kind="vyper",
        )
        actor = lk.walkthrough.Actor("Alice", "0x" + "1" * 40, 0)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            artifact = root / model.artifact
            artifact.parent.mkdir(parents=True)
            artifact.write_text(json.dumps({
                "bytecode": {"object": "0x60006000556000"},
                "abi": [],
            }), encoding="utf-8")
            calls = []
            def fake_cmd(args, cwd=None, timeout=30):
                calls.append(args)
                return 0, "Transaction hash: " + "0x" + "2" * 64, ""
            with patch.object(lk.walkthrough, "_cmd", side_effect=fake_cmd),                  patch.object(lk.walkthrough, "_actor_rpc_setup"),                  patch.object(
                     lk.walkthrough, "_receipt",
                     return_value={"contractAddress": "0x" + "3" * 40},
                 ):
                address, reason = lk.walkthrough._deploy_generic_local_target(
                    root, "http://127.0.0.1:8545", model, [actor]
                )
        self.assertEqual(address, "0x" + "3" * 40)
        self.assertIsNone(reason)
        self.assertEqual(calls[0][0:2], ["cast", "send"])
        self.assertIn("--create", calls[0])
        self.assertLess(calls[0].index("--rpc-url"), calls[0].index("--create"))
        self.assertLess(calls[0].index("--create"), calls[0].index("0x60006000556000"))

    def test_generic_lab_never_promotes_cast_sender_as_deployment_target(self):
        sender = "0x" + "1" * 40
        deployed = "0x" + "3" * 40
        tx_hash = "0x" + "2" * 64

        artifact = {
            "contractName": "Fallback",
            "abi": [],
            "bytecode": {"object": "0x6000"},
        }

        completed = subprocess.CompletedProcess(
            ["cast", "send"],
            0,
            stdout=f"transactionHash: {tx_hash}\nfrom: {sender}\n",
            stderr="",
        )

        def fake_cast(args):
            if args[:2] == ["cast", "receipt"]:
                return 0, json.dumps({"contractAddress": deployed}), ""
            if args[:2] == ["cast", "code"]:
                address = args[2]
                return (0, "0x6000", "") if address.lower() == deployed.lower() else (0, "0x", "")
            return 1, "", "unexpected cast call"

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            managed_identity = {
                "project_id": "project-1", "network_session_id": "session-1",
                "chain_id": 31337, "identity_block_hash": "0x" + "aa" * 32,
                "genesis_hash": "0x" + "aa" * 32, "rpc_fingerprint": "f" * 64,
                "rpc_origin": "http://127.0.0.1:8545", "reuse_permitted": True,
            }
            with patch.object(lk.subprocess, "run", return_value=completed), \
                 patch.object(lk, "cast_output", side_effect=fake_cast), \
                 patch.object(lk, "_current_deployment_network_identity", return_value=managed_identity), \
                 patch.object(lk, "_record_operation_impact"), \
                 patch.object(
                     lk, "_lab_review_deployment", return_value="deploy"
                 ) as review:
                address, reason = lk._deploy_artifact_locally(
                    {}, root, "http://127.0.0.1:8545",
                    [sender], artifact, [], network_identity=managed_identity,
                )

        review.assert_called_once()
        self.assertEqual(address, deployed)
        self.assertIsNone(reason)

    def test_walkthrough_vyper_replay_is_not_solidity_script(self):
        model = lk.walkthrough.ContractModel(
            name="Counter",
            source="contracts/Counter.vy",
            artifact=".audit/walkthrough/vyper/Counter.json",
            abi=[{
                "type": "function",
                "name": "increment",
                "inputs": [{"name": "value", "type": "uint256"}],
                "outputs": [],
                "stateMutability": "nonpayable",
            }],
            functions=["increment(uint256)"],
            kind="vyper",
        )
        step = lk.walkthrough.Step(
            1, "Alice", model.name, "0x" + "1" * 40,
            "increment(uint256)", [1], status="success",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = lk.walkthrough._generate_replay_script(
                root, model, step.address, [step]
            )
            self.assertTrue(path.name.endswith(".sh"))
            content = path.read_text(encoding="utf-8")
            self.assertIn('cast send "$TARGET"', content)
            self.assertIn("increment(uint256)", content)

    def test_walkthrough_infers_payable_value_from_msg_value_equality(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "src"
            src.mkdir(parents=True)
            source = src / "Vault.sol"
            source.write_text(
                "pragma solidity ^0.8.20;\\n"
                "contract Vault {\\n"
                "    function deposit(uint256 amount) external payable {\\n"
                "        require(amount == msg.value, 'attach eth');\\n"
                "    }\\n"
                "}\\n",
                encoding="utf-8",
            )
            model = lk.walkthrough.ContractModel(
                name="Vault",
                source="src/Vault.sol",
                artifact="out/Vault.sol/Vault.json",
                abi=[{
                    "type": "function",
                    "name": "deposit",
                    "inputs": [{"name": "amount", "type": "uint256"}],
                    "outputs": [],
                    "stateMutability": "payable",
                }],
            )
            fn = model.abi[0]
            self.assertEqual(
                lk.walkthrough._value_for(fn, model=model, root=root, args=[10**18]),
                10**18,
            )

    def test_walkthrough_transaction_evidence_is_clickable_and_confirmable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            tx_hash = "0x" + "1" * 64
            step = lk.walkthrough.Step(
                1,
                "Alice",
                "Fixture",
                "0x" + "2" * 40,
                "deposit(uint256)",
                [123],
                value_wei=123,
                status="success",
                tx_hash=tx_hash,
                calldata="0xdeadbeef",
            )
            receipt = {
                "status": "0x1",
                "blockNumber": "0x2a",
                "gasUsed": "0x5208",
            }
            transaction = {
                "hash": tx_hash,
                "from": "0x" + "3" * 40,
                "to": step.address,
                "value": hex(123),
                "nonce": "0x1",
                "gas": "0x100000",
                "input": "0xdeadbeef",
                "blockNumber": "0x2a",
            }
            with patch.object(lk.walkthrough, "_rpc_call", return_value=transaction):
                page = lk.walkthrough._write_transaction_evidence(
                    root, "http://127.0.0.1:8545", step, receipt
                )
            self.assertIsNotNone(page)
            self.assertTrue(pathlib.Path(page).is_file())
            content = pathlib.Path(page).read_text(encoding="utf-8")
            self.assertIn(tx_hash, content)
            self.assertIn("CONFIRMED / SUCCESS", content)
            self.assertIn("cast tx " + tx_hash, content)
            link = lk.walkthrough._transaction_link(root, tx_hash)
            self.assertIn("\x1b]8;;file://", link)
            self.assertIn("transactions/" + tx_hash + ".html", link)

    def test_walkthrough_empty_revert_explains_contract_argument(self):
        model = lk.walkthrough.ContractModel(
            name="Factory",
            source="src/Factory.sol",
            artifact="out/Factory.sol/Factory.json",
            abi=[{
                "type": "function",
                "name": "create",
                "inputs": [{"name": "agreement", "type": "address"}],
                "outputs": [],
                "stateMutability": "nonpayable",
            }],
            calls=[{
                "kind": "cross-contract",
                "from": "create",
                "to_contract": "IAgreement",
                "to_function": "owner()",
                "via": "agreement",
                "interface": "IAgreement",
            }],
        )
        agreement = "0x" + "2" * 40
        step = lk.walkthrough.Step(
            1, "Alice", "Factory", "0x" + "3" * 40,
            "create(address)", [agreement],
        )
        with patch.object(lk.walkthrough, "_runtime_code", return_value="0x"):
            origin, diagnostics = lk.walkthrough._diagnose_argument_contracts(
                "http://127.0.0.1:8545", step, model
            )
        self.assertIsNotNone(origin)
        self.assertTrue(any("no contract code" in item for item in diagnostics))

    def test_walkthrough_function_story_keeps_function_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "src"
            src.mkdir(parents=True)
            source = src / "Factory.sol"
            source.write_text(
                "pragma solidity ^0.8.20;\ncontract Factory {\n    function create(address) external {}\n}\n",
                encoding="utf-8",
            )
            model = lk.walkthrough.ContractModel(
                name="Factory",
                source="src/Factory.sol",
                artifact="out/Factory.sol/Factory.json",
                abi=[{
                    "type": "function",
                    "name": "create",
                    "inputs": [{"name": "recipient", "type": "address"}],
                    "outputs": [],
                }],
                function_locations={"create": 3},
            )
            step = lk.walkthrough.Step(
                1, "Alice", "Factory", "0x" + "1" * 40,
                "create(address)", ["0x" + "2" * 40],
            )
            rendered = lk.walkthrough._render_interaction_graph_full(
                root, step,
                [lk.walkthrough.Actor("Alice", "0x" + "2" * 40, 0)],
                model, [model], False,
            )
            self.assertIn("create(Alice)", rendered)
            self.assertIn("\x1b]8;;", rendered)

    def test_walkthrough_source_target_uses_vscode_when_editor_is_available(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "src" / "Vault.sol"
            source.parent.mkdir(parents=True)
            source.write_text("contract Vault {}", encoding="utf-8")
            with patch.dict(os.environ, {"LOWKEY_EDITOR_LINK": "vscode"}, clear=False):
                target = lk.walkthrough._source_target(root, "src/Vault.sol", 12)
            self.assertTrue(target.startswith("vscode://file/"))
            self.assertTrue(target.endswith(":12"))

    def test_walkthrough_source_target_file_fallback_is_portable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "src" / "Vault With Space.sol"
            source.parent.mkdir(parents=True)
            source.write_text("contract Vault {}", encoding="utf-8")
            with patch.dict(os.environ, {"LOWKEY_EDITOR_LINK": "file"}, clear=False):
                target = lk.walkthrough._source_target(root, "src/Vault With Space.sol", 12)
            self.assertTrue(target.startswith("file://"))
            self.assertIn("Vault%20With%20Space.sol", target)
            self.assertNotIn("#L12", target)

    def test_parse_lab_system(self):
        output = "\n".join([
            "LOWKEY_TARGET 0x" + "1" * 40,
            "LOWKEY_FACTORY 0x" + "2" * 40,
            "LOWKEY_STAKE_TOKEN: 0x" + "3" * 40,
            "LOWKEY_BOB 0x" + "4" * 40,
        ])
        parsed = lk.parse_lab_system(output)
        self.assertEqual(parsed["factory"], "0x" + "2" * 40)
        self.assertEqual(parsed["stake_token"], "0x" + "3" * 40)
        self.assertEqual(parsed["bob"], "0x" + "4" * 40)

    def test_walkthrough_human_action_describes_asset_flow(self):
        step = lk.walkthrough.Step(
            1, "Alice", "ConfidencePool", "0x" + "1" * 40,
            "stake(uint256)", [10**18],
        )
        lines = lk.walkthrough._friendly_action(
            step,
            [lk.walkthrough.Actor("Alice", "0x" + "2" * 40, 0)],
        )
        rendered = "\n".join(lines)
        self.assertIn("Alice", rendered)
        self.assertIn("token flow", rendered)
        self.assertIn("ConfidencePool", rendered)

    def test_walkthrough_story_connects_steps_vertically(self):
        steps = [
            lk.walkthrough.Step(1, "Alice", "ConfidencePool", "0x" + "1" * 40,
                                "stake(uint256)", [1], status="success"),
            lk.walkthrough.Step(2, "Bob", "ConfidencePool", "0x" + "1" * 40,
                                "withdraw()", [], status="blocked", error="Not ready"),
        ]
        rendered = lk.walkthrough._render_protocol_story(
            pathlib.Path.cwd(),
            steps, steps[-1],
            [lk.walkthrough.Actor("Alice", "0x" + "2" * 40, 0),
             lk.walkthrough.Actor("Bob", "0x" + "3" * 40, 1)],
            [],
            False,
        )
        self.assertIn("FUNCTION 01", rendered)
        self.assertIn("FUNCTION 02", rendered)
        self.assertIn("▼", rendered)
        self.assertIn("token flow", rendered)
        self.assertIn("Not ready", rendered)

    def test_walkthrough_decodes_project_custom_error(self):
        model = lk.walkthrough.ContractModel(
            name="ConfidencePoolFactory",
            source="src/ConfidencePoolFactory.sol",
            artifact="out/ConfidencePoolFactory.sol/ConfidencePoolFactory.json",
            abi=[{
                "type": "error",
                "name": "StakeTokenNotAllowed",
                "inputs": [],
            }],
        )
        with patch.object(lk.walkthrough, "_cmd", return_value=(0, "0x5e0ff495", "")):
            decoded = lk.walkthrough._decode_custom_error(
                'server returned error data: "0x5e0ff495"', [model]
            )
        self.assertEqual(decoded, "StakeTokenNotAllowed()")

    def test_walkthrough_uninitialized_initializer_is_rejected(self):
        model = lk.walkthrough.ContractModel(
            name="ConfidencePoolFactory",
            source="src/ConfidencePoolFactory.sol",
            artifact="out/ConfidencePoolFactory.sol/ConfidencePoolFactory.json",
            abi=[
                {
                    "type": "function",
                    "name": "initialize",
                    "stateMutability": "nonpayable",
                    "inputs": [],
                    "outputs": [],
                },
                {
                    "type": "function",
                    "name": "owner",
                    "stateMutability": "view",
                    "inputs": [],
                    "outputs": [{"type": "address"}],
                },
                {
                    "type": "function",
                    "name": "safeHarborRegistry",
                    "stateMutability": "view",
                    "inputs": [],
                    "outputs": [{"type": "address"}],
                },
            ],
        )
        zero = "0x" + "0" * 40
        with patch.object(lk.walkthrough, "_runtime_code", return_value="0x6001"), \
             patch.object(lk.walkthrough, "_artifact_runtime_code", return_value="0x6002"), \
             patch.object(lk.walkthrough, "_cmd", return_value=(0, zero, "")):
            ok, reason = lk.walkthrough._target_is_live_instance(
                pathlib.Path("/tmp"), "http://127.0.0.1:8545", "0x" + "1" * 40, model
            )
        self.assertFalse(ok)
        self.assertIn("unset", reason)

    def test_walkthrough_interface_maps_to_concrete_first_party_implementation(self):
        pool = lk.walkthrough.ContractModel(
            name="ConfidencePool",
            source="src/ConfidencePool.sol",
            artifact="out/ConfidencePool.sol/ConfidencePool.json",
            bases=["IConfidencePool"],
            imports=["src/interfaces/IConfidencePool.sol"],
        )
        factory = lk.walkthrough.ContractModel(
            name="ConfidencePoolFactory",
            source="src/ConfidencePoolFactory.sol",
            artifact="out/ConfidencePoolFactory.sol/ConfidencePoolFactory.json",
            bases=["IConfidencePoolFactory"],
            imports=["src/interfaces/IConfidencePoolFactory.sol", "src/interfaces/IConfidencePool.sol"],
        )
        mapping = lk.walkthrough._implementation_mapping([pool, factory])
        self.assertEqual(mapping["IConfidencePool"], "ConfidencePool")

    def test_walkthrough_create_pool_story_explains_protocol_flow(self):
        step = lk.walkthrough.Step(
            1,
            "Alice",
            "ConfidencePoolFactory",
            "0x" + "1" * 40,
            "createPool(address,address,uint256,uint256,address,address[])",
            ["0x" + "2" * 40, "0x" + "3" * 40, 123, 10**18, "0x" + "4" * 40, ["0x" + "2" * 40]],
        )
        actor_list = [
            lk.walkthrough.Actor("Alice", "0x" + "2" * 40, 0),
            lk.walkthrough.Actor("Bob", "0x" + "3" * 40, 1),
        ]
        rendered = "\n".join(lk.walkthrough._friendly_action(step, actor_list))
        self.assertIn("factory checks", rendered)
        self.assertIn("child pool", rendered)
        self.assertIn("initialized", rendered)

    def test_walkthrough_function_link_uses_vscode_source_target(self):
        model = lk.walkthrough.ContractModel(
            name="ConfidencePoolFactory",
            source="src/ConfidencePoolFactory.sol",
            artifact="out/ConfidencePoolFactory.sol/ConfidencePoolFactory.json",
            function_locations={"setStakeTokenAllowed": 142},
        )
        step = lk.walkthrough.Step(
            1, "Alice", model.name, "0x" + "1" * 40,
            "setStakeTokenAllowed(address,bool)", ["0x" + "2" * 40, True],
        )
        old = os.environ.get("VSCODE_PID")
        os.environ["VSCODE_PID"] = "1"
        try:
            rendered = lk.walkthrough._render_interaction_graph(
                pathlib.Path("/tmp/project"), step, [], model, [model], False
            )
        finally:
            if old is None:
                os.environ.pop("VSCODE_PID", None)
            else:
                os.environ["VSCODE_PID"] = old
        self.assertIn("vscode://file/", rendered)
        self.assertIn("setStakeTokenAllowed", rendered)

    def test_local_lab_fixture_discovery_prefers_requested_project_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            test_root = root / "test"
            test_root.mkdir(parents=True)
            (test_root / "Other.t.sol").write_text(
                "pragma solidity ^0.8.20; contract OtherTest { function setUp() public {} function createPool() internal returns (address) { return address(0); } }",
                encoding="utf-8",
            )
            (test_root / "Target.t.sol").write_text(
                "pragma solidity ^0.8.20; contract TargetHarness { function setUp() public {} function createPool() internal returns (address) { return address(0); } }",
                encoding="utf-8",
            )
            fixture = lk.discover_local_lab_fixture(root, "TargetHarness")
            self.assertIsNotNone(fixture)
            self.assertEqual(fixture["contract"], "TargetHarness")

    def test_bootstrap_does_not_reuse_saved_target_without_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "out" / "ConfidencePool.sol").mkdir(parents=True)
            (root / "foundry.toml").write_text(
                '[profile.default]\nsrc = "src"\n',
                encoding="utf-8",
            )
            source = root / "src" / "ConfidencePool.sol"
            source.write_text(
                "pragma solidity ^0.8.20; contract ConfidencePool { function initialize() external {} }",
                encoding="utf-8",
            )
            artifact = root / "out" / "ConfidencePool.sol" / "ConfidencePool.json"
            artifact.write_text(
                json.dumps({
                    "contractName": "ConfidencePool",
                    "sourceName": "src/ConfidencePool.sol",
                    "abi": [{
                        "type": "function", "name": "initialize",
                        "stateMutability": "nonpayable", "inputs": [], "outputs": []
                    }],
                    "bytecode": {"object": "0x6000"},
                }),
                encoding="utf-8",
            )

            address = "0x" + "a" * 40
            lk.audit_context.set_target(
                root,
                address=address,
                contract="ConfidencePool",
                artifact=str(artifact),
                source="project-lab",
            )
            config = {
                "target": address,
                "target_contract": "ConfidencePool",
                "rpc": None,
                "aliases": {},
                "targets": {},
                "abi_paths": {},
            }

            with patch.object(lk, "discover_audit_target_contract", return_value="ConfidencePool"),                  patch.object(lk, "_live_target_candidate", return_value=None),                  patch.object(lk, "discover_deployments", return_value=[]),                  patch.object(lk, "run_lab", return_value=0) as run_lab:
                result = lk._bootstrap_audit_target(config, root, allow_deploy=True)

            run_lab.assert_called_once_with(config, [])
            self.assertIsNone(result)

    def test_target_named_deployment_auto_selects_matching_broadcast(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            broadcast=root/"broadcast"
            out=root/"out"/"EthEscrow.s.sol"/"EscrowContract"
            broadcast.mkdir(parents=True)
            out.mkdir(parents=True)
            payload={
                "transactions":[
                    {
                        "transactionType":"CREATE",
                        "contractName":"Escrow",
                        "contractAddress":"0x"+"e"*40,
                        "hash":"0x"+"1"*64,
                    }
                ]
            }
            (broadcast/"EthEscrow.s.sol"/"31337").mkdir(parents=True)
            (broadcast/"EthEscrow.s.sol"/"31337"/"run-latest.json").write_text(json.dumps(payload),encoding="utf-8")
            artifact={"contractName":"Escrow","abi":[]}
            artifact_path=out/"Escrow.json"
            artifact_path.write_text(json.dumps(artifact),encoding="utf-8")
            old=os.getcwd()
            os.chdir(root)
            try:
                config={"target":None,"aliases":{},"targets":{},"abi_paths":{},"rpc":None}
                with patch.object(lk,"effective_rpc", return_value=None),                      patch.object(lk,"save_config"):
                    output=io.StringIO()
                    with redirect_stdout(output):
                        result=lk.run_auto_target(config,"escrow")
            finally:
                os.chdir(old)
        self.assertEqual(result,0)
        self.assertEqual(config["target"],"0x"+"e"*40)
        self.assertEqual(config["aliases"]["escrow"],"0x"+"e"*40)
        self.assertEqual(config["target_contract"],"Escrow")
        self.assertIn("Target selected: escrow ->",output.getvalue())

    def test_target_named_deployment_missing_is_error(self):
        with patch.object(
            lk,
            "discover_deployments",
            return_value=[{"contract":"Escrow","address":"0x"+"e"*40}],
        ):
            config={"aliases":{},"targets":{},"abi_paths":{}}
            with patch.object(lk,"save_config"):
                self.assertEqual(lk.run_auto_target(config,"Missing"),2)


    def test_secret_redaction(self):
        key = "0x" + "a" * 64
        redacted = lk.redact_secrets("--private-key " + key)
        self.assertIn("<redacted>", redacted)
        self.assertNotIn(key, redacted)
        self.assertIn("<redacted>", lk.redact_secrets("--jwt-secret supersecret"))

    def test_run_cast_rpc_mutations_require_managed_local_session(self):
        rpc = "http://127.0.0.1:8545"
        config = {"target": None, "rpc": rpc, "wallets": {}, "labels": {}, "aliases": {}, "project_roots": {}, "abi_paths": {}}
        with patch.object(lk, "effective_rpc", return_value=rpc), \
             patch.object(lk, "cast_output") as cast_output:
            result = lk.run_cast(["rpc", "anvil_setBalance", "0x" + "1" * 40, "0x1"], config, capture=True)
        self.assertNotEqual(result.code, 0)
        self.assertIn("process-owned Lowkey Anvil session", result.text)
        cast_output.assert_not_called()

    def test_run_cast_rpc_reads_are_still_allowed_without_mutation_confirmation(self):
        rpc = "https://rpc.example"
        config = {"target": None, "rpc": rpc, "wallets": {}, "labels": {}, "aliases": {}, "project_roots": {}, "abi_paths": {}}
        with patch.object(lk, "effective_rpc", return_value=rpc), \
             patch.object(lk, "cast_output", return_value=(0, "0x1", "")) as cast_output:
            result = lk.run_cast(["rpc", "eth_chainId"], config, capture=True)
        self.assertEqual(result.code, 0)
        cast_output.assert_called_once()

    def test_raw_transaction_shortcut_cannot_bypass_reviewed_send(self):
        with patch.object(lk, "cast_output") as cast_output:
            result = lk.run_raw({}, ["send", "0x" + "1" * 40, "--value", "1"])
        self.assertEqual(result, 2)
        cast_output.assert_not_called()

    def test_raw_rpc_mutation_is_blocked_on_unverified_endpoint(self):
        rpc = "http://127.0.0.1:8545"
        with patch.object(lk, "effective_rpc", return_value=rpc), \
             patch.object(lk, "cast_output") as cast_output:
            result = lk.run_raw({"rpc": rpc}, ["rpc", "anvil_setStorageAt", "0x" + "1" * 40, "0x0", "0x1"])
        self.assertEqual(result, 2)
        cast_output.assert_not_called()

    def test_rpc_redaction(self):
        value = lk.redact_secrets("--rpc-url https://example.com/sensitive-token")
        self.assertNotIn("sensitive-token", value)
        self.assertIn("<redacted>", value)

    def test_eth_humanization(self):
        self.assertIn("1.0000 ETH", lk.humanize_value("1000000000000000000", assume_wei=True))

    def test_private_key_normalization(self):
        raw = "b" * 64
        self.assertEqual(lk.normalize_private_key(raw), "0x" + raw)
        self.assertIsNone(lk.normalize_private_key("bad-key"))

    def test_audit_delegates_to_single_presenter_without_implicit_checks(self):
        config = {}
        captured = {}

        def fake_audit(args):
            captured["args"] = args
            print("LOWKEY CONNECTED AUDIT")
            return 0

        with patch.object(lk, "_sync_audit_context"), patch("forge_tools.run_audit", side_effect=fake_audit):
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_audit(config, [])

        self.assertEqual(result, 0)
        self.assertEqual(captured["args"], [])
        self.assertEqual(output.getvalue().count("LOWKEY CONNECTED AUDIT"), 1)

    def test_audit_preserves_explicit_checks(self):
        config = {}
        captured = {}

        def fake_audit(args):
            captured["args"] = args
            return 0

        with patch.object(lk, "_sync_audit_context"), patch("forge_tools.run_audit", side_effect=fake_audit):
            self.assertEqual(lk.run_audit(config, ["--checks"]), 0)

        self.assertEqual(captured["args"], ["--checks"])
    def test_compact_audit_checks_dispatch(self):
        config = {"target": None}
        with patch.object(lk, "run_audit_mode", return_value=0) as runner:
            result = lk.dispatch_command("audit--checks", [], config)
        self.assertEqual(result, 0)
        runner.assert_called_once_with(config, ["--checks"])

    def test_version_reports_runtime_state(self):
        with patch.object(
            lk,
            "runtime_sync_status",
            return_value={
                "status": "ok",
                "detail": "installed runtime abc123",
                "source_repo": "/tmp/lowkey",
            },
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                lk.run_version()
        rendered = output.getvalue()
        self.assertIn("LowkeyCast 2.1", rendered)
        self.assertIn("Runtime: OK", rendered)
        self.assertIn("installed runtime abc123", rendered)

    def test_runtime_fixes(self):
        self.assertTrue(hasattr(lk, "Path"))
        self.assertTrue(lk.AUDIT_CHECKLIST)

    def test_source_checkout_execution_ignores_installed_runtime_mismatch(self):
        with patch.object(
            lk,
            "runtime_sync_status",
            return_value={
                "status": "stale",
                "detail": "installed runtime old",
                "source_repo": str(ROOT),
            },
        ), patch.object(lk, "dispatch_command", return_value=0),              patch.object(lk, "_sync_audit_context"),              patch.object(lk.audit_context, "foundry_project_root", return_value=pathlib.Path(".")),              patch.object(lk.audit_context, "emit"):
            original_argv = lk.sys.argv
            lk.sys.argv = ["lk", "fn", "buyNft"]
            try:
                with self.assertRaises(SystemExit) as raised:
                    lk.main()
            finally:
                lk.sys.argv = original_argv
        self.assertEqual(raised.exception.code, 0)

    def test_mapping_human_view_decodes_struct_fields(self):
        target = "0x" + "1" * 40
        alice = "0x" + "2" * 40
        bob = "0x" + "3" * 40
        mapped_slot = "0x" + "ab" * 32
        types = {
            "t_mapping": {
                "encoding": "mapping",
                "key": "t_uint256",
                "value": "t_struct",
            },
            "t_uint256": {
                "label": "uint256",
                "encoding": "inplace",
                "numberOfBytes": "32",
            },
            "t_address": {
                "label": "address",
                "encoding": "inplace",
                "numberOfBytes": "20",
            },
            "t_struct": {
                "label": "struct Escrow.Create",
                "members": [
                    {"label": "creator", "slot": "0", "offset": 0, "type": "t_address"},
                    {"label": "recipient", "slot": "1", "offset": 0, "type": "t_address"},
                    {"label": "amount", "slot": "2", "offset": 0, "type": "t_uint256"},
                ],
            },
        }
        storage = [{"label": "escrow", "slot": "1", "type": "t_mapping"}]
        config = {
            "target": target,
            "wallets": {
                "Alice": {"address": alice},
                "Bob": {"address": bob},
            },
        }

        def word(address):
            return "0x" + "0" * 24 + address[2:]

        reads = [
            lk.CommandResult(word(alice), 0),
            lk.CommandResult(word(bob), 0),
            lk.CommandResult("0x" + format(10**18, "064x"), 0),
        ]
        output = io.StringIO()
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)),              patch.object(lk, "run_cast", side_effect=reads):
            with redirect_stdout(output):
                result = lk.run_mapping_human_view(
                    config, "1", "uint256", "1", mapped_slot
                )

        self.assertTrue(result)
        rendered = output.getvalue()
        self.assertIn("Mapping:      escrow", rendered)
        self.assertIn("Key:          1", rendered)
        self.assertIn("creator", rendered)
        self.assertIn("Alice (0x" + "2" * 40 + ")", rendered)
        self.assertIn("Bob (0x" + "3" * 40 + ")", rendered)
        self.assertIn("1000000000000000000 wei [~1.0000 ETH]", rendered)
        self.assertIn("raw mapping slot", rendered)

    def test_selectors_defaults_to_readable_runtime_abi_mapping(self):
        target = "0x" + "1" * 40
        runtime = "0x60006000"
        abi = [{
            "type": "function",
            "name": "createEscrow",
            "inputs": [{"name": "recipient", "type": "address"}],
            "outputs": [{"name": "", "type": "bytes32"}],
            "stateMutability": "payable",
        }]
        output = io.StringIO()
        with patch.object(lk, "run_cast", return_value=runtime) as run_cast, patch.object(
            lk, "cast_output", return_value=(0, "0xf6a8419e\\n", "")
        ) as cast_output, patch.object(
            lk, "load_abi", return_value=abi
        ), patch.object(
            lk, "abi_selector", return_value="0xf6a8419e"
        ):
            with redirect_stdout(output):
                result = lk.run_selectors(
                    {"target": target, "target_contract": "Escrow"}, []
                )

        self.assertEqual(result, 0)
        run_cast.assert_called_once_with(["code", target], {"target": target, "target_contract": "Escrow"}, capture=True)
        cast_output.assert_called_once_with(["cast", "selectors", runtime])
        rendered = output.getvalue()
        self.assertIn("FUNCTIONS IN DEPLOYED RUNTIME", rendered)
        self.assertIn("0xf6a8419e", rendered)
        self.assertIn("createEscrow(address)", rendered)
        self.assertIn("[payable]", rendered)
        self.assertIn("returns (bytes32)", rendered)

    def test_selectors_raw_mode_keeps_cast_output(self):
        target = "0x" + "1" * 40
        runtime = "0x60006000"
        cast_result = lk.CommandResult("raw selector output", 0)
        with patch.object(
            lk, "run_cast", side_effect=[runtime, cast_result]
        ) as run_cast:
            result = lk.run_selectors({"target": target}, ["--raw"])

        self.assertIs(result, cast_result)
        self.assertEqual(
            run_cast.call_args_list[0].args,
            (["code", target], {"target": target},),
        )
        self.assertEqual(
            run_cast.call_args_list[1].args,
            (["selectors", runtime], {"target": target}),
        )

    def test_local_cast_commands_do_not_receive_rpc_url(self):
        config = {"rpc": "http://127.0.0.1:8545"}
        expected_commands = [
            ["index", "uint256", "1", "1"],
            ["selectors", "0x6000"],
            ["constructor-args", "0x" + "1" * 40],
            ["creation-code", "0x" + "1" * 40],
        ]
        for args in expected_commands:
            with self.subTest(command=args[0]), patch.object(
                lk, "cast_output", return_value=(0, "0x" + "0" * 64, "")
            ) as cast_output:
                result = lk.run_cast(args, config, capture=True)
            self.assertEqual(result.code, 0)
            actual = cast_output.call_args.args[0]
            self.assertEqual(actual[:len(args)+1], ["cast", *args])
            self.assertNotIn("--rpc-url", actual)

    def test_mapping_rejects_failed_slot_calculation(self):
        target = "0x" + "1" * 40
        config = {"target": target}
        failure = lk.CommandResult(
            "error: unexpected argument '--rpc-url' found", 1
        )
        with patch.object(lk, "run_cast", return_value=failure) as run_cast:
            result = lk.run_mapping(config, "uint256", "1", "1")
        self.assertEqual(result, 2)
        run_cast.assert_called_once_with(
            ["index", "uint256", "1", "1"], config, capture=True
        )

    def test_mapping_reads_computed_slot_only_after_success(self):
        target = "0x" + "1" * 40
        config = {"target": target}
        slot = "0x" + "ab" * 32
        with patch.object(
            lk,
            "run_cast",
            side_effect=[lk.CommandResult(slot, 0), 0],
        ) as run_cast:
            result = lk.run_mapping(config, "uint256", "1", "1")
        self.assertEqual(result, 0)
        self.assertEqual(run_cast.call_args_list[0].args[0], ["index", "uint256", "1", "1"])
        self.assertEqual(run_cast.call_args_list[0].args[1]["target"], target)
        self.assertEqual(
            run_cast.call_args_list[1].args[0],
            ["st", slot],
        )

    def test_creation_name_detection_handles_lowercase_names(self):
        self.assertTrue(lk._creation_function_name("createescrow"))
        self.assertTrue(lk._creation_function_name("createEscrow"))
        self.assertTrue(lk._creation_function_name("registerPool"))
        self.assertFalse(lk._creation_function_name("withdraw"))

    def test_read_recovers_from_cast_fixed_bytes_error(self):
        target = "0x" + "1" * 40
        identifier = "0x" + "a" * 64
        item = {
            "type": "function",
            "name": "escrow",
            "inputs": [{"name": "id", "type": "bytes32"}],
            "outputs": [{"name": "result", "type": "bytes32"}],
            "stateMutability": "view",
        }
        encoded = "0x1234"
        config = {"target": target, "target_contract": "Escrow", "wallets": {}, "labels": {}}
        patches = [
            patch.object(lk, "load_abi", return_value=[item]),
            patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"),
            patch.object(
                lk,
                "cast_output",
                side_effect=[
                    (1, "", "parser error: invalid string length"),
                    (0, encoded, ""),
                ],
            ),
            patch.object(
            lk,
            "rpc_json",
            side_effect=[
                "0x6000",
                "0x" + "00" * 32,
            ],
        ),
            patch.object(lk, "decode_abi_output", return_value=(identifier, None)),
        ]
        output = io.StringIO()
        with patches[0], patches[1], patches[2] as cast_output, patches[3] as rpc_json, patches[4], redirect_stdout(output):
            result = lk.run_cast(["call", "escrow", identifier], config)

        self.assertEqual(result, 0)
        self.assertEqual(cast_output.call_args_list[1].args[0], [
            "cast", "calldata", "escrow(bytes32)", identifier,
        ])
        self.assertEqual(
            rpc_json.call_args_list[0].args,
            ("http://127.0.0.1:8545", "eth_getCode", [target, "latest"]),
        )
        self.assertEqual(
            rpc_json.call_args_list[1].args,
            (
                "http://127.0.0.1:8545",
                "eth_call",
                [{"to": target, "data": encoded}, "latest"],
            ),
        )
        self.assertIn("Returns:", output.getvalue())

    def test_receipt_uses_async(self):
        tx_hash = "0x" + "1" * 64
        endpoint = "http://127.0.0.1:8545"
        config = {"last_tx": tx_hash}
        with patch.object(lk, "effective_rpc", return_value=endpoint), \
             patch.object(lk, "rpc_json", return_value=None), \
             patch.object(lk, "run_cast") as run_cast, \
             patch.object(lk, "audit_context") as audit_context:
            lk.run_receipt(config, tx_hash=tx_hash)
        run_cast.assert_called_once()
        call_args = run_cast.call_args.args
        self.assertEqual(call_args[0], ["receipt", tx_hash, "--async", "--rpc-url", endpoint])
        self.assertEqual(call_args[1], {"last_tx": tx_hash})
        self.assertIsNot(call_args[1], config)
        audit_context.update.assert_not_called()
        audit_context.record_tool.assert_called_once()

    def test_scan_records_source_triage_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "X.sol"
            source.write_text(
                'contract X { function f() external { (bool ok,) = msg.sender.call{value: 1}(""); require(ok); } }',
                encoding="utf-8",
            )
            with patch.object(lk, "audit_context") as ctx:
                lk.run_scan([str(root)])
            ctx.foundry_project_root.assert_called_once()
            ctx.record_tool.assert_called_once()
            self.assertEqual(ctx.record_tool.call_args.args[0], "source-triage")

    def test_scan_smoke(self):
        source = "contract X { function f() external { (bool ok,) = msg.sender.call{value: 1}(\"\"); require(ok); } function g() external { address a = tx.origin; } }"
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "X.sol"
            path.write_text(source, encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                lk.run_scan([tmp])
            self.assertIn("REENTRANCY REVIEW", output.getvalue())
            self.assertIn("TX.ORIGIN", output.getvalue())

    def test_event_command_does_not_use_topics_flag(self):
        with patch.object(lk, "cast_output", return_value=(0, "decoded", "")) as cast_output:
            result = lk.run_event({}, ["Transfer(address,address,uint256)", "0x", "0x01"])
            self.assertEqual(result, 0)
            cast_output.assert_called_once_with([
                "cast", "decode-event", "--sig",
                "Transfer(address,address,uint256)", "0x01"
            ])

    def test_event_failure_returns_nonzero(self):
        with patch.object(lk, "cast_output", return_value=(1, "", "decode failed")):
            self.assertEqual(lk.run_event({}, ["Transfer(address,address,uint256)", "0xdeadbeef"]), 1)

    def test_event_success(self):
        output=io.StringIO()
        with patch.object(lk, "cast_output", return_value=(0, "42", "")):
            with redirect_stdout(output):
                result=lk.run_event(
                    {},
                    [
                        "Ping(uint256)",
                        "0x000000000000000000000000000000000000000000000000000000000000002a",
                    ],
                )
        self.assertEqual(result, 0)
        self.assertIn("42", output.getvalue())

    def test_indexed_event_decoding_uses_abi_topics(self):
        event = {
            "type": "event",
            "name": "Transfer",
            "inputs": [
                {"name": "from", "type": "address", "indexed": True},
                {"name": "to", "type": "address", "indexed": True},
                {"name": "amount", "type": "uint256", "indexed": False},
            ],
        }
        topic0 = "0x" + "a" * 64
        topics = [topic0, "0x" + "0" * 24 + "1" * 40, "0x" + "0" * 24 + "2" * 40]

        def cast_result(args, input_text=None):
            if args[1] == "sig-event":
                return 0, topic0, ""
            return 0, "42", ""

        with tempfile.TemporaryDirectory() as tmp:
            abi_path = pathlib.Path(tmp) / "abi.json"
            abi_path.write_text(json.dumps({"abi": [event]}), encoding="utf-8")
            output = io.StringIO()
            with patch.object(lk, "cast_output", side_effect=cast_result):
                with redirect_stdout(output):
                    result = lk.run_event(
                        {"target": "target", "abi_paths": {"target": str(abi_path)}},
                        ["Transfer(address,address,uint256)", "0x" , *topics],
                    )
        self.assertEqual(result, 0)
        self.assertIn("Indexed from", output.getvalue())
        self.assertIn("Data: 42", output.getvalue())

    def test_anvil_detection(self):
        address = "0x" + "1" * 40
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ETH_RPC_URL", None)
            with patch.object(lk, "local_port_open", return_value=True):
                with patch.object(
                    lk,
                    "rpc_json",
                    side_effect=["anvil/v1.8.1", [address], "0x7a69"],
                ):
                    info = lk.detect_anvil_rpc(None)
        self.assertEqual(info["url"], "http://127.0.0.1:8545")
        self.assertEqual(info["accounts"], [address])
        self.assertEqual(info["chain_id"], 31337)

    def test_effective_rpc_auto_detects_anvil(self):
        address="0x"+"1"*40
        info={"url":"http://127.0.0.1:8545","client":"anvil/v1.8.1","accounts":[address]}
        config={"rpc":None}
        with patch.object(lk, "detect_anvil_rpc", return_value=info):
            self.assertEqual(lk.effective_rpc(config), "http://127.0.0.1:8545")
            self.assertEqual(config["_auto_rpc_info"], info)

    def test_default_anvil_actor_selection_and_unique_assignment(self):
        address0 = "0x" + "1" * 40
        address1 = "0x" + "2" * 40
        config = {"wallets": {}, "actor": None}
        info = {"url": "http://127.0.0.1:8545", "accounts": [address0, address1]}
        with patch.object(lk, "detect_anvil_rpc", return_value=info),              patch.object(lk, "save_config"):
            self.assertEqual(lk.select_anvil_actor(config, 0, "Alice"), 2)
            self.assertEqual(lk.select_anvil_actor(config, 1, "Alice"), 0)
            self.assertEqual(config["actor"], "Alice")
            self.assertEqual(config["wallets"]["Alice"]["anvil_index"], 1)
            self.assertEqual(lk.select_anvil_actor(config, 1, "Bob"), 2)

    def test_managed_actor_assignment_is_session_scoped_through_real_dispatch(self):
        address = "0x" + "2" * 40
        session = {
            "id": "session-alpha",
            "name": "local-dev",
            "actors": {"lab-deployer": "0x" + "1" * 40, "anvil-1": address},
        }
        calls = []

        class FakeManager:
            def __init__(self, *args, **kwargs):
                calls.append(("init", args, kwargs))

            def register_actor(self, session_id, account_index, alias):
                calls.append(("register", session_id, account_index, alias))
                return {
                    "session_id": session_id,
                    "actor": alias,
                    "address": address,
                    "created": True,
                }

            def set_actor(self, session_id, actor):
                calls.append(("select", session_id, actor))
                return {"session_id": session_id, "actor": actor, "address": address}

        config = {"_active_network_session": session, "wallets": {}, "actor": None}
        with patch.object(lk, "activate_project_context"), \
             patch.object(lk.audit_context, "foundry_project_root", return_value=pathlib.Path(".")), \
             patch.object(lk, "NetworkManager", FakeManager), \
             patch.object(lk, "tool_path", return_value="anvil"), \
             patch("builtins.print"):
            code = lk._dispatch_command_impl("actor", ["1", "Alice"], config)

        self.assertEqual(code, 0)
        self.assertEqual(config["actor"], "Alice")
        self.assertEqual(session["actors"]["Alice"], address)
        self.assertEqual(config["_network_actor_selection"], {
            "session_id": "session-alpha", "actor": "Alice"
        })
        self.assertNotIn("Alice", config["wallets"])
        self.assertIn(("register", "session-alpha", 1, "Alice"), calls)
        self.assertIn(("select", "session-alpha", "Alice"), calls)

    def test_managed_actor_assignment_rejects_extra_arguments(self):
        session = {"id": "session-alpha", "name": "local-dev", "actors": {}}
        config = {"_active_network_session": session, "wallets": {}, "actor": None}
        with patch.object(lk, "activate_project_context"), patch.object(lk, "register_managed_network_actor") as register, patch("builtins.print"):
            code = lk._dispatch_command_impl("actor", ["1", "Alice", "unexpected"], config)
        self.assertEqual(code, 2)
        register.assert_not_called()
        self.assertIsNone(config["actor"])
        self.assertEqual(session["actors"], {})

    def test_actor_index_without_name_selects_existing_profile(self):
        address0 = "0x" + "1" * 40
        address1 = "0x" + "2" * 40
        config = {
            "actor": None,
            "wallets": {
                "lab-deployer": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": address0,
                    "internal": True,
                },
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 1,
                    "address": address1,
                },
            },
            "labels": {address1: "Alice"},
        }
        info = {"url": "http://127.0.0.1:8545", "accounts": [address0, address1]}
        with patch.object(lk, "anvil_rpc_info", return_value=info), patch.object(lk, "save_config"):
            self.assertEqual(lk.select_existing_anvil_actor(config, 0), 0)
            self.assertEqual(config["actor"], "lab-deployer")
            self.assertEqual(lk.select_existing_anvil_actor(config, 1), 0)
            self.assertEqual(config["actor"], "Alice")

    def test_unassigned_actor_rows_are_not_marked_active(self):
        address0 = "0x" + "1" * 40
        address1 = "0x" + "2" * 40
        config = {"actor": None, "wallets": {}, "labels": {}}
        info = {"url": "http://127.0.0.1:8545", "accounts": [address0, address1]}
        with patch.object(lk, "anvil_rpc_info", return_value=info), patch.object(lk, "save_config"), patch("builtins.print") as printed:
            lk.list_anvil_actors(config)
        lines = [call.args[0] for call in printed.call_args_list if call.args]
        account_lines = [str(line) for line in lines if str(address0) in str(line) or str(address1) in str(line)]
        self.assertTrue(account_lines)
        self.assertTrue(all(not line.lstrip().startswith("*") for line in account_lines))

    def test_anvil_actor_key_is_not_stored(self):
        address="0x"+"1"*40
        config={
            "wallets":{
                "Alice":{
                    "source":"anvil-default",
                    "anvil_index":1,
                    "address":address,
                }
            },
            "actor":"Alice",
        }
        info={"url":"http://127.0.0.1:8545","accounts":["0x"+"0"*40, address]}
        with patch.object(lk, "anvil_rpc_info", return_value=info),              patch.object(lk, "derive_default_anvil_key", return_value="0x"+"b"*64),              patch.object(lk, "cast_output", return_value=(0, address, "")):
            self.assertEqual(lk.resolve_wallet_key(config), "0x"+"b"*64)
        self.assertNotIn("private_key", config["wallets"]["Alice"])

    def test_stale_anvil_actor_is_rebound_to_current_account(self):
        recorded="0x"+"1"*40
        actual="0x"+"2"*40
        key="0x"+"b"*64
        config={
            "wallets":{
                "Alice":{
                    "source":"anvil-default",
                    "anvil_index":1,
                    "address":recorded,
                }
            },
            "actor":"Alice",
            "labels":{recorded:"Alice"},
        }
        info={"url":"http://127.0.0.1:8545","accounts":["0x"+"0"*40, actual]}
        with patch.object(lk, "anvil_rpc_info", return_value=info),              patch.object(lk, "derive_default_anvil_key", return_value=key),              patch.object(lk, "cast_output", return_value=(0, actual, "")),              patch.object(lk, "save_config") as save_config:
            self.assertEqual(lk.resolve_wallet_key(config), key)

        self.assertEqual(config["wallets"]["Alice"]["address"], actual)
        self.assertNotIn(recorded, config["labels"])
        self.assertEqual(config["labels"][actual], "Alice")
        save_config.assert_called_once()

    def test_stale_internal_anvil_actor_is_rebound_without_public_label(self):
        recorded="0x"+"1"*40
        actual="0x"+"2"*40
        key="0x"+"b"*64
        config={
            "wallets":{
                "lab-deployer":{
                    "source":"anvil-default",
                    "anvil_index":0,
                    "address":recorded,
                    "internal":True,
                }
            },
            "actor":"lab-deployer",
            "labels":{recorded:"lab-deployer"},
        }
        info={"url":"http://127.0.0.1:8545","accounts":[actual]}
        with patch.object(lk, "anvil_rpc_info", return_value=info),              patch.object(lk, "derive_default_anvil_key", return_value=key),              patch.object(lk, "cast_output", return_value=(0, actual, "")),              patch.object(lk, "save_config") as save_config:
            self.assertEqual(lk.resolve_wallet_key(config), key)

        self.assertEqual(config["wallets"]["lab-deployer"]["address"], actual)
        self.assertNotIn(recorded, config["labels"])
        self.assertNotIn(actual, config["labels"])
        save_config.assert_called_once()

    def test_status_labels_target_with_contract_and_address(self):
        target="0x"+"3"*40
        config={
            "target":target,
            "target_contract":"Fallback",
            "rpc":None,
            "wallets":{},
            "actor":None,
            "labels":{},
        }
        with patch.object(lk, "load_abi"),              patch.object(lk, "effective_rpc", return_value=None),              patch.object(lk, "anvil_rpc_info", return_value=None),              patch.object(lk, "_sync_current_anvil_actor"),              patch.object(lk, "_sync_security_patterns"),              patch.object(lk, "_security_pattern_summary", return_value={"total":0,"reviews":0,"confirmed":0,"candidates":0}),              patch("builtins.print") as printed:
            result=lk.run_status(config)

        self.assertIsNone(result)
        rendered="\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn(f"Target : Fallback @ {target}", rendered)
        self.assertIn("Contract: Fallback", rendered)

    def test_generic_lab_labels_deployer_and_target_distinctly(self):
        target="0x"+"4"*40
        deployer="0x"+"5"*40
        root=pathlib.Path("/tmp/fallback-lab")

        config={"wallets":{},"actor":None,"labels":{}}

        with patch.object(lk, "_current_deployment_network_identity", return_value={
            "reuse_permitted": True,
            "network_session_id": "managed-test-session",
            "chain_id": 31337,
            "genesis_hash": "0x" + "55" * 32,
        }), patch.object(lk, "discover_generic_lab_contract", return_value=(
            100,
            "Fallback",
            root / "src" / "Fallback.sol",
            {"abi": [], "bytecode": {"object": "0x6000"}},
            [],
            "src/Fallback.sol:Fallback",
        )),              patch.object(lk, "_deploy_artifact_locally", return_value=(target, None)),              patch.object(lk, "artifact_has_initializer", return_value=False),              patch.object(lk, "_ensure_lab_deployer"),              patch.object(lk, "set_lab_target"),              patch.object(lk, "_print_security_scope"),              patch.object(lk.project_tools, "detect_project", return_value={"kind":"foundry"}),              patch("builtins.print") as printed:
            result=lk.run_generic_lab(
                config,
                root,
                "http://127.0.0.1:8545",
                [deployer],
                "0x"+"6"*64,
            )

        self.assertEqual(result, 0)
        rendered="\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn("Contract: Fallback", rendered)
        self.assertIn("Target  : Fallback @ " + target, rendered)
        self.assertIn("Deployer: lab-deployer (" + deployer + ") [Anvil #0]", rendered)
        self.assertNotIn("Actor   : Anvil #0", rendered)

    def test_status_repairs_stale_anvil_actor_before_display(self):
        recorded="0x"+"1"*40
        actual="0x"+"2"*40
        config={
            "wallets":{
                "lab-deployer":{
                    "source":"anvil-default",
                    "anvil_index":0,
                    "address":recorded,
                    "internal":True,
                }
            },
            "actor":"lab-deployer",
            "target":None,
            "rpc":None,
            "labels":{recorded:"lab-deployer"},
        }
        info={"url":"http://127.0.0.1:8545","accounts":[actual]}
        with patch.object(lk, "effective_rpc", return_value=info["url"]), \
             patch.object(lk, "anvil_rpc_info", return_value=info), \
             patch.object(lk, "save_config"), \
             patch.object(lk, "_sync_security_patterns"), \
             patch.object(lk, "_security_pattern_summary", return_value={"total":0,"reviews":0,"confirmed":0,"candidates":0}), \
             patch("builtins.print") as printed:
            result=lk.run_status(config)

        self.assertIsNone(result)
        rendered="\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn(actual, rendered)
        self.assertNotIn(recorded, rendered)

    def test_actor_listing_repairs_stale_anvil_actor_before_display(self):
        recorded="0x"+"1"*40
        actual="0x"+"2"*40
        config={
            "wallets":{
                "lab-deployer":{
                    "source":"anvil-default",
                    "anvil_index":0,
                    "address":recorded,
                    "internal":True,
                }
            },
            "actor":"lab-deployer",
            "labels":{recorded:"lab-deployer"},
        }
        info={"url":"http://127.0.0.1:8545","accounts":[actual]}
        with patch.object(lk, "anvil_rpc_info", return_value=info), \
             patch.object(lk, "save_config"), \
             patch("builtins.print") as printed:
            result=lk.list_anvil_actors(config)

        self.assertIsNone(result)
        rendered="\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn(actual, rendered)
        self.assertNotIn(recorded, rendered)

    def test_load_abi_auto_from_local_artifact(self):
        artifact = {
            "contractName": "Escrow",
            "abi": [
                {
                    "type": "function",
                    "name": "release",
                    "inputs": [],
                    "stateMutability": "nonpayable",
                }
            ],
            "storageLayout": {"storage": []},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "Escrow.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            with patch.object(lk, "local_artifact_paths", return_value=[str(path)]):
                config = {"target_contract": "Escrow", "abi_paths": {}}
                abi = lk.load_abi("0x" + "1" * 40, config)
        self.assertEqual(abi[0]["name"], "release")
        self.assertEqual(
            config["abi_paths"]["0x" + "1" * 40],
            str(path),
        )

    def test_saved_relative_abi_path_resolves_from_outside_project(self):
        target = "0x" + "1" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "project"
            outside = pathlib.Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n", encoding="utf-8")
            out = root / "out"
            out.mkdir()
            artifact_path = out / "Escrow.json"
            artifact_path.write_text(json.dumps({
                "contractName": "Escrow",
                "abi": [{"type": "function", "name": "release", "inputs": [], "stateMutability": "nonpayable"}],
            }), encoding="utf-8")
            config = {
                "target": target,
                "target_contract": "Escrow",
                "abi_paths": {target: "out/Escrow.json"},
                "project_roots": {target: str(root)},
            }
            old = os.getcwd()
            os.chdir(outside)
            try:
                resolved = lk.resolve_abi_path(config, target)
                self.assertEqual(resolved, str(artifact_path.resolve()))
                abi = lk.load_abi(target, config)
            finally:
                os.chdir(old)
        self.assertEqual(abi[0]["name"], "release")

    def test_relative_abi_path_migrates_to_remembered_project_root(self):
        target = "0x" + "2" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n", encoding="utf-8")
            out = root / "out"
            out.mkdir()
            artifact_path = out / "Escrow.json"
            artifact_path.write_text(json.dumps({
                "contractName": "Escrow",
                "abi": [],
            }), encoding="utf-8")
            config = {
                "target": target,
                "target_contract": "Escrow",
                "abi_paths": {target: "out/Escrow.json"},
                "project_roots": {},
            }
            old = os.getcwd()
            os.chdir(root)
            try:
                lk.load_abi(target, config)
            finally:
                os.chdir(old)
        self.assertEqual(config["project_roots"][target], str(root.resolve()))
        self.assertEqual(config["abi_paths"][target], str(artifact_path.resolve()))
        self.assertTrue(config.get("_config_dirty"))

    def test_auto_abi_path_uses_remembered_project_root(self):
        target = "0x" + "3" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            outside = root / "outside"
            outside.mkdir(parents=True)
            (root / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n", encoding="utf-8")
            out = root / "out"
            out.mkdir()
            artifact_path = out / "Escrow.json"
            artifact_path.write_text(json.dumps({
                "contractName": "Escrow",
                "abi": [],
            }), encoding="utf-8")
            config = {
                "target": target,
                "target_contract": "Escrow",
                "abi_paths": {},
                "project_roots": {target: str(root)},
            }
            old = os.getcwd()
            os.chdir(outside)
            try:
                with patch.object(lk, "effective_rpc", return_value=None):
                    path = lk.auto_abi_path(target, config)
            finally:
                os.chdir(old)
        self.assertEqual(path, str(artifact_path))
        
    def test_functions_separate_storage_getters(self):
        artifact = {
            "contractName": "Escrow",
            "abi": [
                {
                    "type": "function",
                    "name": "release",
                    "inputs": [],
                    "stateMutability": "nonpayable",
                },
                {
                    "type": "function",
                    "name": "balances",
                    "inputs": [{"type": "address"}],
                    "stateMutability": "view",
                },
                {
                    "type": "function",
                    "name": "escrow",
                    "inputs": [{"type": "uint256"}],
                    "stateMutability": "view",
                },
            ],
            "storageLayout": {
                "storage": [
                    {
                        "label": "balances",
                        "slot": "0",
                        "type": "t_mapping(t_address,t_uint256)",
                    },
                    {
                        "label": "escrow",
                        "slot": "1",
                        "type": "t_mapping(t_uint256,t_struct(Create))",
                    },
                ]
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "Escrow.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            config = {
                "target": "0x" + "1" * 40,
                "target_contract": "Escrow",
                "abi_paths": {"0x" + "1" * 40: str(path)},
            }
            output = io.StringIO()
            with redirect_stdout(output):
                lk.run_functions(config)
        rendered = output.getvalue()
        self.assertIn("WRITE FUNCTIONS:", rendered)
        self.assertIn("STORAGE GETTERS:", rendered)
        self.assertNotIn(
            "balances(address)",
            rendered.split("WRITE FUNCTIONS:", 1)[1]
            .split("STORAGE GETTERS:", 1)[0],
        )

    def test_functions_fallback_to_forge_storage_layout(self):
        artifact = {
            "contractName": "Escrow",
            "abi": [
                {
                    "type": "function",
                    "name": "release",
                    "inputs": [],
                    "stateMutability": "nonpayable",
                },
                {
                    "type": "function",
                    "name": "escrow",
                    "inputs": [{"type": "uint256"}],
                    "stateMutability": "view",
                },
                {
                    "type": "function",
                    "name": "status",
                    "inputs": [],
                    "stateMutability": "view",
                },
            ],
        }
        forge_layout = {
            "storage": [
                {"label": "escrow", "slot": "1", "type": "t_mapping(t_uint256,t_struct(Create))"}
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "Escrow.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            config = {
                "target": "0x" + "1" * 40,
                "target_contract": "Escrow",
                "abi_paths": {"0x" + "1" * 40: str(path)},
            }
            with patch.object(
                lk,
                "cast_output",
                return_value=(0, json.dumps(forge_layout), ""),
            ):
                output = io.StringIO()
                with redirect_stdout(output):
                    lk.run_functions(config)
        rendered = output.getvalue()
        self.assertIn("STORAGE GETTERS:", rendered)
        self.assertIn("escrow(uint256)  [public storage getter]", rendered)
        self.assertIn("READ FUNCTIONS:", rendered)
        self.assertIn("status()", rendered)
        self.assertNotIn(
            "escrow(uint256)",
            rendered.split("READ FUNCTIONS:", 1)[1]
            .split("STORAGE GETTERS:", 1)[0],
        )


    def test_functions_use_loaded_artifact_contract_name_for_storage_layout(self):
        artifact = {
            "contractName": "Escrow",
            "abi": [
                {
                    "type": "function",
                    "name": "escrow",
                    "inputs": [{"type": "uint256"}],
                    "stateMutability": "view",
                },
                {
                    "type": "function",
                    "name": "status",
                    "inputs": [],
                    "stateMutability": "view",
                },
            ],
        }
        forge_layout = {
            "storage": [
                {"label": "escrow", "slot": "1", "type": "t_mapping(t_uint256,t_struct(Create))"}
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "Escrow.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            config = {
                "target": "0x" + "1" * 40,
                "target_contract": "StaleContractName",
                "abi_paths": {"0x" + "1" * 40: str(path)},
            }
            with patch.object(
                lk,
                "cast_output",
                return_value=(0, json.dumps(forge_layout), ""),
            ) as cast:
                output = io.StringIO()
                with redirect_stdout(output):
                    lk.run_functions(config)
        self.assertEqual(cast.call_args.args[0][:2], ["forge", "inspect"])
        self.assertEqual(cast.call_args.args[0][2], "Escrow")
        self.assertIn("STORAGE GETTERS:", output.getvalue())
        self.assertIn("escrow(uint256)  [public storage getter]", output.getvalue())

    def test_functions_fallback_to_source_public_storage_names(self):
        artifact = {
            "contractName": "Escrow",
            "abi": [
                {
                    "type": "function",
                    "name": "balances",
                    "inputs": [{"type": "address"}],
                    "stateMutability": "view",
                },
                {
                    "type": "function",
                    "name": "escrow",
                    "inputs": [{"type": "uint256"}],
                    "stateMutability": "view",
                },
                {
                    "type": "function",
                    "name": "status",
                    "inputs": [],
                    "stateMutability": "view",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "EthEscrow.sol").write_text(
                """
                contract Escrow {
                    mapping(address => uint256) public balances;
                    mapping(uint256 => uint256) public escrow;
                    uint256 public status;
                }
                """,
                encoding="utf-8",
            )
            path = root / "Escrow.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            config = {
                "target": "0x" + "1" * 40,
                "target_contract": "Escrow",
                "abi_paths": {"0x" + "1" * 40: str(path)},
            }
            old = os.getcwd()
            os.chdir(root)
            try:
                with patch.object(lk, "cast_output", return_value=(1, "", "")):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        lk.run_functions(config)
            finally:
                os.chdir(old)
        rendered = output.getvalue()
        self.assertIn("STORAGE GETTERS:", rendered)
        self.assertIn("balances(address)  [public storage getter]", rendered)
        self.assertIn("escrow(uint256)  [public storage getter]", rendered)
        self.assertIn("status()  [public storage getter]", rendered)



    def test_build_and_test_route_to_native_project_planners(self):
        with patch.object(lk, "detected_project_root", return_value=pathlib.Path("/tmp/demo")), \
             patch.object(lk, "detect_project", return_value={"root": "/tmp/demo", "backend": "cargo", "stacks": ["cargo"]}), \
             patch.object(lk, "project_build_command", return_value=(pathlib.Path("/tmp/demo"), ["cargo", "build"], "Cargo.toml")), \
             patch.object(lk, "project_test_command", return_value=(pathlib.Path("/tmp/demo"), ["cargo", "test"], "Cargo.toml")), \
             patch.object(lk.subprocess, "run", return_value=type("R", (), {"returncode": 0})()):
            self.assertEqual(lk.run_native_project_command({}, "build", []), 0)
            self.assertEqual(lk.run_native_project_command({}, "test", []), 0)

    def test_foundry_build_and_test_bootstrap_before_native_command(self):
        root = pathlib.Path("/tmp/lowkey-foundry-bootstrap-test")
        events = []
        info = {
            "root": str(root),
            "backend": "foundry",
            "kind": "foundry",
            "stacks": ["foundry"],
        }

        def fake_bootstrap(project_info, args=(), **kwargs):
            events.append(("bootstrap", str(project_info["root"]), kwargs.get("reason")))
            return 0

        def fake_foundry(command, capture=False):
            events.append(("native", list(command), capture))
            return 0

        with patch.object(lk, "detected_project_root", return_value=root), patch.object(
            lk, "detect_project", return_value=info
        ), patch.object(lk, "bootstrap_project", side_effect=fake_bootstrap), patch.object(
            lk, "run_foundry", side_effect=fake_foundry
        ):
            self.assertEqual(lk.run_native_project_command({}, "build", []), 0)
            self.assertEqual(lk.run_native_project_command({}, "test", []), 0)

        self.assertEqual(
            events,
            [
                ("bootstrap", str(root), "prepare"),
                ("native", ["build"], True),
                ("bootstrap", str(root), "prepare"),
                ("native", ["test"], True),
            ],
        )

    def test_foundry_build_retries_once_after_repairable_dependency_failure(self):
        root = pathlib.Path("/tmp/lowkey-foundry-dependency-retry")
        info = {
            "root": str(root),
            "backend": "foundry",
            "kind": "foundry",
            "stacks": ["foundry"],
        }
        events = []

        def fake_bootstrap(project_info, args=(), **kwargs):
            events.append(
                ("bootstrap", kwargs.get("force", False), kwargs.get("reason"))
            )
            return 0

        native_results = [
            lk.CommandResult(
                'Source "@openzeppelin/contracts/access/Ownable.sol" not found',
                1,
            ),
            lk.CommandResult("Compilation completed successfully", 0),
        ]

        def fake_foundry(command, capture=False):
            events.append(("native", list(command), capture))
            return native_results.pop(0)

        with patch.object(lk, "detected_project_root", return_value=root), patch.object(
            lk, "detect_project", return_value=info
        ), patch.object(lk, "bootstrap_project", side_effect=fake_bootstrap), patch.object(
            lk, "run_foundry", side_effect=fake_foundry
        ), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = lk.run_native_project_command({}, "build", [])

        self.assertEqual(code, 0)
        self.assertEqual(
            events,
            [
                ("bootstrap", False, "prepare"),
                ("native", ["build"], True),
                ("bootstrap", True, "dependency"),
                ("native", ["build"], True),
            ],
        )

    def test_native_command_without_plan_is_review_needed(self):
        with patch.object(lk, "detected_project_root", return_value=pathlib.Path("/tmp/demo")), \
             patch.object(lk, "detect_project", return_value={"root": "/tmp/demo", "backend": "generic", "stacks": []}), \
             patch.object(lk, "project_build_command", return_value=None):
            self.assertEqual(lk.run_native_project_command({}, "build", []), 2)

    def test_deps_refuses_unselected_multi_project_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(
                '{"private":true,"workspaces":["packages/*"]}\n',
                encoding="utf-8",
            )
            for name in ("alpha", "beta"):
                project = root / "packages" / name
                (project / "src").mkdir(parents=True)
                (project / "src" / "Main.sol").write_text("contract Main {}\n", encoding="utf-8")
                (project / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            old = os.getcwd()
            try:
                os.chdir(root)
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    code = lk.run_deps([])
            finally:
                os.chdir(old)
            self.assertEqual(code, 2)

    def test_auto_recommendations_run_after_a_failed_command_without_native_menu(self):
        fake_ai = types.ModuleType("ai_harness")
        captured = {}

        def status():
            return {"auto_recommendations": True, "enabled": True, "usable": True}

        def recommend_next_steps(*args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            return {
                "recommendations": [],
                "candidate_count": 0,
                "discarded_count": 0,
                "current_lowkey_command": kwargs.get("lowkey_command_context", {}),
                "_lowkey_meta": {},
            }

        fake_ai.status = status
        fake_ai.recommend_next_steps = recommend_next_steps
        fake_ai.render_ai_recommendations = lambda report: "TEST LEARNING NOTE"
        config = {"_last_command_output": "unknown Lowkey command 'nope'."}
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict(sys.modules, {"ai_harness": fake_ai}), \
             patch.object(lk.audit_context, "foundry_project_root", return_value=pathlib.Path(tmp)), \
             patch.object(lk, "project_context_target", return_value=None), \
             redirect_stdout(output):
            lk._print_recommended_next_commands("nope", [], 2, config)

        self.assertIn("TEST LEARNING NOTE", output.getvalue())
        self.assertEqual(captured["kwargs"]["command_result"], 2)
        self.assertIn("lk nope", captured["kwargs"]["lowkey_command_context"]["invocation"])
        self.assertIn("Known top-level Lowkey commands", captured["kwargs"]["lowkey_command_context"]["source_excerpt"])

    def test_ai_dependency_plan_selects_unique_host_instead_of_suggested_child(self):
        root = pathlib.Path("/tmp/PlanFixture")
        candidates = {
            "delegate": ("", "Delegate", "/tmp/PlanFixture/out/Delegate.json", {"contractName": "Delegate"}),
            "delegation": ("", "Delegation", "/tmp/PlanFixture/out/Delegation.json", {"contractName": "Delegation"}),
        }
        plan = [
            {"contract": "Delegate", "depends_on": [], "role": "implementation"},
            {"contract": "Delegation", "depends_on": ["Delegate"], "role": "application host"},
        ]
        with patch.object(lk, "discover_audit_target_contract", return_value=None), \
             patch.object(
                 lk, "discover_artifact_lab_contract",
                 side_effect=lambda _root, name: candidates.get(str(name).casefold()),
             ), patch.object(lk, "artifact_is_project_application", return_value=True):
            selected = lk._preferred_lab_contract(
                root,
                ai_suggested="Delegate",
                ai_deployment_plan=plan,
            )
        self.assertEqual(selected, "Delegation")

    def test_ai_suggestion_cannot_override_native_target_when_it_is_a_dependency(self):
        root = pathlib.Path("/tmp/PlanFixture")
        candidates = {
            "implementation": ("", "Implementation", "/tmp/PlanFixture/out/Implementation.json", {"contractName": "Implementation"}),
        }
        with patch.object(lk, "discover_audit_target_contract", return_value="Host"), \
             patch.object(
                 lk, "discover_artifact_lab_contract",
                 side_effect=lambda _root, name: candidates.get(str(name).casefold()),
             ), patch.object(lk, "artifact_is_project_application", return_value=True), \
             patch.object(
                 lk, "discover_contract_dependencies",
                 side_effect=lambda _root, name: ["Implementation"] if name == "Host" else [],
             ):
            selected = lk._preferred_lab_contract(
                root,
                ai_suggested="Implementation",
            )
        self.assertEqual(selected, "Host")


    def test_ai_deployment_plan_validates_host_dependency_and_address_constructor_mapping(self):
        root = pathlib.Path("/tmp/PlanFixture")
        dependency_artifact = {
            "contractName": "Delegate",
            "abi": [{"type": "constructor", "inputs": []}],
        }
        host_artifact = {
            "contractName": "Delegation",
            "abi": [{
                "type": "constructor",
                "inputs": [{"name": "_delegateAddress", "type": "address"}],
            }],
        }
        candidates = {
            "delegate": ("", "Delegate", "/tmp/PlanFixture/out/Delegate.json", dependency_artifact),
            "delegation": ("", "Delegation", "/tmp/PlanFixture/out/Delegation.json", host_artifact),
        }
        plan = [
            {
                "contract": "Delegate",
                "role": "implementation dependency",
                "depends_on": [],
                "rationale": "The host stores this implementation address.",
                "evidence": "src/Delegation.sol: constructor parameter _delegateAddress",
                "constructor_arguments": [],
            },
            {
                "contract": "Delegation",
                "role": "application host",
                "depends_on": ["Delegate"],
                "rationale": "The host forwards calls using delegatecall.",
                "evidence": "src/Delegation.sol: fallback delegatecall",
                "constructor_arguments": [{
                    "parameter": "_delegateAddress",
                    "dependency_contract": "Delegate",
                    "evidence": "src/Delegation.sol: constructor(_delegateAddress)",
                }],
            },
        ]
        with patch.object(
            lk, "discover_artifact_lab_contract",
            side_effect=lambda _root, name: candidates.get(str(name).casefold()),
        ), patch.object(
            lk, "artifact_is_project_application", return_value=True
        ), patch.object(
            lk, "discover_contract_dependencies", return_value=[]
        ), patch.object(
            lk, "artifact_is_locked_implementation", return_value=False
        ):
            report = lk.validate_ai_deployment_plan(root, plan)

        self.assertEqual([step["name"] for step in report["steps"]], ["Delegate", "Delegation"])
        mapping = report["steps"][1]["constructor_arguments"][0]
        self.assertTrue(mapping["abi_address_parameter"])
        self.assertFalse(mapping["relationship_native_confirmed"])
        rendered = lk.render_ai_deployment_plan(report)
        self.assertIn("AI-only hypothesis", rendered)
        self.assertIn("lk lab --generic Delegate", rendered)
        self.assertIn("lk lab --generic Delegation", rendered)
        self.assertIn("did not deploy or send transactions", rendered)

    def test_ai_deployment_plan_rejects_missing_first_party_artifacts(self):
        plan = [{
            "contract": "Host",
            "role": "application",
            "depends_on": [],
            "rationale": "Deploy the host.",
            "evidence": "src/Host.sol: constructor",
            "constructor_arguments": [],
        }]
        with patch.object(lk, "discover_artifact_lab_contract", return_value=None):
            report = lk.validate_ai_deployment_plan(pathlib.Path("/tmp/PlanFixture"), plan)
        self.assertEqual(report["steps"], [])
        self.assertIn("no unique first-party deployable artifact", report["warnings"][0])


    def test_run_lab_passes_remembered_contract_to_native_script_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            script = root / "script" / "Deploy.s.sol"
            script.parent.mkdir(parents=True)
            script.write_text("contract Deploy {}", encoding="utf-8")
            target = "0x" + "1" * 40
            key = "0x" + "2" * 64
            config = {
                "target": target,
                "target_contract": "TokenSaleContract",
                "rpc": "http://127.0.0.1:8545",
                "aliases": {},
                "targets": {},
                "abi_paths": {},
                "wallets": {},
                "labels": {},
            }
            output = io.StringIO()
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "project_tools", None), \
                 patch.object(lk, "bootstrap_project", return_value=0), \
                 patch.object(lk, "_lab_source_integrity_issue", return_value=None), \
                 patch.object(lk, "active_project_target", return_value=target), \
                 patch.object(lk, "discover_artifact_lab_contract", return_value=("TokenSaleContract",)), \
                 patch.object(lk, "discover_audit_target_contract", return_value="Token") as heuristic, \
                 patch.object(lk, "discover_local_lab_script", return_value=str(script)), \
                 patch.object(lk, "discover_local_lab_fixture", return_value=None), \
                 patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
                 patch.object(lk, "anvil_rpc_info", return_value={
                     "url": "http://127.0.0.1:8545",
                     "accounts": ["0x" + "3" * 40],
                 }), \
                 patch.object(lk, "_live_target_state", return_value={"status": "NOT_DEPLOYED"}), \
                 patch.object(lk, "save_config"), \
                 patch.object(lk.audit_context, "set_target"), \
                 patch.object(lk, "derive_default_anvil_key", return_value=key), \
                 patch.object(lk, "run_project_lab_script", return_value=0) as run_script, \
                 redirect_stdout(output):
                result = lk.run_lab(config, [])

        self.assertEqual(result, 0)
        self.assertIn("Target selection: preserving manually pinned contract TokenSaleContract.", output.getvalue())
        self.assertIn("STALE TARGET", output.getvalue())
        self.assertEqual(run_script.call_args.args[6], "TokenSaleContract")
        heuristic.assert_not_called()

    def test_lab_preserves_remembered_contract_when_artifact_is_available(self):
        with patch.object(lk, "discover_artifact_lab_contract", return_value=("TokenSaleContract",)) as artifact, \
             patch.object(lk, "discover_audit_target_contract", return_value="Token") as heuristic:
            result = lk._preferred_lab_contract(
                pathlib.Path("/tmp/project"), None, "TokenSaleContract", manual_pin=True
            )
        self.assertEqual(result, "TokenSaleContract")
        artifact.assert_called_once_with(pathlib.Path("/tmp/project"), "TokenSaleContract")
        heuristic.assert_not_called()

    def test_lab_explicit_contract_overrides_remembered_contract(self):
        with patch.object(lk, "discover_artifact_lab_contract") as artifact, \
             patch.object(lk, "discover_audit_target_contract") as heuristic:
            result = lk._preferred_lab_contract(
                pathlib.Path("/tmp/project"), "TokenSaleContract", "Token"
            )
        self.assertEqual(result, "TokenSaleContract")
        artifact.assert_not_called()
        heuristic.assert_not_called()

    def test_lab_falls_back_to_heuristic_when_remembered_artifact_is_missing(self):
        with patch.object(lk, "discover_artifact_lab_contract", return_value=None), \
             patch.object(lk, "discover_audit_target_contract", return_value="Token") as heuristic:
            result = lk._preferred_lab_contract(
                pathlib.Path("/tmp/project"), None, "TokenSaleContract"
            )
        self.assertEqual(result, "Token")
        heuristic.assert_called_once_with(pathlib.Path("/tmp/project"))

    def test_lab_help_explains_ai_review_flag_and_automatic_mode(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = lk.run_lab({}, ["--help"])
        self.assertEqual(code, 0)
        rendered = output.getvalue()
        for expected in (
            "OPTIONS / AI ASSISTANCE",
            "--ai-review",
            "lk lab Vault --ai-review",
            "lk ai mode auto",
            "lk ai mode manual",
            "Lowkey validates suggested targets",
            "provider",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, rendered)

    def test_command_help_discloses_ai_failure_mode_flags_for_supported_roots(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = lk._render_command_help(["test"])
        self.assertEqual(code, 0)
        rendered = output.getvalue()
        self.assertIn("AI FAILURE MODES", rendered)
        self.assertIn("--guide", rendered)
        self.assertIn("--lazy", rendered)
        self.assertIn("lk test --guide", rendered)
        self.assertIn("lk test --lazy", rendered)

    def test_command_help_does_not_advertise_ai_repair_flags_for_unsupported_roots(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = lk._render_command_help(["status"])
        self.assertEqual(code, 0)
        self.assertNotIn("AI FAILURE MODES", output.getvalue())

    def test_lab_generic_refuses_noninteractive_constructor_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            config = {"_lowkey_active_project_root": str(root)}
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "is_workspace_root", return_value=False), \
                 patch.object(lk, "project_tools", None), \
                 patch.object(lk.sys.stdin, "isatty", return_value=False):
                code = lk.run_lab(config, ["--generic", "Vault"])
            self.assertEqual(code, 2)

    def test_deps_default_project_shows_project_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "script").mkdir()
            (root / "src" / "Escrow.sol").write_text(
                "contract Escrow {}", encoding="utf-8"
            )
            (root / "script" / "Deploy.s.sol").write_text(
                'import "forge-std/Script.sol";\n'
                'import "../src/Escrow.sol";\n'
                'contract Deploy {}',
                encoding="utf-8",
            )
            old = os.getcwd()
            try:
                os.chdir(root)
                output = io.StringIO()
                with redirect_stdout(output):
                    lk.run_deps([])
            finally:
                os.chdir(old)
        self.assertIn(
            "script/Deploy.s.sol -> imports forge-std/Script.sol",
            output.getvalue(),
        )
        self.assertIn(
            "script/Deploy.s.sol -> imports ../src/Escrow.sol",
            output.getvalue(),
        )

    def test_project_map_active_workspace_selection_opens_selected_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(
                '{"private":true,"workspaces":["packages/*"]}\n',
                encoding="utf-8",
            )
            for name in ("app", "shared"):
                nested = root / "packages" / name
                (nested / "src").mkdir(parents=True)
                (nested / "src" / "Main.sol").write_text("contract Main {}\n", encoding="utf-8")
                (nested / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")

            old = os.getcwd()
            try:
                os.chdir(root)
                self.assertTrue(lk.set_workspace_selection(root, root / "packages" / "app"))
                with patch.object(lk.project_tools, "render_project_map") as render:
                    render.return_value = {"project": {}, "graph": {}, "human": {}}
                    output = io.StringIO()
                    with redirect_stdout(output):
                        result = lk.run_project_map({}, [])
            finally:
                os.chdir(old)

            self.assertEqual(result, 0)
            render.assert_called_once_with((root / "packages" / "app").resolve())

    def test_project_map_does_not_claim_coverage_without_application_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                lk.project_tools.render_project_map(root)
            report = output.getvalue()
            self.assertIn("protocol security was not analyzed", report)
            self.assertIn("Dependency resolution was not assessed", report)
            self.assertNotIn("All imports used by analyzed application code were resolved", report)

    def test_project_map_json_mode_emits_only_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            src = root / "src"
            src.mkdir()
            (src / "Vault.sol").write_text("contract Vault {}\n", encoding="utf-8")
            old = os.getcwd()
            output = io.StringIO()
            try:
                os.chdir(root)
                with redirect_stdout(output):
                    result = lk.run_project_map({}, ["--json"])
            finally:
                os.chdir(old)
            self.assertEqual(result, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["project"]["root"], str(root))

    def test_project_map_explicit_workspace_project_selector_ignores_active_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(
                '{"private":true,"workspaces":["packages/*"]}\n',
                encoding="utf-8",
            )
            for name in ("app", "shared"):
                nested = root / "packages" / name
                (nested / "src").mkdir(parents=True)
                (nested / "src" / "Main.sol").write_text("contract Main {}\n", encoding="utf-8")
                (nested / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")

            old = os.getcwd()
            try:
                os.chdir(root / "packages")
                self.assertTrue(lk.set_workspace_selection(root, root / "packages" / "app"))
                with patch.object(lk.project_tools, "render_project_map") as render:
                    render.return_value = {"project": {}, "graph": {}, "human": {}}
                    output = io.StringIO()
                    with redirect_stdout(output):
                        result = lk.run_project_map({}, ["2"])
            finally:
                os.chdir(old)

            self.assertEqual(result, 0)
            render.assert_called_once_with((root / "packages" / "shared").resolve())
            self.assertIn("Active project: packages/shared", output.getvalue())

    def test_project_map_from_project_directory_uses_that_project_not_workspace_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(
                '{"private":true,"workspaces":["packages/*"]}\n',
                encoding="utf-8",
            )
            projects = {}
            for name in ("app", "shared"):
                nested = root / "packages" / name
                (nested / "src").mkdir(parents=True)
                (nested / "src" / "Main.sol").write_text("contract Main {}\n", encoding="utf-8")
                (nested / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
                projects[name] = nested

            old = os.getcwd()
            try:
                os.chdir(projects["shared"])
                self.assertTrue(lk.set_workspace_selection(root, projects["app"]))
                with patch.object(lk.project_tools, "render_project_map") as render:
                    render.return_value = {"project": {}, "graph": {}, "human": {}}
                    result = lk.run_project_map({}, [])
            finally:
                os.chdir(old)

            self.assertEqual(result, 0)
            render.assert_called_once_with(projects["shared"].resolve())

    def test_workspace_paths_follow_selected_project_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(
                '{"private":true,"workspaces":["packages/*"]}\n',
                encoding="utf-8",
            )
            selected = root / "packages" / "app"
            selected.mkdir(parents=True)
            (selected / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            old = os.getcwd()
            try:
                os.chdir(root)
                self.assertTrue(lk.set_workspace_selection(root, selected))
                paths = lk.workspace_paths()
            finally:
                os.chdir(old)
            self.assertEqual(pathlib.Path(paths["root"]).resolve(), (selected / ".audit").resolve())

    def test_project_scope_menu_uses_richer_workspace_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "package.json").write_text(
                '{"private":true,"workspaces":["packages/*"]}\n',
                encoding="utf-8",
            )
            for name in ("app", "dep"):
                project = root / "packages" / name
                (project / "src").mkdir(parents=True)
                (project / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            old = os.getcwd()
            try:
                os.chdir(root)
                candidates = lk.discover_nested_projects(root)
                output = io.StringIO()
                with redirect_stdout(output):
                    lk._print_workspace_scope_choices(candidates)
            finally:
                os.chdir(old)
            rendered = output.getvalue()
            self.assertIn("PRIMARY AUDIT CANDIDATE", rendered)
            self.assertIn("Contracts", rendered)
            self.assertIn("Tests", rendered)

    def test_help_long_alias(self):
        result = self.run_cli("--h")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("LOWKEY", result.stdout)
        self.assertIn("lk actor 1 Alice", result.stdout)
        self.assertIn("lk lab [Contract] --ai-review", result.stdout)
        self.assertIn("lk ai --h", result.stdout)

    def test_cli_failure_exit_codes(self):
        cases = [
            ("event", "Transfer(address,address,uint256)", "0xdeadbeef", "0x1"),
            ("target", "not-an-address"),
            ("receipt", "not-a-hash"),
            ("scan", "/path/does/not/exist"),
            ("definitely-not-a-command",),
            ("raw", "definitely-not-a-cast-command"),
            ("receipt", "0x" + "0" * 64),
            ("functions",),
            ("abi",),
            ("recon",),
            ("proxy",),
            ("snapshot",),
            ("gas",),
            ("namespace",),
            ("proof",),
            ("decode",),
            ("wizard",),
            ("test-gen",),
            ("matrix", "test", "missing-scenario"),
        ]
        for args in cases:
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_scan_regression_markers(self):
        source = """
        contract Regression {
            function f(address target) external payable {
                target.call{value: 1 ether}(\"\");
                target.delegatecall(\"\");
                address caller = tx.origin;
            }
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "Regression.sol"
            path.write_text(source, encoding="utf-8")
            result = self.run_cli("scan", tmp)
            single_file_result = self.run_cli("scan", str(path))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(single_file_result.returncode, 0, single_file_result.stderr)
        self.assertIn("REENTRANCY REVIEW", result.stdout)
        self.assertIn("DELEGATECALL", result.stdout)
        self.assertIn("TX.ORIGIN", result.stdout)
        self.assertIn("REENTRANCY REVIEW", single_file_result.stdout)
        self.assertIn("DELEGATECALL", single_file_result.stdout)
        self.assertIn("TX.ORIGIN", single_file_result.stdout)
        self.assertIn("Coverage      : partial", single_file_result.stdout)

    def test_doctor_reports_missing_dependencies(self):
        with patch.object(lk.shutil, "which", return_value=None):
            self.assertEqual(lk.run_doctor(), 1)

    def test_solidity_identifier(self):
        self.assertEqual(
            lk.solidity_identifier("unauthorized release #1"),
            "unauthorized_release__1",
        )


    def test_humanize_value_is_explicit(self):
        raw = "1000000000000000000"
        self.assertEqual(lk.humanize_value(raw), raw)
        self.assertIn("1.0000 ETH", lk.humanize_value(raw, assume_wei=True))

    def test_actor_addresses_are_humanized_across_shared_output_renderer(self):
        alice = "0x" + "1" * 40
        config = {
            "actor": "Alice",
            "wallets": {
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": alice,
                }
            },
            "labels": {},
        }
        rendered = lk.apply_labels(f"from={alice} to={alice}", config)
        self.assertEqual(
            rendered,
            f"from=Alice ({alice}) to=Alice ({alice})",
        )

    def test_multi_value_abi_status_annotation_does_not_get_generic_unit_suffix(self):
        item = {
            "type": "function",
            "name": "escrow",
            "outputs": [
                {"name": "amount", "type": "uint256"},
                {"name": "currentStatus", "type": "uint8"},
            ],
        }
        abi = [
            item,
            {"type": "function", "name": "createescrow", "stateMutability": "payable", "inputs": [], "outputs": []},
        ]
        decoded = "2000000000000000000\n0"
        rendered = lk.format_human_abi_return(
            item, decoded, {"labels": {}}, abi
        )
        self.assertIn(
            "  amount = 2000000000000000000 [uint256]",
            rendered,
        )
        self.assertIn("Human-readable equivalent: 2 ETH", rendered)
        self.assertIn(
            "  current status = 0 [uint8]",
            rendered,
        )
        self.assertIn("Meaning: status/state code", rendered)
        self.assertNotIn(
            "current status=0 (status/state code) units",
            rendered,
        )

    def test_human_abi_return_infers_native_eth_for_contribution_getter(self):
        item = {
            "type": "function",
            "name": "getContribution",
            "stateMutability": "view",
            "inputs": [],
            "outputs": [{"name": "", "type": "uint256"}],
        }
        payable_contribute = {
            "type": "function",
            "name": "contribute",
            "stateMutability": "payable",
            "inputs": [],
            "outputs": [],
        }
        rendered = lk.format_human_abi_return(
            item,
            "1700000000000000 [1.7e15]",
            {"labels": {}},
            [item, payable_contribute],
        )

        self.assertIn(
            "get contribution = 1700000000000000 [uint256]",
            rendered,
        )
        self.assertIn("Human-readable equivalent: 0.0017 ETH", rendered)
        self.assertIn("inferred from payable contribute()", rendered)
        self.assertIn("unit is inferred, not encoded in the ABI", rendered)

    def test_trace_return_shows_raw_word_and_human_eth_equivalent(self):
        target = "0x" + "1" * 40
        item = {
            "type": "function",
            "name": "getContribution",
            "stateMutability": "view",
            "inputs": [],
            "outputs": [{"name": "", "type": "uint256"}],
        }
        payable_contribute = {
            "type": "function",
            "name": "contribute",
            "stateMutability": "payable",
            "inputs": [],
            "outputs": [],
        }
        raw = "0x" + format(1700000000000000, "064x")
        trace = f"    └─ ← [Return] {raw}"

        with patch.object(
            lk, "_trace_function_item", return_value=(item, [item, payable_contribute])
        ):
            rendered, candidates = lk._trace_identifier_info(
                {"target": target}, {"to": target}, trace
            )

        output = "\\n".join(rendered)
        self.assertIn(f"get contribution: {raw} [uint256]", output)
        self.assertIn("Decoded integer: 1,700,000,000,000,000", output)
        self.assertIn("Human-readable equivalent: 0.0017 ETH", output)
        self.assertEqual(candidates, [])

    def test_actor_identity_is_used_in_anvil_and_common_display(self):
        alice = "0x" + "1" * 40
        config = {
            "actor": "Alice",
            "wallets": {
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 1,
                    "address": alice,
                }
            },
            "labels": {},
        }
        self.assertEqual(lk.actor_display(config), f"Alice ({alice}) [Anvil #1]")

        with patch.object(
            lk,
            "anvil_rpc_info",
            return_value={"url": "http://127.0.0.1:8545", "accounts": ["0x" + "0" * 40, alice]},
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                lk.list_anvil_actors(config)
        rendered = output.getvalue()
        self.assertIn(f"Alice ({alice})", rendered)
        self.assertNotIn(f"{alice} -> Alice", rendered)

    def test_actor_reset_deselects_without_deleting_profile(self):
        alice = "0x" + "1" * 40
        config = {
            "actor": "Alice",
            "wallets": {
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": alice,
                }
            },
            "labels": {},
        }
        with patch.object(lk, "save_config"):
            result = lk.dispatch_command("actor", ["reset"], config)
        self.assertEqual(result, 0)
        self.assertIsNone(config["actor"])
        self.assertIn("Alice", config["wallets"])

    def test_known_actor_addresses_render_as_name_with_address(self):
        address = "0x" + "a" * 40
        config = {
            "actor": "Alice",
            "wallets": {
                "lab-deployer": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": address,
                    "internal": True,
                },
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": address,
                },
            },
            "labels": {},
        }
        rendered = lk.apply_labels(
            f"From: {address}\nTo: {address}\nAlready: Alice ({address})",
            config,
        )
        self.assertIn(f"From: Alice ({address})", rendered)
        self.assertIn(f"To: Alice ({address})", rendered)
        self.assertIn(f"Already: Alice ({address})", rendered)
        self.assertNotIn(f"Alice (Alice ({address}))", rendered)

    def test_human_abi_return_uses_stale_internal_anvil_actor_identity(self):
        actual = "0x" + "b" * 40
        stale = "0x" + "c" * 40
        item = {
            "type": "function",
            "name": "escrow",
            "outputs": [{"name": "creator", "type": "address"}],
        }
        config = {
            "actor": "lab-deployer",
            "wallets": {
                "lab-deployer": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": stale,
                    "internal": True,
                },
            },
            "labels": {},
        }
        with patch.object(
            lk,
            "anvil_rpc_info",
            return_value={"url": "http://127.0.0.1:8545", "accounts": [actual]},
        ):
            rendered = lk.format_human_abi_return(item, actual, config, [item])
        self.assertIn(f"Returns:\n  creator = lab-deployer ({actual}) [address]", rendered)

    def test_human_abi_return_uses_actor_identity_for_addresses(self):
        address = "0x" + "b" * 40
        item = {
            "type": "function",
            "name": "ownerOf",
            "outputs": [{"name": "owner", "type": "address"}],
        }
        config = {
            "actor": "Alice",
            "wallets": {
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": address,
                },
            },
            "labels": {},
        }
        rendered = lk.format_human_abi_return(item, address, config, [item])
        self.assertIn(f"Returns:\n  owner = Alice ({address}) [address]", rendered)


    def test_format_call_display_uses_actor_identity_for_address_arguments(self):
        address = "0x" + "c" * 40
        target = "0x" + "d" * 40
        item = {
            "type": "function",
            "name": "getBalance",
            "stateMutability": "view",
            "inputs": [{"name": "user", "type": "address"}],
            "outputs": [{"name": "balance", "type": "uint256"}],
        }
        config = {
            "target": target,
            "actor": "Alice",
            "wallets": {
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": address,
                }
            },
            "labels": {},
        }
        with patch.object(lk, "load_abi", return_value=[item]):
            rendered = lk.format_call_display(
                config,
                "getBalance(address)",
                [address],
            )
        self.assertEqual(rendered, f"getBalance(Alice ({address}))")

    def test_run_cast_decodes_abi_return_data_for_humans(self):
        target = "0x" + "1" * 40
        owner = "0x" + "2" * 40
        raw = "0x" + "0" * 64
        abi = [
            {
                "type": "function",
                "name": "balanceOf",
                "stateMutability": "view",
                "inputs": [{"name": "owner", "type": "address"}],
                "outputs": [{"name": "balance", "type": "uint256"}],
            }
        ]
        config = {"target": target, "wallets": {}, "labels": {}, "rpc": "http://127.0.0.1:0"}
        with patch.object(lk, "load_abi", return_value=abi), patch.object(
            lk,
            "cast_output",
            side_effect=[(0, raw, ""), (0, "0", "")],
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_cast(["call", "balanceOf", owner, "--rpc-url", "http://127.0.0.1:0"], config)

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("READ-ONLY CONTRACT CALL", rendered)
        self.assertIn("balance = 0 units (unit not specified by ABI) [uint256]", rendered)
        self.assertNotIn("DEBUG: Executing", rendered)
        self.assertNotIn(raw, rendered)
        self.assertNotIn("ABI encoded", rendered)


    def test_mapping_storage_member_decodes_solidity_enum_name(self):
        item = {"label": "currentStatus", "type": "t_enum", "offset": 0}
        types = {
            "t_enum": {
                "label": "enum Escrow.Status",
                "encoding": "inplace",
                "numberOfBytes": "1",
            },
        }
        raw = "0x" + format(2, "064x")
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "Escrow.sol"
            source.write_text(
                "contract Escrow { enum Status { Created, Accepted, Released } }",
                encoding="utf-8",
            )
            with patch.object(lk, "source_sol_files", return_value=[str(source)]), patch.object(
                lk.audit_context, "foundry_project_root", return_value=str(tmp)
            ):
                rendered = lk.format_mapping_member({}, raw, item, types)
        self.assertEqual(rendered, "Released (enum value 2)")

    def test_raw_storage_slot_decodes_solidity_enum_name(self):
        types = {
            "t_enum": {
                "label": "enum Escrow.Status",
                "encoding": "inplace",
                "numberOfBytes": "1",
            },
        }
        storage = [{"label": "currentStatus", "slot": "0", "offset": 0, "type": "t_enum"}]
        raw = "0x" + format(1, "064x")
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "Escrow.sol"
            source.write_text(
                "contract Escrow { enum Status { Created, Accepted, Released } }",
                encoding="utf-8",
            )
            with patch.object(lk, "storage_layout_details", return_value=(types, storage)), patch.object(
                lk, "source_sol_files", return_value=[str(source)]
            ), patch.object(lk.audit_context, "foundry_project_root", return_value=str(tmp)):
                rendered = lk.format_storage_read({"labels": {}}, "0", raw)
        self.assertIn("Accepted (enum value 1)", rendered)

    def test_array_storage_enum_uses_shared_enum_humanizer(self):
        types = {
            "t_array": {
                "label": "enum Escrow.Status[]",
                "encoding": "dynamic_array",
                "base": "t_enum",
            },
            "t_enum": {
                "label": "enum Escrow.Status",
                "encoding": "inplace",
                "numberOfBytes": "1",
            },
        }
        storage = [{"label": "statuses", "slot": "5", "type": "t_array"}]
        word = "0x" + format(2, "064x")
        data_slot = "0x" + "a" * 64
        config = {"target": "0x" + "1" * 40}
        reads = [
            lk.CommandResult("0x" + format(1, "064x"), 0),
            lk.CommandResult(word, 0),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "Escrow.sol"
            source.write_text(
                "contract Escrow { enum Status { Created, Accepted, Released } }",
                encoding="utf-8",
            )
            output = io.StringIO()
            with patch.object(lk, "storage_layout_details", return_value=(types, storage)), patch.object(
                lk, "run_cast", side_effect=reads
            ), patch.object(lk, "cast_output", return_value=(0, data_slot, "")), patch.object(
                lk, "source_sol_files", return_value=[str(source)]
            ), patch.object(lk.audit_context, "foundry_project_root", return_value=str(tmp)), redirect_stdout(output):
                result = lk.run_array(config, ["statuses", "0"])
        self.assertEqual(result, 0)
        self.assertIn("Released (enum value 2)", output.getvalue())


    def test_run_array_reads_bounded_element_ranges(self):
        types = {
            "t_array": {
                "label": "uint256[]",
                "encoding": "dynamic_array",
                "base": "t_uint256",
            },
            "t_uint256": {
                "label": "uint256",
                "encoding": "inplace",
                "numberOfBytes": "32",
            },
        }
        storage = [{"label": "values", "slot": "5", "type": "t_array"}]
        config = {"target": "0x" + "1" * 40}
        reads = [
            lk.CommandResult("0x" + format(4, "064x"), 0),
            lk.CommandResult("0x" + format(20, "064x"), 0),
            lk.CommandResult("0x" + format(30, "064x"), 0),
        ]
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)), patch.object(
            lk, "run_cast", side_effect=reads
        ), patch.object(
            lk, "cast_output", return_value=(0, "0x" + "a" * 64, "")
        ), redirect_stdout(io.StringIO()) as output:
            result = lk.run_array(config, ["values", "1..2"])
        self.assertEqual(result, 0)
        self.assertIn("Element [1]", output.getvalue())
        self.assertIn("Element [2]", output.getvalue())
        self.assertIn("Value:       20", output.getvalue())
        self.assertIn("Value:       30", output.getvalue())

    def test_human_abi_return_resolves_enum_member_names_from_source(self):
        item = {
            "type": "function",
            "name": "escrow",
            "outputs": [
                {
                    "name": "currentStatus",
                    "type": "uint8",
                    "internalType": "enum Escrow.status",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "Escrow.sol"
            source.write_text(
                "contract Escrow {\n"
                "    enum status { waiting, funded, rejected, released }\n"
                "}\n",
                encoding="utf-8",
            )
            with patch.object(lk, "source_sol_files", return_value=[str(source)]),                  patch.object(lk.audit_context, "foundry_project_root", return_value=str(root)):
                rendered = lk.format_human_abi_return(
                    item,
                    "0",
                    {"labels": {}},
                    [item],
                )

        self.assertIn(
            "Returns:\n  current status = waiting (enum value 0) [uint8]",
            rendered,
        )
        self.assertNotIn("status/state code", rendered)
        self.assertNotIn("units", rendered)

    def test_human_abi_return_explains_zero_addresses_and_status_fields(self):
        item = {
            "type": "function",
            "name": "escrow",
            "outputs": [
                {"name": "creator", "type": "address"},
                {"name": "recipient", "type": "address"},
                {"name": "amount", "type": "uint256"},
                {"name": "currentStatus", "type": "uint8"},
            ],
        }
        abi = [
            item,
            {"type": "function", "name": "createescrow", "stateMutability": "payable", "inputs": [], "outputs": []},
        ]
        decoded = (
            "0x0000000000000000000000000000000000000000\n"
            "0x0000000000000000000000000000000000000000\n"
            "0\n"
            "0"
        )
        rendered = lk.format_human_abi_return(item, decoded, {"labels": {}}, abi)
        self.assertIn("Returns:\n", rendered)
        self.assertIn("  creator = zero address (not set) [address]", rendered)
        self.assertIn("  recipient = zero address (not set) [address]", rendered)
        self.assertIn("  amount = 0 [uint256]", rendered)
        self.assertIn("Human-readable equivalent: 0 ETH", rendered)
        self.assertIn("  current status = 0 [uint8]", rendered)
        self.assertIn("Meaning: status/state code", rendered)
        self.assertNotIn(", recipient=", rendered)

    def test_human_abi_return_preserves_multi_value_lines(self):
        item = {
            "type": "function",
            "name": "quote",
            "outputs": [
                {"name": "amount", "type": "uint256"},
                {"name": "recipient", "type": "address"},
            ],
        }
        decoded = "1\n0x2222222222222222222222222222222222222222"
        rendered = lk.format_human_abi_return(item, decoded, {"labels": {}}, [item])
        self.assertIn("Returns:\n", rendered)
        self.assertIn("  amount = 1 units (unit not specified by ABI) [uint256]", rendered)
        self.assertIn("  recipient = 0x2222222222222222222222222222222222222222 [address]", rendered)

    def test_function_recommendations_use_parameter_names(self):
        abi = [{
            "type": "function",
            "name": "ownerOf",
            "stateMutability": "view",
            "inputs": [{"name": "tokenId", "type": "uint256"}],
            "outputs": [{"name": "", "type": "address"}],
        }]
        self.assertEqual(
            lk._function_recommendation_command("read", abi[0], abi),
            "lk read ownerOf <tokenId>",
        )

    def test_custom_balance_of_does_not_claim_token_kind_without_evidence(self):
        item = {
            "type": "function",
            "name": "balanceOf",
            "outputs": [{"name": "balance", "type": "uint256"}],
        }
        rendered = lk.format_human_abi_return(item, "7", {"labels": {}}, [item])
        self.assertIn("7 units (unit not specified by ABI)", rendered)
        self.assertNotIn("7 tokens", rendered)

    def test_run_cast_labels_raw_return_data_when_abi_decode_fails(self):
        target = "0x" + "1" * 40
        owner = "0x" + "2" * 40
        raw = "0x" + "0" * 64
        abi = [
            {
                "type": "function",
                "name": "balanceOf",
                "stateMutability": "view",
                "inputs": [{"name": "owner", "type": "address"}],
                "outputs": [{"name": "balance", "type": "uint256"}],
            }
        ]
        config = {"target": target, "wallets": {}, "labels": {}, "rpc": "http://127.0.0.1:0"}
        with patch.object(lk, "load_abi", return_value=abi), patch.object(
            lk,
            "cast_output",
            side_effect=[(0, raw, ""), (1, "", "decode failed")],
        ):
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                result = lk.run_cast(["call", "balanceOf", owner, "--rpc-url", "http://127.0.0.1:0"], config)

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("Return: ABI decoding failed", rendered)
        self.assertIn("Raw return data:", rendered)
        self.assertIn(raw, rendered)

    def test_abi_selector_uses_three_tuple(self):
        with patch.object(lk, "cast_output", return_value=(0, "0x12345678\n", "")):
            self.assertEqual(lk.abi_selector("foo(uint256)"), "0x12345678")

    def test_run_signature_resolves_unique_name_from_selected_target_abi(self):
        target = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "createBounty",
            "inputs": [
                {"name": "title", "type": "string"},
                {"name": "tags", "type": "string[]"},
            ],
        }]
        with patch.object(lk, "load_abi", return_value=abi), patch.object(
            lk, "cast_output", return_value=(0, "0xf9fa0cc9", "")
        ) as cast:
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_signature({"target": target}, ["createBounty"])

        self.assertEqual(result, 0)
        self.assertEqual(
            cast.call_args.args[0],
            ["cast", "sig", "createBounty(string,string[])"],
        )
        self.assertIn("Resolved function: createBounty(string,string[])", output.getvalue())
        self.assertIn("0xf9fa0cc9", output.getvalue())

    def test_run_signature_lists_overloads_for_a_bare_name(self):
        target = "0x" + "1" * 40
        abi = [
            {"type": "function", "name": "setValue", "inputs": [{"type": "uint256"}]},
            {"type": "function", "name": "setValue", "inputs": [{"type": "address"}]},
        ]
        output = io.StringIO()
        with patch.object(lk, "load_abi", return_value=abi), redirect_stdout(output), redirect_stderr(output):
            result = lk.run_signature({"target": target}, ["setValue"])

        self.assertEqual(result, 2)
        self.assertIn("overloaded", output.getvalue())
        self.assertIn("lk sig 'setValue(uint256)'", output.getvalue())
        self.assertIn("lk sig 'setValue(address)'", output.getvalue())

    def test_run_signature_explains_missing_parameter_types(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = lk.run_signature({}, ["createBounty"])

        self.assertEqual(result, 2)
        self.assertIn("complete ABI signature", output.getvalue())
        self.assertIn("parameter types", output.getvalue().lower())
        self.assertIn("lk sig 'setValue(uint256)'", output.getvalue())
        self.assertIn("Quote the complete signature", output.getvalue())

    def test_run_signature_rejects_extra_selector_or_argument_values(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = lk.run_signature({}, ["createBounty", "0x" + "a" * 64])

        self.assertEqual(result, 2)
        self.assertIn("accepts one function signature only", output.getvalue())
        self.assertIn("Do not append argument values", output.getvalue())

    def test_run_signature_passes_complete_signature_to_cast(self):
        signature = "transfer(address,uint256)"
        with patch.object(lk, "cast_output", return_value=(0, "0xa9059cbb", "")) as cast:
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_signature({}, [signature])

        self.assertEqual(result, 0)
        cast.assert_called_once_with(["cast", "sig", signature])
        self.assertIn("0xa9059cbb", output.getvalue())

    def test_encode_target_call_rejects_placeholder(self):
        config={"target":"0x"+"1"*40}
        with patch.object(lk,"load_abi",return_value=[
            {"type":"function","name":"acceptescrow","inputs":[{"name":"accepted","type":"bool"}],"stateMutability":"nonpayable"}
        ]):
            with self.assertRaisesRegex(ValueError, "Replace '...'"):
                lk.encode_target_call(config,"acceptescrow",["..."])

    def test_encode_target_call_rejects_signature_not_in_active_target_abi(self):
        config={"target":"0x"+"1"*40}
        abi=[
            {
                "type":"function",
                "name":"createescrow",
                "inputs":[{"name":"recipient","type":"address"}],
                "stateMutability":"payable",
            }
        ]
        with patch.object(lk, "load_abi", return_value=abi):
            with self.assertRaisesRegex(
                ValueError,
                r"Function signature 'createescrow\(uint256,address\)' is not present.*createescrow\(address\)",
            ):
                lk.encode_target_call(
                    config,
                    "createescrow(uint256,address)",
                    ["111", "0x"+"2"*40],
                )

    def test_encode_target_call_reports_argument_count(self):
        config={"target":"0x"+"1"*40}
        abi=[{
            "type":"function","name":"createescrow",
            "inputs":[{"name":"amount","type":"uint256"},{"name":"recipient","type":"address"}],
            "stateMutability":"payable"
        }]
        with patch.object(lk,"load_abi",return_value=abi):
            with self.assertRaisesRegex(ValueError, r"expects 2 argument\(s\), got 1"):
                lk.encode_target_call(config,"createescrow",["1 ether"])

    def test_split_lab_options_defaults_unitless_eth_to_ether(self):
        values, actor, value, keep, repeat = lk.split_lab_options(
            ["contribute", "--eth", "0.001"]
        )
        self.assertEqual(values, ["contribute"])
        self.assertIsNone(actor)
        self.assertEqual(value, "0.001 ether")
        self.assertFalse(keep)
        self.assertEqual(repeat, 1)

        values, actor, value, keep, repeat = lk.split_lab_options(
            ["contribute", "--eth", "1", "wei"]
        )
        self.assertEqual(value, "1 wei")

    def test_split_lab_options_accepts_separated_eth_unit(self):
        values, actor, value, keep, repeat = lk.split_lab_options(
            ["release", "--actor", "Alice", "--value", "1", "ether"]
        )
        self.assertEqual(values, ["release"])
        self.assertEqual(actor, "Alice")
        self.assertEqual(value, "1 ether")
        self.assertFalse(keep)
        self.assertEqual(repeat, 1)

    def test_split_lab_options_parses_repeat_flag_and_limits(self):
        values, actor, value, keep, repeat = lk.split_lab_options(
            ["createescrow", "--value", "1ether", "--repeat", "3"]
        )
        self.assertEqual(values, ["createescrow"])
        self.assertIsNone(actor)
        self.assertEqual(value, "1ether")
        self.assertFalse(keep)
        self.assertEqual(repeat, 3)

        with self.assertRaisesRegex(ValueError, r"--repeat needs a positive integer"):
            lk.split_lab_options(["createescrow", "--repeat"])
        with self.assertRaisesRegex(ValueError, r"--repeat must be at least 1"):
            lk.split_lab_options(["createescrow", "--repeat", "0"])
        with self.assertRaisesRegex(ValueError, r"--repeat cannot exceed 100"):
            lk.split_lab_options(["createescrow", "--repeat", "101"])

    def test_encode_target_call_resolves_actor_name_for_address_argument(self):
        config = {
            "target": "0x" + "1" * 40,
            "wallets": {
                "Bob": {"address": "0x" + "2" * 40},
            },
        }
        abi = [{
            "type": "function",
            "name": "createescrow",
            "inputs": [
                {"name": "amount", "type": "uint256"},
                {"name": "recipient", "type": "address"},
            ],
            "stateMutability": "payable",
        }]
        with patch.object(lk, "load_abi", return_value=abi),              patch.object(lk, "cast_output", return_value=(0, "0xabcdef", "")) as cast:
            signature, encoded = lk.encode_target_call(
                config, "createescrow", ["1ether", "Bob"]
            )
        self.assertEqual(signature, "createescrow(uint256,address)")
        self.assertEqual(encoded, "abcdef")
        self.assertEqual(cast.call_args.args[0][-2:], ["1000000000000000000", "0x" + "2" * 40])

    def test_lab_flags_have_simple_aliases_and_auto_eth(self):
        values, actor, value, keep, repeat = lk.split_lab_options(
            ["createescrow", "1", "ether", "Bob", "--as", "Alice"]
        )
        self.assertEqual(values, ["createescrow", "1", "ether", "Bob"])
        self.assertEqual(actor, "Alice")
        self.assertEqual(value, "auto")
        self.assertFalse(keep)
        self.assertEqual(repeat, 1)

        config={
            "target":"0x"+"1"*40,
            "wallets":{"Bob":{"address":"0x"+"2"*40}},
        }
        abi=[{
            "type":"function",
            "name":"createescrow",
            "inputs":[
                {"name":"amount","type":"uint256"},
                {"name":"recipient","type":"address"},
            ],
            "stateMutability":"payable",
        }]
        with patch.object(lk,"load_abi",return_value=abi):
            self.assertEqual(
                lk.resolve_lab_value(
                    config,
                    "createescrow(uint256,address)",
                    ["1","ether","Bob"],
                    "auto",
                ),
                "1 ether",
            )

    def test_run_cast_resolves_actor_name_for_address_argument(self):
        target="0x"+"1"*40
        config={
            "target":target,
            "wallets":{"Bob":{"address":"0x"+"2"*40}},
            "actor":"Alice",
            "rpc":"http://127.0.0.1:0",
        }
        abi=[{
            "type":"function",
            "name":"sendTo",
            "inputs":[{"name":"to","type":"address"}],
            "stateMutability":"nonpayable",
        }]
        with patch.object(lk,"load_abi",return_value=abi), \
             patch.object(lk,"_cast_rpc_network_identity",return_value={"identity_verified": True, "managed_session_verified": True, "execution_boundary": "MANAGED_LOCAL_EVM", "identity_fingerprint": "f" * 64, "chain_id": 31337, "genesis_hash": "0x" + "aa" * 32, "endpoint_fingerprint": "e" * 64, "managed_session_id": "unit-session"}), \
             patch.object(lk,"cast_output",return_value=(0,"ok","")) as cast:
            self.assertEqual(lk.run_cast(["send","sendTo","Bob","--from","0x3333333333333333333333333333333333333333","--yes","--rpc-url","http://127.0.0.1:0"],config),0)
        sent=cast.call_args.args[0]
        self.assertIn("sendTo(address)",sent)
        self.assertIn("0x"+"2"*40,sent)

    def test_run_cast_resolves_actor_name_for_payable_call_with_eth_option(self):
        target = "0x" + "1" * 40
        recipient = "0x" + "2" * 40
        config = {
            "target": target,
            "wallets": {"Bob": {"address": recipient}},
            "rpc": "http://127.0.0.1:8545",
        }
        abi = [{
            "type": "function",
            "name": "createEscrow",
            "inputs": [
                {"name": "amount", "type": "uint256"},
                {"name": "recipient", "type": "address"},
            ],
            "stateMutability": "payable",
        }]
        output = io.StringIO()
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "cast_output") as cast_output, \
             redirect_stdout(output):
            result = lk.run_cast(
                ["send", "createEscrow", "1", "ether", "Bob", "--eth", "2", "--confirm", "--preview"],
                config,
            )

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("Function: createEscrow(uint256,address)", rendered)
        self.assertIn("amount (uint256 — integer): 1,000,000,000,000,000,000", rendered)
        self.assertIn(f"recipient (address — Ethereum address): Bob ({recipient})", rendered)
        self.assertIn("ETH attached: 2 ether", rendered)
        self.assertNotIn("DEBUG: Executing", rendered)
        self.assertEqual(cast_output.call_count, 1)
        self.assertEqual(
            cast_output.call_args.args[0],
            ["cast", "calldata", "createEscrow(uint256,address)", "1000000000000000000", recipient],
        )

    def test_run_cast_resolves_actor_name_when_value_option_precedes_argument(self):
        target = "0x" + "1" * 40
        recipient = "0x" + "2" * 40
        config = {
            "target": target,
            "wallets": {"Bob": {"address": recipient}},
            "rpc": "http://127.0.0.1:8545",
        }
        abi = [{
            "type": "function",
            "name": "createEscrow",
            "inputs": [{"name": "recipient", "type": "address"}],
            "stateMutability": "payable",
        }]
        output = io.StringIO()
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "cast_output") as cast_output, \
             redirect_stdout(output):
            result = lk.run_cast(
                ["send", "createEscrow", "--value", "2 ether", "Bob", "--preview"],
                config,
            )

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("Function: createEscrow(address)", rendered)
        self.assertIn(f"recipient (address — Ethereum address): Bob ({recipient})", rendered)
        self.assertIn("ETH attached: 2 ether", rendered)
        self.assertNotIn("DEBUG: Executing", rendered)
        self.assertEqual(cast_output.call_count, 1)
        self.assertEqual(
            cast_output.call_args.args[0],
            ["cast", "calldata", "createEscrow(address)", recipient],
        )

    def test_run_cast_preview_explains_direct_telephone_call_without_debug_noise(self):
        target = "0x" + "1" * 40
        alice = "0x" + "2" * 40
        bob = "0x" + "3" * 40
        encoded = "0xa6f9dae1" + "0" * 24 + bob[2:].lower()
        abi = [{
            "type": "function",
            "name": "changeOwner",
            "inputs": [{"name": "_owner", "type": "address"}],
            "outputs": [],
            "stateMutability": "nonpayable",
        }]
        config = {
            "target": target,
            "target_contract": "Telephone",
            "rpc": "http://127.0.0.1:8545",
            "wallets": {
                "Alice": {"address": alice},
                "Bob": {"address": bob},
            },
            "labels": {alice: "Alice", bob: "Bob"},
        }
        output = io.StringIO()
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "effective_rpc", return_value=config["rpc"]), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "cast_output", return_value=(0, encoded, "")) as cast_output, \
             redirect_stdout(output):
            result = lk.run_cast(
                ["send", "changeOwner", "Bob", "--from", alice, "--preview"],
                config,
            )

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("TRANSACTION PREVIEW", rendered)
        self.assertIn(f"Sender:   Alice ({alice})", rendered)
        self.assertIn(f"Contract: Telephone ({target})", rendered)
        self.assertIn("Function: changeOwner(address)", rendered)
        self.assertIn(f"_owner (address — Ethereum address): Bob ({bob})", rendered)
        self.assertIn(f"tx.origin  = Alice ({alice})", rendered)
        self.assertIn(f"msg.sender = Alice ({alice})", rendered)
        self.assertIn("Function selector: 0xa6f9dae1", rendered)
        self.assertIn(encoded, rendered)
        self.assertIn("eth_estimateGas is a read-only simulation", rendered)
        self.assertNotIn("DEBUG: Executing", rendered)
        self.assertNotIn("Preview: cast send", rendered)
        cast_output.assert_called_once_with([
            "cast", "calldata", "changeOwner(address)", bob,
        ])


    def test_run_calldata_explains_selector_arguments_and_call_context(self):
        target = "0x" + "1" * 40
        alice = "0x" + "2" * 40
        bob = "0x" + "3" * 40
        data = "0xa6f9dae1" + "0" * 24 + bob[2:]
        abi = [{
            "type": "function",
            "name": "changeOwner",
            "inputs": [{"name": "_owner", "type": "address"}],
            "outputs": [],
            "stateMutability": "nonpayable",
        }]
        config = {
            "target": target,
            "target_contract": "Telephone",
            "wallets": {"Alice": {"address": alice}, "Bob": {"address": bob}},
            "labels": {alice: "Alice", bob: "Bob"},
        }
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "abi_selector", return_value="0xa6f9dae1"), \
             patch.object(lk, "decode_abi_input", return_value=bob), \
             patch.object(lk, "cast_output", return_value=(0, "changeOwner(address)\n[000]: " + data[10:], "")), \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_calldata(config, [data])

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("CALLDATA INSPECTION", rendered)
        self.assertIn("Total size:        36 bytes", rendered)
        self.assertIn("Function selector: 0xa6f9dae1", rendered)
        self.assertIn("Argument payload:  32 bytes", rendered)
        self.assertIn(f"_owner (address) = Bob ({bob})", rendered)
        self.assertIn("Calldata does not choose the caller", rendered)
        self.assertIn("STRUCTURAL DECODE", rendered)

    def test_run_disasm_explains_opcodes_and_preserves_raw_listing(self):
        bytecode = "0x6000353314601457"
        disassembly = "PUSH1 0x00\nCALLDATALOAD\nCALLER\nEQ\nJUMPI\nSLOAD\nSSTORE"
        config = {"target": "0x" + "1" * 40, "target_contract": "Telephone"}
        with patch.object(lk, "run_cast", return_value=lk.CommandResult(disassembly, 0)) as run_cast, \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_disasm(config, [bytecode])

        self.assertEqual(result, 0)
        run_cast.assert_called_once_with(["disassemble", bytecode], config, capture=True)
        rendered = output.getvalue()
        self.assertIn("BYTECODE DISASSEMBLY: Telephone", rendered)
        self.assertIn("CALLDATALOAD: Reads a 32-byte word", rendered)
        self.assertIn("CALLER: Pushes the immediate caller", rendered)
        self.assertIn("SSTORE: Writes a value to persistent contract storage.", rendered)
        self.assertIn("RAW OPCODE LISTING", rendered)
        self.assertIn(disassembly, rendered)


    def test_run_encode_explains_what_the_encoded_bytes_represent(self):
        target = "0x" + "1" * 40
        bob = "0x" + "2" * 40
        encoded = "0xa6f9dae1" + "0" * 24 + bob[2:]
        abi = [{
            "type": "function",
            "name": "changeOwner",
            "inputs": [{"name": "_owner", "type": "address"}],
            "outputs": [],
            "stateMutability": "nonpayable",
        }]
        config = {
            "target": target,
            "wallets": {"Bob": {"address": bob}},
            "labels": {bob: "Bob"},
        }
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "run_cast", return_value=lk.CommandResult(encoded, 0)) as run_cast, \
             patch.object(lk, "decode_abi_input", return_value=bob), \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_encode(config, ["changeOwner", "Bob"])

        self.assertEqual(result, 0)
        run_cast.assert_called_once_with(
            ["calldata", "changeOwner(address)", "Bob"], config, capture=True
        )
        rendered = output.getvalue()
        self.assertIn("ABI ENCODING — NOT SENT", rendered)
        self.assertIn("Function selector: 0xa6f9dae1", rendered)
        self.assertIn(f"_owner (address) = Bob ({bob})", rendered)
        self.assertIn(encoded, rendered)
        self.assertIn("does not send a transaction", rendered)

    def test_forge_test_summary_explains_counts_without_claiming_security_completeness(self):
        output = (
            "Suite result: ok. 3 passed; 0 failed; 1 skipped; finished in 2.1ms\n"
            "Suite result: FAILED. 1 passed; 1 failed; 0 skipped; finished in 1.1ms\n"
        )
        with redirect_stdout(io.StringIO()) as rendered:
            lk._print_forge_test_result_summary(output, 1)
        text = rendered.getvalue()
        self.assertIn("Suites reported: 2", text)
        self.assertIn("Test cases:      4 passed · 1 failed · 1 skipped", text)
        self.assertIn("inspect the first failure", text.lower())
        self.assertIn("not an overall security verdict", text)

    def test_forge_test_summary_disclaims_security_verdict_when_tests_pass(self):
        output = "Suite result: ok. 2 passed; 0 failed; 0 skipped; finished in 1.0ms\n"
        with redirect_stdout(io.StringIO()) as rendered:
            lk._print_forge_test_result_summary(output, 0)
        text = rendered.getvalue()
        self.assertIn("2 passed · 0 failed · 0 skipped", text)
        self.assertIn("not an overall security verdict", text)

    def test_txpool_status_converts_hex_counts_and_explains_terms(self):
        config = {"rpc": "http://127.0.0.1:8545"}
        with patch.object(lk, "effective_rpc", return_value=config["rpc"]), \
             patch.object(lk, "rpc_json", return_value={"pending": "0x2", "queued": "0x1"}), \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_txpool(config, ["status"])

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("Pending: 2", rendered)
        self.assertIn("Queued:  1", rendered)
        self.assertIn("local mempool", rendered)

    def test_txpool_content_summarizes_counts_and_keeps_raw_json(self):
        config = {"rpc": "http://127.0.0.1:8545"}
        payload = {
            "pending": {"0x" + "1" * 40: {"0x0": {"hash": "0x" + "a" * 64}, "0x1": {"hash": "0x" + "b" * 64}}},
            "queued": {"0x" + "2" * 40: {"0x3": {"hash": "0x" + "c" * 64}}},
        }
        with patch.object(lk, "effective_rpc", return_value=config["rpc"]), \
             patch.object(lk, "rpc_json", return_value=payload), \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_txpool(config, ["content"])

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("Pending transactions: 2", rendered)
        self.assertIn("Queued transactions:  1", rendered)
        self.assertIn("RAW TXPOOL DATA", rendered)
        self.assertIn("transaction sequence number", rendered)

    def test_raw_logs_explain_topics_and_event_data(self):
        config = {}
        raw = "address: 0x1111...\\ntopics: [0xaaaa...]\\ndata: 0xbbbb..."
        with patch.object(lk, "run_cast", return_value=lk.CommandResult(raw, 0)) as run_cast, \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_logs(config, [])

        self.assertEqual(result, 0)
        run_cast.assert_called_once_with(["logs"], config, capture=True)
        rendered = output.getvalue()
        self.assertIn("address: contract that emitted the event", rendered)
        self.assertIn("topics[0]: event-signature hash", rendered)
        self.assertIn("data: ABI-encoded non-indexed event fields", rendered)
        self.assertIn(raw, rendered)

    def test_decode_return_data_uses_abi_output_names(self):
        target = "0x" + "1" * 40
        item = {
            "type": "function",
            "name": "balanceOf",
            "inputs": [{"name": "account", "type": "address"}],
            "outputs": [{"name": "balance", "type": "uint256"}],
            "stateMutability": "view",
        }
        config = {"target": target, "wallets": {}, "labels": {}}
        with patch.object(lk, "load_abi", return_value=[item]), \
             patch.object(lk, "run_cast", return_value=lk.CommandResult("123", 0)) as run_cast, \
             redirect_stdout(io.StringIO()) as output:
            result = lk.run_decode(config, ["balanceOf", "0x" + "0" * 64])

        self.assertEqual(result, 0)
        run_cast.assert_called_once_with(["decode-abi", "balanceOf(address)(uint256)", "0x" + "0" * 64], config, capture=True)
        rendered = output.getvalue()
        self.assertIn("DECODED CONTRACT RETURN", rendered)
        self.assertIn("balance = 123 units (unit not specified by ABI)", rendered)
        self.assertIn("not automatically proof that storage changed", rendered)

    def test_common_cast_outputs_include_plain_english_meaning_and_raw_evidence(self):
        target = "0x" + "1" * 40
        config = {"target": target, "target_contract": "Telephone", "labels": {}}

        with redirect_stdout(io.StringIO()) as bytecode_output:
            self.assertTrue(lk._print_cast_result_guide("code", "0x60016002", config, target))
        bytecode_text = bytecode_output.getvalue()
        self.assertIn("Bytecode size: 4 bytes", bytecode_text)
        self.assertIn("not the original Solidity source", bytecode_text)
        self.assertIn("lk disasm", bytecode_text)
        self.assertIn("0x60016002", bytecode_text)

        with redirect_stdout(io.StringIO()) as gas_output:
            self.assertTrue(lk._print_cast_result_guide("estimate", "0x5208", config, target))
        gas_text = gas_output.getvalue()
        self.assertIn("Estimated gas units: 21,000", gas_text)
        self.assertIn("not an ETH amount", gas_text)

        with redirect_stdout(io.StringIO()) as nonce_output:
            self.assertTrue(lk._print_cast_result_guide("nonce", "0x3", config, target))
        nonce_text = nonce_output.getvalue()
        self.assertIn("Next nonce: 3", nonce_text)
        self.assertIn("not the total number of transactions ever sent", nonce_text)


    def test_encode_target_call_normalizes_ether_argument(self):
        config={
            "target":"0x"+"1"*40,
            "wallets":{"Bob":{"address":"0x"+"2"*40}},
        }
        abi=[{
            "type":"function",
            "name":"createescrow",
            "inputs":[
                {"name":"amount","type":"uint256"},
                {"name":"recipient","type":"address"},
            ],
            "stateMutability":"payable",
        }]
        with patch.object(lk,"load_abi",return_value=abi), \
             patch.object(lk,"cast_output",return_value=(0,"0xabcdef","")) as cast:
            lk.encode_target_call(config,"createescrow",["1ether","Bob"])
        sent=cast.call_args.args[0]
        self.assertIn("1000000000000000000",sent)
        self.assertIn("0x"+"2"*40,sent)


    def test_split_lab_options(self):
        values, actor, value, keep, repeat = lk.split_lab_options(
            ["release", "1", "0x" + "1" * 40, "--actor", "Alice", "--value", "1ether", "--keep"]
        )
        self.assertEqual(values, ["release", "1", "0x" + "1" * 40])
        self.assertEqual(repeat, 1)
        self.assertEqual(actor, "Alice")
        self.assertEqual(value, "1ether")
        self.assertTrue(keep)
        self.assertEqual(repeat, 1)

    def test_as_accepts_managed_session_actor_alias_without_wallet_profile(self):
        address = "0x" + "12" * 20
        config = {
            "actor": "lab-deployer",
            "wallets": {"lab-deployer": {"source": "anvil-default", "anvil_index": 0}},
            "_active_network_session": {
                "id": "session-alpha",
                "name": "alpha",
                "actors": {"lab-deployer": "0x" + "01" * 20, "anvil-1": address},
            },
        }
        observed = {}

        def dispatch(command, args, execution_config, from_batch=False):
            observed["command"] = command
            observed["args"] = args
            observed["actor"] = execution_config.get("actor")
            observed["ephemeral"] = execution_config.get("_ephemeral")
            observed["address"] = lk.actor_address(execution_config)
            return 0

        with patch.object(lk, "dispatch_command", side_effect=dispatch), \
             patch.object(lk, "save_config"):
            result = lk.run_as(config, ["anvil-1", "status"])

        self.assertEqual(result, 0)
        self.assertEqual(observed, {
            "command": "status", "args": [], "actor": "anvil-1",
            "ephemeral": True, "address": address,
        })
        self.assertEqual(config["actor"], "lab-deployer")
        self.assertNotIn("_ephemeral", config)
        self.assertNotIn("anvil-1", config["wallets"])

    def test_as_restores_previous_actor(self):
        config = {
            "actor": "Alice",
            "wallets": {"Alice": {"address": "0x" + "1" * 40}, "Bob": {"address": "0x" + "2" * 40}},
        }
        seen = {}

        def fake_dispatch(cmd, args, cfg, from_batch=False):
            seen["actor"] = cfg["actor"]
            return 0

        with patch.object(lk, "dispatch_command", side_effect=fake_dispatch):
            self.assertEqual(lk.run_as(config, ["Bob", "status"]), 0)
        self.assertEqual(seen["actor"], "Bob")
        self.assertEqual(config["actor"], "Alice")

    def test_probe_generates_actor_probe(self):
        config = {
            "target": "0x" + "3" * 40,
            "actor": "Alice",
            "wallets": {"Alice": {"address": "0x" + "1" * 40}},
            "rpc": "http://127.0.0.1:0",
        }
        captured = {}

        def fake_write(prefix, content, announce=True):
            captured["prefix"] = prefix
            captured["content"] = content
            return "test/Lowkey_probe.t.sol"

        with patch.object(lk, "encode_target_call", return_value=("ping(uint256)", "abcdef")), \
             patch.object(lk, "write_generated_test", side_effect=fake_write), \
             patch.object(lk, "run_foundry", return_value=0):
            self.assertEqual(lk.run_probe(config, ["ping", "7", "--actor", "Alice"]), 0)
        self.assertIn("vm.startPrank", captured["content"])
        self.assertIn('hex"abcdef"', captured["content"])
        self.assertIn("ACTOR Alice", captured["content"])
        self.assertIn("TARGET_CALL_SUCCESS", captured["content"])
        self.assertIn("TARGET_CALL_RESULT_REVERTED", captured["content"])
        self.assertIn("probe harness ran", captured["content"])

    def test_existing_public_actor_on_reserved_account_zero_cannot_be_selected(self):
        address = "0x" + "1" * 40
        config = {
            "actor": None,
            "wallets": {
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": address,
                }
            },
            "labels": {address: "Alice"},
        }
        with patch.object(lk, "save_config"), patch.object(
            lk, "anvil_rpc_info",
            return_value={"url": "http://127.0.0.1:8545", "accounts": [address]},
        ):
            result = lk.dispatch_command("actor", ["Alice"], config)
        self.assertEqual(result, 2)
        self.assertIsNone(config["actor"])

    def test_configured_actor_addresses_exclude_internal_and_reserved_profiles(self):
        address0 = "0x" + "1" * 40
        address1 = "0x" + "2" * 40
        config = {
            "actor": None,
            "wallets": {
                "lab-deployer": {
                    "source": "anvil-default", "anvil_index": 0,
                    "address": address0, "internal": True,
                },
                "Alice": {
                    "source": "anvil-default", "anvil_index": 0,
                    "address": address0,
                },
                "Bob": {
                    "source": "anvil-default", "anvil_index": 1,
                    "address": address1,
                },
            },
        }
        self.assertEqual(lk.configured_actor_addresses(config), [("Bob", address1)])

    def test_state_diff_generates_recording(self):
        config = {
            "target": "0x" + "3" * 40,
            "actor": "Alice",
            "wallets": {"Alice": {"address": "0x" + "1" * 40}},
            "rpc": "http://127.0.0.1:0",
        }
        captured = {}

        def fake_write(prefix, content, announce=True):
            captured["content"] = content
            return "test/Lowkey_state_diff.t.sol"

        with patch.object(lk, "encode_target_call", return_value=("ping()", "abcdef")),              patch.object(lk, "write_generated_test", side_effect=fake_write),              patch.object(lk, "run_foundry", return_value=lk.CommandResult("", 0)):
            self.assertEqual(lk.run_state_diff(config, ["ping", "--repeat", "3"]), 0)
        self.assertIn("vm.startStateDiffRecording()", captured["content"])
        self.assertIn("vm.stopAndReturnStateDiff()", captured["content"])
        self.assertIn("vm.getStorageAccesses()", captured["content"])
        self.assertIn("Vm.StorageAccess[] memory storage_accesses", captured["content"])
        self.assertIn("if (access.account != TARGET)", captured["content"])
        self.assertIn('console2.log("STORAGE_CHANGES", changed);', captured["content"])
        self.assertIn("vm.startPrank(ACTOR);", captured["content"])
        self.assertIn("for (uint256 i = 0; i < 3; i++)", captured["content"])
        self.assertIn('console2.log("CALL_RETURN_DATA");', captured["content"])


    def test_fallback_storage_labels_do_not_guess_scalar_mapping_slots(self):
        config = {"target": "0x" + "1" * 40}
        types = {
            "t_mapping": {
                "encoding": "mapping",
                "key": "t_address",
                "value": "t_uint256",
            },
            "t_address": {"label": "address", "numberOfBytes": 20},
            "t_uint256": {"label": "uint256", "numberOfBytes": 32},
        }
        changed = ["0x" + format(10, "064x")]
        storage = [{"label": "balances", "slot": "0", "type": "t_mapping"}]
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)):
            labels = lk.fallback_storage_labels(config, changed)
        self.assertNotIn(changed[0].lower(), labels)

    def test_fallback_storage_labels_group_generic_struct_mapping_changes(self):
        config = {"target": "0x" + "1" * 40}
        types = {
            "t_mapping": {
                "encoding": "mapping",
                "key": "t_bytes32",
                "value": "t_struct",
            },
            "t_struct": {
                "encoding": "inplace",
                "members": [
                    {"label": "creator", "slot": "0", "offset": 0, "type": "t_address"},
                    {"label": "amount", "slot": "1", "offset": 0, "type": "t_uint256"},
                    {"label": "status", "slot": "2", "offset": 0, "type": "t_uint8"},
                ],
            },
            "t_address": {"label": "address", "numberOfBytes": 20},
            "t_uint256": {"label": "uint256", "numberOfBytes": 32},
            "t_uint8": {"label": "uint8", "numberOfBytes": 1},
            "t_bytes32": {"label": "bytes32", "numberOfBytes": 32},
        }
        base = 10
        changed = [
            "0x" + format(base, "064x"),
            "0x" + format(base + 1, "064x"),
            "0x" + format(base + 2, "064x"),
        ]
        storage = [{"label": "escrow", "slot": "5", "type": "t_mapping"}]
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)):
            labels = lk.fallback_storage_labels(config, changed)
        self.assertEqual(
            labels[changed[0].lower()][0],
            "escrow[unresolved key].creator [inferred]",
        )
        self.assertEqual(
            labels[changed[1].lower()][0],
            "escrow[unresolved key].amount [inferred]",
        )
        self.assertEqual(
            labels[changed[2].lower()][0],
            "escrow[unresolved key].status [inferred]",
        )

    def test_fallback_storage_labels_uses_observed_types_to_break_partial_struct_tie(self):
        config = {"target": "0x" + "1" * 40}
        types = {
            "t_mapping": {
                "encoding": "mapping",
                "key": "t_bytes32",
                "value": "t_struct",
            },
            "t_struct": {
                "encoding": "inplace",
                "members": [
                    {"label": "creator", "slot": "0", "offset": 0, "type": "t_address"},
                    {"label": "hunter", "slot": "1", "offset": 0, "type": "t_address"},
                    {"label": "amount", "slot": "2", "offset": 0, "type": "t_uint256"},
                    {"label": "completed", "slot": "3", "offset": 0, "type": "t_bool"},
                ],
            },
            "t_address": {"label": "address", "numberOfBytes": 20},
            "t_uint256": {"label": "uint256", "numberOfBytes": 32},
            "t_bool": {"label": "bool", "numberOfBytes": 1},
            "t_bytes32": {"label": "bytes32", "numberOfBytes": 32},
        }
        changed = [
            {
                "slot": "0x" + format(50, "064x"),
                "from": "0x" + "0" * 64,
                "to": "0x" + "0" * 24 + "1" * 40,
            },
            {
                "slot": "0x" + format(51, "064x"),
                "from": "0x" + "0" * 64,
                "to": "0x" + "0" * 24 + "2" * 40,
            },
            {
                "slot": "0x" + format(52, "064x"),
                "from": "0x" + "0" * 64,
                "to": "0x" + format(10**18, "064x"),
            },
        ]
        storage = [{"label": "escrows", "slot": "5", "type": "t_mapping"}]

        with patch.object(lk, "storage_layout_details", return_value=(types, storage)):
            labels = lk.fallback_storage_labels(config, changed)

        self.assertEqual(
            labels[changed[0]["slot"]][0],
            "escrows[unresolved key].creator [inferred]",
        )
        self.assertEqual(
            labels[changed[1]["slot"]][0],
            "escrows[unresolved key].hunter [inferred]",
        )
        self.assertEqual(
            labels[changed[2]["slot"]][0],
            "escrows[unresolved key].amount [inferred]",
        )

    def test_fallback_storage_labels_leave_ambiguous_alignment_raw(self):
        config = {"target": "0x" + "1" * 40}
        types = {
            "t_mapping": {
                "encoding": "mapping",
                "key": "t_bytes32",
                "value": "t_struct",
            },
            "t_struct": {
                "encoding": "inplace",
                "members": [
                    {"label": "first", "slot": "0", "offset": 0, "type": "t_uint256"},
                    {"label": "second", "slot": "1", "offset": 0, "type": "t_uint256"},
                ],
            },
            "t_uint256": {"label": "uint256", "numberOfBytes": 32},
            "t_bytes32": {"label": "bytes32", "numberOfBytes": 32},
        }
        changed = ["0x" + format(10, "064x")]
        storage = [{"label": "items", "slot": "5", "type": "t_mapping"}]
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)):
            labels = lk.fallback_storage_labels(config, changed)
        self.assertNotIn(changed[0].lower(), labels)

    def test_fallback_storage_labels_handles_distant_real_storage_slots(self):
        config = {"target": "0x" + "1" * 40}
        types = {
            "t_mapping": {
                "encoding": "mapping",
                "key": "t_bytes32",
                "value": "t_struct",
            },
            "t_struct": {
                "encoding": "inplace",
                "members": [
                    {"label": "creator", "slot": "0", "offset": 0, "type": "t_address"},
                    {"label": "amount", "slot": "1", "offset": 0, "type": "t_uint256"},
                    {"label": "status", "slot": "2", "offset": 0, "type": "t_uint8"},
                ],
            },
            "t_address": {"label": "address", "numberOfBytes": 20},
            "t_uint256": {"label": "uint256", "numberOfBytes": 32},
            "t_uint8": {"label": "uint8", "numberOfBytes": 1},
            "t_bytes32": {"label": "bytes32", "numberOfBytes": 32},
        }
        changed = [
            "0x" + format(10, "064x"),
            "0x" + format(2**255, "064x"),
        ]
        storage = [{"label": "escrow", "slot": "5", "type": "t_mapping"}]
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)):
            labels = lk.fallback_storage_labels(config, changed)
        self.assertEqual(labels, {})

    def test_state_diff_parser_accepts_repeated_call_results(self):
        output = (
            "[PASS] test_state_diff() (gas: 321)\n"
            "Logs:\n"
            "  REPEAT_CALL: 1\n"
            "  CALL_RETURN_DATA\n"
            "  0x" + "aa" * 32 + "\n"
            "  REPEAT_CALL: 2\n"
            "  CALL_RETURN_DATA\n"
            "  0x" + "aa" * 32 + "\n"
            "  CALL createescrow(address)\n"
            "  REPEAT_COUNT: 2\n"
            "  SUCCESS: true\n"
            "  ETH_SENT 1000000000000000000\n"
            "  STORAGE_CHANGES 0\n"
        )
        parsed = lk.parse_state_diff_output(output)
        self.assertEqual(parsed["repeat_count"], 2)
        self.assertEqual(
            parsed["repeat_returns"],
            ["0x" + "aa" * 32, "0x" + "aa" * 32],
        )
        self.assertTrue(parsed["success"])

    def test_state_diff_parser_accepts_recorded_state_write(self):
        slot = "0x" + "a" * 64
        before = "0x" + "0" * 64
        after = "0x" + "b" * 64
        output = (
            "[PASS] test_state_diff() (gas: 123)\n"
            "Logs:\n"
            "  CALL createescrow(uint256,address)\n"
            "  SUCCESS true\n"
            "  ETH_SENT 1000000000000000000\n"
            "  STATE_SLOT\n"
            "  " + slot + "\n"
            "  STATE_FROM\n"
            "  " + before + "\n"
            "  STATE_TO\n"
            "  " + after + "\n"
            "  STORAGE_CHANGES 1\n"
        )
        parsed = lk.parse_state_diff_output(output)
        self.assertEqual(parsed["changes_expected"], 1)
        self.assertEqual(len(parsed["slots"]), 1)
        self.assertEqual(parsed["slots"][0]["slot"], slot)
        self.assertEqual(parsed["slots"][0]["from"], before)
        self.assertEqual(parsed["slots"][0]["to"], after)

    def test_signal_evidence_attaches_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\nsrc = \"src\"\n", encoding="utf-8")
            signal = lk.audit_context.add_signal({
                "tool": "slither",
                "check": "reentrancy-eth",
                "title": "ETH reentrancy review",
                "file": "src/Escrow.sol",
                "line": 42,
            }, root)
            evidence = {
                "kind": "state-diff",
                "function": "release()",
                "success": True,
                "storage_changes": [{
                    "slot": "0x" + "ab" * 32,
                    "label": "escrow[1].amount",
                    "from": "0x" + "0" * 64,
                    "to": "0x" + "1" * 64,
                    "from_display": "0 ETH",
                    "to_display": "1 ETH",
                }],
            }
            first = lk.audit_context.attach_signal_evidence(signal["id"], evidence, root)
            second = lk.audit_context.attach_signal_evidence(signal["id"], evidence, root)

            self.assertEqual(len(first["evidence"]), 1)
            self.assertEqual(second["evidence"][0]["storage_changes"][0]["label"], "escrow[1].amount")

    def test_findings_and_focus_render_linked_storage_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\nsrc = \"src\"\n", encoding="utf-8")
            signal = lk.audit_context.add_signal({
                "tool": "slither",
                "check": "low-level-calls",
                "title": "Raw external call",
                "file": "src/Escrow.sol",
                "line": 18,
                "function": "release",
            }, root)
            lk.audit_context.attach_signal_evidence(signal["id"], {
                "kind": "state-diff",
                "function": "release()",
                "caller": "Alice",
                "success": True,
                "gas": 247291,
                "storage_changes": [{
                    "slot": "0x" + "cd" * 32,
                    "label": "escrow[1].recipient",
                    "from": "0x" + "2" * 64,
                    "to": "0x" + "1" * 64,
                    "from_display": "Bob (0x" + "2" * 40 + ")",
                    "to_display": "Alice (0x" + "1" * 40 + ")",
                }],
            }, root)
            old = os.getcwd()
            os.chdir(root)
            try:
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(lk.run_signals({}, ["all"]), 0)
                rendered = output.getvalue()
                self.assertIn("Evidence   : 1 captured", rendered)
                self.assertIn("slot: 0x" + "cd" * 32, rendered)

                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(lk.run_investigate({}, [signal["id"]]), 0)
                self.assertIn("Evidence (1):", output.getvalue())
                self.assertIn("escrow[1].recipient", output.getvalue())
            finally:
                os.chdir(old)
    def test_selector_compare_uses_runtime_and_abi(self):
        target = "0x" + "1" * 40
        config = {
            "target": target,
            "abi_paths": {target: "/tmp/abi.json"},
            "target_contract": "Fixture",
        }
        abi = [{"type": "function", "name": "ping", "inputs": [{"type": "uint256"}]}]
        with patch.object(lk, "run_cast", return_value=lk.CommandResult("0x6000", 0)), \
             patch.object(lk, "load_abi", return_value=abi), \
             patch.object(
                 lk, "cast_output",
                 side_effect=[
                     (0, "0x12345678", ""),
                     (0, "0x12345678", ""),
                 ],
             ), \
             patch.object(lk, "abi_selector", return_value="0x12345678"):
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_selector_compare(config, [])
        self.assertEqual(result, 0)
        self.assertIn("RUNTIME-ONLY:", output.getvalue())
        self.assertIn("ABI-ONLY:", output.getvalue())




    def test_decode_calldata_auto_resolves_loaded_abi(self):
        config={"target":"0x"+"1"*40}
        abi=[{"type":"function","name":"ping","inputs":[{"type":"uint256"}]}]
        with patch.object(lk,"load_abi",return_value=abi), \
             patch.object(lk,"abi_selector",return_value="0x773acdef"), \
             patch.object(lk,"run_cast",return_value=0) as run:
            output=io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(lk.run_cast_deep(config,["decode-calldata","0x773acdef"+"0"*63+"7"]),0)
        self.assertEqual(
            run.call_args.args[0][:3],
            ["decode-calldata","ping(uint256)","0x773acdef"+"0"*63+"7"],
        )
        self.assertIn("Signature: ping(uint256)",output.getvalue())

    def test_cast_deep_commands(self):
        target="0x"+"1"*40
        config={"target":target,"abi_paths":{target:"/tmp/abi.json"}}
        calls=[]
        def fake_run(args,cfg,capture=False):
            calls.append(args)
            return 0
        with patch.object(lk,"run_cast",side_effect=fake_run),              patch.object(lk,"auto_abi_path",return_value="/tmp/abi.json"),              patch.object(lk,"load_abi",return_value=[{"type":"function","name":"ping","inputs":[{"type":"uint256"}]}]),              patch.object(lk,"abi_selector",return_value="0x12345678"),              patch.object(lk,"resolve_function",return_value="ping(uint256)"):
            self.assertEqual(lk.run_cast_deep(config,["4byte","0x12345678"]),0)
            self.assertEqual(lk.run_cast_deep(config,["4byte-event","0x"+"a"*64]),0)
            self.assertEqual(lk.run_cast_deep(config,["4byte-calldata","0x12345678"]),0)
            self.assertEqual(lk.run_cast_deep(config,["access-list","ping","7"]),0)
            self.assertEqual(lk.run_cast_deep(config,["interface"]),0)
            self.assertEqual(lk.run_cast_deep(config,["constructor-args"]),0)
            self.assertEqual(lk.run_cast_deep(config,["creation-code"]),0)
            self.assertEqual(lk.run_cast_deep(config,["decode-calldata","0x12345678"]),0)
            self.assertEqual(lk.run_cast_deep(config,["abi-encode","uint256","7"]),0)
        self.assertTrue(any(x[0]=="interface" for x in calls))
        self.assertTrue(any(x[0]=="constructor-args" for x in calls))
        self.assertTrue(any(x[0]=="creation-code" for x in calls))
        self.assertTrue(any(x[0]=="access-list" for x in calls))

    def test_seams_command_surfaces_cross_signals(self):
        config={"target":"0x"+"1"*40}
        abi=[{
            "type":"function","name":"withdraw",
            "inputs":[{"name":"to","type":"address"}],
            "stateMutability":"payable"
        }]
        output=io.StringIO()
        with patch.object(lk,"load_abi",return_value=abi), redirect_stdout(output):
            self.assertEqual(lk.run_seams(config),0)
        rendered=output.getvalue()
        self.assertIn("state-write + address input",rendered)
        self.assertIn("state-write + asset/value flow",rendered)

    def test_matrix_test_executes_returned_generated_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            old=lk.WORKSPACE_DIR
            lk.WORKSPACE_DIR=tmp
            try:
                lk.run_matrix({},["init"])
                paths=lk.workspace_paths()
                lk.write_json_file(paths["matrix_actors"],{"Alice":{"address":"0x"+"1"*40}})
                lk.write_json_file(paths["matrix_scenarios"],[{
                    "name":"smoke","target":"0x"+"2"*40,
                    "function":"ping()","actor":"Alice","expected":"success"
                }])
                output=io.StringIO()
                with patch.object(lk,"run_foundry",return_value=0) as run, \
                     patch.object(lk,"write_generated_test",return_value=os.path.join(tmp,"Matrix_smoke.t.sol")):
                    with redirect_stdout(output):
                        self.assertEqual(lk.run_matrix(
                            {"target":"0x"+"2"*40,"abi_paths":{},"wallets":{}},
                            ["test","smoke"]
                        ),0)
                self.assertEqual(run.call_args.args[0][0],"test")
            finally:
                lk.WORKSPACE_DIR=old

    def test_txpool_uses_rpc_methods_not_cast_flag(self):
        config={"rpc":"http://127.0.0.1:8545"}
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
             patch.object(lk,"rpc_json",side_effect=[
                 {"pending":"0x1","queued":"0x2"},
                 {"pending":{},"queued":{}},
             ]) as rpc_json:
            output=io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(lk.run_txpool(config, []),0)
                self.assertEqual(lk.run_txpool(config, ["content"]),0)
        self.assertEqual(rpc_json.call_args_list[0].args[:2], ("http://127.0.0.1:8545","txpool_status"))
        self.assertEqual(rpc_json.call_args_list[1].args[:2], ("http://127.0.0.1:8545","txpool_content"))

    def test_foundry_test_wrappers(self):
        with patch.object(lk, "run_foundry", return_value=0) as run:
            self.assertEqual(lk.run_fuzz(["--fuzz-runs", "10"]), 0)
            self.assertEqual(run.call_args.args[0][:1], ["test"])
            self.assertEqual(lk.run_invariant({}, ["--match-test", "invariant_x"]), 0)
        with patch.object(lk, "run_foundry", return_value=0) as run:
            self.assertEqual(lk.run_mutate(["--match-path", "test/X.t.sol"]), 0)
            self.assertEqual(run.call_args.args[0][:2], ["test", "--mutate"])
        with patch.object(lk, "run_foundry", return_value=0) as run:
            self.assertEqual(lk.run_symbolic(["emit"]), 0)
            self.assertEqual(run.call_args.args[0][:2], ["test", "--symbolic"])
            self.assertIn("--emit-regression", run.call_args.args[0])


    def test_cheatcode_reference_and_brutalize(self):
        output=io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(lk.run_cheatcodes(["store"]), 0)
        self.assertIn("vm.store", output.getvalue())
        with patch.object(lk, "run_foundry", return_value=0) as run:
            self.assertEqual(lk.run_brutalize(["--match-test", "testFoo"]), 0)
        self.assertEqual(run.call_args.args[0][:2], ["test", "--brutalize"])

    def test_probe_expected_revert_is_a_passing_read_only_security_check(self):
        config = {"target": "0x" + "11" * 20, "actor": "Mallory"}
        captured = {}

        def fake_run_foundry(_args):
            print("[PASS] test_probe() (gas: 12345)")
            print("ACTOR Mallory 0x" + "22" * 20)
            print("TARGET_CALL_RESULT_REVERTED")
            print("0xaa1d49a4" + "ab" * 32)
            return 0

        output = io.StringIO()
        with patch.object(lk, "encode_target_call", return_value=("upgradeTo(address)", "12345678")), \
             patch.object(lk, "resolve_lab_value", return_value=0), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "actor_address", return_value="0x" + "22" * 20), \
             patch.object(lk, "write_generated_test", side_effect=lambda _name, body: self._capture_generated_probe(captured, body)), \
             patch.object(lk, "local_foundry_test_args", return_value=["forge", "test"]), \
             patch.object(lk, "run_foundry", side_effect=fake_run_foundry), \
             patch.object(lk, "_decode_contract_revert", return_value={"kind": "CUSTOM REVERT", "reason": "UUPSUnsupportedProxiableUUID(bytes32)"}), \
             redirect_stdout(output):
            code = lk.run_probe(config, ["upgradeTo", "0x" + "33" * 20, "--actor", "Mallory", "--expect-revert"])
        self.assertEqual(code, 0)
        self.assertIn('assertFalse(success, "expected target call to revert")', captured["body"])
        rendered = output.getvalue()
        self.assertIn("EXPECTED OUTCOME: PASSED", rendered)
        self.assertIn("SECURITY INTERPRETATION: NOT ESTABLISHED", rendered)
        self.assertIn("UUPSUnsupportedProxiableUUID(bytes32)", rendered)
        self.assertIn("TRANSACTION: NOT BROADCAST", rendered)
        self.assertIn("STATE: unchanged", rendered)
        self.assertIn("Evidence: generated test retained", rendered)

    def test_probe_decoded_ownable_denial_is_reported_as_access_control_evidence(self):
        config = {"target": "0x" + "11" * 20, "actor": "Mallory"}
        captured = {}

        def fake_run_foundry(_args):
            print("[PASS] test_probe() (gas: 12345)")
            print("TARGET_CALL_RESULT_REVERTED")
            print("0xaa1d49a4" + "ab" * 32)
            return 0

        output = io.StringIO()
        with patch.object(lk, "encode_target_call", return_value=("upgradeTo(address)", "12345678")), \
             patch.object(lk, "resolve_lab_value", return_value=0), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "actor_address", return_value="0x" + "22" * 20), \
             patch.object(lk, "write_generated_test", side_effect=lambda _name, body: self._capture_generated_probe(captured, body)), \
             patch.object(lk, "local_foundry_test_args", return_value=["forge", "test"]), \
             patch.object(lk, "run_foundry", side_effect=fake_run_foundry), \
             patch.object(lk, "_decode_contract_revert", return_value={"kind": "CUSTOM REVERT", "reason": "OwnableUnauthorizedAccount(address)"}), \
             redirect_stdout(output):
            code = lk.run_probe(config, ["upgradeTo", "0x" + "33" * 20, "--actor", "Mallory", "--expect-revert"])
        self.assertEqual(code, 0)
        rendered = output.getvalue()
        self.assertIn("SECURITY CHECK: PASSED", rendered)
        self.assertIn("OwnableUnauthorizedAccount(address)", rendered)
        self.assertIn("compare an authorized actor", rendered)

    def test_probe_failed_expectation_is_not_misreported_as_pass_and_keeps_evidence(self):
        config = {"target": "0x" + "11" * 20}
        captured = {}

        def fake_run_foundry(_args):
            print("[FAIL: expected target call to revert] test_probe()")
            return 1

        output = io.StringIO()
        with patch.object(lk, "encode_target_call", return_value=("upgradeTo(address)", "12345678")), \
             patch.object(lk, "resolve_lab_value", return_value=0), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "actor_address", return_value="0x" + "22" * 20), \
             patch.object(lk, "write_generated_test", side_effect=lambda _name, body: self._capture_generated_probe(captured, body)), \
             patch.object(lk, "local_foundry_test_args", return_value=["forge", "test"]), \
             patch.object(lk, "run_foundry", side_effect=fake_run_foundry), \
             patch.object(lk, "discard_generated_test", side_effect=AssertionError("expected evidence must be retained")), \
             redirect_stdout(output):
            code = lk.run_probe(config, ["upgradeTo", "0x" + "33" * 20, "--actor", "Mallory", "--expect-revert"])
        self.assertNotEqual(code, 0)
        rendered = output.getvalue()
        self.assertIn("EXPECTED OUTCOME: FAILED", rendered)
        self.assertIn("Evidence: generated test retained", rendered)

    def test_probe_expected_success_adds_assertion(self):
        config = {"target": "0x" + "11" * 20}
        captured = {}
        with patch.object(lk, "encode_target_call", return_value=("owner()", "12345678")), \
             patch.object(lk, "resolve_lab_value", return_value=0), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "configured_actor_addresses", return_value=[("Alice", "0x" + "22" * 20)]), \
             patch.object(lk, "write_generated_test", side_effect=lambda _name, body: self._capture_generated_probe(captured, body)), \
             patch.object(lk, "local_foundry_test_args", return_value=["forge", "test"]), \
             patch.object(lk, "run_foundry", return_value=0):
            code = lk.run_probe(config, ["owner", "--expect-success"])
        self.assertEqual(code, 0)
        self.assertIn('assertTrue(success, "expected target call to succeed")', captured["body"])

    def test_probe_conflicting_expectations_are_rejected_before_test_generation(self):
        output = io.StringIO()
        with patch.object(lk, "write_generated_test", side_effect=AssertionError("must not write a test")), redirect_stdout(output), redirect_stderr(output):
            code = lk.run_probe({}, ["withdraw", "--expect-revert", "--expect-success"])
        self.assertNotEqual(code, 0)
        self.assertIn("choose one expectation", output.getvalue())

    def test_probe_without_expectation_remains_non_asserting(self):
        config = {"target": "0x" + "11" * 20}
        captured = {}
        with patch.object(lk, "encode_target_call", return_value=("ping()", "12345678")), \
             patch.object(lk, "resolve_lab_value", return_value=0), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "configured_actor_addresses", return_value=[("Alice", "0x" + "22" * 20)]), \
             patch.object(lk, "write_generated_test", side_effect=lambda _name, body: self._capture_generated_probe(captured, body)), \
             patch.object(lk, "local_foundry_test_args", return_value=["forge", "test"]), \
             patch.object(lk, "run_foundry", return_value=0):
            code = lk.run_probe(config, ["ping"])
        self.assertEqual(code, 0)
        self.assertIn("non-asserting", captured["body"])
        self.assertNotIn("assertFalse(success", captured["body"])
        self.assertNotIn("assertTrue(success", captured["body"])

    @staticmethod
    def _capture_generated_probe(captured, body):
        captured["body"] = body
        return "/tmp/lowkey-probe-test.t.sol"

    def test_probe_all_configured_actors(self):
        config={
            "target":"0x"+"3"*40,
            "actor":"Alice",
            "wallets":{
                "Alice":{"address":"0x"+"1"*40},
                "Bob":{"address":"0x"+"2"*40},
            },
            "rpc":"http://127.0.0.1:0",
        }
        captured={}
        def fake_write(prefix,content):
            captured["content"]=content
            return "test/Lowkey_probe.t.sol"
        with patch.object(lk, "encode_target_call", return_value=("ping()", "abcdef")), \
             patch.object(lk, "write_generated_test", side_effect=fake_write), \
             patch.object(lk, "run_foundry", return_value=0):
            self.assertEqual(lk.run_probe(config, ["ping"]), 0)
        self.assertIn("ACTOR Alice", captured["content"])
        self.assertIn("ACTOR Bob", captured["content"])


    def test_impersonated_actor_configuration(self):
        address="0x"+"1"*40
        config={"wallets":{},"actor":None,"rpc":"http://127.0.0.1:8545"}
        info={"url":"http://127.0.0.1:8545","client":"anvil/v1.8.3","accounts":[]}
        with patch.object(lk,"anvil_rpc_info",return_value=info), \
             patch.object(lk,"_cast_rpc_network_identity",return_value={"managed_session_verified": True}), \
             patch.object(lk,"run_cast",return_value=lk.CommandResult("0x0",0)), \
             patch.object(lk,"save_config"):
            self.assertEqual(lk.run_impersonate(config,[address,"whale"]),0)
        self.assertEqual(config["actor"],"whale")
        self.assertEqual(config["wallets"]["whale"]["source"],"anvil-impersonated")

    def test_run_cast_uses_unlocked_for_impersonated_actor(self):
        target="0x"+"3"*40
        actor="0x"+"1"*40
        config={
            "target":target,
            "rpc":"http://127.0.0.1:0",
            "actor":"whale",
            "wallets":{"whale":{"source":"anvil-impersonated","address":actor}},
        }
        with patch.object(lk,"_cast_rpc_network_identity",return_value={"identity_verified": True, "managed_session_verified": True, "execution_boundary": "MANAGED_LOCAL_EVM", "identity_fingerprint": "f" * 64, "chain_id": 31337, "genesis_hash": "0x" + "aa" * 32, "endpoint_fingerprint": "e" * 64, "managed_session_id": "unit-session"}), \
             patch.object(lk,"cast_output",return_value=(0,"ok","")) as cast_output:
            self.assertEqual(lk.run_cast(["send","ping()","--yes","--rpc-url","http://127.0.0.1:0"],config),0)
        sent_args=cast_output.call_args.args[0]
        self.assertIn("--unlocked",sent_args)
        self.assertIn(actor,sent_args)

    def test_proxy_aware_abi_discovery(self):
        target="0x"+"1"*40
        implementation="0x"+"2"*40
        artifact={
            "contractName":"Impl",
            "abi":[{"type":"function","name":"release","inputs":[],"stateMutability":"nonpayable"}],
            "deployedBytecode":{"object":"0x60016000"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/"Impl.json"
            path.write_text(json.dumps(artifact),encoding="utf-8")
            with patch.object(lk,"local_artifact_paths",return_value=[str(path)]), \
                 patch.object(lk,"effective_rpc",return_value="http://127.0.0.1:8545"), \
                 patch.object(lk,"discover_deployments",return_value=[]), \
                 patch.object(lk,"cast_output",side_effect=[
                     (0,implementation,""),
                     (0,"0x60016000",""),
                 ]):
                config={"target_contract":None,"abi_paths":{}}
                result=lk.auto_abi_path(target,config)
        self.assertEqual(result,str(path))
        self.assertEqual(config["target_contract"],"Impl")
        self.assertEqual(config["abi_paths"][target],str(path))


    def test_proxy_implementation_abi_decodes_custom_revert_payload(self):
        target = "0x" + "1" * 40
        implementation = "0x" + "2" * 40
        payload = "0xaa1d49a4" + "ab" * 32
        artifact = {
            "contractName": "FactoryImplementation",
            "abi": [{
                "type": "error",
                "name": "UUPSUnsupportedProxiableUUID",
                "inputs": [{"name": "slot", "type": "bytes32"}],
            }],
            "deployedBytecode": {"object": "0x60016000"},
        }
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "FactoryImplementation.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            config = {"target": target, "target_contract": None, "abi_paths": {}}
            with patch.object(lk, "local_artifact_paths", return_value=[str(path)]), \
                 patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
                 patch.object(lk, "discover_deployments", return_value=[]), \
                 patch.object(lk, "cast_output", side_effect=[
                     (0, implementation, ""),
                     (0, "0x60016000", ""),
                 ]), \
                 patch.object(lk, "abi_selector", return_value="0xaa1d49a4"), \
                 patch.object(lk, "decode_abi_input", return_value="slot: 0x" + "ab" * 32):
                decoded = lk._decode_contract_revert(
                    f'execution reverted, data: "{payload}"', config=config, target=target
                )
        self.assertEqual(decoded["kind"], "CUSTOM REVERT")
        self.assertIn("UUPSUnsupportedProxiableUUID(bytes32)", decoded["reason"])
        self.assertIn("slot: 0x" + "ab" * 32, decoded["reason"])
        self.assertEqual(config["target_contract"], "FactoryImplementation")
        self.assertEqual(config["abi_paths"][target], str(path))

    def test_storage_layout_inspection_uses_target_project_root(self):
        target = "0x" + "4" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "project"
            outside = pathlib.Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n", encoding="utf-8")
            config = {
                "target": target,
                "target_contract": "Escrow",
                "abi_paths": {target: str(root / "out" / "Escrow.json")},
                "project_roots": {target: str(root)},
            }
            forge_layout = {
                "storage": [{"label": "escrow", "slot": "1", "type": "t_mapping"}],
                "types": {"t_mapping": {"encoding": "mapping", "key": "t_uint256", "value": "t_uint256"}},
            }
            old = os.getcwd()
            os.chdir(outside)
            try:
                with patch.object(
                    lk, "read_artifact", return_value={"contractName": "Escrow", "storageLayout": {}}
                ), patch.object(
                    lk.subprocess, "run",
                    return_value=subprocess.CompletedProcess(
                        ["forge"], 0, json.dumps(forge_layout), ""
                    ),
                ) as run:
                    types, storage = lk.storage_layout_details(config)
            finally:
                os.chdir(old)
        self.assertEqual(storage, forge_layout["storage"])
        self.assertEqual(types, forge_layout["types"])
        self.assertEqual(run.call_args.kwargs["cwd"], str(root))

    def test_verified_fork_stop_uses_pidfd_and_waits_for_original_process_exit(self):
        identity = {
            "pid": 1234,
            "executable": "/usr/bin/anvil",
            "start_ticks": "456",
            "port": 8546,
            "command_line_sha256": "a" * 64,
        }
        sent = []
        closed = []
        with ExitStack() as stack:
            stack.enter_context(patch.object(lk, "_fork_process_identity", side_effect=[identity, identity, None]))
            open_pidfd = stack.enter_context(patch.object(lk.os, "pidfd_open", return_value=77))
            stack.enter_context(patch.object(
                lk.signal, "pidfd_send_signal",
                side_effect=lambda fd, sig: sent.append((fd, sig)),
            ))
            stack.enter_context(patch.object(lk.os, "close", side_effect=lambda fd: closed.append(fd)))
            stopped = lk._signal_verified_fork_process(
                {"pid": 1234, "process_identity": identity}, timeout_seconds=0
            )
        self.assertTrue(stopped)
        open_pidfd.assert_called_once_with(1234, 0)
        self.assertEqual(sent, [(77, lk.signal.SIGTERM)])
        self.assertEqual(closed, [77])

    def test_verified_fork_stop_refuses_pid_reuse_between_open_and_signal(self):
        identity = {
            "pid": 1234,
            "executable": "/usr/bin/anvil",
            "start_ticks": "456",
            "port": 8546,
            "command_line_sha256": "a" * 64,
        }
        replacement = {**identity, "start_ticks": "999"}
        sent = []
        closed = []
        with ExitStack() as stack:
            stack.enter_context(patch.object(lk, "_fork_process_identity", side_effect=[identity, replacement]))
            stack.enter_context(patch.object(lk.os, "pidfd_open", return_value=77))
            stack.enter_context(patch.object(
                lk.signal, "pidfd_send_signal",
                side_effect=lambda fd, sig: sent.append((fd, sig)),
            ))
            stack.enter_context(patch.object(lk.os, "close", side_effect=lambda fd: closed.append(fd)))
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                lk._signal_verified_fork_process(
                    {"pid": 1234, "process_identity": identity}
                )
        self.assertEqual(sent, [])
        self.assertEqual(closed, [77])

    def test_fork_state_dump_and_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=os.path.join(tmp,"state.json")
            config={"rpc":"http://127.0.0.1:8545"}
            network_identity = {
                "identity_verified": True, "managed_session_verified": True,
                "execution_boundary": "MANAGED_LOCAL_EVM", "chain_id": 31337,
                "genesis_hash": "0x" + "11" * 32, "rpc_host": "127.0.0.1",
            }
            with patch.object(lk,"effective_rpc",return_value=config["rpc"]), \
                 patch.object(lk,"_managed_fork_identity",return_value=(True,network_identity,None)), \
                 patch.object(lk,"_record_operation_impact"), \
                 patch.object(lk,"rpc_json",side_effect=["0xabcdef",True]):
                self.assertEqual(lk.run_fork_state(config,["dump",path]),0)
                self.assertEqual(lk.run_fork_state(config,["load",path]),0)
            self.assertEqual(pathlib.Path(path).read_text(), "0xabcdef")

    def test_fork_status_without_fork_is_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            old=lk.FORK_FILE
            lk.FORK_FILE=os.path.join(tmp,"fork.json")
            try:
                output=io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(lk.run_fork(["status"]),0)
                self.assertIn("Fork: stopped",output.getvalue())
            finally:
                lk.FORK_FILE=old

    def test_symbolic_emit_alias(self):
        with patch.object(lk,"run_foundry",return_value=0) as run:
            self.assertEqual(lk.run_symbolic(["emit","--match-test","testFoo"]),0)
        self.assertIn("--emit-regression",run.call_args.args[0])

    def test_project_lab_target_survives_context_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "out" / "Fixture.sol").mkdir(parents=True)
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
            (root / "src" / "Fixture.sol").write_text(
                "pragma solidity ^0.8.20; contract Fixture { }",
                encoding="utf-8",
            )
            (root / "out" / "Fixture.sol" / "Fixture.json").write_text(
                json.dumps({
                    "contractName": "Fixture",
                    "sourceName": "src/Fixture.sol",
                    "abi": [],
                    "bytecode": {"object": "0x6000"},
                }),
                encoding="utf-8",
            )
            lk.audit_context.set_target(
                root,
                address="0x" + "1" * 40,
                contract="Fixture",
                artifact=str(root / "out" / "Fixture.sol" / "Fixture.json"),
                source="project-lab",
            )
            config = {"target": None, "target_contract": None, "abi_paths": {}, "rpc": None, "actor": None}
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root),                  patch.object(lk, "effective_rpc", return_value=None):
                state = lk._sync_audit_context(config, root)
            self.assertEqual(state["target"]["address"], "0x" + "1" * 40)
            self.assertEqual(state["target"]["contract"], "Fixture")
            self.assertEqual(state["target"]["source"], "project-lab")

    def test_investigate_sets_shared_focus_and_suggests_tools(self):
        signal={
            "id":"SLITHER-ABC123",
            "tool":"slither",
            "title":"Low-level external call",
            "impact":"Informational",
            "confidence":"High",
            "file":"src/Vault.sol",
            "line":42,
            "function":"withdraw()",
            "description":"External call path",
            "meaning":"Review the external call boundary.",
            "why":"The callee controls execution.",
            "next":"Trace state changes.",
        }
        root=pathlib.Path.cwd()
        with patch.object(lk.audit_context,"set_focus",return_value=signal) as set_focus, \
             patch.object(lk.audit_context,"foundry_project_root",return_value=root):
            output=io.StringIO()
            with redirect_stdout(output):
                result=lk.run_investigate({},["SLITHER-ABC123"])
        self.assertEqual(result,0)
        set_focus.assert_called_once_with("SLITHER-ABC123",root)
        rendered=output.getvalue()
        self.assertIn("LOWKEY INVESTIGATION FOCUS",rendered)
        self.assertIn("lk changes 'withdraw()'",rendered)


    def test_investigate_quotes_full_abi_signatures_for_shell(self):
        signal={
            "id":"SLITHER-ABC123",
            "tool":"slither",
            "title":"Reentrancy risk",
            "impact":"Medium",
            "confidence":"Medium",
            "file":"src/Vault.sol",
            "line":42,
            "function":"createPool(address,address,uint256,uint256,address,address[])",
            "description":"External call path",
        }
        root=pathlib.Path.cwd()
        with patch.object(lk.audit_context,"set_focus",return_value=signal) as set_focus,              patch.object(lk.audit_context,"foundry_project_root",return_value=root):
            output=io.StringIO()
            with redirect_stdout(output):
                result=lk.run_investigate({},["SLITHER-ABC123"])
        self.assertEqual(result,0)
        set_focus.assert_called_once_with("SLITHER-ABC123",root)
        rendered=output.getvalue()
        self.assertIn("lk fn 'createPool(address,address,uint256,uint256,address,address[])'",rendered)
        self.assertIn("lk ask 'createPool(address,address,uint256,uint256,address,address[])'",rendered)
        self.assertIn("lk changes 'createPool(address,address,uint256,uint256,address,address[])'",rendered)
        self.assertIn("lk generate test 'createPool(address,address,uint256,uint256,address,address[])'",rendered)

    def test_audit_mode_restores_menu_and_runs_automatic_poc_path(self):
        config={"target":"0x"+"1"*40,"session_active":True}
        choices=iter(["0"])
        with patch.object(lk,"save_config"),              patch.object(lk,"run_workspace"),              patch.object(lk,"run_matrix"),              patch.object(lk,"run_checklist"),              patch.object(lk,"run_session_lifecycle"),              patch.object(lk,"run_scan",return_value=0) as scan,              patch.object(lk,"run_audit",return_value=0) as audit,              patch("builtins.input",side_effect=lambda prompt: next(choices)),              patch.object(lk.audit_context,"load",return_value={"target":{"address":config["target"]}}):
            output=io.StringIO()
            with redirect_stdout(output):
                result=lk.run_audit_mode(config,[],interactive=True)
        self.assertEqual(result,0)
        scan.assert_called_once_with([])
        audit.assert_called_once_with(config,["--checks"])
        rendered=output.getvalue()
        self.assertIn("7) full evidence pass   8) generate PoC   9) protocol walkthrough   0) exit",rendered)

    def test_dispatch_uses_audit_session_commands(self):
        config = {"target": None}
        with patch.object(lk, "run_audit_mode", return_value=0) as audit_mode,              patch.object(lk, "run_context", return_value=0) as context,              patch.object(lk, "run_signals", return_value=0) as findings,              patch.object(lk, "run_investigate", return_value=0) as focus:
            self.assertEqual(lk.dispatch_command("audit", [], config), 0)
            self.assertEqual(lk.dispatch_command("audit", ["auto", "--checks"], config), 0)
            self.assertEqual(lk.dispatch_command("findings", [], config), 0)
            self.assertEqual(lk.dispatch_command("focus", ["SIG-1"], config), 0)
            self.assertEqual(lk.dispatch_command("context", [], config), 0)
        audit_mode.assert_any_call(config, [])
        audit_mode.assert_any_call(config, ["auto", "--checks"])
        self.assertEqual(audit_mode.call_count, 2)
        findings.assert_called_once()
        focus.assert_called_once()
        context.assert_called_once()


    def test_audit_detects_existing_anvil_without_starting_one(self):
        config={"target":"0x"+"1"*40,"session_active":True,"actor":None,"wallets":{},"labels":{}}
        info={"url":"http://127.0.0.1:8545","accounts":["0x"+"2"*40]}
        choices=iter(["0"])
        with patch.object(lk,"save_config"),              patch.object(lk,"run_workspace"),              patch.object(lk,"run_matrix"),              patch.object(lk,"run_checklist"),              patch.object(lk,"run_session_lifecycle"),              patch.object(lk,"anvil_rpc_info",return_value=info),              patch.object(lk,"ensure_project_anvil") as ensure,              patch.object(lk,"_bootstrap_audit_target",return_value=config["target"]),              patch.object(lk,"run_scan",return_value=0),              patch.object(lk,"run_audit",return_value=0),              patch("builtins.input",side_effect=lambda prompt: next(choices)),              patch.object(lk.audit_context,"load",return_value={"target":{"address":config["target"]}}):
            result=lk.run_audit_mode(config,[],interactive=True)
        self.assertEqual(result,0)
        ensure.assert_not_called()
        self.assertEqual(config["actor"],"lab-deployer")
        self.assertEqual(config["wallets"]["lab-deployer"]["address"],"0x"+"2"*40)

    def test_audit_auto_starts_anvil_when_missing(self):
        config={"target":None,"session_active":True,"actor":None,"wallets":{},"labels":{}}
        info={"url":"http://127.0.0.1:8545","accounts":["0x"+"3"*40]}
        choices=iter(["0"])
        with patch.object(lk,"save_config"),              patch.object(lk,"run_workspace"),              patch.object(lk,"run_matrix"),              patch.object(lk,"run_checklist"),              patch.object(lk,"run_session_lifecycle"),              patch.object(lk,"anvil_rpc_info",return_value=None),              patch.object(lk,"detect_project",return_value={"stacks":["foundry"]}),              patch.object(lk,"ensure_project_anvil",return_value=info) as ensure,              patch.object(lk,"_bootstrap_audit_target",return_value=None),              patch.object(lk,"run_scan",return_value=0),              patch.object(lk,"run_audit",return_value=0),              patch("builtins.input",side_effect=lambda prompt: next(choices)),              patch.object(lk.audit_context,"load",return_value={}):
            result=lk.run_audit_mode(config,["auto"],interactive=True)
        self.assertEqual(result,0)
        ensure.assert_called_once_with(config, lk.audit_context.foundry_project_root())
        self.assertEqual(config["actor"],"lab-deployer")
        self.assertEqual(config["wallets"]["lab-deployer"]["address"],"0x"+"3"*40)

    def test_audit_noninteractive_skips_menu(self):
        config={"target":"0x"+"4"*40,"session_active":True,"actor":None,"wallets":{},"labels":{}}
        with patch.object(lk,"save_config"),              patch.object(lk,"run_workspace"),              patch.object(lk,"run_matrix"),              patch.object(lk,"run_checklist"),              patch.object(lk,"run_session_lifecycle"),              patch.object(lk,"anvil_rpc_info",return_value=None),              patch.object(lk,"_bootstrap_audit_target",return_value=config["target"]),              patch.object(lk,"run_scan",return_value=0),              patch.object(lk,"run_audit",return_value=0),              patch("builtins.input") as prompt:
            result=lk.run_audit_mode(config,[],interactive=False)
        self.assertEqual(result,0)
        prompt.assert_not_called()

    def test_dispatch_exposes_shared_audit_commands(self):
        with patch.object(lk, "run_context", return_value=0) as context,              patch.object(lk, "run_signals", return_value=0) as signals:
            lk.dispatch_command("context", [], {})
            lk.dispatch_command("signals", [], {})
        context.assert_called_once()
        signals.assert_called_once()


    def test_dispatch_exposes_lab_commands(self):
        config = {}
        calls = {}
        with patch.object(lk, "run_calldata", side_effect=lambda *_: calls.setdefault("calldata", 1)), \
             patch.object(lk, "run_probe", side_effect=lambda *_: calls.setdefault("probe", 1)), \
             patch.object(lk, "run_state_diff", side_effect=lambda *_: calls.setdefault("state-diff", 1)), \
             patch.object(lk, "run_fuzz", side_effect=lambda *_: calls.setdefault("fuzz", 1)), \
             patch.object(lk, "run_invariant", side_effect=lambda *_: calls.setdefault("invariant", 1)), \
             patch.object(lk, "run_mutate", side_effect=lambda *_: calls.setdefault("mutate", 1)), \
             patch.object(lk, "run_symbolic", side_effect=lambda *_: calls.setdefault("symbolic", 1)):
            lk.dispatch_command("calldata", ["0x12345678"], config)
            lk.dispatch_command("probe", ["ping"], config)
            lk.dispatch_command("state-diff", ["ping"], config)
            lk.dispatch_command("fuzz", [], config)
            lk.dispatch_command("invariant", [], config)
            lk.dispatch_command("mutate", [], config)
            lk.dispatch_command("symbolic", [], config)
        self.assertEqual(
            set(calls),
            {"calldata", "probe", "state-diff", "fuzz", "invariant", "mutate", "symbolic"},
        )

    def test_parse_state_diff_output_extracts_changed_slots(self):
        output = """
[PASS] test_state_diff() (gas: 247291)
Logs:
  CALL createescrow(uint256,address)
  SUCCESS true
  ETH_SENT 1000000000000000000
  STORAGE_CHANGES 1
  SLOT
  0x""" + "1" * 64 + """
  FROM
  0x""" + "0" * 64 + """
  TO
  0x""" + "0" * 63 + "1" + """
"""
        parsed = lk.parse_state_diff_output(output)
        self.assertEqual(parsed["gas"], 247291)
        self.assertEqual(parsed["call"], "createescrow(uint256,address)")
        self.assertTrue(parsed["success"])
        self.assertEqual(parsed["eth_sent"], 10**18)
        self.assertEqual(len(parsed["slots"]), 1)
        self.assertEqual(parsed["slots"][0]["to"], "0x" + "0" * 63 + "1")

    def test_source_mapping_declarations_parses_public_struct_mapping(self):
        from tempfile import TemporaryDirectory

        source = """pragma solidity ^0.8.20;
contract Escrow {
    mapping(address => uint256 amount) public balances;
    mapping(uint256 value => Create Escrow) public escrow;

    enum status { waiting, funded, rejected, released }

    struct Create {
        address creator;
        address recipient;
        uint256 amount;
        status currentstatus;
    }
}
"""
        with TemporaryDirectory() as directory:
            path = Path(directory) / "Escrow.sol"
            path.write_text(source)
            declarations = lk.source_mapping_declarations(directory)

        self.assertEqual([item["label"] for item in declarations], ["balances", "escrow"])
        self.assertEqual(declarations[0]["key_type"], "address")
        self.assertEqual(declarations[0]["value_type"], "uint256")
        self.assertEqual(declarations[1]["key_type"], "uint256")
        self.assertEqual(declarations[1]["value_type"], "Create")
        self.assertEqual(
            [name for name, _ in declarations[1]["fields"]],
            ["creator", "recipient", "amount", "currentstatus"],
        )

    def test_storage_type_label_normalizes_internal_foundry_ids(self):
        types = {
            "t_address": {"label": "t_address"},
            "t_uint256": {"label": "t_uint256"},
        }
        self.assertEqual(lk.storage_type_label(types, "t_address"), "address")
        self.assertEqual(lk.storage_type_label(types, "t_uint256"), "uint256")

    def test_mapping_slot_match_decodes_struct_field_name(self):
        address = "0x" + "1" * 40
        changed_slot = "0x" + "2" * 64
        types = {
            "t_address": {"label": "address", "encoding": "inplace"},
            "t_uint256": {"label": "uint256", "encoding": "inplace"},
            "t_struct(Create)_storage": {
                "encoding": "inplace",
                "members": [
                    {"label": "creator", "slot": "0", "type": "t_address"},
                    {"label": "amount", "slot": "1", "type": "t_uint256"},
                ],
            },
            "t_mapping(uint256,t_struct(Create)_storage)": {
                "encoding": "mapping",
                "key": "t_uint256",
                "value": "t_struct(Create)_storage",
            },
        }
        storage = [{
            "label": "escrow",
            "slot": "1",
            "type": "t_mapping(uint256,t_struct(Create)_storage)",
        }]

        def fake_index(args, input_text=None):
            candidate = str(args[3])
            if candidate == "1":
                return 0, changed_slot, ""
            return 0, "0x" + "3" * 64, ""

        with patch.object(lk, "storage_layout_details", return_value=(types, storage)),              patch.object(lk, "configured_actor_addresses", return_value=[("Alice", address)]),              patch.object(lk, "cast_output", side_effect=fake_index):
            labels = lk.mapping_slot_matches(
                {"target": "0x" + "9" * 40, "wallets": {"Alice": {"address": address}}},
                "createescrow(uint256,address)",
                ["1 ether", "Bob"],
                address,
                [changed_slot],
            )

        self.assertEqual(
            labels[changed_slot.lower()],
            ("escrow[1].creator", "t_address"),
        )

    def test_dispatch_exposes_simple_audit_aliases(self):
        config={}
        calls={}
        with patch.object(lk,"run_probe",side_effect=lambda *_: calls.setdefault("try",1)), \
             patch.object(lk,"run_state_diff",side_effect=lambda *_: calls.setdefault("changes",1)), \
             patch.object(lk,"run_cast",side_effect=lambda *_: calls.setdefault("cast",1)):
            lk.dispatch_command("try",["release"],config)
            lk.dispatch_command("changes",["release"],config)
            lk.dispatch_command("read",["release"],config)
            lk.dispatch_command("send",["release"],config)
        self.assertEqual(set(calls),{"try","changes","cast"})


    def test_generated_test_path_is_stable_for_same_content(self):
        first = lk.generated_test_path("probe_release", "same-content")
        second = lk.generated_test_path("probe_release", "same-content")
        third = lk.generated_test_path("probe_release", "different-content")
        self.assertEqual(first, second)
        self.assertNotEqual(first, third)

    def test_state_diff_parser_accepts_fallback_write(self):
        slot = "0x" + "a" * 64
        after = "0x" + "b" * 64
        output = (
            "[PASS] test_state_diff() (gas: 123)\n"
            "Logs:\n"
            "  CALL createescrow(uint256,address)\n"
            "  SUCCESS true\n"
            "  ETH_SENT 1000000000000000000\n"
            "  FALLBACK_WRITES 1\n"
            "  SLOT\n"
            "  " + slot + "\n"
            "  FROM\n"
            "  unknown\n"
            "  TO\n"
            "  " + after + "\n"
            "  STORAGE_CHANGES 0\n"
        )
        parsed = lk.parse_state_diff_output(output)
        self.assertEqual(parsed["fallback_writes"], 1)
        self.assertEqual(len(parsed["slots"]), 1)
        self.assertEqual(parsed["slots"][0]["slot"], slot)
        self.assertEqual(parsed["slots"][0]["from"], "unknown")

    def test_state_diff_links_evidence_to_active_focus(self):
        config = {
            "target": "0x" + "3" * 40,
            "actor": "Alice",
            "wallets": {"Alice": {"address": "0x" + "1" * 40}},
            "rpc": "http://127.0.0.1:0",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\nsrc = \"src\"\n", encoding="utf-8")
            signal = lk.audit_context.add_signal({
                "tool": "slither",
                "check": "low-level-calls",
                "title": "Raw external call",
                "file": "src/Escrow.sol",
                "line": 7,
                "function": "release",
            }, root)
            lk.audit_context.update(root, focus={"signal_id": signal["id"], "title": signal["title"]})
            output = (
                "[PASS] test_state_diff() (gas: 123)\n"
                "Logs:\n"
                "  CALL release()\n"
                "  SUCCESS true\n"
                "  ETH_SENT 1000000000000000000\n"
                "  STORAGE_CHANGES 1\n"
                "  SLOT\n"
                "  0x" + "a" * 64 + "\n"
                "  FROM\n"
                "  0x" + "0" * 64 + "\n"
                "  TO\n"
                "  0x" + "1" * 64 + "\n"
            )
            with patch.object(lk, "encode_target_call", return_value=("release()", "abcdef")), \
                 patch.object(lk, "write_generated_test", return_value=str(root / "test" / "Lowkey_state_diff.t.sol")), \
                 patch.object(lk, "run_foundry", return_value=lk.CommandResult(output, 0)), \
                 patch.object(lk, "storage_layout_details", return_value=({}, [])), \
                 patch.object(lk, "mapping_slot_matches", return_value={}):
                old = os.getcwd()
                os.chdir(root)
                try:
                    self.assertEqual(lk.run_state_diff(config, ["release"]), 0)
                finally:
                    os.chdir(old)

            refreshed = lk.audit_context.load(root)
            linked = next(item for item in refreshed["signals"] if item["id"] == signal["id"])
            self.assertEqual(len(linked["evidence"]), 1)
            self.assertEqual(linked["evidence"][0]["storage_changes"][0]["slot"], "0x" + "a" * 64)
            self.assertEqual(linked["evidence"][0]["storage_changes"][0]["from"], "0x" + "0" * 64)
            self.assertEqual(linked["evidence"][0]["storage_changes"][0]["to"], "0x" + "1" * 64)
    def test_state_diff_parser_extracts_json_storage_write(self):
        slot = "0x" + "a" * 64
        previous = "0x" + "0" * 64
        new_value = "0x" + "0" * 63 + "7"
        output = (
            "[PASS] test_state_diff() (gas: 123)\n"
            "Logs:\n"
            "  CALL ping(uint256)\n"
            "  SUCCESS true\n"
            "  ETH_SENT 0\n"
            "  STATE_DIFF_JSON_BEGIN\n"
            '  {"storageAccesses":[{"slot":"' + slot + '","isWrite":true,"previousValue":"' + previous + '","newValue":"' + new_value + '","reverted":false}]}\n'
            "  STATE_DIFF_JSON_END\n"
            "  STORAGE_CHANGES 0\n"
        )
        parsed = lk.parse_state_diff_output(output)
        self.assertTrue(parsed["state_diff_json"])
        self.assertEqual(len(parsed["slots"]), 1)
        self.assertEqual(parsed["slots"][0]["slot"], slot)



    def test_walkthrough_random_values_cover_bool_uint_and_actor_swap(self):
        actors = [
            lk.walkthrough.Actor("Alice", "0x" + "1" * 40, 0),
            lk.walkthrough.Actor("Bob", "0x" + "2" * 40, 1),
            lk.walkthrough.Actor("Attacker", "0x" + "3" * 40, 2),
        ]
        rng = __import__("random").Random(7)
        bool_value = lk.walkthrough._random_sol_value(
            {"type": "bool", "name": "allowed"}, actors, actors[0].address, rng
        )
        uint_value = lk.walkthrough._random_sol_value(
            {"type": "uint256", "name": "amount"}, actors, actors[0].address, rng
        )
        address_value = lk.walkthrough._random_sol_value(
            {"type": "address", "name": "recipient"}, actors, actors[0].address, rng
        )
        self.assertIsInstance(bool_value, bool)
        self.assertIsInstance(uint_value, int)
        self.assertIn(address_value, {a.address for a in actors} | {"0x" + "0" * 40})

    def test_walkthrough_clickable_function_link_contains_vscode_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "src" / "Example.sol"
            source.parent.mkdir(parents=True)
            source.write_text(
                "pragma solidity ^0.8.20;\ncontract Example {\n    function ping() external {}\n}\n",
                encoding="utf-8",
            )
            model = lk.walkthrough.ContractModel(
                name="Example",
                source="src/Example.sol",
                artifact="out/Example.sol/Example.json",
                abi=[{"type":"function","name":"ping","inputs":[],"outputs":[]}],
                function_locations={"ping": 3},
            )
            previous = os.environ.pop("LOWKEY_NO_LINKS", None)
            try:
                linked = lk.walkthrough._function_link(root, model, "ping")
            finally:
                if previous is not None:
                    os.environ["LOWKEY_NO_LINKS"] = previous
            self.assertIn("ping", linked)
            self.assertIn("\x1b]8;;", linked)
            self.assertTrue("vscode://file/" in linked or "file://" in linked)

    def test_walkthrough_source_graph_resolves_interface_to_implementation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "src"
            src.mkdir()
            factory_source = src / "Factory.sol"
            child_source = src / "Child.sol"
            factory_source.write_text(
                """pragma solidity ^0.8.20;
interface IChild { function initialize(address owner) external; }
contract Factory {
    function create(address child) external { IChild(child).initialize(msg.sender); }
}
""",
                encoding="utf-8",
            )
            child_source.write_text(
                """pragma solidity ^0.8.20;
interface IChild { function initialize(address owner) external; }
contract Child is IChild {
    function initialize(address owner) external {}
}
""",
                encoding="utf-8",
            )
            factory = lk.walkthrough.ContractModel(
                name="Factory",
                source=str(factory_source),
                artifact="out/Factory.sol/Factory.json",
                abi=[{"type":"function","name":"create","inputs":[{"type":"address","name":"child"}]}],
                functions=["create(address)"],
            )
            child = lk.walkthrough.ContractModel(
                name="Child",
                source=str(child_source),
                artifact="out/Child.sol/Child.json",
                abi=[{"type":"function","name":"initialize","inputs":[{"type":"address","name":"owner"}]}],
                functions=["initialize(address)"],
                bases=["IChild"],
            )
            factory_source_text=factory_source.read_text(encoding="utf-8")
            factory.type_bindings={"child":"IChild"}
            edges = lk.walkthrough._build_source_calls(factory, [factory, child], factory_source_text)
            self.assertTrue(any(
                edge["to_contract"] == "Child" and edge["to_function"] == "initialize"
                for edge in edges
            ))

    def test_walkthrough_story_accepts_models_for_clickable_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "src" / "Example.sol"
            source.parent.mkdir(parents=True)
            source.write_text(
                "pragma solidity ^0.8.20;\ncontract Example {\n    function ping() external {}\n}\n",
                encoding="utf-8",
            )
            model = lk.walkthrough.ContractModel(
                name="Example",
                source="src/Example.sol",
                artifact="out/Example.sol/Example.json",
                abi=[{"type":"function","name":"ping","inputs":[],"outputs":[]}],
                function_locations={"ping": 3},
            )
            step = lk.walkthrough.Step(
                1, "Alice", "Example", "0x" + "1" * 40, "ping()", [],
            )
            rendered = lk.walkthrough._render_protocol_story(
                root, [step], step,
                [lk.walkthrough.Actor("Alice","0x"+"2"*40,0)],
                [model],
                False,
            )
            self.assertIn("ping", rendered)


    def test_walkthrough_infers_msg_value_from_source_not_function_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            source = root / "src" / "BountyArena.sol"
            source.write_text(
                """pragma solidity ^0.8.20;
contract BountyArena {
    function createBounty(address addr, uint256 amount) external payable {
        require(amount >= 0, "topup");
        require(amount == msg.value, "attach eth");
    }
}
""",
                encoding="utf-8",
            )
            model = lk.walkthrough.ContractModel(
                name="BountyArena",
                source="src/BountyArena.sol",
                artifact="out/BountyArena.sol/BountyArena.json",
            )
            fn = {
                "type": "function",
                "name": "createBounty",
                "stateMutability": "payable",
                "inputs": [
                    {"name": "addr", "type": "address"},
                    {"name": "amount", "type": "uint256"},
                ],
            }
            amount = 10**18
            self.assertEqual(
                lk.walkthrough._value_for(
                    fn,
                    model=model,
                    root=root,
                    args=["0x" + "1" * 40, amount],
                ),
                amount,
            )

    def test_walkthrough_payable_without_payment_guard_remains_conservative(self):
        fn = {
            "type": "function",
            "name": "createThing",
            "stateMutability": "payable",
            "inputs": [{"name": "amount", "type": "uint256"}],
        }
        self.assertEqual(
            lk.walkthrough._value_for(fn, args=[10**18]),
            0,
        )

    def test_walkthrough_failed_call_diagnostic_signature_accepts_caller_address(self):
        model = lk.walkthrough.ContractModel(
            name="Factory",
            source="src/Factory.sol",
            artifact="out/Factory.sol/Factory.json",
            abi=[{
                "type": "function",
                "name": "create",
                "inputs": [],
                "outputs": [],
                "stateMutability": "nonpayable",
            }],
        )
        step = lk.walkthrough.Step(
            1, "Alice", "Factory", "0x" + "1" * 40,
            "create()", [],
        )
        with patch.object(
            lk.walkthrough,
            "_diagnose_argument_contracts",
            return_value=(None, []),
        ), patch.object(
            lk.walkthrough,
            "_probe_source_guards",
            return_value=(None, []),
        ), patch.object(
            lk.walkthrough,
            "_read_zero_address_diagnostics",
            return_value=(None, []),
        ), patch.object(
            lk.walkthrough,
            "_source_guard_lines",
            return_value=[],
        ), patch.object(
            lk.walkthrough,
            "_cmd",
            return_value=(1, "", "encode failed"),
        ):
            origin, diagnostics = lk.walkthrough._diagnose_failed_call(
                pathlib.Path("."),
                "http://127.0.0.1:8545",
                step,
                model,
                [model],
                "0x" + "2" * 40,
            )
        self.assertIsNone(origin)
        self.assertTrue(any("could not encode" in item for item in diagnostics))


    def test_event_decoder_error_propagates_nonzero_status(self):
        config = {"target": None}
        with patch.object(lk, "cast_output", return_value=(0, "", "Error: ABI decoding failed: buffer overrun while deserializing")):
            result = lk.run_event(config, ["Ping(uint256)", "0xdeadbeef"])
        self.assertNotEqual(result, 0)
    def test_event_decoder_stdout_error_also_propagates_nonzero_status(self):
        config = {"target": None}
        with patch.object(lk, "cast_output", return_value=(0, "Error: ABI decoding failed: buffer overrun while deserializing", "")):
            result = lk.run_event(config, ["Ping(uint256)", "0xdeadbeef"])
        self.assertNotEqual(result, 0)


    def test_walkthrough_expected_admin_is_not_marked_as_review_candidate(self):
        step = lk.walkthrough.Step(
            1,
            "Alice",
            "ConfidencePoolFactory",
            "0x" + "1" * 40,
            "setDefaultOutcomeModerator(address)",
            ["0x" + "2" * 40],
            status="success",
            diagnostics=["Alice owner == caller", "ownership check passed"],
        )
        status, why, next_step = lk.walkthrough._human_probe_status(step)
        self.assertEqual(status, "🟦 EXPECTED ADMIN")
        self.assertIn("owner/admin", why)
        self.assertIn("untrusted actor", next_step)

    def test_benchmark_adapter_is_protocol_pluggable(self):
        model = lk.walkthrough.ContractModel(
            name="Counter",
            source="src/Counter.sol",
            artifact="out/Counter.sol/Counter.json",
            functions=["increment()"],
        )
        adapter = importlib.import_module("lowkey.walkthrough_benchmarks")
        self.assertIsNone(adapter.get_benchmark_adapter(model, [model], {}))

    def test_real_world_pattern_scanner_covers_recurring_bug_families(self):
        patterns = importlib.import_module("lowkey.walkthrough_finding_patterns")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            source = '''
            pragma solidity ^0.8.20;
            contract PatternFixture {
                mapping(address => uint256) public balances;
                mapping(address => bool) public claimed;
                address public owner;
                uint256[] public items;
                function claim(uint256 amount) external {
                    payable(msg.sender).transfer(amount);
                    balances[msg.sender] -= amount;
                }
                function unsafeToken(address token, uint256 amount) external {
                    token.transfer(msg.sender, amount);
                }
                function oracle(address feed) external {
                    (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound) = IFeed(feed).latestRoundData();
                    answer;
                    roundId; startedAt; updatedAt; answeredInRound;
                }
                function addItem(uint256 item) external { items.push(item); }
                function processAll() external {
                    for (uint256 i = 0; i < items.length; ++i) { items[i] += 1; }
                }
                function verify(bytes32 digest, bytes calldata sig) external {
                    ecrecover(digest, uint8(0), bytes32(0), bytes32(0));
                    sig;
                }
                function initialize(address owner_) external { owner = owner_; }
                function randomWinner() external returns (uint256) { return uint256(block.timestamp); }
                function feePath() external { uint256 fee = 100; fee; }
                function callbackPrice(address pool) external { pool.call(abi.encodeWithSignature("poke()")); IPrice(pool).price(); }
            }
            interface IFeed { function latestRoundData() external view returns (uint80,int256,uint256,uint256,uint80); }
            '''
            (root / "src" / "PatternFixture.sol").write_text(source, encoding="utf-8")
            abi = [
                {"type": "function", "name": name, "stateMutability": "nonpayable", "inputs": []}
                for name in ("addItem", "processAll", "verify", "initialize", "unsafeToken", "claim", "oracle", "feePath", "callbackPrice")
            ]
            abi += [{"type": "function", "name": "randomWinner", "stateMutability": "nonpayable", "inputs": []}]
            model = lk.walkthrough.ContractModel(
                name="PatternFixture", source="src/PatternFixture.sol", artifact="out/PatternFixture.json",
                abi=abi, arrays=[{"name": "items", "type": "uint256[]"}]
            )
            results = patterns.scan_model(root, model)
            ids = {item.pattern_id for item in results}
            self.assertIn("REPLAY-001", ids)
            self.assertIn("REENTRANCY-001", ids)
            self.assertIn("ORACLE-001", ids)
            self.assertIn("DOS-001", ids)
            self.assertIn("SIG-001", ids)
            self.assertIn("TOKEN-001", ids)
            self.assertIn("INIT-001", ids)
            self.assertIn("RNG-001", ids)
            self.assertIn("READONLY-001", ids)
            self.assertIn("ECONOMIC-001", ids)

    def test_real_world_pattern_scanner_covers_zero_address_and_expiry_boundaries(self):
        patterns = importlib.import_module("lowkey.walkthrough_finding_patterns")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            source = '''
            pragma solidity ^0.8.20;
            contract BoundaryFixture {
                address public router;
                function setRouter(address router_) external { router = router_; }
                function execute(uint256 deadline) external { require(deadline >= block.timestamp); }
            }
            '''
            (root / "src" / "BoundaryFixture.sol").write_text(source, encoding="utf-8")
            model = lk.walkthrough.ContractModel(
                name="BoundaryFixture", source="src/BoundaryFixture.sol", artifact="out/BoundaryFixture.json",
                abi=[
                    {"type": "function", "name": "setRouter", "stateMutability": "nonpayable", "inputs": [{"name": "router_", "type": "address"}]},
                    {"type": "function", "name": "execute", "stateMutability": "nonpayable", "inputs": [{"name": "deadline", "type": "uint256"}]},
                ],
            )
            ids = {item.pattern_id for item in patterns.scan_model(root, model)}
            self.assertIn("ZEROADDR-001", ids)
            self.assertIn("TIME-001", ids)

    def test_real_world_pattern_scanner_supports_vyper_functions(self):
        patterns = importlib.import_module("lowkey.walkthrough_finding_patterns")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            source = '''
@external
def withdraw(amount: uint256):
    raw_call(msg.sender, b"", value=amount)
    balances[msg.sender] -= amount
'''
            (root / "src" / "Vault.vy").write_text(source, encoding="utf-8")
            model = lk.walkthrough.ContractModel(
                name="Vault", source="src/Vault.vy", artifact="out/Vault.json", kind="vyper",
                abi=[{"type": "function", "name": "withdraw", "stateMutability": "nonpayable", "inputs": [{"name": "amount", "type": "uint256"}]}],
            )
            results = patterns.scan_model(root, model)
            ids = {item.pattern_id for item in results}
            self.assertIn("REPLAY-001", ids)
            self.assertIn("REENTRANCY-001", ids)

    def test_replay_pattern_requires_a_real_second_value_delta_for_confirmation(self):
        patterns = importlib.import_module("lowkey.walkthrough_finding_patterns")
        actors = [
            lk.walkthrough.Actor("Alice", "0x" + "1" * 40, 0),
            lk.walkthrough.Actor("Bob", "0x" + "2" * 40, 1),
            lk.walkthrough.Actor("Attacker", "0x" + "3" * 40, 2),
        ]
        first = lk.walkthrough.Step(1, "Attacker", "Vault", "0x" + "4" * 40, "claim()", [], status="success")
        second = lk.walkthrough.Step(2, "Attacker", "Vault", "0x" + "4" * 40, "claim()", [], status="success")
        key = actors[2].address.lower()
        second.token_balance_before = {key: 10}
        second.token_balance_after = {key: 10}
        story = lk.walkthrough.WalkthroughStory("RP-01", "Replay probe", "test", [])
        patterns.assess_replay_story(story, [first, second], actors)
        self.assertEqual(story.signal, "REVIEW")

        second.token_balance_after = {key: 11}
        patterns.assess_replay_story(story, [first, second], actors)
        self.assertEqual(story.signal, "CONFIRMED")

    def test_benchmark_adapter_can_be_registered_without_core_changes(self):
        adapter_module = importlib.import_module("lowkey.walkthrough_benchmarks")

        class DemoAdapter:
            adapter_id = "demo"
            display_name = "Demo"
            def matches(self, model, models, config):
                return model.name == "DemoContract"

        adapter_module.register_benchmark_adapter(DemoAdapter)
        model = lk.walkthrough.ContractModel(
            name="DemoContract", source="src/Demo.sol", artifact="out/Demo.json"
        )
        selected = adapter_module.get_benchmark_adapter(model, [model], {})
        self.assertIsNotNone(selected)
        self.assertEqual(selected.adapter_id, "demo")
        adapter_module._REGISTERED_BENCHMARK_ADAPTERS.remove(DemoAdapter)

    def test_fn_help_is_not_treated_as_a_function_query(self):
        config = lk.fresh_config()
        with patch("builtins.print"):
            result = lk.run_functions(config, "-h")
        self.assertEqual(result, 0)

    def test_finding_without_args_returns_usage_cleanly(self):
        config = lk.fresh_config()
        with patch("builtins.print"):
            result = lk.dispatch_command("finding", [], config)
        self.assertEqual(result, 0)

    def test_focus_quoted_function_signature_explains_function_vs_signal(self):
        config = lk.fresh_config()
        config["target"] = "0x" + "1" * 40
        abi = [{
            "type": "function",
            "name": "batchRedeemWToken",
            "inputs": [
                {
                    "name": "",
                    "type": "tuple[]",
                    "components": [
                        {"name": "wToken", "type": "address"},
                        {"name": "wTokenAmount", "type": "uint256"},
                        {"name": "recipient", "type": "address"},
                    ],
                }
            ],
        }]
        with patch.object(lk, "load_abi", return_value=abi), patch("builtins.print") as printed:
            result = lk.run_investigate(
                config,
                ["batchRedeemWToken((address,uint256,address)[])"],
            )
        self.assertEqual(result, 0)
        rendered = "\n".join(str(call.args[0]) for call in printed.call_args_list if call.args)
        self.assertIn("LOWKEY FUNCTION FOCUS", rendered)
        self.assertIn("Focus stores an audit signal, not a function selection.", rendered)

    def test_actor_rebinds_anvil_default_profile(self):
        old = '0x' + '1' * 40
        new = '0x' + '2' * 40
        config = {
            'actor': 'Alice',
            'wallets': {
                'Alice': {'source': 'anvil-default', 'anvil_index': 0, 'address': old},
            },
            'labels': {old: 'Alice'},
        }
        info = {'url': 'http://127.0.0.1:8545', 'accounts': [old, '0x' + '3' * 40, '0x' + '4' * 40, new]}
        with patch.object(lk, 'anvil_rpc_info', return_value=info), patch.object(lk, 'save_config'):
            result = lk.select_anvil_actor(config, 3, 'Alice')
        self.assertEqual(result, 0)
        self.assertEqual(config['wallets']['Alice']['anvil_index'], 3)
        self.assertEqual(config['wallets']['Alice']['address'], new)
        self.assertNotIn(old, config.get('labels', {}))
        self.assertEqual(lk.assigned_anvil_address(config, new), 'Alice')
        self.assertIsNone(lk.assigned_anvil_address(config, old))

    def test_project_lab_uses_lab_deployer_for_reserved_account_zero_display(self):
        config = {
            "actor": "Alice",
            "wallets": {
                "Alice": {"source": "anvil-default", "anvil_index": 0, "address": "0x"+"1"*40},
            },
            "labels": {},
            "aliases": {},
            "targets": {},
            "abi_paths": {},
            "project_roots": {},
        }
        address = "0x"+"1"*40
        target = "0x"+"2"*40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            script = root / "script" / "LocalAudit.s.sol"
            script.parent.mkdir(parents=True, exist_ok=True)
            script.write_text(
                "pragma solidity ^0.8.20; contract LocalAudit { function run() external {} }",
                encoding="utf-8",
            )

            def ensure_deployer(cfg, addr, index=0, select_if_empty=False):
                cfg["wallets"]["lab-deployer"] = {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": addr,
                    "internal": True,
                }
                cfg["actor"] = "lab-deployer"

            with patch.object(lk, "anvil_rpc_info", return_value={"url": "http://127.0.0.1:8545", "chain_id": 31337}), \
                 patch.dict(lk.os.environ, {"LOWKEY_NONINTERACTIVE_DEPLOY": "1"}), \
                 patch.object(lk, "_current_deployment_network_identity", return_value={
                    "project_id": "unit-test-project",
                    "project_root": str(root.resolve()),
                    "network_session_id": "unit-test-managed-session",
                    "session_kind": "managed-anvil",
                    "reuse_permitted": True,
                    "chain_id": 31337,
                    "genesis_hash": "0x" + "ab" * 32,
                    "identity_block_hash": "0x" + "ab" * 32,
                    "identity_block_number": 0,
                    "rpc_fingerprint": "sha256:unit-test",
                    "rpc_origin": "http://127.0.0.1:8545",
                }), \
                 patch.object(lk, "_ensure_lab_deployer", side_effect=ensure_deployer), \
                 patch.object(lk, "run_foundry", return_value=lk.CommandResult(f"LOWKEY_TARGET {target}", 0)), \
                 patch.object(lk, "_lab_script_environment", return_value=({}, [])), \
                 patch.object(lk, "_validate_project_lab_target", return_value=("Escrow", "/tmp/Escrow.json", None)), \
                 patch.object(lk, "set_lab_target"), \
                 patch.object(lk, "_print_security_scope"), \
                 patch.object(lk, "audit_context"), \
                 patch.object(lk, "_project_source_mutations", return_value=[]), \
                 patch.object(lk, "discover_deployments", return_value=[]), \
                 patch.object(lk, "derive_default_anvil_key", return_value="0x"+"3"*64):
                result = lk.run_project_lab_script(
                    config, root, str(script), "http://127.0.0.1:8545",
                    [address], "0x"+"3"*64,
                )

        self.assertEqual(result, 0)
        self.assertEqual(config["actor"], "lab-deployer")
        self.assertEqual(
            lk.actor_display(config),
            "lab-deployer (0x"+"1"*40+") [Anvil #0]",
        )

    def test_internal_lab_deployer_is_still_used_for_address_labels(self):
        address = "0x" + "1" * 40
        config = {
            "actor": "lab-deployer",
            "wallets": {
                "lab-deployer": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": address,
                    "internal": True,
                }
            },
            "labels": {},
        }
        rendered = lk.apply_labels(f"creator = {address} [address]", config)
        self.assertEqual(rendered, f"creator = lab-deployer ({address}) [address]")

    def test_internal_lab_deployer_reclaims_reserved_account(self):
        address = '0x' + '1' * 40
        config = {
            'actor': 'Alice',
            'wallets': {
                'Alice': {'source': 'anvil-default', 'anvil_index': 0, 'address': address},
            },
            'labels': {address: 'Alice'},
        }
        with patch.object(lk, 'save_config'):
            lk._ensure_lab_deployer(config, address, 0)
        self.assertEqual(config['actor'], 'lab-deployer')
        self.assertTrue(config['wallets']['lab-deployer']['internal'])
        self.assertIsNone(lk.assigned_anvil_address(config, address))
        self.assertNotIn(address, config['labels'])

    def test_security_pattern_is_first_class_project_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
            signal = lk.audit_context.add_security_pattern(
                root,
                pattern_id="REPLAY-001",
                title="Replayable payout / claim path",
                contract="Fallback",
                function="withdraw()",
                file="src/Fallback.sol",
                line=30,
                logic="A one-shot entitlement is dangerous when repeated payout does not consume state.",
                description="withdraw() is an economic payout path.",
                next_step="Compare state and value across two persistent calls.",
                provenance=["public audit research"],
                verification_status="REVIEW",
                verification_evidence=["same isolated call succeeded; persistent delta not proven"],
                evidence_mode="source+stateful",
            )
            self.assertEqual(signal["category"], "security-pattern")
            self.assertEqual(signal["pattern_id"], "REPLAY-001")
            self.assertEqual(signal["verification_status"], "REVIEW")
            self.assertEqual(
                lk.audit_context.security_patterns(root, function="withdraw()")[0]["id"],
                signal["id"],
            )

    def test_security_pattern_summary_is_shared_with_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
            lk.audit_context.add_security_pattern(
                root,
                pattern_id="AUTH-001",
                title="Authorization signal",
                contract="Demo",
                function="setValue()",
                file="src/Demo.sol",
                line=10,
                verification_status="CANDIDATE",
            )
            summary = lk._security_pattern_summary(root)
            self.assertEqual(summary["total"], 1)
            self.assertEqual(summary["candidates"], 1)

    def test_security_pattern_rescan_preserves_live_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
            first = lk.audit_context.add_security_pattern(
                root,
                pattern_id="REPLAY-001",
                title="Replay path",
                contract="Demo",
                function="withdraw()",
                file="src/Demo.sol",
                verification_status="REVIEW",
                verification_evidence=["persistent story result"],
                evidence_mode="source+stateful",
            )
            second = lk.audit_context.add_security_pattern(
                root,
                pattern_id="REPLAY-001",
                title="Replay path",
                contract="Demo",
                function="withdraw()",
                file="src/Demo.sol",
                verification_status="CANDIDATE",
                verification_evidence=[],
                evidence_mode="source",
            )
            self.assertEqual(second["verification_status"], "REVIEW")
            self.assertIn("persistent story result", second["verification"]["evidence"])

    def test_risk_surface_includes_shared_security_pattern_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
            target = "0x" + "1" * 40
            artifact = root / "Demo.json"
            artifact.write_text(json.dumps({
                "contractName": "Demo",
                "abi": [{
                    "type": "function",
                    "name": "withdraw",
                    "inputs": [],
                    "outputs": [],
                    "stateMutability": "nonpayable",
                }],
            }), encoding="utf-8")
            config = {
                "target": target,
                "target_contract": "Demo",
                "abi_paths": {target: str(artifact)},
            }
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root):
                lk.audit_context.add_security_pattern(
                    root,
                    pattern_id="REPLAY-001",
                    title="Replay path",
                    contract="Demo",
                    function="withdraw()",
                    file="src/Demo.sol",
                    verification_status="REVIEW",
                )
                with patch.object(lk, "_sync_security_patterns"):
                    with patch("sys.stdout", new_callable=io.StringIO) as stream:
                        with patch.object(lk, "load_abi", return_value=json.loads(artifact.read_text())["abi"]):
                            lk.run_risk(config)
                    rendered = stream.getvalue()
            self.assertIn("SECURITY PATTERN SIGNALS", rendered)
            self.assertIn("REPLAY-001", rendered)
            self.assertIn("REVIEW", rendered)

    def test_lab_target_refreshes_shared_security_signals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
            address = "0x" + "1" * 40
            with patch.object(lk, "_sync_security_patterns") as sync:
                lk.set_lab_target({}, root, address, "Demo", "out/Demo.json")
            sync.assert_called_once_with(root)



    def test_security_pattern_summary_delegates_to_shared_audit_context(self):
        expected = {"total": 3, "reviews": 1, "confirmed": 1, "candidates": 1}
        with patch.object(lk.audit_context, "security_pattern_summary", return_value=expected):
            self.assertEqual(lk._security_pattern_summary(pathlib.Path("/tmp/project")), expected)


    def test_trace_target_sender_is_the_intermediary_not_the_transaction_origin(self):
        origin = "0x" + "1" * 40
        intermediary = "0x" + "2" * 40
        target = "0x" + "3" * 40
        trace = {
            "type": "CALL",
            "from": origin,
            "to": intermediary,
            "calls": [{
                "type": "CALL",
                "from": intermediary,
                "to": target,
                "calls": [],
            }],
        }

        self.assertEqual(
            lk._trace_target_msg_senders(trace, target, origin),
            [(intermediary, "CALL")],
        )

    def test_transaction_target_trace_failure_is_reported_as_unavailable(self):
        tx_hash = "0x" + "a" * 64
        target = "0x" + "b" * 40
        origin = "0x" + "c" * 40
        with patch.object(lk, "rpc_json", side_effect=RuntimeError("method not supported")):
            self.assertIsNone(
                lk._transaction_target_msg_senders(
                    "http://127.0.0.1:8545", tx_hash, target, origin
                )
            )

    def test_transaction_display_config_uses_live_project_names_and_disambiguates_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            active_root = pathlib.Path(tmp) / "telephone"
            target = "0x" + "1" * 40
            first = "0x" + "2" * 40
            second = "0x" + "3" * 40
            conflicting = "0x" + "4" * 40
            stale = "0x" + "5" * 40
            remembered = [
                {
                    "name": "Helper",
                    "address": first,
                    "root": active_root / "Attack",
                    "artifact": str(active_root / "Attack" / "out" / "Helper.json"),
                },
                {
                    "name": "Helper",
                    "address": second,
                    "root": active_root / "Other",
                    "artifact": str(active_root / "Other" / "out" / "Helper.json"),
                },
                {
                    "name": "Telephone",
                    "address": target,
                    "root": active_root,
                    "artifact": str(active_root / "out" / "Telephone.json"),
                },
                {
                    "name": "OldAlias",
                    "address": conflicting,
                    "root": active_root / "Old",
                    "artifact": str(active_root / "Old" / "out" / "OldAlias.json"),
                },
                {
                    "name": "WrongIdentity",
                    "address": conflicting,
                    "root": active_root / "OtherOld",
                    "artifact": str(active_root / "OtherOld" / "out" / "WrongIdentity.json"),
                },
                {
                    "name": "StaleContract",
                    "address": stale,
                    "root": active_root / "Stale",
                    "artifact": str(active_root / "Stale" / "out" / "StaleContract.json"),
                },
            ]
            config = {"target": target, "target_contract": "Telephone", "wallets": {}, "labels": {}}
            rpc = "http://127.0.0.1:8545"

            def live_check(_config, address, checked_rpc, artifact_path=None):
                self.assertEqual(checked_rpc, rpc)
                return address.lower() != stale.lower()

            with patch.object(lk, "_lab_workspace_remembered_targets", return_value=remembered), \
                 patch.object(lk, "active_project_target", return_value=target), \
                 patch.object(lk, "project_context_target", return_value={
                     "address": target, "contract": "Telephone"
                 }), \
                 patch.object(lk, "_lab_remembered_contract_is_live", side_effect=live_check):
                display_config = lk._transaction_display_config(config, active_root, rpc)

        self.assertEqual(display_config["labels"][first], "Helper (Attack)")
        self.assertEqual(display_config["labels"][second], "Helper (Other)")
        self.assertNotIn(conflicting, display_config["labels"])
        self.assertNotIn(stale, display_config["labels"])
        self.assertNotIn(target, display_config["labels"])
        self.assertEqual(config["labels"], {})

    def test_lab_workspace_remembered_targets_skips_temp_directory_ancestor(self):
        with tempfile.TemporaryDirectory() as tmp:
            active_root = pathlib.Path(tmp).resolve()
            config = {"_lab_system_root": str(active_root)}

            with patch.object(
                lk.audit_context,
                "foundry_project_root",
                return_value=active_root,
            ), patch.object(lk, "discover_nested_projects") as discover:
                remembered = lk._lab_workspace_remembered_targets(config)

        self.assertEqual(remembered, [])
        discover.assert_not_called()

    def test_lab_workspace_remembered_targets_discovers_markerless_siblings(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = pathlib.Path(tmp) / "workspace"
            active_root = workspace / "Active"
            sibling_root = workspace / "Sibling"

            active_root.mkdir(parents=True)
            sibling_root.mkdir()

            for project_root in (active_root, sibling_root):
                (project_root / "foundry.toml").write_text(
                    "[profile.default]\\n",
                    encoding="utf-8",
                )
                source = project_root / "src"
                source.mkdir()
                (source / "Example.sol").write_text(
                    "pragma solidity ^0.8.20; contract Example {}\\n",
                    encoding="utf-8",
                )

            sibling_address = "0x" + "1" * 40

            def project_target(root):
                if pathlib.Path(root).resolve() == sibling_root.resolve():
                    return {
                        "address": sibling_address,
                        "contract": "SiblingExample",
                    }
                return None

            config = {"_lab_system_root": str(active_root)}

            with patch.object(
                lk.audit_context,
                "foundry_project_root",
                return_value=active_root,
            ), patch.object(
                lk,
                "project_context_target",
                side_effect=project_target,
            ):
                remembered = lk._lab_workspace_remembered_targets(config)

        self.assertEqual(len(remembered), 1)
        self.assertEqual(remembered[0]["address"], sibling_address)
        self.assertEqual(
            pathlib.Path(remembered[0]["root"]).resolve(),
            sibling_root.resolve(),
        )

    def test_tx_output_explains_origin_and_intermediary_msg_sender(self):
        origin = "0x" + "1" * 40
        intermediary = "0x" + "2" * 40
        target = "0x" + "3" * 40
        tx_hash = "0x" + "4" * 64
        transaction = {
            "hash": tx_hash,
            "from": origin,
            "to": intermediary,
            "blockNumber": "0x9",
            "value": "0x0",
            "input": "0x",
        }
        config = {
            "actor": "Alice",
            "target": target,
            "target_contract": "Target",
            "wallets": {},
            "labels": {},
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
                 patch.object(lk, "cast_output", return_value=(0, json.dumps(transaction), "")), \
                 patch.object(lk, "load_abi", return_value=[]), \
                 patch.object(lk, "project_context_target", return_value={
                     "address": target, "contract": "Target"
                 }), \
                 patch.object(lk, "active_project_target", return_value=target), \
                 patch.object(lk, "_transaction_target_msg_senders", return_value=[(intermediary, "CALL")]), \
                 patch.object(lk, "_lab_workspace_remembered_targets", return_value=[{
                     "name": "Forwarder", "address": intermediary,
                     "root": root / "Forwarder",
                     "artifact": str(root / "Forwarder" / "out" / "Forwarder.json"),
                 }]), \
                 patch.object(lk, "_lab_remembered_contract_is_live", return_value=True), \
                 patch.object(lk.walkthrough, "_receipt", return_value={"status": "0x1"}), \
                 patch.object(lk.walkthrough, "_write_transaction_evidence"), \
                 patch.object(lk.walkthrough, "_transaction_link", return_value=tx_hash):
                output = io.StringIO()
                with redirect_stdout(output):
                    lk.run_tx(config, [tx_hash])

        rendered = output.getvalue()
        self.assertIn("LOWKEY / TRANSACTION", rendered)
        self.assertIn("EXECUTION CONTEXT", rendered)
        self.assertIn(f"tx.origin: {origin} (transaction signer)", rendered)
        self.assertIn(f"To: Forwarder ({intermediary})", rendered)
        self.assertIn("msg.sender at Target (CALL): Forwarder", rendered)
        self.assertIn(f"({intermediary})", rendered)
        # Terminal wrapping may split explanatory prose across physical lines.
        normalized_rendered = " ".join(rendered.split())
        self.assertIn(
            "was the immediate caller to Target; tx.origin remains",
            normalized_rendered,
        )
        self.assertNotIn("msg.sender at top-level recipient", rendered)
        self.assertNotIn("Args:", rendered)

    def test_project_transaction_pointer_is_not_replaced_by_another_target(self):
        root = pathlib.Path("/tmp/lowkey-project")
        tx_hash = "0x" + "a" * 64
        selected_target = "0x" + "1" * 40
        other_target = "0x" + "2" * 40
        rpc = "http://127.0.0.1:8545"
        with patch.object(lk, "active_project_target", return_value=selected_target), \
             patch.object(lk.audit_context, "set_latest") as set_latest:
            self.assertFalse(
                lk._remember_transaction_for_project_target(
                    {}, root, tx_hash, other_target, rpc
                )
            )
            set_latest.assert_not_called()

            self.assertTrue(
                lk._remember_transaction_for_project_target(
                    {}, root, tx_hash, selected_target, rpc
                )
            )
            set_latest.assert_called_once_with(
                root, tx_hash=tx_hash, target=selected_target, rpc=rpc
            )

    def test_lab_address_reuse_never_inherits_a_conflicting_global_or_artifact_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            project_root = pathlib.Path(tmp) / "FallbackLab"
            project_root.mkdir()
            (project_root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            (project_root / "src").mkdir()
            (project_root / "src" / "Delegate.sol").write_text(
                "pragma solidity ^0.8.20; contract Delegate {}", encoding="utf-8"
            )
            (project_root / "src" / "Fallback.sol").write_text(
                "pragma solidity ^0.8.20; contract Fallback {}", encoding="utf-8"
            )
            delegate_artifact = project_root / "out" / "Delegate.sol" / "Delegate.json"
            fallback_artifact = project_root / "out" / "Fallback.sol" / "Fallback.json"
            delegate_artifact.parent.mkdir(parents=True)
            fallback_artifact.parent.mkdir(parents=True)
            delegate_artifact.write_text(json.dumps({
                "contractName": "Delegate",
                "sourceName": "src/Delegate.sol",
                "bytecode": {"object": "0x6001"},
                "deployedBytecode": {"object": "0x6001"},
                "abi": [],
            }), encoding="utf-8")
            fallback_artifact.write_text(json.dumps({
                "contractName": "Fallback",
                "sourceName": "src/Fallback.sol",
                "bytecode": {"object": "0x6002"},
                "deployedBytecode": {"object": "0x6002"},
                "abi": [],
            }), encoding="utf-8")
            address = "0x" + "a" * 40
            config = {
                "_lab_system_root": str(project_root),
                "_lab_rpc": "http://127.0.0.1:8545",
                "wallets": {},
                "targets": {"Delegate": address},
                "aliases": {"Delegate": address},
                "project_target_registry": {
                    str(project_root): {
                        # Deliberately corrupt/stale mapping: Fallback points at Delegate's artifact.
                        "Fallback": {"address": address, "artifact": str(delegate_artifact), "explicit": True},
                    }
                },
            }
            inventory = [{
                "name": "Fallback",
                "contract": "Fallback",
                "address": address,
                "artifact": str(fallback_artifact),
            }]
            with patch.object(lk, "project_context_target", return_value=None), \
                 patch.object(lk, "_project_target_entries", return_value=inventory), \
                 patch.object(lk, "_live_target_state", return_value={
                     "status": "DEPLOYED", "verification": "MATCHED"
                 }):
                choices = lk._lab_address_choices(config, [])
                entries = lk._lab_address_picker_entries(
                    config, [], choices, requires_contract=True
                )

        self.assertEqual(choices, [("Fallback", address)])
        self.assertEqual([(item["name"], item["category"]) for item in entries], [("Fallback", "contracts")])


    def test_lab_address_choices_do_not_reuse_alias_when_project_identity_is_ambiguous(self):
        with tempfile.TemporaryDirectory() as tmp:
            active_root = pathlib.Path(tmp) / "telephone" / "Attack"
            telephone_root = active_root.parent
            active_root.mkdir(parents=True)
            (telephone_root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            address = "0x" + "d" * 40
            config = {
                "_lab_system_root": str(active_root),
                "_lab_rpc": "http://127.0.0.1:8545",
                "wallets": {},
                "targets": {"CoinFlip": address},
                "aliases": {"CoinFlip": address},
                "project_roots": {address: str(telephone_root)},
            }
            inventory = [
                {
                    "name": "Telephone",
                    "contract": "Telephone",
                    "address": address,
                    "artifact": "/tmp/telephone/out/Telephone.json",
                },
                {
                    "name": "CoinFlip",
                    "contract": "CoinFlip",
                    "address": address,
                    "artifact": "/tmp/telephone/out/CoinFlip.json",
                },
            ]
            with patch.object(lk, "project_context_target", return_value=None), \
                 patch.object(lk, "_project_target_entries", return_value=inventory), \
                 patch.object(lk, "_target_entry_is_protocol", return_value=True), \
                 patch.object(lk, "_lab_workspace_remembered_targets", return_value=[]), \
                 patch.object(lk, "run_cast", return_value=lk.CommandResult("0x6000", 0)):
                choices = lk._lab_address_choices(config, [])

        expected = f"Unverified target #{address[-6:]}"
        self.assertIn((expected, address), choices)
        self.assertNotIn(("CoinFlip", address), choices)
        self.assertEqual(
            sum(1 for _name, candidate in choices if candidate.lower() == address.lower()),
            1,
        )

if __name__ == "__main__":
    unittest.main()

