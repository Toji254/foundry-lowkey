import ast
import importlib.util
import hashlib
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlparse
from contextlib import redirect_stdout
import io
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "godmode.py"
SPEC = importlib.util.spec_from_file_location("lowkey_godmode_tested", MODULE)
godmode = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = godmode
SPEC.loader.exec_module(godmode)
PROOF_SPEC = importlib.util.spec_from_file_location(
    "lowkey_proof_evidence_tested", ROOT / "lowkey" / "proof_evidence.py"
)
proof_evidence = importlib.util.module_from_spec(PROOF_SPEC)
sys.modules[PROOF_SPEC.name] = proof_evidence
PROOF_SPEC.loader.exec_module(proof_evidence)


class GodmodeTests(unittest.TestCase):
    def test_run_live_forwards_child_output_and_emits_idle_heartbeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = io.StringIO()
            command = [
                sys.executable,
                "-c",
                "import sys,time; print('LIVE-START'); time.sleep(0.12); "
                "print('LIVE-STDERR', file=sys.stderr); print('LIVE-END')",
            ]
            with redirect_stdout(output):
                result = godmode.run_live(
                    command,
                    tmp,
                    timeout=None,
                    heartbeat_seconds=0.03,
                )

        rendered = output.getvalue()
        self.assertEqual(result.returncode, 0)
        self.assertIn("LIVE-START", rendered)
        self.assertIn("LIVE-STDERR", rendered)
        self.assertIn("LIVE-END", rendered)
        self.assertIn("Attack worker is still running", rendered)
        self.assertIn("LIVE-STDERR", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_godmode_auto_resolves_active_target_owner_when_run_from_lowkey_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            checkout = base / "foundry-lowkey"
            project = base / "Token"
            (checkout / "lowkey").mkdir(parents=True)
            (checkout / "lowkey" / "lk.py").write_text("", encoding="utf-8")
            (checkout / "lowkey" / "project_detection.py").write_text("", encoding="utf-8")
            (checkout / "install.sh").write_text("", encoding="utf-8")
            project.mkdir()
            (project / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            address = "0x" + "a" * 40
            config = base / "home" / ".lowkey" / "config.json"
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({
                "target": address,
                "target_owners": {address: str(project)},
                "project_roots": {address: str(project)},
            }), encoding="utf-8")
            selected = godmode.resolve_godmode_root(cwd=checkout, config_path=config)
            self.assertEqual(selected, project.resolve())

    def test_godmode_current_project_wins_over_a_different_saved_project(self):
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            current = base / "current"
            remembered = base / "remembered"
            current.mkdir()
            remembered.mkdir()
            (current / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            (remembered / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            config = base / "home" / ".lowkey" / "config.json"
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({"audit_project": str(remembered)}), encoding="utf-8")
            selected = godmode.resolve_godmode_root(cwd=current, config_path=config)
            self.assertEqual(selected, current.resolve())

    def test_godmode_refuses_to_audit_its_own_checkout_when_no_project_is_remembered(self):
        with tempfile.TemporaryDirectory() as temp:
            checkout = pathlib.Path(temp) / "foundry-lowkey"
            (checkout / "lowkey").mkdir(parents=True)
            (checkout / "lowkey" / "lk.py").write_text("", encoding="utf-8")
            (checkout / "lowkey" / "project_detection.py").write_text("", encoding="utf-8")
            (checkout / "install.sh").write_text("", encoding="utf-8")
            missing_config = pathlib.Path(temp) / "no-config.json"
            with self.assertRaisesRegex(ValueError, "Lowkey's own source repository"):
                godmode.resolve_godmode_root(cwd=checkout, config_path=missing_config)

    def test_godmode_loads_only_project_owned_remembered_target_and_rpc(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit = root / ".audit"
            audit.mkdir()
            address = "0x" + "b" * 40
            (audit / "context.json").write_text(json.dumps({
                "project": {"root": str(root)},
                "target": {"address": address, "contract": "Token"},
                "rpc": "http://127.0.0.1:8545",
            }), encoding="utf-8")
            context = godmode._load_godmode_project_context(root)
            self.assertEqual(context["target"]["address"], address)
            self.assertEqual(context["rpc"], "http://127.0.0.1:8545")

    def test_godmode_ignores_project_context_copied_from_another_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit = root / ".audit"
            audit.mkdir()
            (audit / "context.json").write_text(json.dumps({
                "project": {"root": str(root / "different-project")},
                "target": {"address": "0x" + "c" * 40},
                "rpc": "http://127.0.0.1:8545",
            }), encoding="utf-8")
            self.assertEqual(godmode._load_godmode_project_context(root), {})



    def test_godmode_recovers_current_target_and_rpc_from_project_owned_legacy_config(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / "Token"
            root.mkdir()
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            address = "0x" + "d" * 40
            config = pathlib.Path(temp) / "home" / ".lowkey" / "config.json"
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({
                "target": address,
                "target_contract": "Token",
                "target_owners": {address: str(root)},
                "project_roots": {address: str(root)},
                "abi_paths": {address: "out/Token.sol/Token.json"},
                "rpc": "http://127.0.0.1:8545",
            }), encoding="utf-8")

            context = godmode._load_godmode_project_context(root, config_path=config)

            self.assertEqual(context["target"]["address"], address)
            self.assertEqual(context["target"]["contract"], "Token")
            self.assertEqual(context["target"]["source"], "legacy-global-config")
            self.assertEqual(context["rpc"], "http://127.0.0.1:8545")

    def test_godmode_does_not_borrow_global_target_from_another_project(self):
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            root = base / "Token"
            other = base / "Escrow"
            root.mkdir()
            other.mkdir()
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            address = "0x" + "e" * 40
            config = base / "home" / ".lowkey" / "config.json"
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({
                "target": address,
                "target_owners": {address: str(other)},
                "rpc": "http://127.0.0.1:8545",
            }), encoding="utf-8")

            context = godmode._load_godmode_project_context(root, config_path=config)

            self.assertNotIn("target", context)
            self.assertNotIn("rpc", context)

    def test_godmode_project_context_wins_over_a_different_global_target(self):
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            root = base / "Token"
            other = base / "Escrow"
            root.mkdir()
            other.mkdir()
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            own_address = "0x" + "f" * 40
            other_address = "0x" + "1" * 40
            audit = root / ".audit"
            audit.mkdir()
            (audit / "context.json").write_text(json.dumps({
                "project": {"root": str(root)},
                "target": {"address": own_address, "contract": "Token"},
                "rpc": "http://127.0.0.1:8546",
            }), encoding="utf-8")
            config = base / "home" / ".lowkey" / "config.json"
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({
                "target": other_address,
                "target_owners": {other_address: str(other)},
                "rpc": "http://127.0.0.1:8545",
            }), encoding="utf-8")

            context = godmode._load_godmode_project_context(root, config_path=config)

            self.assertEqual(context["target"]["address"], own_address)
            self.assertEqual(context["rpc"], "http://127.0.0.1:8546")


    def test_godmode_reuses_project_rpc_when_target_address_is_overridden(self):
        project_rpc = "http://127.0.0.1:8545"
        selected, source = godmode._resolve_godmode_rpc(
            None,
            {"target": {"address": "0x" + "a" * 40}, "rpc": project_rpc},
            {"FOUNDRY_ETH_RPC_URL": "http://127.0.0.1:9999"},
        )
        self.assertEqual(selected, project_rpc)
        self.assertEqual(source, "project")

    def test_godmode_explicit_rpc_overrides_project_context(self):
        selected, source = godmode._resolve_godmode_rpc(
            "http://127.0.0.1:9545",
            {"rpc": "http://127.0.0.1:8545"},
            {"FOUNDRY_ETH_RPC_URL": "http://127.0.0.1:9999"},
        )
        self.assertEqual(selected, "http://127.0.0.1:9545")
        self.assertEqual(source, "command-line")

    def test_godmode_uses_environment_rpc_only_when_project_rpc_is_absent(self):
        selected, source = godmode._resolve_godmode_rpc(
            None,
            {},
            {"FOUNDRY_ETH_RPC_URL": "https://rpc.example/private-key"},
        )
        self.assertEqual(selected, "https://rpc.example/private-key")
        self.assertEqual(source, "environment")

    def test_rpc_sets_descriptive_user_agent_for_public_provider_access(self):
        from unittest.mock import patch

        class Response:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self):
                return b'{"jsonrpc":"2.0","id":1,"result":"0x1"}'

        with patch.object(godmode, "urlopen", return_value=Response()) as opened:
            result = godmode.rpc("https://rpc.example", "eth_chainId", [])
        self.assertEqual(result, "0x1")
        request = opened.call_args.args[0]
        self.assertIn("LowkeyCast", request.get_header("User-agent"))
        self.assertEqual(request.get_header("Accept"), "application/json")

    def test_direct_godmode_node_mutation_requires_verified_managed_anvil(self):
        from unittest.mock import patch
        with patch.object(godmode.operation_safety, "require_managed_local_evm", return_value=(False, {}, "not a registered Lowkey session")) as verify, \
             patch.object(godmode, "urlopen") as opened:
            with self.assertRaisesRegex(RuntimeError, "No RPC request was sent"):
                godmode.rpc("http://127.0.0.1:8545", "anvil_setBalance", ["0x" + "1" * 40, "0x1"])
        verify.assert_called_once()
        opened.assert_not_called()

    def test_godmode_direct_eth_send_methods_are_blocked(self):
        from unittest.mock import patch
        with patch.object(godmode.operation_safety, "require_managed_local_evm") as verify, \
             patch.object(godmode, "urlopen") as opened:
            with self.assertRaisesRegex(RuntimeError, "Use lk send"):
                godmode.rpc("http://127.0.0.1:8545", "eth_sendRawTransaction", ["0x1234"])
        verify.assert_not_called()
        opened.assert_not_called()

    def test_godmode_mutation_records_impact_before_rpc_dispatch(self):
        from unittest.mock import patch
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b'{"jsonrpc":"2.0","id":1,"result":true}'
        identity = {
            "identity_verified": True, "managed_session_verified": True,
            "execution_boundary": "MANAGED_LOCAL_EVM", "identity_fingerprint": "f" * 64,
            "managed_session_id": "session-1", "chain_id": 31337,
        }
        with patch.object(godmode.operation_safety, "require_managed_local_evm", return_value=(True, identity, None)), \
             patch.object(godmode.godmode_audit_context, "emit") as emit, \
             patch.object(godmode, "urlopen", return_value=Response()) as opened:
            result = godmode.rpc("http://127.0.0.1:8545", "anvil_setBalance", ["0x" + "1" * 40, "0x1"])
        self.assertTrue(result)
        self.assertEqual(emit.call_count, 2)
        self.assertEqual(
            [call.kwargs["status"] for call in emit.call_args_list],
            ["attempted", "completed"],
        )
        payload = emit.call_args_list[0].kwargs["data"]
        self.assertEqual(payload["execution_boundary"], "MANAGED_LOCAL_EVM")
        self.assertIn("BLOCKCHAIN_STATE_MUTATION", payload["impact_categories"])
        self.assertTrue(emit.call_args_list[1].kwargs["data"]["result_received"])
        opened.assert_called_once()

    def test_godmode_journal_failure_blocks_mutation_before_rpc(self):
        from unittest.mock import patch
        identity = {
            "identity_verified": True, "managed_session_verified": True,
            "execution_boundary": "MANAGED_LOCAL_EVM", "identity_fingerprint": "f" * 64,
            "managed_session_id": "session-1", "chain_id": 31337,
        }
        with patch.object(godmode.operation_safety, "require_managed_local_evm", return_value=(True, identity, None)), \
             patch.object(godmode.godmode_audit_context, "emit", side_effect=RuntimeError("journal unavailable")), \
             patch.object(godmode, "urlopen") as opened:
            with self.assertRaisesRegex(RuntimeError, "No RPC request was sent"):
                godmode.rpc("http://127.0.0.1:8545", "anvil_setBalance", ["0x" + "1" * 40, "0x1"])
        opened.assert_not_called()

    def test_godmode_rpc_failure_is_recorded_after_durable_attempt(self):
        from unittest.mock import patch
        identity = {
            "identity_verified": True, "managed_session_verified": True,
            "execution_boundary": "MANAGED_LOCAL_EVM", "identity_fingerprint": "f" * 64,
            "managed_session_id": "session-1", "chain_id": 31337,
        }
        with patch.object(godmode.operation_safety, "require_managed_local_evm", return_value=(True, identity, None)), \
             patch.object(godmode.godmode_audit_context, "emit") as emit, \
             patch.object(godmode, "urlopen", side_effect=OSError("RPC offline")) as opened:
            with self.assertRaisesRegex(OSError, "RPC offline"):
                godmode.rpc("http://127.0.0.1:8545", "anvil_setBalance", ["0x" + "1" * 40, "0x1"])
        self.assertEqual(
            [call.kwargs["status"] for call in emit.call_args_list],
            ["attempted", "failed"],
        )
        opened.assert_called_once()

    def test_godmode_unknown_rpc_mutation_is_blocked(self):
        with patch.object(godmode, "urlopen") as opened:
            with self.assertRaisesRegex(RuntimeError, "Unknown effects are blocked"):
                godmode.rpc("http://127.0.0.1:8545", "vendor_mutateVault", [])
        opened.assert_not_called()

    def test_registry_covers_all_44_numbered_capabilities(self):
        self.assertEqual(len(godmode.CAPABILITIES), 44)
        self.assertEqual([row[0] for row in godmode.CAPABILITIES], list(range(1, 45)))
        self.assertEqual(len({row[1] for row in godmode.CAPABILITIES}), 44)

    def test_storage_slot_key_canonicalizes_short_and_full_forms(self):
        short = godmode.storage_slot_key("0x0")
        full = godmode.storage_slot_key("0x" + "0" * 64)
        self.assertEqual(short, full)
        self.assertEqual(len(short), 66)
        self.assertEqual(godmode.storage_slot_key("17"), "0x" + format(17, "064x"))
        self.assertEqual(godmode.storage_slot_key("01"), "0x" + format(1, "064x"))

    def test_push4_skips_push_data(self):
        # PUSH2 consumes 0x6311 as immediate data, including the 0x63 byte.
        code = "0x61" + "6311" + "63" + "aabbccdd" + "00"
        self.assertEqual(godmode.push4(code), ["0xaabbccdd"])

    def test_source_maps_find_fallback_and_ordered_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "Vault.sol").write_text("""
                contract Vault {
                    mapping(address => uint256) credit;
                    receive() external payable {}
                    function withdraw() external {
                        uint256 amount = credit[msg.sender];
                        (bool ok,) = msg.sender.call{value: amount}("");
                        require(ok);
                        credit[msg.sender] = 0;
                    }
                }
            """, encoding="utf-8")
            maps = godmode.source_maps(root)
            self.assertTrue(any(x["kind"] == "receive" for x in maps["fallback_map"]))
            self.assertTrue(any("credit" in x["variables"] for x in maps["reentrancy_graph"]))

    def test_source_security_review_finds_unguarded_authority_writes_without_flagging_guarded_withdraw(self):
        fallback = """
        pragma solidity ^0.8.20;
        contract Fallback {
            mapping(address => uint256) public contributions;
            address payable public owner;

            modifier onlyOwner() {
                require(msg.sender == owner);
                _;
            }

            constructor() payable {
                owner = payable(msg.sender);
                contributions[msg.sender] = 1000 ether;
            }

            function contribute() public payable {
                require(msg.value < 0.001 ether);
                contributions[msg.sender] += msg.value;
                if (contributions[msg.sender] > contributions[owner]) {
                    owner = payable(msg.sender);
                }
            }

            receive() external payable {
                require(msg.value > 0 && contributions[msg.sender] > 0);
                owner = payable(msg.sender);
            }

            function invertedGuard() external {
                require(msg.sender != owner);
                owner = payable(msg.sender);
            }

            function withdraw() external onlyOwner {
                owner.transfer(address(this).balance);
            }
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "foundry.toml").write_text("[profile.default]\\nsrc='src'\\n", encoding="utf-8")
            source_dir = root / "src"
            source_dir.mkdir()
            (source_dir / "Fallback.sol").write_text(fallback, encoding="utf-8")

            findings = godmode._source_security_candidates(root)

        vulnerable_entries = {
            (item["function"], item["privileged_variable"])
            for item in findings
        }
        self.assertIn(("receive", "owner"), vulnerable_entries)
        self.assertIn(("contribute", "owner"), vulnerable_entries)
        self.assertIn(("invertedGuard", "owner"), vulnerable_entries)
        self.assertNotIn(("withdraw", "owner"), vulnerable_entries)
        self.assertTrue(all(item["verified"] is False for item in findings))


    def _control_manifest(self, root):
        target = "0x" + "1" * 40
        sender = "0x" + "2" * 40
        wrapper = "0x" + "3" * 40
        manifest = {
            "target_address": target,
            "same_calls_id": "withdraw-same-entrypoint-v1",
            "metric_name": "attacker_portfolio_native_delta_wei",
            "prestate_addresses": [target, sender, wrapper],
            "prestate_slots": [{"address": target, "slot": "0x" + "0" * 64}],
            "metric_addresses": [sender, wrapper],
            "trace_expectations": [{
                "address": target,
                "control_min_calls": 1,
                "control_max_calls": 1,
                "attack_min_calls": 2,
                "attack_max_calls": 2,
                "description": "Reentrancy adds exactly one nested target withdrawal call."
            }],
            "control": {"argv": [sys.executable, "-c", "pass"]},
            "attack": {"argv": [sys.executable, "-c", "pass"]},
        }
        (root / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n", encoding="utf-8")
        manifest_path = root / "control.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        proof_evidence.freeze_control_manifest(root, manifest_path, manifest)
        return manifest, target, sender, wrapper

    def _mock_trace_rpc(self, target, sender, wrapper, attack_calldata="0x12345678", control_gain=5, attack_gain=15, external_state=None, attack_tx_fields=None, gas_used=0, gas_price=0):
        state = external_state if external_state is not None else {"tx_hash": None, "input": None, "scenario_slot": "0x" + "0" * 64}

        def fake_rpc(url, method, params, timeout=20):
            if method == "evm_snapshot":
                return "0x1"
            if method == "evm_revert":
                return True
            if method == "anvil_setStorageAt":
                state["scenario_slot"] = params[2]
                return True
            if method == "eth_chainId":
                return "0x7a69"
            if method == "eth_blockNumber":
                return "0x65"
            if method == "eth_getBlockByNumber":
                return {
                    "hash": "0x" + "4" * 64,
                    "timestamp": "0x100",
                    "baseFeePerGas": "0x1",
                    "transactions": [state["tx_hash"]] if params[0] == "0x65" and state["tx_hash"] else [],
                }
            if method == "eth_getTransactionByHash":
                tx_hash = params[0]
                state["tx_hash"] = tx_hash
                state["input"] = attack_calldata if tx_hash == "0x" + "b" * 64 else "0x12345678"
                tx = {
                    "hash": tx_hash,
                    "from": sender,
                    "to": wrapper,
                    "input": state["input"],
                    "value": "0x0",
                    "nonce": "0x0",
                    "gas": "0x100000",
                    "gasPrice": "0x1",
                    "type": "0x0",
                    "accessList": [],
                }
                if tx_hash == "0x" + "b" * 64 and attack_tx_fields:
                    tx.update(attack_tx_fields)
                return tx
            if method == "eth_getTransactionReceipt":
                status = "0x0" if state["tx_hash"] == "0x" + "c" * 64 else "0x1"
                return {
                    "status": status, "blockNumber": "0x65", "transactionIndex": "0x0",
                    "gasUsed": hex(gas_used), "effectiveGasPrice": hex(gas_price),
                }
            if method == "eth_getBalance":
                if params[1] == "0x65":
                    gain = control_gain if state["tx_hash"] == "0x" + "a" * 64 else attack_gain
                    if params[0] == sender:
                        return hex(0x100 - gas_used * gas_price)
                    if params[0] == wrapper:
                        return hex(0x100 + gain + 1)
                return "0x100"
            if method == "eth_getTransactionCount":
                return "0x1"
            if method == "eth_getCode":
                return "0x6000" if params[0] == wrapper else "0x"
            if method == "eth_getStorageAt":
                if (params[0] == wrapper and
                    params[1] in {"0x0", "0x" + "0" * 64} and
                    params[2] == "latest"):
                    return state["scenario_slot"]
                return "0x" + "0" * 63 + "1"
            if method == "debug_traceTransaction" and params[1].get("tracer") == "prestateTracer":
                zero_slot = "0x" + "0" * 64
                one_word = "0x" + "0" * 63 + "1"
                zero_word = "0x" + "0" * 64
                return {
                    "pre": {target: {"storage": {zero_slot: one_word}}},
                    "post": {target: {"storage": {zero_slot: zero_word}}},
                }
            if method == "debug_traceTransaction":
                calls = [{
                    "type": "CALL",
                    "from": wrapper,
                    "to": target,
                    "input": "0xdeadbeef",
                    "value": "0x0",
                }]
                if state["tx_hash"] == "0x" + "b" * 64:
                    calls.append({
                        "type": "CALL",
                        "from": wrapper,
                        "to": target,
                        "input": "0xdeadbeef",
                        "value": "0x0",
                    })
                return {
                    "type": "CALL",
                    "from": sender,
                    "to": wrapper,
                    "input": state["input"],
                    "value": "0x0",
                    "calls": calls,
                }
            raise AssertionError("Unexpected RPC method: " + method)
        return fake_rpc

    def test_control_validate_checks_frozen_spec_without_executing(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._control_manifest(root)
            with patch.object(godmode, "rpc") as rpc_mock, \
                 patch.object(godmode, "run") as run_mock, \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--validate",
                ])

            saved = json.loads((root / ".audit" / "godmode" / "control.json").read_text())
            self.assertEqual(result, 0)
            self.assertEqual(saved["status"], "PROPOSED")
            self.assertTrue(saved["freeze_valid"])
            self.assertFalse(saved["execution_attempted"])
            self.assertTrue(saved["freeze"]["verified"])
            rpc_mock.assert_not_called()
            run_mock.assert_not_called()

    def test_control_freeze_does_not_require_rpc(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._control_manifest(root)
            output = io.StringIO()
            with redirect_stdout(output):
                result = godmode.control([
                    "control.json", "--root", str(root), "--freeze",
                ])

            self.assertEqual(result, 0)
            self.assertIn("CONTROL EXPECTATIONS FROZEN", output.getvalue())
            self.assertIn("No attack or control command was executed.", output.getvalue())

    def test_control_uses_default_project_manifest_without_rpc(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest, _, _, _ = self._control_manifest(root)
            default_manifest = root / ".audit" / "control.json"
            default_manifest.parent.mkdir(parents=True, exist_ok=True)
            default_manifest.write_text(json.dumps(manifest), encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                result = godmode.control(["--root", str(root), "--freeze"])

            self.assertEqual(result, 0)
            self.assertIn("CONTROL EXPECTATIONS FROZEN", output.getvalue())

    def test_control_missing_default_manifest_explains_required_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = io.StringIO()
            with redirect_stdout(output):
                result = godmode.control(["--root", tmp])

            self.assertEqual(result, 2)
            rendered = output.getvalue()
            self.assertIn("CONTROL NOT RUN", rendered)
            self.assertIn(".audit/control.json", rendered)
            self.assertIn("matched attack/control experiment", rendered)
            self.assertNotIn("usage:", rendered.lower())

    def test_trace_parity_without_artifacts_explains_required_inputs(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = godmode.trace_parity([])

        self.assertEqual(result, 2)
        rendered = output.getvalue()
        self.assertIn("Missing required Forge evidence JSON", rendered)
        self.assertIn("Missing required Anvil evidence JSON", rendered)
        self.assertIn("will not guess", rendered)
        self.assertNotIn("usage:", rendered.lower())

    def test_trace_parity_with_one_artifact_names_the_missing_backend(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = godmode.trace_parity(["forge.json"])

        self.assertEqual(result, 2)
        rendered = output.getvalue()
        self.assertIn("Missing required Anvil evidence JSON", rendered)
        self.assertIn("will not guess", rendered)
        self.assertNotIn("usage:", rendered.lower())

    def test_control_validate_rejects_tampered_digest_without_execution(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._control_manifest(root)
            freeze_path = root / ".audit" / "godmode" / "control.freeze.json"
            frozen = json.loads(freeze_path.read_text(encoding="utf-8"))
            frozen["freeze_sha256"] = "0" * 64
            freeze_path.write_text(json.dumps(frozen), encoding="utf-8")

            with patch.object(godmode, "rpc") as rpc_mock, \
                 patch.object(godmode, "run") as run_mock, \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root),
                    "--rpc-url", "http://127.0.0.1:8545", "--validate",
                ])

            saved = json.loads((root / ".audit" / "godmode" / "control.json").read_text())
            self.assertEqual(result, 2)
            self.assertEqual(saved["status"], "REJECTED")
            self.assertEqual(saved["proof_status"], "REJECTED")
            self.assertEqual(saved["rejection_codes"], ["digest_mismatch"])
            self.assertFalse(saved["execution_attempted"])
            self.assertEqual(saved["freeze"]["reason_code"], "digest_mismatch")
            rpc_mock.assert_not_called()
            run_mock.assert_not_called()

    def test_control_rejects_tampered_freeze_digest_before_rpc_execution(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._control_manifest(root)
            freeze_path = root / ".audit" / "godmode" / "control.freeze.json"
            frozen = json.loads(freeze_path.read_text(encoding="utf-8"))
            frozen["freeze_sha256"] = "0" * 64
            freeze_path.write_text(json.dumps(frozen), encoding="utf-8")

            with patch.object(godmode, "rpc") as rpc_mock, redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root),
                    "--rpc-url", "http://127.0.0.1:8545", "--require-frozen",
                ])

            saved = json.loads((root / ".audit" / "godmode" / "control.json").read_text())
            self.assertEqual(result, 2)
            self.assertEqual(saved["status"], "REJECTED")
            self.assertEqual(saved["proof_status"], "REJECTED")
            self.assertEqual(saved["outcome"], "rejected")
            self.assertEqual(saved["rejection_codes"], ["digest_mismatch"])
            self.assertFalse(saved["execution_attempted"])
            self.assertEqual(saved["freeze"]["reason_code"], "digest_mismatch")
            rpc_mock.assert_not_called()

    def test_control_uses_rpc_derived_transaction_and_prestate(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, target, sender, wrapper = self._control_manifest(root)
            hashes = ["0x" + "a" * 64, "0x" + "b" * 64]
            run_index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                i = run_index["value"]
                run_index["value"] += 1
                output = f"LOWKEY_TRACE_TX_HASH {hashes[i]}\n"
                return subprocess.CompletedProcess(argv, 0, output, "")

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(target, sender, wrapper)), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 0)
            self.assertIn(saved["status"], {"OBSERVED", "REJECTED"})
            self.assertEqual(saved["legacy_status"], "BREAK")
            self.assertEqual(saved["control_delta"], 10)
            self.assertTrue(saved["same_entry_call_verified"])
            self.assertTrue(saved["same_transaction_envelope_verified"])
            self.assertTrue(saved["same_prestate_verified"])
            self.assertEqual(saved["verification_method"].split()[0], "local-Anvil")
            self.assertEqual(saved["runs"]["attack"]["call_trace"][1]["to"], target)

    def test_control_rejects_different_root_calldata_even_when_metric_is_positive(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, target, sender, wrapper = self._control_manifest(root)
            hashes = ["0x" + "a" * 64, "0x" + "b" * 64]
            run_index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                i = run_index["value"]
                run_index["value"] += 1
                output = f"LOWKEY_TRACE_TX_HASH {hashes[i]}\n"
                return subprocess.CompletedProcess(argv, 0, output, "")

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(target, sender, wrapper, "0xaabbccdd")), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertIn(saved["status"], {"OBSERVED", "REJECTED"})
            self.assertFalse(saved["same_entry_call_verified"])

    def test_control_rejects_transaction_envelope_difference_even_when_root_call_matches(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, target, sender, wrapper = self._control_manifest(root)
            hashes = ["0x" + "a" * 64, "0x" + "b" * 64]
            run_index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                index = run_index["value"]
                run_index["value"] += 1
                return subprocess.CompletedProcess(argv, 0, f"LOWKEY_TRACE_TX_HASH {hashes[index]}\n", "")

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(
                     target, sender, wrapper, attack_tx_fields={"gasPrice": "0x2"})), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertIn(saved["status"], {"OBSERVED", "REJECTED"})
            self.assertTrue(saved["same_entry_call_verified"])
            self.assertFalse(saved["same_transaction_envelope_verified"])
            self.assertTrue(saved["same_prestate_verified"])
            self.assertTrue(any("transaction nonce/gas/fee/type/access-list envelope differs" in reason for reason in saved["reasons"]))

    def test_control_rejects_relative_improvement_without_positive_attack_profit(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, target, sender, wrapper = self._control_manifest(root)
            hashes = ["0x" + "a" * 64, "0x" + "b" * 64]
            index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                tx_hash = hashes[index["value"]]
                index["value"] += 1
                return subprocess.CompletedProcess(argv, 0, f"LOWKEY_TRACE_TX_HASH {tx_hash}\n", "")

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(
                     target, sender, wrapper, control_gain=-5, attack_gain=-2)), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertIn(saved["status"], {"OBSERVED", "REJECTED"})
            self.assertEqual(saved["control_delta"], 3)
            self.assertFalse(saved["attack_metric_positive_after_gas"])

    def test_control_supports_expected_revert_negative_control(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest, target, sender, wrapper = self._control_manifest(root)
            manifest["require_negative_control"] = True
            manifest["trace_expectations"][0]["negative_control_min_calls"] = 1
            manifest["trace_expectations"][0]["negative_control_max_calls"] = 1
            manifest["negative_control"] = {
                "argv": [sys.executable, "-c", "pass"],
                "expected_receipt_status": "0x0",
            }
            (root / "control.json").write_text(json.dumps(manifest), encoding="utf-8")
            proof_evidence.freeze_control_manifest(root, root / "control.json", manifest)

            hashes = ["0x" + "a" * 64, "0x" + "b" * 64, "0x" + "c" * 64]
            index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                tx_hash = hashes[index["value"]]
                index["value"] += 1
                exit_code = 1 if tx_hash == "0x" + "c" * 64 else 0
                return subprocess.CompletedProcess(
                    argv, exit_code, f"LOWKEY_TRACE_TX_HASH {tx_hash}\n", "transaction reverted"
                )

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(target, sender, wrapper)), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])

            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            negative = saved["runs"]["negative_control"]
            self.assertEqual(result, 0)
            self.assertTrue(saved["negative_control_present"])
            self.assertTrue(saved["negative_control_verified"])
            self.assertEqual(negative["receipt_status"], "0x0")
            self.assertEqual(negative["expected_receipt_status"], "0x0")
            self.assertEqual(negative["exit_code"], 1)
            self.assertTrue(negative["execution_verified"])
            self.assertEqual(
                saved["trace_checks"][0]["observed_call_counts"]["negative_control"], 1
            )
            self.assertEqual(saved["legacy_status"], "BREAK")
            self.assertEqual(saved["proof_status"], "OBSERVED")

    def test_control_blocks_rpc_state_fabrication_in_prepare_and_attack_scripts(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest, target, sender, wrapper = self._control_manifest(root)
            scripts = root / "scripts"
            scripts.mkdir()
            bad = scripts / "prepare.py"
            bad.write_text('rpc("anvil_setStorageAt", [target, slot, value])\n', encoding="utf-8")
            manifest["scenario_parameters"] = [{
                "name": "mode", "address": wrapper, "slot": "0x0",
                "control_value": "0x0", "attack_value": "0x1",
            }]
            manifest["control"] = {
                "prepare_argv": [sys.executable, "scripts/prepare.py"],
                "argv": [sys.executable, "-c", "print('LOWKEY_TRACE_TX_HASH ' + 'a'*64)"],
            }
            manifest["attack"] = manifest["control"]
            (root / "control.json").write_text(json.dumps(manifest), encoding="utf-8")
            proof_evidence.freeze_control_manifest(root, root / "control.json", manifest)
            with patch.object(godmode, "rpc", side_effect=lambda url, method, params, timeout=20:
                              "0x1" if method == "evm_snapshot" else True), \
                 patch.object(godmode, "run") as run_mock, \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertEqual(saved["status"], "UNPROVEN")
            self.assertIn("anvil_setStorageAt", saved["reasons"][0])
            run_mock.assert_not_called()

    def test_control_records_attacker_scenario_parameter_before_transaction(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest, target, sender, wrapper = self._control_manifest(root)
            manifest["scenario_parameters"] = [{
                "name": "attacker_callback_flag",
                "address": wrapper,
                "slot": "0x0",
                "control_value": "0x0",
                "attack_value": "0x1",
                "description": "attacker-only callback mode",
            }]
            manifest["control"] = {"prepare_argv": ["prepare", "0"], "argv": ["send"]}
            manifest["attack"] = {"prepare_argv": ["prepare", "1"], "argv": ["send"]}
            (root / "control.json").write_text(json.dumps(manifest), encoding="utf-8")
            proof_evidence.freeze_control_manifest(root, root / "control.json", manifest)
            tx_hashes = iter(["0x" + "a" * 64, "0x" + "b" * 64])
            gain_by_tx = {"0x" + "a" * 64: 5, "0x" + "b" * 64: 15}

            rpc_state = {"tx_hash": None, "input": None, "scenario_slot": "0x" + "0" * 64}

            def fake_run(argv, cwd, timeout=300, env=None):
                if argv[0] == "prepare":
                    rpc_state["scenario_slot"] = "0x" + format(int(argv[1]), "064x")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                tx_hash = next(tx_hashes)
                return subprocess.CompletedProcess(argv, 0, f"LOWKEY_TRACE_TX_HASH {tx_hash}\n", "")

            rpc_mock = self._mock_trace_rpc(target, sender, wrapper, external_state=rpc_state)
            trace_only_address = "0x" + "4" * 40

            def rpc_with_scenario(url, method, params, timeout=20):
                if method == "debug_traceTransaction" and params[1].get("tracer") == "prestateTracer":
                    payload = rpc_mock(url, method, params, timeout)
                    if rpc_state["tx_hash"] == "0x" + "b" * 64:
                        payload.setdefault("pre", {})[trace_only_address] = {}
                        payload.setdefault("post", {})[trace_only_address] = {}
                    return payload
                if method == "eth_getBalance" and params[1] == "0x65":
                    gain = gain_by_tx[rpc_state["tx_hash"]]
                    if params[0] == sender:
                        return hex(0x100 - 1)
                    if params[0] == wrapper:
                        return hex(0x100 + gain + 1)
                return rpc_mock(url, method, params, timeout)

            # The state toggle is written during prepare, read by Lowkey before
            # the transaction, and then may be changed again by the callback.
            with patch.object(godmode, "rpc", side_effect=rpc_with_scenario), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 0, saved.get("reasons") or saved.get("rejection_codes"))
            self.assertEqual(saved["status"], "OBSERVED")
            self.assertEqual(saved["legacy_status"], "BREAK")
            control_param = saved["runs"]["control"]["scenario_parameters"][0]
            attack_param = saved["runs"]["attack"]["scenario_parameters"][0]
            self.assertTrue(control_param["verified_before_transaction"])
            self.assertTrue(attack_param["verified_before_transaction"])
            self.assertEqual(int(control_param["observed_value"], 16), 0)
            self.assertEqual(int(attack_param["observed_value"], 16), 1)
            self.assertTrue(saved["same_prestate_verified"])
            attack_prestate = saved["runs"]["attack"]["prestate"]
            self.assertIn(
                trace_only_address,
                {row["address"] for row in attack_prestate["addresses"]},
            )
            self.assertNotIn(trace_only_address, attack_prestate["equivalence_addresses"])

    def test_non_economic_control_uses_semantic_proof_not_positive_balance_delta(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest, target, sender, wrapper = self._control_manifest(root)
            manifest["family"] = "access"
            manifest["non_economic"] = True
            manifest["attack"]["semantic_check_argv"] = ["semantic"]
            manifest["attack"]["semantic_check_test"] = "fallback_owner_takeover"
            (root / "control.json").write_text(json.dumps(manifest), encoding="utf-8")
            proof_evidence.freeze_control_manifest(root, root / "control.json", manifest)

            tx_hashes = iter(["0x" + "a" * 64, "0x" + "b" * 64])
            def fake_run(argv, cwd, timeout=300, env=None):
                if argv and argv[0] == "semantic":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        "LOWKEY_SEMANTIC_INVARIANT_PASS:fallback_owner_takeover\n",
                        "",
                    )
                tx_hash = next(tx_hashes)
                return subprocess.CompletedProcess(
                    argv, 0, f"LOWKEY_TRACE_TX_HASH {tx_hash}\n", ""
                )

            fake_rpc = self._mock_trace_rpc(
                target, sender, wrapper,
                control_gain=-5,
                attack_gain=-25,
                gas_used=10,
                gas_price=1,
            )
            with patch.object(godmode, "rpc", side_effect=fake_rpc), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root),
                    "--rpc-url", "http://127.0.0.1:8545",
                ])

            saved = json.loads((root / ".audit" / "godmode" / "control.json").read_text())
            self.assertEqual(result, 0, saved.get("reasons") or saved.get("rejection_codes"))
            self.assertTrue(saved["semantic_invariant_verified"])
            self.assertTrue(saved["same_entry_call_verified"])
            self.assertTrue(saved["same_prestate_verified"])
            self.assertTrue(saved["freeze"]["verified"])
            self.assertLess(saved["runs"]["control"]["metric"], 0)
            self.assertLess(saved["runs"]["attack"]["metric"], 0)
            self.assertLess(saved["control_delta"], 0)
            self.assertTrue(saved["economic_policy"]["accepted"])
            self.assertEqual(saved["proof_status"], "SIMULATED_BREAK")

    def test_control_blocks_unexpected_attacker_scenario_parameter_before_sending_tx(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest, target, sender, wrapper = self._control_manifest(root)
            manifest["scenario_parameters"] = [{
                "name": "attacker_callback_flag",
                "address": wrapper,
                "slot": "0x0",
                "control_value": "0x0",
                "attack_value": "0x1",
            }]
            manifest["control"] = {"prepare_argv": ["prepare", "0"], "argv": ["send"]}
            manifest["attack"] = {"prepare_argv": ["prepare", "0"], "argv": ["send"]}
            (root / "control.json").write_text(json.dumps(manifest), encoding="utf-8")
            proof_evidence.freeze_control_manifest(root, root / "control.json", manifest)
            calls = []
            rpc_state = {"tx_hash": None, "input": None, "scenario_slot": "0x" + "0" * 64}
            def fake_run(argv, cwd, timeout=300, env=None):
                calls.append(argv)
                if argv[0] == "prepare":
                    rpc_state["scenario_slot"] = "0x" + format(int(argv[1]), "064x")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 0, "LOWKEY_TRACE_TX_HASH " + "0x" + "a" * 64 + "\n", "")

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(target, sender, wrapper, external_state=rpc_state)), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertEqual(saved["status"], "UNPROVEN")
            self.assertIn("attacker_callback_flag", saved["reasons"][0])
            # Control succeeds its prepare step and its transaction; attack fails
            # during preparation, so the second send is never executed.
            self.assertEqual([call[0] for call in calls], ["prepare", "send", "prepare"])

    def test_control_rejects_different_transaction_gas_envelope(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, target, sender, wrapper = self._control_manifest(root)
            hashes = ["0x" + "a" * 64, "0x" + "b" * 64]
            run_index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                i = run_index["value"]
                run_index["value"] += 1
                return subprocess.CompletedProcess(argv, 0, f"LOWKEY_TRACE_TX_HASH {hashes[i]}\n", "")

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(
                     target, sender, wrapper, attack_tx_fields={"gasPrice": "0x2"})), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertIn(saved["status"], {"OBSERVED", "REJECTED"})
            self.assertTrue(saved["same_entry_call_verified"])
            self.assertFalse(saved["same_transaction_envelope_verified"])
            self.assertTrue(saved["same_prestate_verified"])
            self.assertTrue(any("transaction nonce/gas/fee/type/access-list envelope differs" in reason for reason in saved["reasons"]))

    def test_control_rejects_script_supplied_hashes_without_a_mined_trace(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._control_manifest(root)

            def fake_run(argv, cwd, timeout=300, env=None):
                output = "LOWKEY_CALL_SEQUENCE_SHA256 " + "a" * 64
                return subprocess.CompletedProcess(argv, 0, output, "")

            def fake_rpc(url, method, params, timeout=20):
                if method == "evm_snapshot":
                    return "0x1"
                if method == "evm_revert":
                    return True
                raise AssertionError("Unexpected RPC call before a mined hash exists: " + method)

            with patch.object(godmode, "rpc", side_effect=fake_rpc), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertEqual(saved["status"], "UNPROVEN")
            self.assertIn("LOWKEY_TRACE_TX_HASH", saved["reasons"][0])

    def test_reprove_reaches_profitable_only_with_a_pinned_mined_trace_and_real_gas(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            harness = root / "test" / "RealForkPoC.t.sol"
            harness.parent.mkdir()
            harness.write_text("contract RealForkPoC { function test_path() external {} }", encoding="utf-8")
            tx_hash = "0x" + "a" * 64
            target = "0x" + "1" * 40
            sender = "0x" + "2" * 40
            recipient = "0x" + "3" * 40
            before = 10**18
            after = before + 2 * 10**18

            def fake_rpc(url, method, params, timeout=20):
                if method == "eth_getTransactionByHash":
                    return {"hash": tx_hash, "from": sender, "to": target, "input": "0x12345678", "value": "0x0", "gasPrice": "0x3b9aca00"}
                if method == "eth_getTransactionReceipt":
                    return {"status": "0x1", "blockNumber": "0x65", "transactionIndex": "0x0",
                            "gasUsed": "0x5208", "effectiveGasPrice": "0x3b9aca00"}
                if method == "eth_getBlockByNumber":
                    if params[0] == "0x64":
                        return {"hash": "0x" + "4" * 64}
                    if params[0] == "0x65":
                        return {"transactions": [tx_hash]}
                if method == "eth_chainId":
                    return "0x7a69"
                if method == "eth_getCode":
                    return "0x6000"
                if method == "eth_getStorageAt":
                    return "0x" + "0" * 63 + "1"
                if method == "debug_traceTransaction":
                    if params[1].get("tracer") == "prestateTracer":
                        return {
                            "pre": {
                                target: {
                                    "balance": hex(before), "nonce": "0x0", "code": "0x6000",
                                    "storage": {"0x" + "0" * 64: "0x" + "0" * 63 + "1"},
                                },
                                sender: {"balance": hex(before), "nonce": "0x0", "code": "0x", "storage": {}},
                            },
                            "post": {
                                target: {
                                    "balance": hex(after), "nonce": "0x0", "code": "0x6000",
                                    "storage": {"0x" + "0" * 64: "0x" + "0" * 63 + "0"},
                                },
                                sender: {"balance": hex(before), "nonce": "0x0", "code": "0x", "storage": {}},
                            },
                        }
                    return {"type": "CALL", "from": sender, "to": target, "input": "0x12345678",
                            "value": "0x0", "calls": []}
                if method == "eth_getTransactionCount":
                    return "0x0"
                if method == "eth_getBalance":
                    if url == "https://archive.example":
                        return hex(10**18)
                    return hex(after if params[1] == "0x65" else before)
                raise AssertionError("Unexpected RPC method: " + method)

            def fake_run(argv, cwd, timeout=300, env=None):
                return subprocess.CompletedProcess(argv, 0, f"LOWKEY_TRACE_TX_HASH {tx_hash}\n", "")

            with patch.object(godmode, "rpc", side_effect=fake_rpc), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.reprove([
                    "test/RealForkPoC.t.sol", "--root", str(root),
                    "--rpc-url", "http://127.0.0.1:8545", "--fork-block", "100",
                    "--source-rpc-url", "https://archive.example",
                    "--prestate-slot", target + ":" + ("0x" + "0" * 64),
                    "--target-address", target, "--profit-address", recipient,
                    "--prior-cost-wei", str(10**18),
                    "--argv-json", json.dumps([sys.executable, "-c", "pass"]),
                ])
            saved = json.loads((root / ".audit/godmode/reprove.json").read_text())
            expected_fee = 21000 * 10**9
            self.assertEqual(result, 0)
            self.assertEqual(saved["status"], "PROFITABLE")
            self.assertEqual(saved["fork_parent_block"], 100)
            self.assertEqual(saved["transaction_block"], 101)
            self.assertEqual(saved["gas_cost_wei"], expected_fee)
            self.assertEqual(saved["prior_cost_wei"], 10**18)
            self.assertEqual(saved["total_cost_wei"], 10**18 + expected_fee)
            self.assertEqual(saved["net_profit_wei"], 10**18 - expected_fee)
            self.assertTrue(saved["human_confirmation_required"])

    def test_reprove_rejects_negative_prior_cost_before_rpc(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            harness = root / "test" / "PriorCost.t.sol"
            harness.parent.mkdir()
            harness.write_text("contract PriorCost {}", encoding="utf-8")
            with patch.object(godmode, "rpc") as rpc_mock:
                with self.assertRaisesRegex(ValueError, "prior-cost-wei must be a non-negative integer"):
                    godmode.reprove([
                        "test/PriorCost.t.sol", "--root", str(root),
                        "--rpc-url", "http://127.0.0.1:8545", "--fork-block", "100",
                        "--target-address", "0x" + "1" * 40,
                        "--profit-address", "0x" + "2" * 40,
                        "--tx-hash", "0x" + "a" * 64,
                        "--prior-cost-wei", "-1",
                    ])
            rpc_mock.assert_not_called()

    def test_reprove_require_trace_storage_rejects_empty_prestate_diff(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            harness = root / "test" / "EmptyStorageDiff.t.sol"
            harness.parent.mkdir()
            harness.write_text("contract EmptyStorageDiff { function test_path() external {} }", encoding="utf-8")
            tx_hash = "0x" + "a" * 64
            target = "0x" + "1" * 40
            sender = "0x" + "2" * 40
            parent_hash = "0x" + "b" * 64

            def fake_rpc(url, method, params, timeout=20):
                if method == "eth_getTransactionByHash":
                    return {
                        "hash": tx_hash, "from": sender, "to": target,
                        "input": "0x12345678", "value": "0x0",
                        "gasPrice": "0x1", "nonce": "0x0",
                    }
                if method == "eth_getTransactionReceipt":
                    return {
                        "status": "0x1", "blockNumber": "0x65",
                        "transactionIndex": "0x0", "gasUsed": "0x5208",
                        "effectiveGasPrice": "0x1",
                    }
                if method == "eth_getBlockByNumber":
                    if params[0] == "0x64":
                        return {"hash": parent_hash}
                    if params[0] == "0x65":
                        return {"transactions": [tx_hash]}
                if method == "eth_chainId":
                    return "0x7a69"
                if method == "debug_traceTransaction" and params[1].get("tracer") == "callTracer":
                    return {
                        "type": "CALL", "from": sender, "to": target,
                        "input": "0x12345678", "value": "0x0", "calls": [],
                    }
                if method == "debug_traceTransaction" and params[1].get("tracer") == "prestateTracer":
                    # The tracer responds successfully but reports no changed storage.
                    return {
                        "pre": {
                            target: {"balance": "0x1", "nonce": "0x1", "storage": {}},
                            sender: {"balance": "0x1", "nonce": "0x1", "storage": {}},
                        },
                        "post": {
                            target: {"balance": "0x2", "nonce": "0x1", "storage": {}},
                            sender: {"balance": "0x1", "nonce": "0x1", "storage": {}},
                        },
                    }
                if method == "debug_traceTransaction" and params[1].get("disableMemory") is True:
                    # No SLOAD/SSTORE operations: exact storage evidence must still refuse.
                    return {"structLogs": [{"depth": 1, "op": "STOP", "stack": []}], "failed": False}
                raise AssertionError("Unexpected RPC call: " + method)

            with patch.object(godmode, "rpc", side_effect=fake_rpc), \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "required derived-storage evidence is unavailable"):
                    godmode.reprove([
                        "test/EmptyStorageDiff.t.sol", "--root", str(root),
                        "--rpc-url", "http://127.0.0.1:8545", "--fork-block", "100",
                        "--target-address", target, "--profit-address", sender,
                        "--tx-hash", tx_hash, "--require-trace-storage",
                    ])

    def test_replay_script_scanner_blocks_rpc_state_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            scripts = root / "scripts"
            scripts.mkdir()
            replay = scripts / "replay.py"
            replay.write_text(
                'rpc("anvil_setStorageAt", [target, slot, value])\n'
                'rpc("anvil_setBalance", [attacker, balance])\n',
                encoding="utf-8",
            )
            result = godmode.inspect_reproduction_command(
                root, [sys.executable, "scripts/replay.py"]
            )
            kinds = {item["kind"] for item in result["state_fabrication_calls"]}
            self.assertTrue(result["blocked"])
            self.assertIn("rpc_storage_override", kinds)
            self.assertIn("rpc_balance_override", kinds)
            self.assertIn("scripts/replay.py", result["inspected_scripts"])

    def test_replay_script_scanner_blocks_rpc_timestamp_interval_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            scripts = root / "scripts"
            scripts.mkdir()
            replay = scripts / "replay.py"
            replay.write_text(
                'rpc("anvil_setBlockTimestampInterval", [1])\n'
                'rpc("anvil_removeBlockTimestampInterval", [])\n',
                encoding="utf-8",
            )
            result = godmode.inspect_reproduction_command(
                root, [sys.executable, "scripts/replay.py"]
            )
            self.assertTrue(result["blocked"])
            self.assertIn(
                "rpc_time_override",
                {item["kind"] for item in result["state_fabrication_calls"]},
            )

    def test_reprove_blocks_state_override_in_replay_script_before_rpc_or_execution(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            harness = root / "test" / "CleanLookingHarness.t.sol"
            harness.parent.mkdir()
            harness.write_text("contract CleanLookingHarness {}", encoding="utf-8")
            scripts = root / "scripts"
            scripts.mkdir()
            replay = scripts / "replay.py"
            replay.write_text('rpc("anvil_setStorageAt", [target, slot, value])\n', encoding="utf-8")
            with patch.object(godmode, "rpc") as rpc_mock, \
                 patch.object(godmode, "run") as run_mock, \
                 redirect_stdout(io.StringIO()):
                result = godmode.reprove([
                    "test/CleanLookingHarness.t.sol", "--root", str(root),
                    "--rpc-url", "http://127.0.0.1:8545", "--fork-block", "100",
                    "--target-address", "0x" + "1" * 40,
                    "--profit-address", "0x" + "2" * 40,
                    "--argv-json", json.dumps([sys.executable, "scripts/replay.py"]),
                ])
            saved = json.loads((root / ".audit/godmode/reprove.json").read_text())
            self.assertEqual(result, 1)
            self.assertEqual(saved["status"], "SIMULATED_BREAK")
            self.assertEqual(saved["command_run"], False)
            self.assertTrue(saved["execution_command"]["blocked"])
            rpc_mock.assert_not_called()
            run_mock.assert_not_called()

    def test_reprove_refuses_synthetic_funding_at_the_fork_stage(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            harness = root / "test" / "SyntheticPoC.t.sol"
            harness.parent.mkdir()
            harness.write_text("contract SyntheticPoC { function test_path() external { vm.deal(address(this), 1 ether); } }", encoding="utf-8")
            with patch.object(godmode, "rpc") as rpc_mock, redirect_stdout(io.StringIO()):
                result = godmode.reprove([
                    "test/SyntheticPoC.t.sol", "--root", str(root),
                    "--rpc-url", "http://127.0.0.1:8545", "--fork-block", "100",
                    "--target-address", "0x" + "1" * 40,
                    "--profit-address", "0x" + "2" * 40,
                    "--tx-hash", "0x" + "a" * 64,
                ])
            saved = json.loads((root / ".audit/godmode/reprove.json").read_text())
            self.assertEqual(result, 1)
            self.assertEqual(saved["status"], "SIMULATED_BREAK")
            self.assertIn("synthetic_eth", saved["blocked_cheatcodes"])
            rpc_mock.assert_not_called()

    def test_control_fidelity_scan_includes_transitive_support_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            harness = root / "test" / "Attack.t.sol"
            helper = root / "test" / "helpers" / "Setup.sol"
            harness.parent.mkdir(parents=True)
            helper.parent.mkdir(parents=True)
            harness.write_text("contract AttackHarness {}", encoding="utf-8")
            helper.write_text(
                "library Setup { function fund() internal { vm.deal(address(1), 1 ether); } }",
                encoding="utf-8",
            )
            fidelity = godmode._analyze_control_fidelity(
                root,
                {"harness": "test/Attack.t.sol", "support_files": ["test/helpers/Setup.sol"]},
                {},
            )
            self.assertTrue(fidelity["scan_complete"])
            self.assertFalse(fidelity["static_scan_clear"])
            self.assertFalse(fidelity["confirmation_eligible"])
            self.assertEqual(
                set(fidelity["scanned_files"]),
                {"test/Attack.t.sol", "test/helpers/Setup.sol"},
            )
            self.assertTrue(fidelity["synthetic_state"])
            self.assertIn("synthetic_eth", {row["kind"] for row in fidelity["signals"]})

    def test_harness_fidelity_detects_synthetic_state_and_never_confirms(self):
        source = """
        vm.deal(TARGET, 100 ether);
        vm.deal(address(attacker), 1 ether);
        vm.prank(attacker);
        vm.store(TARGET, bytes32(uint256(0)), bytes32(uint256(1)));
        vm.mockCall(ORACLE, payload, response);
        vm.warp(block.timestamp + 1 days);
        """
        result = godmode.analyze_harness_fidelity(source, "test/PoC.t.sol")
        kinds = {item["kind"] for item in result["signals"]}
        self.assertIn("synthetic_eth", kinds)
        self.assertIn("caller_impersonation", kinds)
        self.assertIn("storage_override", kinds)
        self.assertIn("external_call_mock", kinds)
        self.assertIn("time_or_block_override", kinds)
        self.assertTrue(result["synthetic_state"])
        self.assertEqual(result["classification"], "SIMULATED")
        self.assertFalse(result["confirmation_eligible"])
        self.assertFalse(result["net_profit_verified"])

    def test_non_economic_control_requires_semantics_and_caps_at_simulated_break(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest, target, sender, wrapper = self._control_manifest(root)
            manifest["family"] = "dos"
            semantic_argv = [
                sys.executable, "-c",
                "print('LOWKEY_SEMANTIC_INVARIANT_PASS:test_dos_without_credit')"
            ]
            manifest["attack"]["semantic_check_argv"] = semantic_argv
            manifest["attack"]["semantic_check_test"] = "test_dos_without_credit"
            semantic_marker = "LOWKEY_SEMANTIC_INVARIANT_PASS:test_dos_without_credit"
            manifest_path = root / "control.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            proof_evidence.freeze_control_manifest(root, manifest_path, manifest)

            hashes = ["0x" + "a" * 64, "0x" + "b" * 64]
            run_index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                if semantic_marker in " ".join(argv):
                    return subprocess.CompletedProcess(
                        argv, 0, semantic_marker + "\n", ""
                    )
                index = run_index["value"]
                run_index["value"] += 1
                return subprocess.CompletedProcess(
                    argv, 0, f"LOWKEY_TRACE_TX_HASH {hashes[index]}\n", ""
                )

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(
                     target, sender, wrapper, control_gain=15, attack_gain=15)), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])

            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 0)
            self.assertEqual(saved["status"], "SIMULATED_BREAK")
            self.assertTrue(saved["semantic_invariant_verified"])
            self.assertTrue(saved["economic_policy"]["accepted"])
            self.assertEqual(saved["economic_policy"]["promotion_cap"], "SIMULATED_BREAK")
            self.assertEqual(saved["control_delta"], 0)
            self.assertNotIn("control_passed", saved["rejection_codes"])

    def test_control_rejects_non_positive_rpc_measured_portfolio_delta(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, target, sender, wrapper = self._control_manifest(root)
            hashes = ["0x" + "a" * 64, "0x" + "b" * 64]
            run_index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                i = run_index["value"]
                run_index["value"] += 1
                return subprocess.CompletedProcess(argv, 0, f"LOWKEY_TRACE_TX_HASH {hashes[i]}\n", "")

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(
                     target, sender, wrapper, control_gain=15, attack_gain=15)), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])
            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertEqual(saved["status"], "REJECTED")
            self.assertEqual(saved["outcome"], "rejected")
            self.assertIn("control_passed", saved["rejection_codes"])
            self.assertEqual(saved["control_delta"], 0)
            feedback = saved["memory_feedback"]
            self.assertEqual(feedback["status"], "recorded")
            self.assertEqual(feedback["context"]["backend"], "anvil-calltracer")
            self.assertTrue(feedback["context_key"])
            self.assertIn("did not exceed the control metric", feedback["evidence"])

    def test_successful_attack_is_rejected_when_net_profit_after_gas_is_negative(self):
        from unittest.mock import patch
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _, target, sender, wrapper = self._control_manifest(root)
            hashes = ["0x" + "a" * 64, "0x" + "b" * 64]
            run_index = {"value": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                index = run_index["value"]
                run_index["value"] += 1
                return subprocess.CompletedProcess(
                    argv, 0, f"LOWKEY_TRACE_TX_HASH {hashes[index]}\n", ""
                )

            with patch.object(godmode, "rpc", side_effect=self._mock_trace_rpc(
                     target, sender, wrapper, control_gain=20, attack_gain=10,
                     gas_used=15, gas_price=1)), \
                 patch.object(godmode, "run", side_effect=fake_run), \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])

            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 1)
            self.assertEqual(saved["runs"]["control"]["receipt_status"], "0x1")
            self.assertEqual(saved["runs"]["attack"]["receipt_status"], "0x1")
            self.assertGreater(saved["runs"]["control"]["metric"], 0)
            self.assertLess(saved["runs"]["attack"]["metric"], 0)
            self.assertLess(saved["control_delta"], 0)
            self.assertEqual(saved["status"], "REJECTED")
            self.assertEqual(saved["outcome"], "rejected")
            self.assertIn("net_negative", saved["rejection_codes"])
            self.assertIn("control_passed", saved["rejection_codes"])

    def test_generator_drift_stops_control_without_rejecting_frozen_hypothesis(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest, _, _, _ = self._control_manifest(root)
            (root / "generator.py").write_text("print('v1')", encoding="utf-8")
            manifest["generator_files"] = ["generator.py"]
            manifest_path = root / "control.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            proof_evidence.freeze_control_manifest(root, manifest_path, manifest)
            (root / "generator.py").write_text("print('v2')", encoding="utf-8")

            with patch.object(godmode, "run") as run_mock, \
                 patch.object(godmode, "rpc") as rpc_mock, \
                 redirect_stdout(io.StringIO()):
                result = godmode.run_control([
                    "control.json", "--root", str(root), "--rpc-url", "http://127.0.0.1:8545"
                ])

            saved = json.loads((root / ".audit/godmode/control.json").read_text())
            self.assertEqual(result, 2)
            self.assertEqual(saved["status"], "UNPROVEN")
            self.assertEqual(saved["outcome"], "not_run")
            self.assertFalse(saved["execution_attempted"])
            self.assertEqual(saved["rejection_codes"], [])
            self.assertEqual(saved["freeze"]["reason_code"], "generator_drift")
            self.assertTrue(saved["freeze"]["requires_refreeze"])
            run_mock.assert_not_called()
            rpc_mock.assert_not_called()

    def test_source_maps_classify_oracle_and_time_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "Oracle.sol").write_text("""
                contract OracleUser {
                    function quote() external view returns (uint256) {
                        (, int256 answer,, uint256 updatedAt,) = feed.latestRoundData();
                        require(block.timestamp - updatedAt < 1 days);
                        return uint256(answer);
                    }
                }
            """, encoding="utf-8")
            maps = godmode.source_maps(root)
            self.assertTrue(any(x["kind"] == "chainlink_aggregator" for x in maps["oracle_map"]))
            self.assertTrue(any(x["kind"] == "timestamp" for x in maps["time_map"]))

    def test_report_renders_finding_fields_and_hash_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            latest = root / ".audit/godmode/latest.json"
            latest.parent.mkdir(parents=True)
            latest.write_text(json.dumps({
                "overall_status": "EVIDENCE_REVIEW_REQUIRED",
                "target": "0x0000000000000000000000000000000000000001",
                "chain_id": "0x7a69",
                "fork_block": "0x10",
                "project_root": str(root),
                "signals": {
                    "access_control": [{
                        "kind": "owner-write",
                        "file": "src/Vault.sol",
                        "line": 18,
                        "text": "owner = msg.sender;"
                    }]
                },
                "stages": [
                    {"name": "source-recon", "status": "completed", "files_scanned": 1, "markers": 1},
                    {"name": "slither-analysis", "status": "skipped", "reason": "Slither not installed"},
                    {"name": "attack", "status": "not-run", "reason": "Not requested"},
                    {"name": "control", "status": "not-run", "reason": "No matched control"}
                ],
                "findings": [{
                    "title": "Unauthorized withdrawal",
                    "severity": "High",
                    "severity_rubric": "Impact: direct asset theft",
                    "category": "access-control",
                    "confidence": "medium",
                    "status": "candidate",
                    "verified": False,
                    "location": {"path": "src/Vault.sol", "line": 18, "symbol": "withdraw()"},
                    "evidence_quote": "owner = msg.sender;",
                    "reasoning": "An untrusted caller can change the authority variable.",
                    "impact": "Attacker withdraws another user's balance",
                    "exploit_preconditions": "The assignment must be reachable by an untrusted caller.",
                    "recommendation": "Restrict the write to the current owner and add an unauthorized-caller test.",
                    "gas_used": 170000,
                    "net_profit": "0.4 ETH",
                    "harness": "test/Exploit.t.sol",
                    "reproduction_steps": ["Start local fork", "Run forge test"]
                }]
            }), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                result = godmode.report(["--root", str(root)])
            rendered = (root / ".audit/godmode/report.md").read_text()
            self.assertEqual(result, 0)
            self.assertIn("Executive summary", rendered)
            self.assertIn("What Lowkey ran", rendered)
            self.assertIn("Unauthorized withdrawal", rendered)
            self.assertIn("Attacker withdraws another user's balance", rendered)
            self.assertIn("src/Vault.sol:18", rendered)
            self.assertIn("](../../src/Vault.sol#L18)", rendered)
            self.assertIn("Relevant source evidence", rendered)
            self.assertIn("Source-navigation markers (not findings)", rendered)
            self.assertIn("Not requested", rendered)
            self.assertIn("Candidate — not confirmed", rendered)
            self.assertTrue((root / ".audit/godmode/report.md.sha256").is_file())


    def test_report_includes_structured_attack_campaign_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            latest = root / ".audit/godmode/latest.json"
            latest.parent.mkdir(parents=True)
            runs = root / ".audit/break/runs"
            runs.mkdir(parents=True)
            campaign = runs / "20261117_campaign_test.json"
            campaign.write_text(json.dumps({
                "mode": "round-limited",
                "rounds": 1,
                "results": [{
                    "family": "access",
                    "contract": "Fallback",
                    "address": "0x" + "a" * 40,
                    "function": "receive()",
                    "status": "BREAK",
                    "summary": "An unprivileged account changed owner to itself.",
                    "break_condition": True,
                    "detail": {"reason_code": "unauthorized_authority_change"},
                    "evidence_path": ".audit/break/runs/experiment.json",
                }, {
                    "family": "accounting",
                    "contract": "Fallback",
                    "address": "0x" + "a" * 40,
                    "function": "contribute()",
                    "status": "BLOCKED",
                    "summary": "Forge harness failed to compile.",
                    "break_condition": False,
                    "detail": {"reason_code": "forge_compile_error"},
                }]
            }), encoding="utf-8")
            latest.write_text(json.dumps({
                "overall_status": "REVIEW_REQUIRED",
                "target": "0x" + "a" * 40,
                "project_root": str(root),
                "stages": [{
                    "name": "attack",
                    "status": "completed",
                    "output": f"Report   : {campaign.relative_to(root)}",
                }],
                "findings": [],
                "signals": {},
                "proof_gate": [],
            }), encoding="utf-8")

            with redirect_stdout(io.StringIO()):
                result = godmode.report(["--root", str(root)])
            rendered = (root / ".audit/godmode/report.md").read_text(encoding="utf-8")

            self.assertEqual(result, 0)
            self.assertIn("Attack probe results", rendered)
            self.assertIn("receive()", rendered)
            self.assertIn("BREAK", rendered)
            self.assertIn("An unprivileged account changed owner to itself.", rendered)
            self.assertIn("BLOCKED", rendered)
            self.assertIn("forge_compile_error", rendered)
            self.assertIn("A local break condition was observed", rendered)


    def _forge_artifact(self):
        target = "0x" + "1" * 40
        attacker = "0x" + "2" * 40
        wrapper = "0x" + "3" * 40
        code_hash = "0x" + "a" * 64
        return {
            "schema_version": 1,
            "trace_schema_version": 1,
            "backend": "forge-state-diff",
            "chain_id": 1,
            "block_number": 20_000_000,
            "target_address": target,
            "target_code_hash": code_hash,
            "fork_parent_hash": "0x" + "b" * 64,
            "accesses": [
                {
                    "kind": 0, "account": target, "accessor": wrapper,
                    "depth": 1, "value": 0, "data": "0x12345678",
                    "old_balance": 1000, "new_balance": 900,
                    "old_nonce": 1, "new_nonce": 1, "code_hash": code_hash,
                    "reverted": False,
                    "storage_accesses": [{
                        "account": target, "slot": 0, "previous_value": 5,
                        "new_value": 0, "is_write": True, "reverted": False,
                    }],
                },
                {
                    "kind": 0, "account": wrapper, "accessor": attacker,
                    "depth": 0, "value": 0, "data": "0xabcdef01",
                    "old_balance": 50, "new_balance": 150,
                    "old_nonce": 1, "new_nonce": 1,
                    "code_hash": "0x" + "c" * 64,
                    "reverted": False, "storage_accesses": [],
                },
            ],
        }

    def test_semantic_invariant_requires_a_recognized_passing_assertion(self):
        self.assertTrue(godmode._semantic_execution_verified(
            0, "[PASS] test_no_blocking_when_entitlement_missing()",
            "test_no_blocking_when_entitlement_missing"
        ))
        self.assertFalse(godmode._semantic_execution_verified(
            0, "[PASS] test_no_blocking_when_entitlement_missing()"
        ))
        self.assertFalse(godmode._semantic_execution_verified(
            0, "Suite result: ok. 1 passed; 0 failed; 0 skipped",
            "test_no_blocking_when_entitlement_missing"
        ))
        self.assertTrue(godmode._semantic_execution_verified(
            0, "LOWKEY_SEMANTIC_INVARIANT_PASS:test_dos_without_credit",
            "test_dos_without_credit"
        ))
        self.assertFalse(godmode._semantic_execution_verified(
            0, "LOWKEY_SEMANTIC_INVARIANT_PASS", "test_dos_without_credit"
        ))
        self.assertFalse(godmode._semantic_execution_verified(0, "Forge build succeeded"))
        self.assertFalse(godmode._semantic_execution_verified(0, "No tests found"))
        self.assertFalse(godmode._semantic_execution_verified(
            0, "Suite result: ok. 0 passed; 1 failed; 0 skipped"
        ))
        self.assertFalse(godmode._semantic_execution_verified(1, "[PASS] test_something"))

    def test_anvil_calltracer_rows_use_the_same_trace_event_schema(self):
        events = godmode._normalize_rpc_trace_events([{
            "type": "CALL", "from": "0x" + "2" * 40, "to": "0x" + "1" * 40,
            "depth": 1, "value": "0x2", "input": "0x12345678abcd", "error": "",
        }])
        self.assertEqual(events[0]["kind"], "Call")
        self.assertEqual(events[0]["value"], 2)
        self.assertEqual(events[0]["selector"], "0x12345678")
        self.assertIsNone(events[0]["storage"])
        self.assertEqual(events[0]["source_backend"], "anvil-calltracer")

    def test_paired_forge_runner_executes_shared_harness_once_and_reads_both_artifacts(self):
        import subprocess
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = "0x" + "1" * 40
            wrapper = "0x" + "3" * 40
            harness = root / "test" / "Paired.t.sol"
            harness.parent.mkdir()
            harness.write_text("contract Paired { function test_pair() external {} }", encoding="utf-8")
            control_entry = {
                "harness": "test/Paired.t.sol",
                "state_diff_file": ".audit/godmode/control-state-diff.json",
                "argv": ["forge", "test", "--match-path", "test/Paired.t.sol", "-vv"],
            }
            attack_entry = {
                "harness": "test/Paired.t.sol",
                "state_diff_file": ".audit/godmode/attack-state-diff.json",
                "argv": ["forge", "test", "--match-path", "test/Paired.t.sol", "-vv"],
            }
            artifact = self._forge_artifact()
            invocations = {"count": 0}

            def fake_run(argv, cwd, timeout=300, env=None):
                invocations["count"] += 1
                for entry in (control_entry, attack_entry):
                    path = pathlib.Path(cwd) / entry["state_diff_file"]
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(json.dumps(artifact), encoding="utf-8")
                return subprocess.CompletedProcess(argv, 0, "paired Forge test passed", "")

            with patch.object(godmode, "run", side_effect=fake_run):
                rows = godmode._forge_control_run(
                    root, "http://127.0.0.1:8545", "control",
                    control_entry, {"target_address": target, "metric_addresses": [wrapper]},
                    {}, paired_entry=attack_entry,
                )

            self.assertEqual(invocations["count"], 1)
            self.assertEqual(set(rows), {"control", "attack"})
            self.assertTrue(rows["control"]["paired_execution"])
            self.assertTrue(rows["attack"]["paired_execution"])
            self.assertEqual(rows["control"]["target_code_hash"], rows["attack"]["target_code_hash"])
            self.assertEqual(rows["control"]["prestate_sha256"], rows["attack"]["prestate_sha256"])
            self.assertEqual(rows["control"]["trace_events"][0]["selector"], "0x12345678")
            self.assertEqual(rows["attack"]["trace_events"][0]["selector"], "0x12345678")
            # state_diff_file is an explicit output contract. The isolated
            # Forge workspace must not cause raw evidence to disappear when
            # the runner cleans up its temporary directory.
            for entry in (control_entry, attack_entry):
                persisted = root / entry["state_diff_file"]
                self.assertTrue(persisted.is_file(), persisted)
                self.assertEqual(json.loads(persisted.read_text(encoding="utf-8")), artifact)

    def test_forge_scenario_prestate_compares_declared_participants_not_dynamic_implementation_accounts(self):
        target = "0x" + "1" * 40
        actor = "0x" + "2" * 40
        control_impl = "0x" + "3" * 40
        attack_impl = "0x" + "4" * 40
        scenario_slot = "0x" + "0" * 63 + "1"
        shared_slot = "0x" + "0" * 63 + "2"
        zero = "0x" + "0" * 64

        def state(implementation, scenario_value):
            return {
                "prestate": [
                    {
                        "address": target, "balance_wei": 100, "nonce": 1,
                        "code_hash": "0x" + "a" * 64,
                        "storage": [
                            {"slot": scenario_slot, "value": scenario_value},
                            {"slot": shared_slot, "value": "0x" + "0" * 63 + "7"},
                        ],
                    },
                    {
                        "address": actor, "balance_wei": 50, "nonce": 1,
                        "code_hash": "0x" + "b" * 64,
                        "storage": [{"slot": zero, "value": zero}],
                    },
                    {
                        "address": implementation, "balance_wei": 0, "nonce": 1,
                        "code_hash": "0x" + ("c" if implementation == control_impl else "d") * 64,
                        "storage": [],
                    },
                ]
            }

        spec = {
            "prestate_addresses": [target, actor],
            "prestate_slots": [
                {"address": target, "slot": scenario_slot},
                {"address": target, "slot": shared_slot},
                {"address": actor, "slot": zero},
            ],
            "scenario_parameters": [{
                "name": "implementation", "address": target, "slot": scenario_slot,
                "control_value": "0x1", "attack_value": "0x2",
            }],
        }
        control = godmode._forge_scenario_prestate(state(control_impl, "0x1"), spec, "control")
        attack = godmode._forge_scenario_prestate(state(attack_impl, "0x2"), spec, "attack")
        self.assertEqual(control[0], attack[0])
        self.assertEqual(control[4]["policy"], "manifest_declared_accounts")
        self.assertEqual(control[4]["excluded_trace_accounts"], [control_impl])
        self.assertEqual(attack[4]["excluded_trace_accounts"], [attack_impl])
        self.assertEqual(control[4]["compared_account_count"], 2)
        self.assertEqual(control[4]["compared_storage_slot_count"], 2)
        self.assertEqual(control[3], [target + ":" + scenario_slot])
        self.assertEqual(attack[3], [target + ":" + scenario_slot])

    def test_forge_scenario_prestate_fails_closed_for_missing_declared_participants_or_slots(self):
        target = "0x" + "1" * 40
        missing = "0x" + "2" * 40
        normalized = {
            "prestate": [{
                "address": target, "balance_wei": 0, "nonce": 1,
                "code_hash": "0x" + "a" * 64,
                "storage": [],
            }]
        }
        with self.assertRaisesRegex(ValueError, "prestate_addresses were not observed"):
            godmode._forge_scenario_prestate(
                normalized, {"prestate_addresses": [target, missing]}, "control"
            )
        with self.assertRaisesRegex(ValueError, "prestate_slots were not observed"):
            godmode._forge_scenario_prestate(
                normalized,
                {
                    "prestate_addresses": [target],
                    "prestate_slots": [{"address": target, "slot": "0x" + "0" * 64}],
                },
                "control",
            )

    def test_forge_trace_call_count_uses_selector_to_distinguish_upgrade_from_readback(self):
        target = "0x" + "1" * 40
        calls = [
            {"to": target, "input": "0x3659cfe6" + "0" * 64},
            {"to": target, "input": "0x5c60da1b"},
            {"to": "0x" + "2" * 40, "input": "0x3659cfe6" + "0" * 64},
        ]
        self.assertEqual(godmode._forge_trace_call_count(calls, target), 2)
        self.assertEqual(godmode._forge_trace_call_count(calls, target, "0x3659cfe6"), 1)
        with self.assertRaisesRegex(ValueError, "four-byte hex calldata"):
            godmode._forge_trace_call_count(calls, target, "0x1234")

    def test_forge_control_adapter_consumes_real_forge_artifact_without_claiming_eoa_profit(self):
        import subprocess
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = "0x" + "1" * 40
            wrapper = "0x" + "3" * 40
            harness = root / "test" / "Attack.t.sol"
            harness.parent.mkdir()
            harness.write_text(
                'contract Attack { function setUp() public { vm.createSelectFork("mainnet", 20000000); } }',
                encoding="utf-8",
            )
            artifact = self._forge_artifact()
            entry = {
                "harness": "test/Attack.t.sol",
                "state_diff_file": ".audit/godmode/attack-state-diff.json",
                "argv": ["forge", "test", "--match-path", "test/Attack.t.sol", "-vv"],
            }
            spec = {"target_address": target, "metric_addresses": [wrapper]}

            def fake_run(argv, cwd, timeout=300, env=None):
                output = pathlib.Path(cwd) / entry["state_diff_file"]
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(artifact), encoding="utf-8")
                return subprocess.CompletedProcess(argv, 0, "Forge test passed", "")

            with patch.object(godmode, "run", side_effect=fake_run):
                result = godmode._forge_control_run(
                    root, "http://127.0.0.1:8545", "attack", entry, spec, {}
                )

            self.assertEqual(result["backend"], "forge-state-diff")
            self.assertEqual(result["trace_schema_version"], 1)
            self.assertEqual(result["trace_events"][0]["kind"], "Call")
            self.assertEqual(result["trace_events"][0]["selector"], "0x12345678")
            self.assertEqual(result["trace_events"][0]["source_backend"], "forge-state-diff")
            self.assertEqual(result["metric"], 100)
            self.assertEqual(result["metric_kind"], "forge_account_balance_delta_without_eoa_gas")
            self.assertFalse(result["gas_verified"])
            self.assertFalse(result["transaction_envelope_verified"])
            self.assertIsNone(result["tx_hash"])
            self.assertFalse(result["target_authenticity_verified"])
            self.assertEqual(result["fidelity_label"], "simulated_caller")
            self.assertEqual(result["derived_storage_slots"][0]["address"], target)
            self.assertTrue(result["derived_storage_slots"][0]["prestate_value"].endswith("05"))

    def test_forge_archive_verification_checks_pinned_header_code_and_trace_storage(self):
        from unittest.mock import patch
        target = "0x" + "1" * 40
        from lowkey.forge_state_diff import normalize_forge_state_diff

        normalized = normalize_forge_state_diff(
            self._forge_artifact(), expected_target=target
        )
        parent_hash = "0x" + "b" * 64
        target_hash = normalized["target_code_hash"]
        block_hash = "0x" + "c" * 64
        state_root = "0x" + "d" * 64
        block = {
            "hash": block_hash, "parentHash": parent_hash,
            "stateRoot": state_root, "timestamp": "0x1234",
        }
        storage_value = "0x" + "0" * 63 + "5"

        def fake_rpc(url, method, params, timeout=20):
            if method == "eth_chainId":
                return "0x1"
            if method == "eth_getBlockByNumber":
                return ({"hash": parent_hash} if params[0] == hex(19_999_999) else block)
            if method == "eth_getCode":
                return "0x6000"
            if method == "eth_getBalance":
                return hex(1000)
            if method == "eth_getTransactionCount":
                return "0x1"
            if method == "eth_getProof":
                return {"codeHash": target_hash}
            if method == "eth_getStorageAt":
                return storage_value
            raise AssertionError("Unexpected RPC method: " + method)

        with patch.object(godmode, "rpc", side_effect=fake_rpc):
            verified = godmode._forge_source_verification(
                "https://archive.example", "http://127.0.0.1:8545",
                normalized, {"source_addresses": [target]},
            )
        self.assertFalse(verified["verified"], verified)
        self.assertTrue(verified["archive_state_verified"], verified)
        self.assertFalse(verified["identity_verified"])
        self.assertEqual(verified["fork_block"], 20_000_000)
        self.assertEqual(verified["checked_addresses"][0]["address"], target)
        self.assertEqual(len(verified["checked_storage_slots"]), 1)

        def mismatched_rpc(url, method, params, timeout=20):
            result = fake_rpc(url, method, params, timeout)
            # Mutate only the independent archive response. If both RPCs are
            # changed identically, the test no longer exercises a fork/archive mismatch.
            if (urlparse(url).hostname == "archive.example" and
                method == "eth_getBlockByNumber" and
                params[0] == hex(20_000_000)):
                return {**block, "stateRoot": "0x" + "e" * 64}
            return result

        with patch.object(godmode, "rpc", side_effect=mismatched_rpc):
            rejected = godmode._forge_source_verification(
                "https://archive.example", "http://127.0.0.1:8545",
                normalized, {"source_addresses": [target]},
            )
        self.assertFalse(rejected["verified"])
        self.assertFalse(rejected["archive_state_verified"])
        self.assertIn("stateRoot differs", rejected["reason"])

    def test_eip1167_runtime_decoder_accepts_only_canonical_45_byte_proxy(self):
        implementation = "0x" + "4" * 40
        runtime = "0x363d3d373d3d3d363d73" + implementation[2:] + "5af43d82803e903d91602b57fd5bf3"
        self.assertEqual(godmode._eip1167_implementation(runtime), implementation)
        self.assertIsNone(godmode._eip1167_implementation("0x6000"))
        self.assertIsNone(godmode._eip1167_implementation(runtime + "1234"))
        zero_impl = "0x363d3d373d3d3d363d73" + "0" * 40 + "5af43d82803e903d91602b57fd5bf3"
        with self.assertRaisesRegex(ValueError, "zero implementation"):
            godmode._eip1167_implementation(zero_impl)

    def test_eip1167_identity_requires_observed_source_verified_implementation(self):
        from unittest.mock import patch
        from lowkey.forge_state_diff import normalize_forge_state_diff

        target = "0x" + "1" * 40
        implementation = "0x" + "4" * 40
        runtime = "0x363d3d373d3d3d363d73" + implementation[2:] + "5af43d82803e903d91602b57fd5bf3"
        implementation_hash = "0x" + "e" * 64
        raw = self._forge_artifact()
        raw["target_code_hash"] = "0x" + "a" * 64
        raw["accesses"].append({
            "kind": 1, "account": implementation, "accessor": target,
            "depth": 2, "value": 0, "data": "0x12345678",
            "old_balance": 0, "new_balance": 0,
            "old_nonce": 1, "new_nonce": 1, "code_hash": implementation_hash,
            "reverted": False, "storage_accesses": [],
        })
        normalized = normalize_forge_state_diff(raw, expected_target=target)
        parent_hash = "0x" + "b" * 64
        block = {
            "hash": "0x" + "c" * 64, "parentHash": parent_hash,
            "stateRoot": "0x" + "d" * 64, "timestamp": "0x1234",
        }
        storage_value = "0x" + "0" * 63 + "5"

        def fake_rpc(url, method, params, timeout=20):
            if method == "eth_chainId":
                return "0x1"
            if method == "eth_getBlockByNumber":
                return {"hash": parent_hash} if params[0] == hex(19_999_999) else block
            if method == "eth_getCode":
                address, tag = params
                block_no = int(tag, 16)
                if address == target and block_no == 19_999_999:
                    return "0x"
                if address == implementation and block_no == 18_999_999:
                    return "0x"
                if address == target:
                    return runtime
                if address == implementation:
                    return "0x6000"
                return "0x"
            if method == "eth_getBalance":
                return hex(1000)
            if method == "eth_getTransactionCount":
                return "0x1"
            if method == "eth_getProof":
                address = params[0]
                return {"codeHash": implementation_hash if address == implementation else normalized["target_code_hash"]}
            if method == "eth_getStorageAt":
                return storage_value
            raise AssertionError("Unexpected RPC method: " + method)

        def exact_sourcify(chain_id, address):
            self.assertEqual(address, implementation)
            return {
                "chainId": str(chain_id), "address": address,
                "match": "exact_match", "runtimeMatch": "exact_match",
                "creationMatch": "exact_match",
                "deployment": {"blockNumber": "19000000"},
                "sources": {"src/Logic.sol": {"content": "contract Logic {}"}},
                "proxyResolution": {"isProxy": False, "proxyType": None, "implementations": []},
            }

        spec = {
            "source_addresses": [target],
            "target_authenticity": "forked_deployment",
            "target_identity": {
                "source_provider": "sourcify",
                "deployment_block": 20_000_000,
                "proxy": {
                    "type": "eip1167",
                    "implementation_address": implementation,
                    "implementation_deployment_block": 19_000_000,
                },
            },
        }
        with patch.object(godmode, "rpc", side_effect=fake_rpc), \
             patch.object(godmode, "_sourcify_contract_identity", side_effect=exact_sourcify):
            verified = godmode._forge_source_verification(
                "https://archive.example", "http://127.0.0.1:8545", normalized, spec
            )
        self.assertTrue(verified["archive_state_verified"], verified)
        self.assertTrue(verified["identity_verified"], verified)
        self.assertTrue(verified["verified"], verified)
        self.assertEqual(verified["identity"]["proxy"]["type"], "eip1167")
        self.assertEqual(verified["identity"]["proxy"]["implementation_address"], implementation)
        self.assertEqual(verified["identity"]["proxy"]["runtime_match"], "exact_match")
        self.assertEqual(verified["identity"]["target"]["match"], "canonical_eip1167")

    def test_eip1167_identity_rejects_unobserved_implementation(self):
        from unittest.mock import patch
        from lowkey.forge_state_diff import normalize_forge_state_diff

        target = "0x" + "1" * 40
        implementation = "0x" + "4" * 40
        runtime = "0x363d3d373d3d3d363d73" + implementation[2:] + "5af43d82803e903d91602b57fd5bf3"
        raw = self._forge_artifact()
        raw["target_code_hash"] = "0x" + "a" * 64
        # This case is about rejecting an implementation absent from the
        # call tree. Keep the fixture free of unrelated storage-prestate
        # observations so it reaches that identity gate.
        raw["accesses"][0]["storage_accesses"] = []
        normalized = normalize_forge_state_diff(raw, expected_target=target)
        parent_hash = "0x" + "b" * 64
        block = {
            "hash": "0x" + "c" * 64, "parentHash": parent_hash,
            "stateRoot": "0x" + "d" * 64, "timestamp": "0x1234",
        }
        def fake_rpc(url, method, params, timeout=20):
            if method == "eth_chainId":
                return "0x1"
            if method == "eth_getBlockByNumber":
                return {"hash": parent_hash} if params[0] == hex(19_999_999) else block
            if method == "eth_getCode":
                address, tag = params
                block_no = int(tag, 16)
                if address == target and block_no == 19_999_999:
                    return "0x"
                if address == target:
                    return runtime
                return "0x6000"
            if method == "eth_getBalance":
                return hex(1000)
            if method == "eth_getTransactionCount":
                return "0x1"
            if method == "eth_getProof":
                return {"codeHash": normalized["target_code_hash"]}
            if method == "eth_getStorageAt":
                return "0x" + "0" * 64
            raise AssertionError("Unexpected RPC method: " + method)
        spec = {
            "source_addresses": [target],
            "target_authenticity": "forked_deployment",
            "target_identity": {
                "source_provider": "sourcify", "deployment_block": 20_000_000,
                "proxy": {"type": "eip1167", "implementation_deployment_block": 19_000_000},
            },
        }
        with patch.object(godmode, "rpc", side_effect=fake_rpc):
            rejected = godmode._forge_source_verification(
                "https://archive.example", "http://127.0.0.1:8545", normalized, spec
            )
        self.assertTrue(rejected["archive_state_verified"], rejected)
        self.assertFalse(rejected["identity_verified"])
        self.assertIn("not observed", rejected["reason"].lower())

    def test_fork_identity_requires_exact_sourcify_and_resolves_eip1967_implementation(self):
        from unittest.mock import patch
        from lowkey.forge_state_diff import normalize_forge_state_diff

        target = "0x" + "1" * 40
        implementation = "0x" + "4" * 40
        raw = self._forge_artifact()
        impl_access = {
            "kind": 1, "account": implementation, "accessor": target,
            "depth": 2, "value": 0, "data": "0x12345678",
            "old_balance": 0, "new_balance": 0,
            "old_nonce": 1, "new_nonce": 1, "code_hash": "0x" + "e" * 64,
            "reverted": False, "storage_accesses": [],
        }
        raw["accesses"].append(impl_access)
        normalized = normalize_forge_state_diff(raw, expected_target=target)

        parent_hash = "0x" + "b" * 64
        target_hash = normalized["target_code_hash"]
        block = {
            "hash": "0x" + "c" * 64, "parentHash": parent_hash,
            "stateRoot": "0x" + "d" * 64, "timestamp": "0x1234",
        }
        implementation_slot = godmode.EIP1967["implementation"]
        beacon_slot = godmode.EIP1967["beacon"]
        implementation_word = "0x" + "0" * 24 + implementation[2:]
        storage_value = "0x" + "0" * 63 + "5"

        def fake_rpc(url, method, params, timeout=20):
            if method == "eth_chainId":
                return "0x1"
            if method == "eth_getBlockByNumber":
                return {"hash": parent_hash} if params[0] == hex(19_999_999) else block
            if method == "eth_getCode":
                address, tag = params
                block_no = int(tag, 16)
                if address == target and block_no == 19_999_999:
                    return "0x"
                if address == implementation and block_no == 18_999_999:
                    return "0x"
                if address in {target, implementation}:
                    return "0x6000"
                return "0x"
            if method == "eth_getBalance":
                return hex(1000)
            if method == "eth_getTransactionCount":
                return "0x1"
            if method == "eth_getProof":
                return {"codeHash": ("0x" + "e" * 64) if params[0] == implementation else target_hash}
            if method == "eth_getStorageAt":
                address, slot, tag = params
                if address == target and slot == implementation_slot:
                    return implementation_word
                if address == target and slot == beacon_slot:
                    return "0x" + "0" * 64
                return storage_value
            raise AssertionError("Unexpected RPC method: " + method)

        def exact_sourcify(chain_id, address):
            is_target = address == target
            return {
                "chainId": str(chain_id), "address": address,
                "match": "exact_match", "runtimeMatch": "exact_match",
                "creationMatch": "exact_match", "verifiedAt": "2026-11-05T00:00:00Z",
                "matchId": "123",
                "deployment": {
                    "blockNumber": "20000000" if is_target else "19000000",
                },
                "sources": {
                    "src/Proxy.sol" if is_target else "src/Logic.sol": {
                        "content": "contract Proxy {}" if is_target else "contract Logic {}"
                    }
                },
                "proxyResolution": (
                    {
                        "isProxy": True, "proxyType": "EIP1967Proxy",
                        "implementations": [{"address": implementation, "name": "Logic"}],
                    } if is_target else
                    {"isProxy": False, "proxyType": None, "implementations": []}
                ),
            }

        spec = {
            "source_addresses": [target],
            "target_authenticity": "forked_deployment",
            "target_identity": {
                "source_provider": "sourcify",
                "deployment_block": 20_000_000,
                "proxy": {
                    "type": "eip1967",
                    "implementation_address": implementation,
                    "implementation_deployment_block": 19_000_000,
                },
            },
        }
        with patch.object(godmode, "rpc", side_effect=fake_rpc), \
             patch.object(godmode, "_sourcify_contract_identity", side_effect=exact_sourcify):
            verified = godmode._forge_source_verification(
                "https://archive.example", "http://127.0.0.1:8545", normalized, spec
            )
        self.assertTrue(verified["archive_state_verified"], verified)
        self.assertTrue(verified["identity_verified"], verified)
        self.assertTrue(verified["verified"], verified)
        self.assertEqual(verified["identity"]["target"]["deployment_block"], 20_000_000)
        self.assertEqual(
            verified["identity"]["proxy"]["implementation_address"], implementation
        )
        self.assertEqual(
            verified["identity"]["proxy"]["runtime_match"], "exact_match"
        )
        self.assertEqual(verified["identity"]["target"]["source_file_count"], 1)
        self.assertEqual(len(verified["identity"]["target"]["source_bundle_sha256"]), 64)
        self.assertEqual(
            verified["identity"]["proxy"]["source_file_hashes"]["src/Logic.sol"],
            hashlib.sha256(b"contract Logic {}").hexdigest(),
        )

    def test_fork_identity_fails_closed_when_sourcify_is_not_exact(self):
        from unittest.mock import patch
        from lowkey.forge_state_diff import normalize_forge_state_diff

        target = "0x" + "1" * 40
        normalized = normalize_forge_state_diff(
            self._forge_artifact(), expected_target=target
        )
        parent_hash = "0x" + "b" * 64
        target_hash = normalized["target_code_hash"]
        block = {
            "hash": "0x" + "c" * 64, "parentHash": parent_hash,
            "stateRoot": "0x" + "d" * 64, "timestamp": "0x1234",
        }

        def fake_rpc(url, method, params, timeout=20):
            if method == "eth_chainId":
                return "0x1"
            if method == "eth_getBlockByNumber":
                return {"hash": parent_hash} if params[0] == hex(19_999_999) else block
            if method == "eth_getCode":
                if int(params[1], 16) == 19_999_999:
                    return "0x"
                return "0x6000"
            if method == "eth_getBalance":
                return hex(1000)
            if method == "eth_getTransactionCount":
                return "0x1"
            if method == "eth_getProof":
                return {"codeHash": target_hash}
            if method == "eth_getStorageAt":
                return "0x" + "0" * 63 + "5"
            raise AssertionError("Unexpected RPC method: " + method)

        def partial_sourcify(chain_id, address):
            return {
                "chainId": str(chain_id), "address": address,
                "match": "match", "runtimeMatch": "exact_match",
                "creationMatch": "exact_match",
            }

        spec = {
            "source_addresses": [target],
            "target_authenticity": "forked_deployment",
            "target_identity": {"source_provider": "sourcify", "deployment_block": 20_000_000},
        }
        with patch.object(godmode, "rpc", side_effect=fake_rpc), \
             patch.object(godmode, "_sourcify_contract_identity", side_effect=partial_sourcify):
            rejected = godmode._forge_source_verification(
                "https://archive.example", "http://127.0.0.1:8545", normalized, spec
            )
        self.assertTrue(rejected["archive_state_verified"], rejected)
        self.assertFalse(rejected["identity_verified"])
        self.assertFalse(rejected["verified"])
        self.assertIn("exact", rejected["reason"].lower())


    def test_step_renderer_template_loads_and_every_declared_family_renders(self):
        template = ROOT / "lowkey" / "templates" / "step_harness.sol.tmpl"
        self.assertTrue(template.is_file())
        for family in sorted(godmode.STEP_FAMILIES):
            with self.subTest(family=family):
                source = godmode.render_step_harness({
                    "family": family,
                    "target_address": "0x" + "1" * 40,
                    "steps": [{
                        "kind": "call",
                        "selector": "0x12345678",
                        "args": [{"type": "uint256", "value": 1}],
                        "optional": True,
                    }, {"kind": "assert"}],
                })
                self.assertIn(f"contract LowkeySteps_{family}", source)
                self.assertNotIn("__LOWKEY_STEP_CODE__", source)

    def test_step_renderer_materializes_static_arrays_and_freezes_call_expectations(self):
        source = godmode.render_step_harness({
            "family": "reentrancy",
            "target_address": "0x" + "1" * 40,
            "steps": [
                {
                    "kind": "expect",
                    "target": "0x" + "1" * 40,
                    "selector": "0x12345678",
                    "args": [
                        {"type": "address[]", "value": ["0x" + "2" * 40]},
                        {"type": "uint8[2]", "value": [1, 2]},
                    ],
                    "expect": {"count": 2, "must_revert": True},
                },
                {
                    "kind": "call",
                    "target": "0x" + "1" * 40,
                    "selector": "0x12345678",
                    "args": [
                        {"type": "address[]", "value": ["0x" + "2" * 40]},
                        {"type": "uint8[2]", "value": [1, 2]},
                    ],
                },
            ],
        })
        self.assertIn("address[] memory step1Arg0 = new address[](1);", source)
        self.assertIn("uint8[2] memory step1Arg1;", source)
        self.assertIn("vm.expectCall(address(uint160(0x00" + "1" * 40 + ")), step0Data, uint64(2));", source)
        self.assertIn("STEP_1_EXPECTED_REVERT", source)


    def test_step_renderer_refuses_mismatched_expectation_target_or_calldata(self):
        with self.assertRaises(godmode.StepPlanError) as raised:
            godmode.render_step_harness({
                "family": "reentrancy",
                "target_address": "0x" + "1" * 40,
                "steps": [
                    {
                        "kind": "expect",
                        "selector": "0x12345678",
                        "args": [{"type": "uint256", "value": 1}],
                        "expect": {"count": 1, "must_revert": True},
                    },
                    {
                        "kind": "call",
                        "selector": "0x12345678",
                        "args": [{"type": "uint256", "value": 2}],
                        "optional": True,
                    },
                ],
            })
        self.assertEqual(raised.exception.reason_code, "backend_unsupported")



    def test_step_renderer_refuses_expectation_value_mismatch(self):
        with self.assertRaises(godmode.StepPlanError) as raised:
            godmode.render_step_harness({
                "family": "reentrancy",
                "target_address": "0x" + "1" * 40,
                "steps": [
                    {
                        "kind": "expect",
                        "selector": "0x12345678",
                        "value": 1,
                        "expect": {"count": 1},
                    },
                    {
                        "kind": "call",
                        "selector": "0x12345678",
                        "value": 2,
                        "optional": True,
                    },
                ],
            })
        self.assertEqual(raised.exception.reason_code, "backend_unsupported")


    def test_steps_cli_emits_machine_readable_refusal_for_invalid_manifest_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "broken.json").write_text("{not-json", encoding="utf-8")
            result = godmode.steps([
                "broken.json",
                "--root", str(root),
                "--refusal-output", "invalid-refusal.json",
            ])
            refusal = json.loads((root / "invalid-refusal.json").read_text(encoding="utf-8"))
            self.assertEqual(result, 2)
            self.assertEqual(refusal["reason"], "unsupported_abi")
            self.assertIsNone(refusal["family"])
            self.assertIn("could not be read as UTF-8 JSON", refusal["detail"])

    def test_steps_cli_emits_machine_readable_refusal_for_missing_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            result = godmode.steps([
                "missing.json",
                "--root", str(root),
                "--refusal-output", "missing-refusal.json",
            ])
            refusal = json.loads((root / "missing-refusal.json").read_text(encoding="utf-8"))
            self.assertEqual(result, 2)
            self.assertEqual(refusal["reason"], "out_of_scope")
            self.assertIn("does not exist", refusal["detail"])



    def test_steps_cli_converts_renderer_runtime_errors_to_no_capability_refusal(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = {
                "family": "reentrancy",
                "target_address": "0x" + "1" * 40,
                "steps": [{
                    "kind": "call",
                    "selector": "0x12345678",
                    "optional": True,
                }],
            }
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with patch.object(godmode, "render_step_harness", side_effect=OSError("template read denied")):
                result = godmode.steps([
                    "manifest.json",
                    "--root", str(root),
                    "--refusal-output", "renderer-refusal.json",
                ])
            refusal = json.loads((root / "renderer-refusal.json").read_text(encoding="utf-8"))
            self.assertEqual(result, 2)
            self.assertEqual(refusal["reason"], "no_capability")
            self.assertIn("template read denied", refusal["detail"])


    def test_step_renderer_refuses_protocol_specific_callbacks_with_defined_reason(self):
        for kind in ("flash_borrow", "reenter"):
            with self.subTest(kind=kind):
                with self.assertRaises(godmode.StepPlanError) as raised:
                    godmode.render_step_harness({
                        "family": "reentrancy",
                        "target_address": "0x" + "1" * 40,
                        "steps": [{"kind": kind}],
                    })
                self.assertEqual(raised.exception.reason_code, "backend_unsupported")


    def test_steps_cli_writes_valid_refusal_json_without_creating_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            manifest = {
                "family": "reentrancy",
                "target_address": "0x" + "1" * 40,
                "steps": [{"kind": "flash_borrow"}],
            }
            (root / "refusal.json").write_text(json.dumps(manifest), encoding="utf-8")
            result = godmode.steps([
                "refusal.json",
                "--root", str(root),
                "--output", "test/should-not-exist.t.sol",
                "--refusal-output", "refusal-out.json",
            ])
            refusal = json.loads((root / "refusal-out.json").read_text(encoding="utf-8"))
            self.assertEqual(result, 2)
            self.assertEqual(refusal["reason"], "backend_unsupported")
            self.assertEqual(refusal["family"], "reentrancy")
            self.assertFalse((root / "test/should-not-exist.t.sol").exists())



    def test_godmode_shared_context_resolver_applies_explicit_target_override(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit = root / ".audit"
            audit.mkdir()
            remembered = "0x" + "a" * 40
            explicit = "0x" + "b" * 40
            (audit / "context.json").write_text(json.dumps({
                "project": {"root": str(root)},
                "target": {"address": remembered, "contract": "Remembered"},
                "rpc": "http://127.0.0.1:8545",
                "actor": "Alice",
                "actor_profile": "Alice",
                "actor_scope_initialized": True,
            }), encoding="utf-8")

            config_path = root / "global-config.json"
            config_path.write_text(json.dumps({
                "wallets": {"Alice": {"address": "0x" + "1" * 40}},
            }), encoding="utf-8")
            context = godmode._load_godmode_project_context(
                root, config_path=config_path, explicit_target=explicit
            )

            self.assertEqual(context["target"]["address"], explicit)
            self.assertEqual(context["target"]["source"], "command-line")
            self.assertEqual(context["rpc"], "http://127.0.0.1:8545")
            self.assertEqual(context["actor"], "Alice")

    def test_godmode_shared_context_rejects_actor_and_target_from_another_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / "Token"
            other = pathlib.Path(temp) / "Escrow"
            root.mkdir()
            other.mkdir()
            (root / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
            audit = root / ".audit"
            audit.mkdir()
            address = "0x" + "c" * 40
            (audit / "context.json").write_text(json.dumps({
                "project": {"root": str(other)},
                "target": {"address": address},
                "rpc": "http://127.0.0.1:8545",
                "actor": "Alice",
                "actor_profile": "Alice",
                "actor_scope_initialized": True,
            }), encoding="utf-8")

            context = godmode._load_godmode_project_context(root)

            self.assertEqual(context, {})


    def test_godmode_returns_empty_context_when_no_project_memory_exists(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / "Token"
            root.mkdir()
            (root / "foundry.toml").write_text("[profile.default]\\n", encoding="utf-8")

            context = godmode._load_godmode_project_context(
                root,
                config_path=root / "missing-config.json",
            )

            self.assertEqual(context, {})


    def test_godmode_has_no_shadowed_top_level_function_definitions(self):
        tree = ast.parse(MODULE.read_text(encoding="utf-8"))
        grouped = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                grouped.setdefault(node.name, []).append({
                    "line": node.lineno,
                    "end_line": node.end_lineno,
                })
        duplicates = {
            name: locations for name, locations in grouped.items()
            if len(locations) > 1
        }
        self.assertEqual(duplicates, {}, f"Shadowed top-level functions: {duplicates}")

    def test_bare_invariant_forge_and_archetype_use_a_real_default_profile(self):
        cases = (
            ("invariant-forge", ".audit/godmode/invariant-forge-vault.md", "invariant-forge / vault"),
            ("archetype", ".audit/godmode/archetype-vault.md", "archetype / vault"),
        )
        for command, relative_path, heading in cases:
            with self.subTest(command=command), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(godmode.main([command, "--root", str(root)]), 0)
                generated = root / relative_path
                self.assertTrue(generated.is_file())
                self.assertIn(heading, generated.read_text(encoding="utf-8"))

    def test_storage_infer_no_resolve_skips_all_mapping_key_probes(self):
        target = "0x" + "a" * 40
        output = io.StringIO()
        with patch.object(godmode, "rpc_url", return_value="http://127.0.0.1:8545"), \
             patch.object(godmode, "rpc", return_value="0x" + "0" * 64) as rpc_call, \
             patch.object(godmode.shutil, "which", side_effect=AssertionError("cast lookup must be skipped")):
            with redirect_stdout(output):
                self.assertEqual(godmode.main([
                    "storage-infer", target, "--slots", "2", "--no-resolve",
                    "--key", "0x" + "b" * 40,
                ]), 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["probe_derivation"], "skipped-by-user")
        self.assertTrue(payload["resolution_skipped_by_user"])
        self.assertEqual(payload["known_key_probes"], [])
        self.assertEqual(rpc_call.call_count, 2)
        self.assertTrue(all(call.args[1] == "eth_getStorageAt" for call in rpc_call.call_args_list))


if __name__ == "__main__":
    unittest.main()
