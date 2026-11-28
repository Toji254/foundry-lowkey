import json
import tempfile
import unittest

from lowkey import operation_safety as safety


GENESIS_A = "0x" + "aa" * 32
GENESIS_B = "0x" + "bb" * 32
SENDER = "0x" + "22" * 20
DESTINATION = "0x" + "11" * 20
CALLDATA = "0x12345678" + "00" * 32


def verified_network(url="https://rpc.example", chain_id=1, genesis=GENESIS_A):
    return safety.identify_network(url, chain_id=chain_id, genesis_hash=genesis)


def managed_network(url="http://127.0.0.1:8545", chain_id=31337, genesis=GENESIS_A):
    session = {
        "id": "managed-session-uuid",
        "rpc": url,
        "chain_id": chain_id,
        "genesis_hash": genesis,
        "identity_block_hash": genesis,
        "identity_block_matches": True,
        "rpc_healthy": True,
        "process_owned": True,
    }
    return safety.identify_network(url, chain_id=chain_id, genesis_hash=genesis, managed_session=session)


def tx_intent(network=None, **overrides):
    fields = {
        "network_identity": network or verified_network(),
        "sender": SENDER,
        "destination": DESTINATION,
        "value_wei": 1234,
        "calldata": CALLDATA,
        "function_signature": "setValue(uint256)",
        "operation_type": "CONTRACT_SEND",
        "execution_parameters": {
            "gas_limit": 21000,
            "gas_price": "3000000000wei",
            "priority_gas_price": "1000000000wei",
            "nonce": 2,
            "legacy": False,
        },
        "additional_arguments": ["--legacy"],
    }
    fields.update(overrides)
    return safety.build_transaction_intent(**fields)


class OperationSafetyTests(unittest.TestCase):
    def test_operation_dimensions_are_independent_and_legacy_keys_remain(self):
        impact = safety.classify_operation(
            "upgrade",
            execution_boundary="EXTERNAL_EVM",
            execution_mode="ADMINISTRATIVE_ACTION",
            impact_categories=["BLOCKCHAIN_STATE_MUTATION", "PERMISSION_CHANGE"],
            risk_attributes=["PRIVILEGED", "CHANGES_AUTHORITY", "POTENTIALLY_IRREVERSIBLE"],
        )
        self.assertEqual(impact["execution_boundary"], "EXTERNAL_EVM")
        self.assertEqual(impact["execution_mode"], "ADMINISTRATIVE_ACTION")
        self.assertEqual(set(impact["impact_categories"]), {"BLOCKCHAIN_STATE_MUTATION", "PERMISSION_CHANGE"})
        self.assertTrue(impact["privileged"])
        self.assertTrue(impact["irreversible"])
        self.assertTrue(impact["requires_typed_external_confirmation"])
        self.assertIn("level", impact)
        self.assertIn("scope", impact)

    def test_read_only_and_filesystem_change_are_separate(self):
        read = safety.classify_operation("read")
        write = safety.classify_operation("filesystem-write")
        self.assertEqual(read["execution_mode"], "READ_ONLY")
        self.assertEqual(read["execution_boundary"], "LOCAL_PROCESS")
        self.assertEqual(read["impact_categories"], [])
        self.assertEqual(write["execution_boundary"], "LOCAL_FILESYSTEM")
        self.assertIn("FILESYSTEM_MUTATION", write["impact_categories"])
        self.assertFalse(read["requires_confirmation"])

    def test_loopback_and_private_lan_are_not_implicitly_managed(self):
        for url in ("http://127.0.0.1:8545", "http://localhost:8545", "http://[::1]:8545"):
            self.assertTrue(safety.is_loopback_rpc(url), url)
            identity = safety.identify_network(url, chain_id=31337, genesis_hash=GENESIS_A)
            self.assertFalse(identity["managed_session_verified"])
            self.assertEqual(identity["execution_boundary"], "UNKNOWN")
        for url in ("http://192.168.1.5:8545", "http://10.0.0.8:8545", "https://rpc.example"):
            self.assertFalse(safety.is_loopback_rpc(url), url)

    def test_managed_local_network_requires_process_chain_and_identity_match(self):
        identity = managed_network()
        self.assertTrue(identity["identity_verified"])
        self.assertTrue(identity["managed_session_verified"])
        self.assertEqual(identity["execution_boundary"], "MANAGED_LOCAL_EVM")
        mismatch = safety.identify_network(
            "http://127.0.0.1:8545",
            chain_id=31337,
            genesis_hash=GENESIS_B,
            managed_session={
                "id": "managed-session-uuid", "rpc": "http://127.0.0.1:8545", "chain_id": 31337,
                "genesis_hash": GENESIS_A, "identity_block_matches": True,
                "rpc_healthy": True, "process_owned": True,
            },
        )
        self.assertFalse(mismatch["managed_session_verified"])

    def test_rpc_identity_fingerprint_distinguishes_credentials_and_project_routes(self):
        first = verified_network("https://rpc.example/v1/tenant?key=alpha", 1, GENESIS_A)
        second = verified_network("https://rpc.example/v1/tenant?key=beta", 1, GENESIS_A)
        self.assertEqual(first["rpc_host"], second["rpc_host"])
        self.assertNotEqual(first["endpoint_fingerprint"], second["endpoint_fingerprint"])
        self.assertNotEqual(first["identity_fingerprint"], second["identity_fingerprint"])
        self.assertNotIn("alpha", json.dumps(first))
        self.assertNotIn("beta", json.dumps(second))

    def test_destructive_remote_service_operation_has_external_service_dimensions(self):
        impact = safety.classify_operation("delete-remote")
        self.assertEqual(impact["execution_boundary"], "EXTERNAL_SERVICE")
        self.assertEqual(impact["execution_mode"], "DESTRUCTIVE_ACTION")
        self.assertIn("REMOTE_SERVICE_MUTATION", impact["impact_categories"])
        self.assertTrue(impact["irreversible"])

    def test_only_active_process_owned_and_identity_verified_anvil_is_managed(self):
        class FakeManager:
            def __init__(self, root, anvil_binary):
                self.root = root
            def _read(self):
                return {"active_session_id": "session-1", "fixture_session_id": None}
            def list(self):
                return [{
                    "id": "session-1", "name": "dev", "rpc": "http://127.0.0.1:8545",
                    "process_owned": True, "status": "running", "pid": 123,
                }]
            def status(self, name):
                return {
                    "id": "session-1", "name": "dev", "rpc": "http://127.0.0.1:8545",
                    "project_id": "project-hash", "process_owned": True, "status": "running",
                    "rpc_healthy": True, "identity_block_matches": True,
                    "chain_id": 31337, "genesis_hash": GENESIS_A,
                    "identity_block_hash": GENESIS_A, "identity_block_number": 0,
                    "pid": 123, "process_start_ticks": 456, "process_executable": "/usr/bin/anvil",
                }
        from unittest.mock import patch
        with tempfile.TemporaryDirectory(prefix="lowkey-managed-network-identity-") as root:
            with patch("lowkey.network_manager.NetworkManager", FakeManager):
                valid, identity, reason = safety.require_managed_local_evm(root, "http://127.0.0.1:8545")
                mismatch, _other, mismatch_reason = safety.require_managed_local_evm(root, "http://127.0.0.1:8546")
            self.assertTrue(valid, reason)
            self.assertTrue(identity["managed_session_verified"])
            self.assertEqual(identity["managed_session_id"], "session-1")
            self.assertFalse(mismatch)
            self.assertIn("active/fixture", mismatch_reason)

    def test_rpc_mutation_methods_are_classified_separately_from_reads(self):
        for method in ("eth_sendTransaction", "anvil_setStorageAt", "evm_revert", "hardhat_impersonateAccount"):
            self.assertTrue(safety.is_state_changing_rpc_method(method), method)
        for method in ("eth_chainId", "eth_getBlockByNumber", "eth_call", "eth_getStorageAt"):
            self.assertFalse(safety.is_state_changing_rpc_method(method), method)
            self.assertTrue(safety.is_read_only_rpc_method(method), method)
        self.assertFalse(safety.is_read_only_rpc_method("vendor_mutateState"))
        self.assertEqual(safety.rpc_method_impact("anvil_setBalance")["execution_mode"], "ADMINISTRATIVE_ACTION")
        self.assertEqual(safety.rpc_method_impact("eth_sendTransaction")["execution_mode"], "EXTERNAL_BROADCAST")

    def test_chain_id_collision_does_not_merge_network_identity(self):
        first = verified_network("https://rpc-a.example", 1, GENESIS_A)
        second = verified_network("https://rpc-b.example", 1, GENESIS_B)
        self.assertNotEqual(first["identity_fingerprint"], second["identity_fingerprint"])

    def test_external_write_requires_typed_ack_bound_to_intent(self):
        network = verified_network()
        impact = safety.classify_operation("broadcast", rpc_url="https://rpc.example", network=network)
        intent = tx_intent(network)
        self.assertEqual(impact["level"], 4)
        self.assertTrue(impact["requires_typed_external_confirmation"])
        phrase = safety.external_confirmation_phrase(DESTINATION, 1, "rpc.example", intent["intent_sha256"])
        output = []
        approved = safety.confirm_external_broadcast(
            impact, target=DESTINATION, intent=intent,
            input_fn=lambda prompt: phrase, output_fn=output.append,
        )
        self.assertTrue(approved)
        rendered = "\\n".join(output)
        self.assertIn(phrase, rendered)
        self.assertIn(intent["intent_sha256"][:12].upper(), phrase)
        self.assertIn("Gas limit: 21000", rendered)
        self.assertIn("Gas price / maximum fee per gas: 3000000000wei", rendered)
        self.assertIn("Priority fee per gas: 1000000000wei", rendered)
        self.assertIn("Nonce: 2", rendered)
        self.assertIn("Legacy transaction: False", rendered)

    def test_external_confirmation_fails_closed_without_complete_intent_or_sender(self):
        impact = safety.classify_operation("broadcast", rpc_url="https://rpc.example", network=verified_network())
        output = []
        self.assertFalse(safety.confirm_external_broadcast(impact, target=DESTINATION, intent=None, input_fn=lambda prompt: "", output_fn=output.append))
        self.assertIn("complete transaction intent", output[0])
        missing_sender = tx_intent(sender=None)
        output.clear()
        self.assertFalse(safety.confirm_external_broadcast(impact, target=DESTINATION, intent=missing_sender, input_fn=lambda prompt: "", output_fn=output.append))
        self.assertIn("sender", output[0])

    def test_capture_mode_blocks_external_send_even_with_intent(self):
        network = verified_network()
        impact = safety.classify_operation("broadcast", rpc_url="https://rpc.example", network=network)
        output = []
        self.assertFalse(safety.confirm_external_broadcast(impact, target=DESTINATION, intent=tx_intent(network), capture=True, output_fn=output.append))
        self.assertTrue(any("blocked" in line.lower() for line in output))

    def test_intent_digest_changes_for_every_material_transaction_change(self):
        base = tx_intent()
        changes = [
            {"sender": "0x" + "33" * 20},
            {"destination": "0x" + "44" * 20},
            {"value_wei": 1235},
            {"calldata": "0x87654321" + "00" * 32},
            {"network_identity": verified_network("https://other-rpc.example", 1, GENESIS_A)},
            {"network_identity": verified_network("https://rpc.example", 1, GENESIS_B)},
            {"execution_parameters": {"gas": "0x5300", "maxFeePerGas": "0x3b9aca00", "nonce": "0x2"}},
            {"execution_parameters": {"gas": "0x5208", "maxFeePerGas": "0x3b9aca01", "nonce": "0x2"}},
            {"execution_parameters": {"gas": "0x5208", "maxFeePerGas": "0x3b9aca00", "nonce": "0x3"}},
            {"function_signature": "setValue(uint128)"},
            {"operation_type": "UPGRADE"},
        ]
        for change in changes:
            with self.subTest(change=change):
                changed = tx_intent(**change)
                self.assertFalse(safety.transaction_intent_matches(base, changed))

    def test_confirmation_hash_cannot_be_reused_after_intent_changes(self):
        base = tx_intent()
        actual = tx_intent(value_wei=9999)
        self.assertFalse(safety.transaction_intent_matches(base, actual))
        self.assertTrue(safety.transaction_intent_matches(base, tx_intent()))

    def test_external_broadcast_blocks_when_chain_id_cannot_be_verified(self):
        network = safety.identify_network("https://rpc.example", chain_id=None, genesis_hash=GENESIS_A)
        intent = tx_intent(network={**network, "identity_verified": True, "identity_fingerprint": "f" * 64})
        impact = safety.classify_operation("broadcast", rpc_url="https://rpc.example", network={"chain_id": None})
        output = []
        self.assertFalse(safety.confirm_external_broadcast(impact, target=DESTINATION, intent=intent, input_fn=lambda prompt: "", output_fn=output.append))
        self.assertTrue(any("chain ID" in line for line in output))

    def test_simulation_read_and_filesystem_effect_classes_are_distinct(self):
        local = safety.classify_operation("simulation", rpc_url="http://127.0.0.1:8545")
        remote = safety.classify_operation("simulation", rpc_url="https://rpc.example")
        rpc_read = safety.classify_operation("rpc-read", rpc_url="https://rpc.example")
        self.assertEqual(local["execution_mode"], "SIMULATION")
        self.assertEqual(remote["operation_class"], "EXTERNAL_NETWORK_SIMULATION")
        self.assertEqual(rpc_read["execution_mode"], "READ_ONLY")
        self.assertEqual(rpc_read["execution_boundary"], "EXTERNAL_EVM")

    def test_privileged_and_destructive_actions_are_not_called_read_only(self):
        privileged = safety.classify_operation("upgrade", rpc_url="https://rpc.example")
        destructive = safety.classify_operation("cleanup-destructive")
        self.assertEqual(privileged["execution_mode"], "ADMINISTRATIVE_ACTION")
        self.assertIn("CHANGES_AUTHORITY", privileged["risk_attributes"])
        self.assertTrue(privileged["requires_confirmation"])
        self.assertEqual(destructive["execution_mode"], "DESTRUCTIVE_ACTION")
        self.assertTrue(destructive["irreversible"])

    def test_unknown_operation_fails_closed(self):
        impact = safety.classify_operation("mystery")
        self.assertEqual(impact["level"], 4)
        self.assertEqual(impact["execution_boundary"], "UNKNOWN")
        self.assertIn("UNKNOWN_IMPACT", impact["impact_categories"])
        self.assertTrue(impact["requires_confirmation"])


if __name__ == "__main__":
    unittest.main()
