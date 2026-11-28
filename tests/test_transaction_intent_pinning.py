from __future__ import annotations

import importlib.util
import pathlib
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "lk.py"
spec = importlib.util.spec_from_file_location("lowkey_transaction_intent_pinning", MODULE)
lk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lk)


class TransactionIntentParameterPinningTests(unittest.TestCase):
    def _rpc_response(self, _url, method, params, timeout=None):
        if method == "eth_getTransactionCount":
            return {"result": "0x5"}
        if method == "eth_getBlockByNumber":
            return {"result": {
                "number": "0x10",
                "gasLimit": "0x1c9c380",
                "baseFeePerGas": "0x3b9aca00",
            }}
        if method == "eth_maxPriorityFeePerGas":
            return {"result": "0x3b9aca00"}
        raise AssertionError(f"unexpected RPC method: {method}")

    def test_eip1559_auto_gas_fee_and_nonce_are_made_explicit_before_confirmation(self):
        command = [
            "cast", "send", "0x" + "9" * 40, "0x12345678",
            "--from", "0x" + "1" * 40, "--rpc-url", "http://rpc.example",
        ]
        with patch.object(
            lk, "_transaction_preview_gas",
            return_value={"available": True, "sender_resolved": True, "gas_estimate": 100000},
        ), patch.object(lk, "_rpc_json_response", side_effect=self._rpc_response):
            automatic = lk._pin_cast_automatic_transaction_parameters(
                {}, command, ["0x12345678"], "0x" + "9" * 40, None, None,
                "http://rpc.example",
            )

        self.assertEqual(automatic["nonce"], 5)
        self.assertEqual(automatic["gas_estimate"], 100000)
        self.assertEqual(automatic["gas_limit"], 120000)
        self.assertEqual(automatic["fee_market"], "EIP1559")
        self.assertEqual(automatic["base_fee_per_gas"], 1_000_000_000)
        self.assertEqual(automatic["priority_fee_per_gas"], 1_000_000_000)
        self.assertEqual(automatic["max_fee_per_gas"], 3_000_000_000)
        self.assertEqual(lk._preview_option_value(command, "--nonce"), "5")
        self.assertEqual(lk._preview_option_value(command, "--gas-limit"), "120000")
        self.assertEqual(lk._preview_option_value(command, "--priority-gas-price"), "1000000000wei")
        self.assertEqual(lk._preview_option_value(command, "--gas-price"), "3000000000wei")

    def test_pinned_nonce_and_fee_are_rechecked_after_confirmation(self):
        automatic = {
            "sender": "0x" + "1" * 40,
            "nonce": 5,
            "fee_market": "EIP1559",
            "max_fee_per_gas": 3_000_000_000,
            "priority_fee_per_gas": 1_000_000_000,
            "gas_limit": 120000,
        }
        with patch.object(lk, "_rpc_json_response", side_effect=self._rpc_response):
            lk._verify_pinned_cast_automatic_parameters("http://rpc.example", automatic)

    def test_changed_pending_nonce_invalidates_confirmed_intent(self):
        automatic = {"sender": "0x" + "1" * 40, "nonce": 5}
        with patch.object(
            lk, "_rpc_json_response",
            return_value={"result": "0x6"},
        ):
            with self.assertRaisesRegex(ValueError, "pending nonce changed"):
                lk._verify_pinned_cast_automatic_parameters("http://rpc.example", automatic)

    def test_explicit_legacy_parameters_are_preserved_without_automatic_rpc_selection(self):
        command = [
            "cast", "send", "0x" + "9" * 40, "0x12345678",
            "--from", "0x" + "1" * 40, "--legacy",
            "--gas-limit", "90000", "--gas-price", "4gwei", "--nonce", "17",
        ]
        with patch.object(lk, "_rpc_json_response") as rpc:
            automatic = lk._pin_cast_automatic_transaction_parameters(
                {}, command, ["0x12345678"], "0x" + "9" * 40, None, None,
                "http://rpc.example",
            )
        rpc.assert_not_called()
        self.assertEqual(automatic["fee_market"], "LEGACY")
        self.assertEqual(automatic["gas_price"], 4_000_000_000)
        self.assertEqual(lk._preview_option_value(command, "--nonce"), "17")
        self.assertEqual(lk._preview_option_value(command, "--gas-limit"), "90000")
        self.assertEqual(lk._preview_option_value(command, "--gas-price"), "4gwei")

    def test_legacy_fee_market_is_pinned_as_legacy_with_explicit_gas_price(self):
        command = [
            "cast", "send", "0x" + "9" * 40, "0x12345678",
            "--from", "0x" + "1" * 40, "--rpc-url", "http://rpc.example",
        ]

        def legacy_rpc(_url, method, params, timeout=None):
            if method == "eth_getTransactionCount":
                return {"result": "0x2"}
            if method == "eth_getBlockByNumber":
                return {"result": {"number": "0x20", "gasLimit": "0x1c9c380"}}
            if method == "eth_gasPrice":
                return {"result": "0x77359400"}
            raise AssertionError(f"unexpected RPC method: {method}")

        with patch.object(
            lk, "_transaction_preview_gas",
            return_value={"available": True, "sender_resolved": True, "gas_estimate": 21000},
        ), patch.object(lk, "_rpc_json_response", side_effect=legacy_rpc):
            automatic = lk._pin_cast_automatic_transaction_parameters(
                {}, command, ["0x12345678"], "0x" + "9" * 40, None, None,
                "http://rpc.example",
            )

        self.assertTrue(automatic["legacy"])
        self.assertEqual(automatic["fee_market"], "LEGACY")
        self.assertEqual(automatic["gas_price"], 2_000_000_000)
        self.assertIn("--legacy", command)
        self.assertEqual(lk._preview_option_value(command, "--gas-price"), "2000000000wei")

    def test_explicit_eip1559_fee_values_are_validated_without_replacement(self):
        command = [
            "cast", "send", "0x" + "9" * 40, "0x12345678",
            "--from", "0x" + "1" * 40, "--nonce", "8",
            "--gas-limit", "150000", "--gas-price", "8gwei",
            "--priority-gas-price", "1gwei",
        ]
        with patch.object(
            lk, "_rpc_json_response",
            return_value={"result": {
                "number": "0x30", "gasLimit": "0x1c9c380",
                "baseFeePerGas": "0x3b9aca00",
            }},
        ) as rpc:
            automatic = lk._pin_cast_automatic_transaction_parameters(
                {}, command, ["0x12345678"], "0x" + "9" * 40, None, None,
                "http://rpc.example",
            )

        self.assertEqual(automatic["fee_market"], "EIP1559")
        self.assertEqual(automatic["max_fee_per_gas"], 8_000_000_000)
        self.assertEqual(automatic["priority_fee_per_gas"], 1_000_000_000)
        self.assertEqual(lk._preview_option_value(command, "--nonce"), "8")
        self.assertEqual(lk._preview_option_value(command, "--gas-limit"), "150000")
        self.assertEqual(rpc.call_count, 1)

    def test_blob_or_tempo_auto_fee_paths_fail_closed_when_not_explicitly_supported(self):
        blob_command = [
            "cast", "send", "0x" + "9" * 40, "--blob",
            "--from", "0x" + "1" * 40,
        ]
        with self.assertRaisesRegex(ValueError, "blob transaction sidecar/fee"):
            lk._pin_cast_automatic_transaction_parameters(
                {}, blob_command, [], "0x" + "9" * 40, None, None,
                "http://rpc.example",
            )
        tempo_command = [
            "cast", "send", "0x" + "9" * 40, "--tempo.fee-token", "USD",
            "--from", "0x" + "1" * 40,
        ]
        with self.assertRaisesRegex(ValueError, "Tempo-specific"):
            lk._pin_cast_automatic_transaction_parameters(
                {}, tempo_command, [], "0x" + "9" * 40, None, None,
                "http://rpc.example",
            )

    def test_sender_must_match_the_private_key_that_cast_will_use(self):
        derived = "0x" + "1" * 40
        with patch.object(
            lk, "cast_output",
            return_value=(0, derived + "\\n", ""),
        ):
            self.assertEqual(
                lk._cast_sender_for_intent(
                    {}, ["cast", "send", "--from", derived, "--private-key", "0x" + "a" * 64], None
                ),
                derived,
            )
            with self.assertRaisesRegex(ValueError, "does not match"):
                lk._cast_sender_for_intent(
                    {}, ["cast", "send", "--from", "0x" + "2" * 40, "--private-key", "0x" + "a" * 64], None
                )

    def test_custom_gas_estimate_multiplier_is_applied_and_removed_from_cast_command(self):
        command = [
            "cast", "send", "0x" + "9" * 40, "0x12345678",
            "--from", "0x" + "1" * 40,
            "--gas-estimate-multiplier", "175",
            "--nonce", "5",
        ]
        with patch.object(
            lk, "_transaction_preview_gas",
            return_value={"available": True, "sender_resolved": True, "gas_estimate": 100001},
        ), patch.object(lk, "_rpc_json_response", side_effect=self._rpc_response):
            automatic = lk._pin_cast_automatic_transaction_parameters(
                {}, command, ["0x12345678"], "0x" + "9" * 40, None, None,
                "http://rpc.example",
            )
        self.assertEqual(automatic["gas_estimate_multiplier"], 175)
        self.assertEqual(automatic["gas_limit"], 175002)
        self.assertNotIn("--gas-estimate-multiplier", command)

    def test_invalid_gas_estimate_multiplier_fails_closed(self):
        command = [
            "cast", "send", "0x" + "9" * 40, "0x12345678",
            "--from", "0x" + "1" * 40,
            "--gas-estimate-multiplier", "99",
        ]
        with patch.object(lk, "_rpc_json_response") as rpc:
            with self.assertRaisesRegex(ValueError, "between 100 and 500"):
                lk._pin_cast_automatic_transaction_parameters(
                    {}, command, ["0x12345678"], "0x" + "9" * 40, None, None,
                    "http://rpc.example",
                )
        rpc.assert_not_called()

    def test_fee_cap_that_becomes_insufficient_after_confirmation_is_rejected(self):
        automatic = {
            "fee_market": "EIP1559",
            "max_fee_per_gas": 3_000_000_000,
            "priority_fee_per_gas": 1_000_000_000,
        }
        responses = [
            {"result": {"baseFeePerGas": "0xB2D05E00"}},
        ]
        with patch.object(lk, "_rpc_json_response", side_effect=responses):
            with self.assertRaisesRegex(ValueError, "base fee rose"):
                lk._verify_pinned_cast_automatic_parameters(
                    "http://rpc.example", automatic
                )

    def test_unresolved_keystore_mnemonic_and_hardware_signers_fail_closed(self):
        unsupported = [
            ["--account", "vault"],
            ["--keystore", "/tmp/keystore.json"],
            ["--mnemonic", "test words"],
            ["--mnemonic-index", "1"],
            ["--ledger"],
            ["--trezor"],
            ["--interactive"],
            ["-i"],
            ["-l"],
            ["-t"],
        ]
        for options in unsupported:
            with self.subTest(options=options):
                with self.assertRaisesRegex(ValueError, "cannot safely bind"):
                    lk._cast_sender_for_intent(
                        {},
                        ["cast", "send", "0x" + "9" * 40, "--from", "0x" + "1" * 40, *options],
                        None,
                    )

    def test_ambient_cast_signer_environment_fails_closed(self):
        with patch.dict("os.environ", {"ETH_KEYSTORE_ACCOUNT": "vault"}, clear=False):
            with self.assertRaisesRegex(ValueError, "ambient Cast signer"):
                lk._cast_sender_for_intent(
                    {},
                    ["cast", "send", "0x" + "9" * 40, "--from", "0x" + "1" * 40],
                    None,
                )

    def test_short_from_alias_is_normalized_before_sender_resolution(self):
        sender = "0x" + "1" * 40
        command = ["cast", "send", "0x" + "9" * 40, "-f", sender]
        resolved = lk._cast_sender_for_intent({}, command, None)
        self.assertEqual(resolved, sender)
        self.assertEqual(lk._preview_option_value(command, "--from"), sender)
        self.assertNotIn("-f", command)

    def test_resolved_actor_sender_is_pinned_as_explicit_from(self):
        command = [
            "cast", "send", "0x" + "9" * 40, "0x12345678",
            "--rpc-url", "http://rpc.example", "--nonce", "5",
            "--gas-limit", "120000", "--legacy", "--gas-price", "4gwei",
        ]
        sender = "0x" + "1" * 40
        with patch.object(lk, "actor_address", return_value=sender), \
             patch.object(lk, "_rpc_json_response", return_value={"result": "0x1"}):
            automatic = lk._pin_cast_automatic_transaction_parameters(
                {"actor": "Alice"}, command, ["0x12345678"], "0x" + "9" * 40,
                None, "Alice", "http://rpc.example",
            )
        self.assertEqual(automatic["sender"], sender)
        self.assertEqual(lk._preview_option_value(command, "--from"), sender)

    def test_missing_nonce_rpc_result_fails_closed(self):
        command = [
            "cast", "send", "0x" + "9" * 40, "0x12345678",
            "--from", "0x" + "1" * 40,
        ]
        with patch.object(
            lk, "_rpc_json_response",
            return_value={"transport_error": "offline"},
        ):
            with self.assertRaisesRegex(ValueError, "transport failed"):
                lk._pin_cast_automatic_transaction_parameters(
                    {}, command, ["0x12345678"], "0x" + "9" * 40, None, None,
                    "http://rpc.example",
                )


if __name__ == "__main__":
    unittest.main()
