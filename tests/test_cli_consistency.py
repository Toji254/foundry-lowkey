import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch


ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE = ROOT / "lowkey" / "lk.py"

spec = importlib.util.spec_from_file_location("lowkeycast_cli_consistency", MODULE)
lk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lk)


class CliConsistencyTests(unittest.TestCase):
    def test_universal_ai_flag_is_removed_only_for_native_commands(self):
        self.assertEqual(lk._extract_universal_ai_flag(["status", "--ai"]), (True, ["status"]))
        self.assertEqual(
            lk._extract_universal_ai_flag(["read", "isAgreementValid", "--ai", "Alice"]),
            (True, ["read", "isAgreementValid", "Alice"]),
        )
        self.assertEqual(
            lk._extract_universal_ai_flag(["ai", "run", "goal", "--ai"]),
            (False, ["ai", "run", "goal", "--ai"]),
        )

    def test_command_help_makes_universal_ai_guidance_discoverable(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(lk._render_command_help(["status"]), 0)
        rendered = output.getvalue()
        self.assertIn("AI GUIDANCE", rendered)
        self.assertIn("lk status --ai", rendered)
        self.assertIn("native command keeps its normal behavior", rendered)

    def test_root_help_exposes_audit_workflow_tracker_separately_from_walkthrough(self):
        output = io.StringIO()
        with redirect_stdout(output):
            lk.print_help()
        rendered = output.getvalue()
        self.assertIn("lk workflow [start|status|next|note|done|reset]", rendered)
        self.assertIn("lk workflow --h", rendered)
        self.assertIn("lk walkthrough --h", rendered)
        self.assertIn("lk walkthrough teaches execution behavior", rendered)
        self.assertIn("lk workflow tracks the five audit phases", rendered)

    def test_deps_help_documents_json_typed_dependency_graph(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(lk._render_command_help(["deps"]), 0)
        rendered = output.getvalue()
        self.assertIn("lk deps [path] [--json]", rendered)
        self.assertIn("--json", rendered)
        self.assertIn("typed deployment graph", rendered.lower())

    def test_next_command_footer_keeps_lowkey_suggestions_separate_from_ai(self):
        native = [("lk functions", "List contract functions.")]
        with patch.object(lk, "_recommended_next_commands", return_value=native), \
             patch.object(lk, "_print_ai_recommendations") as ai_footer:
            output = io.StringIO()
            with redirect_stdout(output):
                lk._print_recommended_next_commands("status", [], 0, {})
        rendered = output.getvalue()
        self.assertIn("NEXT", rendered)
        self.assertIn("lk functions", rendered)
        self.assertIn("List contract functions.", rendered)
        self.assertNotIn("LOWKEY RECOMMENDED NEXT COMMANDS", rendered)
        self.assertNotIn("Why:", rendered)
        ai_footer.assert_called_once_with("status", native, {}, args=[], result=0)

    def test_actor_help_documents_managed_alias_selection_by_name(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(lk._render_command_help(["actor"]), 0)
        rendered = output.getvalue()
        self.assertIn("lk actor <index>", rendered)
        self.assertIn("lk actor <name>", rendered)
        self.assertIn("active-session alias takes precedence", rendered)

    def test_actor_display_includes_address_and_session_for_managed_actor(self):
        address = "0x" + "12" * 20
        config = {
            "actor": "Alice",
            "_active_network_session": {
                "id": "session-alpha",
                "name": "alpha",
                "actors": {"Alice": address},
            },
        }
        self.assertEqual(
            lk.actor_display(config),
            f"Alice ({address}) [managed network alpha; impersonated]",
        )

    def test_status_rpc_provenance_uses_resolved_source_not_hydrated_rpc_presence(self):
        rpc = "http://127.0.0.1:8545"
        managed = {
            "rpc": rpc,
            "_resolved_project_context": {"rpc_source": "managed-network-session"},
        }
        self.assertEqual(lk._rpc_provenance_label(managed), "managed network")

        project = {
            "rpc": rpc,
            "_resolved_project_context": {"rpc_source": "project"},
        }
        self.assertEqual(lk._rpc_provenance_label(project), "project configuration")

        # A hydrated compatibility field alone is not provenance.
        self.assertEqual(lk._rpc_provenance_label({"rpc": rpc}), "source unknown")

    def test_send_preview_recommends_preflight_and_confirmed_submission(self):
        target = "0x" + "9" * 40
        sender = "0x" + "1" * 40
        abi = [
            {
                "type": "function",
                "name": "createEscrow",
                "stateMutability": "payable",
                "inputs": [{"name": "beneficiary", "type": "address"}],
                "outputs": [],
            },
            {
                "type": "function",
                "name": "escrowCount",
                "stateMutability": "view",
                "inputs": [],
                "outputs": [{"name": "", "type": "uint256"}],
            },
            {
                "type": "function",
                "name": "EscrowID",
                "stateMutability": "view",
                "inputs": [{"name": "ID", "type": "uint256"}],
                "outputs": [{"name": "beneficiary", "type": "address"}],
            },
        ]
        config = {
            "target": target,
            "actor": "Alice",
            "wallets": {"Alice": {"address": sender}},
        }
        args = ["createEscrow", "Bob", "--eth", "2", "--preview"]
        with patch.object(lk, "load_abi", return_value=abi):
            recommendations = lk._recommended_next_commands("send", args, config)
            dry_run = lk._recommended_next_commands(
                "send",
                ["createEscrow", "Bob", "--eth", "2", "--dry-run"],
                config,
            )

        commands = [command for command, _reason in recommendations]
        self.assertEqual(commands[0], "lk status")
        self.assertIn("lk balance Alice", commands)
        self.assertIn("lk read escrowCount", commands)
        self.assertFalse(any(command.startswith("lk read EscrowID ") for command in commands))
        self.assertIn("lk send createEscrow Bob --eth 2 --confirm", commands)
        self.assertFalse(any(command in {"lk receipt", "lk trace"} for command in commands))
        self.assertEqual(
            [command for command, _reason in dry_run],
            commands,
        )

    def test_send_preview_never_echoes_explicit_credentials_in_submission_hint(self):
        secret = "0x" + "a" * 64
        args = [
            "createEscrow", "Bob", "--private-key", secret, "--preview",
        ]
        with patch.object(lk, "load_abi", return_value=[]):
            recommendations = lk._recommended_next_commands("send", args, {
                "target": "0x" + "9" * 40,
                "actor": "Alice",
                "wallets": {"Alice": {"address": "0x" + "1" * 40}},
            })

        rendered = "\n".join(command + " " + reason for command, reason in recommendations)
        self.assertNotIn(secret, rendered)
        self.assertFalse(any(command.startswith("lk send ") for command, _reason in recommendations))

    def test_named_actor_resolves_for_address_argument(self):
        alice = "0x" + "1" * 40
        deployer = "0x" + "2" * 40
        config = {
            "actor": "Alice",
            "wallets": {
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 1,
                    "address": alice,
                },
                "lab-deployer": {
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "address": deployer,
                    "internal": True,
                },
            },
        }
        item = {"inputs": [{"name": "account", "type": "address"}]}
        self.assertEqual(lk.prepare_argument_values(config, item, ["Alice"]), [alice])
        self.assertEqual(lk.prepare_argument_values(config, item, ["Bob"]), ["Bob"])

    def test_project_target_name_resolves_for_address_argument(self):
        target = "0x" + "3" * 40
        config = {"actor": "Alice", "wallets": {"Alice": {"address": "0x" + "1" * 40}}, "targets": {"Fallback": target}}
        item = {"inputs": [{"name": "account", "type": "address"}]}
        with patch.object(lk, "actor_address", return_value=None), \
             patch.object(lk.audit_context, "foundry_project_root", return_value=pathlib.Path("/tmp/Fallback")):
            with patch.object(lk, "resolve_target_ref", return_value=target) as resolve_target:
                self.assertEqual(lk.prepare_argument_values(config, item, ["Fallback"]), [target])
                resolve_target.assert_called_once_with(config, "Fallback", pathlib.Path("/tmp/Fallback"))

    def test_actor_name_wins_over_target_name_for_address_argument(self):
        actor = "0x" + "1" * 40
        target = "0x" + "2" * 40
        config = {"actor": "Alice", "wallets": {"Alice": {"address": actor}}, "targets": {"Alice": target}}
        item = {"inputs": [{"name": "account", "type": "address"}]}
        with patch.object(lk, "actor_address", return_value=actor), \
             patch.object(lk, "resolve_target_ref", return_value=target) as resolve_target:
            self.assertEqual(lk.prepare_argument_values(config, item, ["Alice"]), [actor])
            resolve_target.assert_not_called()

    def test_effective_rpc_checks_the_exact_invocation_target(self):
        active_target = "0x" + "4" * 40
        invocation_target = "0x" + "3" * 40
        rpc = "http://127.0.0.1:8545"
        config = {"target": active_target, "rpc": rpc}

        def owned(address, _config, _root):
            return str(address or "").lower() == invocation_target.lower()

        with patch.object(lk, "project_fixture_rpc_info", return_value={}), \
             patch.object(lk.audit_context, "foundry_project_root", return_value=pathlib.Path.cwd()), \
             patch.object(lk.audit_context, "load", return_value={}), \
             patch.object(lk.shared_context, "target_owned_by_project", side_effect=owned) as owner_check:
            selected = lk.effective_rpc(config, target=invocation_target)

        self.assertEqual(selected, rpc)
        owner_check.assert_called_once()
        self.assertEqual(owner_check.call_args.args[0], invocation_target)

    def test_balance_labels_active_project_target_from_context(self):
        target = "0x" + "3" * 40
        config = {
            "target": target,
            "target_contract": "Fallback",
            "rpc": "http://127.0.0.1:8545",
        }
        with patch.object(
            lk,
            "project_context_target",
            return_value={"address": target, "contract": "Fallback", "source": "manual"},
        ),              patch.object(lk, "rpc_json", return_value="0x0"), \
             patch.object(lk.shared_context, "target_owned_by_project", return_value=True):
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_balance(config)

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn(f"Address:  Fallback ({target})", rendered)
        self.assertNotIn("Identity: unnamed address", rendered)

    def test_balance_resolves_named_target_and_labels_it(self):
        target = "0x" + "3" * 40
        config = {
            "target": target,
            "rpc": "http://127.0.0.1:8545",
            "targets": {"Fallback": target},
        }
        with patch.object(lk, "target_aliases", return_value={"Fallback": target}), \
             patch.object(lk, "rpc_json", return_value="0x16345785d8a0000"), \
             patch.object(lk.shared_context, "target_owned_by_project", return_value=True):
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_balance(config)

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn(f"Address:  Fallback ({target})", rendered)
        self.assertIn("Balance:", rendered)

    def test_balance_accepts_named_target_argument(self):
        target = "0x" + "3" * 40
        config = {
            "target": "0x" + "4" * 40,
            "rpc": "http://127.0.0.1:8545",
            "targets": {"Fallback": target},
        }
        with patch.object(lk, "resolve_target_ref", return_value=target), \
             patch.object(lk, "apply_labels", side_effect=lambda value, _config: f"Fallback ({value})"), \
             patch.object(lk, "rpc_json", return_value="0x0"), \
             patch.object(lk.shared_context, "target_owned_by_project", return_value=True):
            result_output = io.StringIO()
            with redirect_stdout(result_output):
                result = lk.run_balance(config, ["Fallback"])

        self.assertEqual(result, 0)
        self.assertIn(f"Address:  Fallback ({target})", result_output.getvalue())

    def test_mapping_without_arguments_indexes_mappings_and_arrays(self):
        config = {"target": "0x" + "3" * 40}
        types = {
            "t_address": {"label": "address", "numberOfBytes": 20},
            "t_uint256": {"label": "uint256", "numberOfBytes": 32},
            "t_mapping": {"label": "mapping(address => uint256)", "encoding": "mapping", "key": "t_address", "value": "t_uint256"},
            "t_array_uint": {"label": "uint256[]", "encoding": "dynamic_array", "base": "t_uint256"},
        }
        storage = [
            {"slot": "0", "offset": 0, "label": "contributions", "type": "t_mapping"},
            {"slot": "2", "offset": 0, "label": "values", "type": "t_array_uint"},
        ]
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)):
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_mapping(config)

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("contributions", rendered)
        self.assertIn("Slot: 0", rendered)
        self.assertIn("mapping(address => uint256)", rendered)
        self.assertIn("Lookup: lk mapping address 0 <address>", rendered)
        self.assertIn("values", rendered)
        self.assertIn("Slot: 2", rendered)
        self.assertIn("uint256[]", rendered)
        self.assertIn("keccak256(base slot) + index", rendered)

    def test_storage_read_labels_actor_address(self):
        address = "0x" + "f" * 40
        config = {
            "target": "0x" + "3" * 40,
            "actor": "Alice",
            "wallets": {"Alice": {"address": address}},
        }
        types = {
            "t_address": {
                "label": "address",
                "numberOfBytes": 20,
            },
        }
        storage = [
            {
                "slot": "1",
                "offset": 0,
                "label": "owner",
                "type": "t_address",
            },
        ]
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)):
            rendered = lk.format_storage_read(
                config,
                "1",
                "0x000000000000000000000000" + "f" * 40,
            )
        self.assertIn(f"Value: Alice ({address})", rendered)

    def test_address_labels_include_project_target_names(self):
        address = "0x" + "4" * 40
        config = {
            "target": address,
            "targets": {"Fallback": address},
        }
        with patch.object(lk, "target_aliases", return_value={"Fallback": address}):
            self.assertIn(
                f"Fallback ({address})",
                lk.apply_labels(address, config),
            )

    def test_current_project_target_identity_overrides_stale_global_label(self):
        address = "0x" + "4" * 40
        config = {"labels": {address: "GlpManager"}}
        with patch.object(lk, "target_aliases", return_value={"OrderBook": address}):
            self.assertEqual(lk.apply_labels(address, config), f"OrderBook ({address})")

    def test_actor_identity_still_outranks_project_target_and_global_label(self):
        address = "0x" + "4" * 40
        config = {
            "actor": "Alice",
            "wallets": {"Alice": {"address": address}},
            "labels": {address: "GlpManager"},
        }
        with patch.object(lk, "target_aliases", return_value={"OrderBook": address}):
            self.assertEqual(lk.apply_labels(address, config), f"Alice ({address})")

    def test_project_context_removes_stale_registry_name_for_reused_address(self):
        address = "0x" + "4" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            old_artifact = root / "GlpManager.json"
            new_artifact = root / "OrderBook.json"
            old_artifact.write_text(json.dumps({"contractName": "GlpManager"}), encoding="utf-8")
            new_artifact.write_text(json.dumps({"contractName": "OrderBook"}), encoding="utf-8")
            config = {
                "project_target_registry": {
                    str(root): {
                        "GlpManager": {"address": address, "artifact": str(old_artifact), "explicit": True},
                        "OrderBook": {"address": address, "artifact": str(new_artifact), "explicit": True},
                    }
                }
            }
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root), \
                 patch.object(lk, "project_context_target", return_value={"address": address, "contract": "OrderBook"}), \
                 patch.object(lk, "artifact_is_project_application", return_value=True):
                aliases = lk.target_aliases(config, root)
            self.assertEqual(aliases, {"OrderBook": address})

    def test_remember_project_target_retires_old_name_at_reused_address(self):
        address = "0x" + "4" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            config = {
                "project_target_registry": {
                    str(root): {
                        "GlpManager": {"address": address, "artifact": None, "explicit": True}
                    }
                }
            }
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root):
                lk.remember_project_target(config, root, "OrderBook", address)
            entries = config["project_target_registry"][str(root)]
            self.assertNotIn("GlpManager", entries)
            self.assertEqual(entries["OrderBook"]["address"], address)

    def test_rpc_identity_fingerprint_hides_credentials_and_distinguishes_endpoints(self):
        first_url = "https://alice:supersecret@rpc.example:8545/v1/key-one?token=secret"
        second_url = "https://alice:supersecret@rpc.example:8545/v1/key-two?token=secret"

        first = lk._rpc_identity_fingerprint(first_url)
        second = lk._rpc_identity_fingerprint(second_url)

        self.assertEqual(first["rpc_origin"], "https://rpc.example:8545")
        self.assertTrue(first["rpc_fingerprint"].startswith("sha256:"))
        self.assertEqual(len(first["rpc_fingerprint"].split(":", 1)[1]), 64)
        self.assertNotEqual(first["rpc_fingerprint"], second["rpc_fingerprint"])
        self.assertNotIn("alice", json.dumps(first))
        self.assertNotIn("supersecret", json.dumps(first))
        self.assertNotIn("key-one", json.dumps(first))
        self.assertNotIn("secret", json.dumps(first))

    def test_runtime_code_fingerprint_uses_ethereum_keccak_not_sha3(self):
        digest = bytes.fromhex("ab" * 32)
        with patch.object(lk.break_engine, "_keccak256", return_value=digest) as keccak:
            result = lk._runtime_code_keccak_hash("0x60016000")

        keccak.assert_called_once_with(bytes.fromhex("60016000"))
        self.assertEqual(result, "0x" + "ab" * 32)
        self.assertIsNone(lk._runtime_code_keccak_hash("0x0"))
        self.assertIsNone(lk._runtime_code_keccak_hash("0x123"))

    def test_live_target_state_captures_chain_rpc_and_runtime_code_provenance(self):
        target = "0x" + "4" * 40
        rpc = "https://alice:supersecret@rpc.example:8545/v1/key?token=secret"
        runtime = "0x60016000"
        responses = {
            "eth_getCode": runtime,
            "eth_chainId": "0x7a69",
            "eth_blockNumber": "0x2a",
        }

        rpc_calls = []

        def fake_rpc(_url, method, params):
            rpc_calls.append((method, params))
            return responses[method]

        with patch.object(lk, "effective_rpc", return_value=rpc), \
             patch.object(lk, "rpc_json", side_effect=fake_rpc), \
             patch.object(lk, "read_artifact", return_value={"deployedBytecode": runtime}), \
             patch.object(lk, "_live_target_artifact_match", return_value="runtime"), \
             patch.object(lk.break_engine, "_keccak256", return_value=bytes.fromhex("cd" * 32)):
            state = lk._live_target_state({"target": target}, target, "OrderBook.json")

        self.assertEqual(state["status"], "DEPLOYED")
        self.assertEqual(state["chain_id"], "31337")
        self.assertEqual(state["block_number"], "42")
        self.assertEqual(state["runtime_code_hash"], "0x" + "cd" * 32)
        self.assertEqual(state["runtime_code_hash_algorithm"], "keccak256")
        self.assertEqual(state["runtime_code_hash_status"], "AVAILABLE")
        self.assertEqual(state["rpc_origin"], "https://rpc.example:8545")
        self.assertTrue(state["rpc_fingerprint"].startswith("sha256:"))
        self.assertEqual(state["verification"], "MATCHED")
        self.assertLess(
            [method for method, _ in rpc_calls].index("eth_chainId"),
            [method for method, _ in rpc_calls].index("eth_getCode"),
        )
        self.assertLess(
            [method for method, _ in rpc_calls].index("eth_blockNumber"),
            [method for method, _ in rpc_calls].index("eth_getCode"),
        )
        self.assertIn(("eth_getCode", [target, "0x2a"]), rpc_calls)

    def test_manual_target_validation_can_return_read_only_provenance_snapshot(self):
        target = "0x" + "4" * 40
        state = {
            "status": "NO_RPC",
            "chain_id": None,
            "rpc_fingerprint": None,
            "runtime_code_hash": None,
            "runtime_code_hash_status": "UNAVAILABLE",
            "verification": "UNVERIFIED",
        }
        output = io.StringIO()
        with patch.object(lk, "effective_rpc", return_value=None), \
             patch.object(lk, "_live_target_state", return_value=state) as inspect, \
             redirect_stdout(output):
            result = lk._validate_manual_target_runtime(
                {}, pathlib.Path("/tmp/lowkey-test"), target, "OrderBook",
                return_state=True,
            )

        self.assertEqual(result, (0, state))
        inspect.assert_called_once()
        self.assertIn("UNVERIFIED", output.getvalue())

    def test_target_provenance_display_is_explicit_when_runtime_hash_is_unavailable(self):
        output = io.StringIO()
        with redirect_stdout(output):
            lk._print_target_runtime_provenance({
                "chain_id": "31337",
                "rpc_origin": "http://127.0.0.1:8545",
                "rpc_fingerprint": "sha256:" + "a" * 64,
                "runtime_code_hash": None,
                "runtime_code_hash_status": "UNAVAILABLE",
            })
        rendered = output.getvalue()
        self.assertIn("Chain ID          : 31337", rendered)
        self.assertIn("http://127.0.0.1:8545", rendered)
        self.assertIn("Runtime code hash : UNAVAILABLE", rendered)
        self.assertNotIn("UNVERIFIED", rendered)

    def test_project_target_registry_persists_and_preserves_runtime_provenance(self):
        address = "0x" + "4" * 40
        rpc = "https://alice:supersecret@rpc.example:8545/v1/key?token=secret"
        runtime_state = {
            "chain_id": "31337",
            "block_number": "42",
            "rpc_fingerprint": "sha256:" + "a" * 64,
            "rpc_origin": "https://rpc.example:8545",
            "runtime_code_hash": "0x" + "b" * 64,
            "runtime_code_hash_algorithm": "keccak256",
            "runtime_code_hash_status": "AVAILABLE",
            "status": "DEPLOYED",
            "verification": "MATCHED",
            "rpc": rpc,
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            config = {"project_target_registry": {}}
            with patch.object(lk.audit_context, "foundry_project_root", return_value=root):
                lk.remember_project_target(
                    config, root, "OrderBook", address, runtime_state=runtime_state
                )
                first = dict(config["project_target_registry"][str(root)]["OrderBook"]["provenance"])
                lk.remember_project_target(config, root, "OrderBook", address)

            record = config["project_target_registry"][str(root)]["OrderBook"]
            self.assertEqual(record["provenance"], first)
            self.assertEqual(record["provenance"]["chain_id"], "31337")
            self.assertEqual(record["provenance"]["runtime_code_hash"], "0x" + "b" * 64)
            self.assertEqual(record["provenance"]["runtime_code_hash_algorithm"], "keccak256")
            self.assertNotIn(rpc, json.dumps(record))
            self.assertNotIn("supersecret", json.dumps(record))
            self.assertNotIn("/v1/key", json.dumps(record))


    def test_storage_read_explains_slot_from_compiled_layout(self):
        raw = "0x000000000000000000000000" + "f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        types = {
            "t_address": {
                "label": "address",
                "numberOfBytes": 20,
            },
        }
        storage = [
            {
                "slot": "1",
                "offset": 0,
                "label": "owner",
                "type": "t_address",
            },
        ]
        config = {"target": "0x" + "3" * 40}
        with patch.object(lk, "storage_layout_details", return_value=(types, storage)):
            rendered = lk.format_storage_read(config, "1", raw)

        self.assertIn("Slot:      1", rendered)
        self.assertIn("owner:", rendered)
        self.assertIn("Type:  address", rendered)
        self.assertIn(
            "Value: 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            rendered,
        )
        self.assertIn(f"Raw:       {raw}", rendered)

    def test_storage_command_uses_selected_target(self):
        target = "0x" + "3" * 40
        config = {
            "target": target,
            "rpc": "http://127.0.0.1:0",
        }
        with patch.object(lk, "activate_project_context"), \
             patch.object(lk, "activate_project_target", return_value=target), \
             patch.object(lk, "storage_layout_details", return_value=({}, [])), \
             patch.object(lk, "cast_output", return_value=(0, "0x" + "4" * 64, "")) as cast_output, \
             patch.object(lk.shared_context, "target_owned_by_project", return_value=True):
            result = lk.dispatch_command("storage", ["1"], config)

        self.assertEqual(result, 0)
        cast_output.assert_called_once_with([
            "cast",
            "storage",
            target,
            "1",
            "--rpc-url",
            "http://127.0.0.1:0",
        ])

    def test_slots_alias_uses_selected_target(self):
        target = "0x" + "3" * 40
        config = {
            "target": target,
            "rpc": "http://127.0.0.1:0",
        }
        with patch.object(lk, "activate_project_context"), \
             patch.object(lk, "activate_project_target", return_value=target), \
             patch.object(lk, "storage_layout_details", return_value=({}, [])), \
             patch.object(lk, "cast_output", return_value=(0, "0x" + "4" * 64, "")) as cast_output, \
             patch.object(lk.shared_context, "target_owned_by_project", return_value=True):
            result = lk.dispatch_command("slots", ["1"], config)

        self.assertEqual(result, 0)
        cast_output.assert_called_once_with([
            "cast",
            "storage",
            target,
            "1",
            "--rpc-url",
            "http://127.0.0.1:0",
        ])

    def test_named_target_can_be_used_as_explicit_read_target(self):
        target = "0x" + "3" * 40
        config = {
            "target": None,
            "targets": {"Fallback": target},
            "rpc_url": "http://127.0.0.1:8545",
        }
        abi_item = {"name": "getContribution", "type": "function", "inputs": [], "outputs": []}
        with patch.object(lk.audit_context, "foundry_project_root", return_value=pathlib.Path("/tmp/Fallback")), \
             patch.object(lk, "resolve_target_ref", return_value=target) as resolve_target, \
             patch.object(lk, "resolve_function", return_value="getContribution()"), \
             patch.object(lk, "load_abi", return_value=[abi_item]), \
             patch.object(lk, "cast_output", return_value=(0, "0x", "")) as cast_output, \
             patch.object(lk.shared_context, "target_owned_by_project", return_value=True):
            result = lk.run_cast(["call", "Fallback", "getContribution"], config, capture=True)

        self.assertEqual(result.code, 0)
        resolve_target.assert_called_once_with(config, "Fallback", root=pathlib.Path("/tmp/Fallback"))
        cast_output.assert_called_once_with([
            "cast",
            "call",
            target,
            "getContribution()",
            "--rpc-url",
            "http://127.0.0.1:8545",
        ])

    def test_internal_deployer_identity_is_available_with_active_actor(self):
        alice = "0x" + "1" * 40
        deployer = "0x" + "2" * 40
        config = {
            "actor": "Alice",
            "wallets": {
                "Alice": {"address": alice, "source": "anvil-default", "anvil_index": 1},
                "lab-deployer": {
                    "address": deployer,
                    "source": "anvil-default",
                    "anvil_index": 0,
                    "internal": True,
                },
            },
            "labels": {},
        }
        identities = lk._known_address_identities(config)
        self.assertEqual(identities[alice.lower()][0], "Alice")
        self.assertEqual(identities[deployer.lower()][0], "lab-deployer")

    def test_multi_actor_send_caps_at_ten_live_anvil_accounts(self):
        accounts = ["0x" + f"{index + 1:040x}" for index in range(12)]
        calls = []

        def fake_run_cast(args, config, capture=False):
            calls.append((list(args), config))
            return lk.CommandResult(
                "transactionHash 0x" + "1" * 64 + "\n"
                "blockNumber 8\n"
                "gasUsed 21000\n"
                "from " + config["wallets"][config["actor"]]["address"] + "\n"
                "to " + "0x" + "9" * 40 + "\n"
                "status 1",
                0,
            )

        with patch.object(lk, "anvil_rpc_info", return_value={"url": "http://127.0.0.1:8545", "accounts": accounts}), \
             patch.object(lk, "run_cast", side_effect=fake_run_cast), \
             patch.object(lk, "format_send_summary", return_value="TRANSACTION OK"):
            config = {
                "target": "0x" + "9" * 40,
                "wallets": {},
                "labels": {},
            }
            output = io.StringIO()
            with redirect_stdout(output):
                result = lk.run_multi_actor_send(
                    config,
                    ["contribute", "--value", "1", "--yes"],
                )

        self.assertEqual(result, 0)
        self.assertEqual(len(calls), 10)
        self.assertEqual(
            [call_config["actor"] for _, call_config in calls],
            [f"anvil-{index}" for index in range(10)],
        )
        self.assertEqual(
            [call_config["wallets"][call_config["actor"]]["address"] for _, call_config in calls],
            accounts[:10],
        )
        self.assertTrue(all(call_config.get("_ephemeral") is True for _, call_config in calls))
        self.assertEqual(config["wallets"], {})
        rendered = output.getvalue()
        self.assertIn("Accounts detected: 12", rendered)
        self.assertIn("Accounts used:     10 (maximum 10)", rendered)
        self.assertIn("msg.sender changes per call", rendered)

    def test_multi_actor_send_rejects_repeat_flags(self):
        with patch.object(lk, "anvil_rpc_info", return_value={"url": "http://127.0.0.1:8545", "accounts": ["0x" + "1" * 40]}):
            result = lk.run_multi_actor_send(
                {"target": "0x" + "9" * 40},
                ["contribute", "--repeat", "2"],
            )
        self.assertEqual(result, 2)

    def test_send_eth_alias_normalizes_unitless_eth(self):
        self.assertEqual(
            lk.normalize_send_options(["contribute", "--eth", "0.001"]),
            ["contribute", "--value", "0.001 ether"],
        )

    def test_send_eth_alias_preserves_explicit_unit(self):
        self.assertEqual(
            lk.normalize_send_options(["contribute", "--eth", "100", "gwei"]),
            ["contribute", "--value", "100 gwei"],
        )

    def test_explicit_eoa_eth_transfer_preview_is_not_treated_as_contract_call(self):
        recipient = "0x" + "1" * 40
        config = {
            "target": "0x" + "2" * 40,
            "rpc": "http://127.0.0.1:8545",
            "wallets": {},
        }
        output = io.StringIO()
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
             patch.object(lk, "cast_output") as cast_output, \
             redirect_stdout(output):
            result = lk.run_cast(
                ["send", recipient, "--eth", "2", "--preview"],
                config,
            )

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("TRANSACTION PREVIEW", rendered)
        self.assertIn(f"Recipient: {recipient}", rendered)
        self.assertIn("direct ETH transfer (no contract function call)", rendered)
        self.assertIn("ETH attached: 2 ether", rendered)
        self.assertNotIn("Preview: cast send", rendered)
        cast_output.assert_not_called()

    def test_actor_name_with_eth_value_resolves_as_direct_transfer_recipient(self):
        recipient = "0x" + "1" * 40
        config = {
            "target": "0x" + "2" * 40,
            "rpc": "http://127.0.0.1:8545",
            "wallets": {
                "Alice": {
                    "source": "anvil-default",
                    "anvil_index": 1,
                    "address": recipient,
                },
            },
        }
        output = io.StringIO()
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
             patch.object(lk, "load_abi", return_value=[]), \
             patch.object(lk, "cast_output") as cast_output, \
             redirect_stdout(output):
            result = lk.run_cast(
                ["send", "Alice", "--eth", "2", "--preview"],
                config,
            )

        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("TRANSACTION PREVIEW", rendered)
        self.assertIn(f"Recipient: Alice ({recipient})", rendered)
        self.assertIn("direct ETH transfer (no contract function call)", rendered)
        self.assertIn("ETH attached: 2 ether", rendered)
        cast_output.assert_not_called()

    def test_unqualified_eth_send_to_stale_selected_target_remains_blocked(self):
        target = "0x" + "2" * 40
        config = {
            "target": target,
            "rpc": "http://127.0.0.1:8545",
            "wallets": {},
        }
        error_output = io.StringIO()
        with patch.object(lk, "effective_rpc", return_value="http://127.0.0.1:8545"), \
             patch.object(lk, "rpc_json", return_value="0x"), \
             patch.object(lk, "cast_output") as cast_output, \
             patch("sys.stderr", error_output):
            result = lk.run_cast(
                ["send", "--eth", "2", "--preview"],
                config,
            )

        self.assertEqual(result, 2)
        self.assertIn("LOWKEY TARGET SAFETY CHECK", error_output.getvalue())
        self.assertIn("NOT DEPLOYED", error_output.getvalue())
        cast_output.assert_not_called()

    def test_send_repeat_options_extract_count_and_preserve_call_arguments(self):
        self.assertEqual(
            lk.split_send_repeat_options(["contribute", "--repeat", "5"]),
            (["contribute"], 5),
        )
        self.assertEqual(
            lk.split_send_repeat_options(["contribute", "--times", "3"]),
            (["contribute"], 3),
        )
        self.assertEqual(
            lk.normalize_send_options(["contribute", "--repeat", "5"]),
            ["contribute"],
        )

    def test_send_repeat_options_reject_ambiguous_or_unsafe_counts(self):
        for args in (
            ["contribute", "--repeat", "0"],
            ["contribute", "--repeat", "101"],
            ["contribute", "--repeat", "1.5"],
            ["contribute", "--repeat", "2", "--times", "3"],
        ):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    lk.split_send_repeat_options(args)

    def test_send_routes_repeat_to_same_actor_runner_without_mutating_config(self):
        config = {"target": "0x" + "9" * 40, "actor": "Alice"}
        with patch.object(lk, "run_repeated_send", return_value=0) as repeated:
            result = lk.run_cast(
                ["send", "AttackTarget", "--repeat", "4", "--as", "attacker"],
                config,
                capture=False,
            )
        self.assertEqual(result, 0)
        repeated.assert_called_once_with(
            config,
            ["AttackTarget", "--actor", "attacker"],
            4,
            capture=False,
        )
        self.assertEqual(config["actor"], "Alice")

    def test_repeated_send_reuses_same_actor_and_submits_sequential_calls(self):
        calls = []

        def fake_run_cast(args, config, capture=False):
            calls.append((list(args), config.get("actor"), capture))
            print("Status: SUCCESS")
            return 0

        config = {"actor": "Alice"}
        output = io.StringIO()
        with patch.object(lk, "run_cast", side_effect=fake_run_cast):
            with redirect_stdout(output):
                result = lk.run_repeated_send(
                    config,
                    ["AttackTarget", "--actor", "attacker", "--yes"],
                    3,
                )
        self.assertEqual(result, 0)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(args == ["send", "AttackTarget", "--actor", "attacker", "--yes"] for args, _actor, _capture in calls))
        self.assertTrue(all(actor == "Alice" for _args, actor, _capture in calls))
        self.assertTrue(all(capture is False for _args, _actor, capture in calls))
        rendered = output.getvalue()
        self.assertIn("ATTEMPT 1/3", rendered)
        self.assertIn("ATTEMPT 3/3", rendered)
        self.assertIn("Completed:  3", rendered)

    def test_repeated_send_stops_after_first_reverted_receipt(self):
        calls = []

        def fake_run_cast(args, config, capture=False):
            calls.append(list(args))
            print("Status: REVERTED")
            return 0

        output = io.StringIO()
        with patch.object(lk, "run_cast", side_effect=fake_run_cast):
            with redirect_stdout(output):
                result = lk.run_repeated_send(
                    {"actor": "Alice"},
                    ["AttackTarget", "--yes"],
                    5,
                )
        self.assertEqual(result, 1)
        self.assertEqual(len(calls), 1)
        self.assertIn("Failed:     1", output.getvalue())
        self.assertIn("batch is not atomic", output.getvalue())

    def test_repeated_send_confirms_once_then_bypasses_per_send_confirmation(self):
        calls = []

        def fake_run_cast(args, config, capture=False):
            calls.append(list(args))
            print("Preview only" if "--preview" in args else "Status: SUCCESS")
            return 0

        with patch.object(lk, "run_cast", side_effect=fake_run_cast), \
             patch("builtins.input", return_value="y") as prompt:
            result = lk.run_repeated_send(
                {"actor": "Alice"},
                ["AttackTarget", "--actor", "Alice", "--confirm"],
                2,
            )
        self.assertEqual(result, 0)
        self.assertEqual(prompt.call_count, 1)
        self.assertEqual(len(calls), 3)
        self.assertIn("--preview", calls[0])
        self.assertNotIn("--confirm", calls[1])
        self.assertIn("--yes", calls[1])
        self.assertNotIn("--confirm", calls[2])
        self.assertIn("--yes", calls[2])

    def test_repeated_send_preview_never_broadcasts(self):
        calls = []

        def fake_run_cast(args, config, capture=False):
            calls.append(list(args))
            print("Preview only")
            return 0

        output = io.StringIO()
        with patch.object(lk, "run_cast", side_effect=fake_run_cast):
            with redirect_stdout(output):
                result = lk.run_repeated_send(
                    {"actor": "Alice"},
                    ["AttackTarget", "--preview"],
                    4,
                )
        self.assertEqual(result, 0)
        self.assertEqual(len(calls), 1)
        self.assertIn("--preview", calls[0])
        self.assertIn("Requested: 4 separate transactions", output.getvalue())

    def test_send_repeat_limit_error_is_not_double_prefixed(self):
        with patch.object(lk, "cast_output") as cast_output:
            result = lk.run_cast(
                ["send", "contribute", "--repeat", "101"],
                {"target": "0x" + "3" * 40},
                capture=True,
            )
        self.assertEqual(result.code, 2)
        self.assertTrue(str(result).startswith("Error: Check the command syntax"))
        self.assertIn("cannot exceed 100", str(result))
        self.assertNotIn("Error: Error:", str(result))
        cast_output.assert_not_called()

    def test_failed_evidence_command_does_not_refresh_poc(self):
        config = {"target": "0x" + "3" * 40}
        with patch.object(lk, "load_config", return_value=config), \
             patch.object(lk, "dispatch_command", return_value=2), \
             patch.object(lk, "runtime_sync_status", return_value={"status": "ok"}), \
             patch.object(lk.audit_context, "foundry_project_root", return_value=pathlib.Path.cwd()), \
             patch.object(lk, "_sync_audit_context"), \
             patch.object(lk, "refresh_generated_poc") as refresh_poc, \
             patch.object(lk, "_print_recommended_next_commands"), \
             patch.object(lk, "save_config"):
            with patch.object(lk.sys, "argv", ["lk", "send", "contribute", "--repeat", "5"]):
                with self.assertRaises(SystemExit) as exit_info:
                    lk.main()
        self.assertEqual(exit_info.exception.code, 2)
        refresh_poc.assert_not_called()

    def test_send_times_alias_matches_repeat(self):
        self.assertEqual(
            lk.split_send_repeat_options(["contribute", "--times", "2"]),
            (["contribute"], 2),
        )

    def test_send_help_documents_eth_and_repeat_boundary(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = lk.dispatch_command("send", ["--h"], {})
        self.assertEqual(code, 0)
        rendered = output.getvalue()
        self.assertIn("--eth <amount>", rendered)
        self.assertIn("--repeat <N>", rendered)
        self.assertIn("same selected actor", rendered)
        self.assertIn("separate sequential transactions", rendered)
        self.assertIn("--actors", rendered)
        self.assertIn("msg.sender", rendered)
        self.assertIn("approval", rendered.lower())
        self.assertIn("--yes", rendered)


    def test_send_requires_preview_and_approval_by_default(self):
        target = "0x" + "9" * 40
        abi = [{
            "type": "function",
            "name": "setValue",
            "stateMutability": "nonpayable",
            "inputs": [{"name": "value", "type": "uint256"}],
            "outputs": [],
        }]
        config = {"target": target, "target_contract": "Vault", "actor": None, "wallets": {}}
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "prepare_cast_call_arguments", side_effect=lambda _config, _item, values: values), \
             patch.object(lk, "_target_health_block", return_value=None), \
             patch.object(lk, "effective_rpc", return_value=None), \
             patch.object(lk, "_print_transaction_preview") as preview, \
             patch.object(lk, "cast_output") as cast, \
             patch("builtins.input", return_value="n") as prompt:
            result = lk.run_cast(["send", "setValue", "10"], config)
        self.assertEqual(result, 0)
        preview.assert_called_once()
        prompt.assert_called_once()
        cast.assert_not_called()

    def test_send_yes_is_the_explicit_confirmation_bypass(self):
        target = "0x" + "9" * 40
        abi = [{
            "type": "function",
            "name": "setValue",
            "stateMutability": "nonpayable",
            "inputs": [{"name": "value", "type": "uint256"}],
            "outputs": [],
        }]
        config = {"target": target, "target_contract": "Vault", "actor": None, "wallets": {}}
        managed_identity = {
            "identity_verified": True,
            "managed_session_verified": True,
            "execution_boundary": "MANAGED_LOCAL_EVM",
            "identity_fingerprint": "a" * 64,
            "endpoint_fingerprint": "b" * 64,
            "managed_session_id": "verified-test-session",
            "chain_id": 31337,
            "genesis_hash": "0x" + "1" * 64,
            "rpc_host": "127.0.0.1",
        }
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "prepare_cast_call_arguments", side_effect=lambda _config, _item, values: values), \
             patch.object(lk, "_cast_rpc_network_identity", return_value=managed_identity), \
             patch.object(lk, "_transaction_preview_gas", return_value={"sender_resolved": True, "rpc_attempted": False}), \
             patch.object(lk, "cast_output", return_value=(0, "", "")) as cast, \
             patch.object(lk, "_print_transaction_preview") as preview:
            result = lk.run_cast([
                "send", "setValue", "10", "--from", "0x1111111111111111111111111111111111111111",
                "--rpc-url", "http://127.0.0.1:8545", "--yes",
            ], config, capture=True)
        self.assertEqual(result.code, 0)
        preview.assert_not_called()
        self.assertEqual(cast.call_args_list[-1].args[0][:2], ["cast", "send"])

    def test_send_yes_without_rpc_fails_closed_before_cast(self):
        target = "0x" + "9" * 40
        abi = [{
            "type": "function",
            "name": "setValue",
            "stateMutability": "nonpayable",
            "inputs": [{"name": "value", "type": "uint256"}],
            "outputs": [],
        }]
        config = {"target": target, "target_contract": "Vault", "actor": None, "wallets": {}}
        with patch.object(lk, "load_abi", return_value=abi), \
             patch.object(lk, "prepare_cast_call_arguments", side_effect=lambda _config, _item, values: values), \
             patch.object(lk, "anvil_rpc_info", return_value=None), \
             patch.object(lk, "cast_output") as cast:
            result = lk.run_cast([
                "send", "setValue", "10", "--from", "0x1111111111111111111111111111111111111111", "--yes"
            ], config, capture=True)
        self.assertEqual(result.code, 2)
        self.assertIn("RPC selection is blocked", result.output)
        cast.assert_not_called()

    def test_transaction_preview_gas_uses_read_only_rpc_and_real_fee_quote(self):
        target = "0x" + "9" * 40
        sender = "0x" + "1" * 40
        rpc = "http://127.0.0.1:8545"
        item = {
            "type": "function",
            "name": "setValue",
            "stateMutability": "payable",
            "inputs": [{"name": "value", "type": "uint256"}],
            "outputs": [],
        }
        command = [
            "cast", "send", target, "setValue(uint256)", "10",
            "--from", sender, "--value", "1ether", "--rpc-url", rpc,
        ]
        with patch.object(lk, "cast_output", return_value=(0, "0x12345678", "")), \
             patch.object(lk, "_rpc_json_response", side_effect=[
                 {"result": "0x5208"},
                 {"result": "0x3b9aca00"},
             ]) as request:
            gas = lk._transaction_preview_gas(
                {"rpc": rpc}, command, target, item, ["10"], direct_eth_transfer=False
            )
        self.assertTrue(gas["available"])
        self.assertEqual(gas["gas_estimate"], 21_000)
        self.assertEqual(gas["fee_wei"], 21_000 * 1_000_000_000)
        estimate_tx = request.call_args_list[0].args[2][0]
        self.assertEqual(estimate_tx["from"], sender)
        self.assertEqual(estimate_tx["to"], target)
        self.assertEqual(estimate_tx["value"], hex(10**18))
        self.assertEqual(estimate_tx["data"], "0x12345678")
        self.assertEqual(request.call_args_list[0].args[1], "eth_estimateGas")
        self.assertEqual(request.call_args_list[1].args[1], "eth_gasPrice")

    def test_transaction_preview_does_not_turn_failed_gas_estimate_into_zero(self):
        target = "0x" + "9" * 40
        with patch.object(lk, "_rpc_json_response", return_value={
            "error": {"message": "execution reverted"}
        }):
            gas = lk._transaction_preview_gas(
                {"rpc": "http://127.0.0.1:8545"},
                ["cast", "send", target, "--rpc-url", "http://127.0.0.1:8545"],
                target,
                None,
                [],
            )
        self.assertFalse(gas["available"])
        self.assertIn("execution reverted", gas["reason"])

    def test_transaction_preview_encodes_full_signature_when_abi_is_unavailable(self):
        target = "0x" + "9" * 40
        rpc = "http://127.0.0.1:8545"
        with patch.object(lk, "cast_output", return_value=(0, "0x12345678", "")), \
             patch.object(lk, "_rpc_json_response", side_effect=[
                 {"result": "0x5208"},
                 {"result": "0x3b9aca00"},
             ]) as request:
            gas = lk._transaction_preview_gas(
                {"rpc": rpc},
                ["cast", "send", target, "setValue(uint256)", "10", "--rpc-url", rpc],
                target,
                None,
                ["10"],
            )
        self.assertTrue(gas["available"])
        self.assertEqual(request.call_args_list[0].args[2][0]["data"], "0x12345678")

    def test_transaction_preview_refuses_ambiguous_unencoded_function_data(self):
        target = "0x" + "9" * 40
        with patch.object(lk, "cast_output", return_value=(1, "", "unknown function")), \
             patch.object(lk, "_rpc_json_response") as request:
            gas = lk._transaction_preview_gas(
                {"rpc": "http://127.0.0.1:8545"},
                ["cast", "send", target, "setValue", "10", "--rpc-url", "http://127.0.0.1:8545"],
                target,
                None,
                ["10"],
            )
        self.assertFalse(gas["available"])
        self.assertIn("calldata encoding failed", gas["reason"])
        request.assert_not_called()

    def test_repeated_send_confirms_once_by_default(self):
        calls = []

        def fake_run_cast(args, config, capture=False):
            calls.append((list(args), config.get("actor"), capture))
            print("Preview only" if "--preview" in args else "Status: SUCCESS")
            return 0

        with patch.object(lk, "run_cast", side_effect=fake_run_cast), \
             patch("builtins.input", return_value="y") as prompt:
            result = lk.run_repeated_send({"actor": "Alice"}, ["AttackTarget"], 2)
        self.assertEqual(result, 0)
        prompt.assert_called_once()
        self.assertEqual(len(calls), 3)
        self.assertIn("--preview", calls[0][0])
        self.assertTrue(all("--yes" in call[0] for call in calls[1:]))

    def test_multi_actor_send_previews_and_confirms_once_before_any_broadcast(self):
        accounts = ["0x" + "1" * 40, "0x" + "2" * 40]
        calls = []

        def fake_run_cast(args, config, capture=False):
            calls.append((list(args), config.get("actor"), capture))
            return 0

        with patch.object(lk, "anvil_rpc_info", return_value={
            "accounts": accounts, "url": "http://127.0.0.1:8545"
        }), patch.object(lk, "run_cast", side_effect=fake_run_cast), \
             patch("builtins.input", return_value="n") as prompt:
            result = lk.run_multi_actor_send({}, ["setValue", "10"])
        self.assertEqual(result, 0)
        prompt.assert_called_once()
        self.assertEqual(len(calls), 1)
        self.assertIn("--preview", calls[0][0])
        self.assertEqual(calls[0][1], "anvil-0")
        self.assertFalse(calls[0][2])

    def test_multi_actor_send_uses_per_account_identity_after_one_approval(self):
        accounts = ["0x" + "1" * 40, "0x" + "2" * 40]
        calls = []

        def fake_run_cast(args, config, capture=False):
            calls.append((list(args), config.get("actor"), capture))
            return 0 if "--preview" in args else lk.CommandResult("transactionHash 0x" + "a" * 64, 0)

        with patch.object(lk, "anvil_rpc_info", return_value={
            "accounts": accounts, "url": "http://127.0.0.1:8545"
        }), patch.object(lk, "run_cast", side_effect=fake_run_cast), \
             patch.object(lk, "format_send_summary", return_value="TRANSACTION SUMMARY"), \
             patch("builtins.input", return_value="y") as prompt:
            result = lk.run_multi_actor_send({}, ["setValue", "10"])
        self.assertEqual(result, 0)
        prompt.assert_called_once()
        self.assertEqual(len(calls), 3)
        self.assertIn("--preview", calls[0][0])
        self.assertEqual([call[1] for call in calls[1:]], ["anvil-0", "anvil-1"])
        self.assertTrue(all("--yes" in call[0] and call[2] for call in calls[1:]))

    def test_multi_actor_send_rejects_explicit_signer_override(self):
        with patch.object(lk, "anvil_rpc_info", return_value={
            "accounts": ["0x" + "1" * 40], "url": "http://127.0.0.1:8545"
        }), patch.object(lk, "fail", return_value=2) as failure, \
             patch.object(lk, "run_cast") as cast:
            result = lk.run_multi_actor_send({}, ["setValue", "10", "--from", "0x" + "2" * 40])
        self.assertEqual(result, 2)
        failure.assert_called_once()
        cast.assert_not_called()


if __name__ == "__main__":
    unittest.main()
