import json
import hashlib
import tempfile
import unittest
from pathlib import Path

from lowkey.protocol_graph import (compiler_ast_graph, runtime_trace_graph, build_full_protocol_graph, decode_evm_instruction_pcs, decode_solidity_source_map, map_verified_runtime_program_counters)
from lowkey.runtime_verification import RuntimeVerification
from lowkey import audit_context


class ProtocolGraphTests(unittest.TestCase):
    def _build_info(self, root: Path, *, current_source: str | None = None):
        source = current_source if current_source is not None else "contract Vault { uint256 total; }"
        source_path = root / "src" / "Vault.sol"
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.write_text(source, encoding="utf-8")
        ast = {
            "nodeType": "SourceUnit",
            "id": 0,
            "nodes": [{
                "nodeType": "ContractDefinition",
                "id": 1,
                "name": "Vault",
                "contractKind": "contract",
                "abstract": False,
                "linearizedBaseContracts": [1],
                "baseContracts": [],
                "nodes": [
                    {
                        "nodeType": "VariableDeclaration", "id": 2,
                        "name": "total", "src": "20:5:0", "stateVariable": True,
                        "visibility": "internal",
                        "typeDescriptions": {"typeString": "uint256"},
                    },
                    {
                        "nodeType": "VariableDeclaration", "id": 7,
                        "name": "paused", "src": "25:6:0", "stateVariable": True,
                        "visibility": "public",
                        "typeDescriptions": {"typeString": "bool"},
                    },
                    {
                        "nodeType": "StructDefinition", "id": 8,
                        "name": "Position", "src": "2:15:0",
                        "members": [{
                            "nodeType": "VariableDeclaration", "id": 9,
                            "name": "shares",
                            "typeDescriptions": {"typeString": "uint256"},
                        }],
                    },
                    {
                        "nodeType": "EnumDefinition", "id": 10,
                        "name": "Status", "src": "18:20:0",
                        "members": [{"name": "Open"}, {"name": "Closed"}],
                    },
                    {
                        "nodeType": "EventDefinition", "id": 11,
                        "name": "Deposited", "src": "40:20:0",
                        "parameters": {"parameters": [{
                            "name": "account", "indexed": True,
                            "typeDescriptions": {"typeString": "address"},
                        }]},
                    },
                    {
                        "nodeType": "ErrorDefinition", "id": 12,
                        "name": "Paused", "src": "61:10:0",
                        "parameters": {"parameters": []},
                    },
                    {
                        "nodeType": "UserDefinedValueTypeDefinition", "id": 13,
                        "name": "Shares", "src": "72:12:0",
                        "underlyingType": {"typeDescriptions": {"typeString": "uint96"}},
                    },
                    {
                        "nodeType": "ModifierDefinition", "id": 6,
                        "name": "onlyOwner", "src": "5:10:0",
                        "body": {
                            "nodeType": "Block",
                            "statements": [{
                                "nodeType": "ExpressionStatement",
                                "expression": {
                                    "nodeType": "Identifier",
                                    "name": "paused",
                                    "referencedDeclaration": 7,
                                },
                            }],
                        },
                    },
                    {
                        "nodeType": "FunctionDefinition", "id": 3,
                        "name": "deposit", "src": "30:90:0", "kind": "function",
                        "visibility": "external", "stateMutability": "nonpayable",
                        "implemented": True,
                        "modifiers": [{"src": "35:9:0", "modifierName": {"referencedDeclaration": 6}}],
                        "parameters": {"parameters": []},
                        "body": {
                            "nodeType": "Block",
                            "statements": [{
                                "nodeType": "ExpressionStatement",
                                "expression": {
                                    "nodeType": "Assignment",
                                    "operator": "=",
                                    "leftHandSide": {
                                        "nodeType": "Identifier",
                                        "name": "total",
                                        "referencedDeclaration": 2,
                                    },
                                    "rightHandSide": {
                                        "nodeType": "FunctionCall", "src": "50:12:0",
                                        "expression": {
                                            "nodeType": "Identifier",
                                            "name": "helper",
                                            "referencedDeclaration": 5,
                                        },
                                        "arguments": [],
                                    },
                                },
                            }],
                        },
                    },
                    {
                        "nodeType": "FunctionDefinition", "id": 4,
                        "name": "balance", "src": "130:30:0", "kind": "function",
                        "visibility": "external", "stateMutability": "view",
                        "implemented": True,
                        "parameters": {"parameters": []},
                        "body": {
                            "nodeType": "Block",
                            "statements": [{
                                "nodeType": "ExpressionStatement",
                                "expression": {
                                    "nodeType": "Identifier",
                                    "name": "total",
                                    "referencedDeclaration": 2,
                                },
                            }],
                        },
                    },
                    {
                        "nodeType": "FunctionDefinition", "id": 5,
                        "name": "helper", "src": "170:20:0", "kind": "function",
                        "visibility": "internal", "stateMutability": "pure",
                        "implemented": True,
                        "parameters": {"parameters": []},
                        "body": {"nodeType": "Block", "statements": []},
                    },
                ],
            }],
        }
        info_dir = root / "out" / "build-info"
        info_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "solcVersion": "0.8.30",
            "input": {"sources": {"src/Vault.sol": {"content": source}}},
            "output": {"sources": {"src/Vault.sol": {"ast": ast}}},
        }
        (info_dir / "fixture.json").write_text(json.dumps(payload), encoding="utf-8")

    def test_evm_disassembler_skips_push_payload_bytes(self):
        self.assertEqual(
            decode_evm_instruction_pcs("0x60016000556000"),
            [0, 2, 4, 5],
        )
        # The final PUSH is truncated; its opcode is still one instruction.
        self.assertEqual(decode_evm_instruction_pcs("0x61aa"), [0])
        solidity_metadata = "a164736f6c6343000820"
        metadata_length = len(bytes.fromhex(solidity_metadata))
        with_metadata = "60016000556000" + solidity_metadata + metadata_length.to_bytes(2, "big").hex()
        self.assertEqual(decode_evm_instruction_pcs(with_metadata), [0, 2, 4, 5])
        with self.assertRaises(ValueError):
            decode_evm_instruction_pcs("0x60__$unlinked__$")

    def test_solidity_source_map_inherits_omitted_fields(self):
        rows = decode_solidity_source_map("4:2:0:i:1;:3::o:;9")
        self.assertEqual(rows, [
            {"start": 4, "length": 2, "file_id": 0, "jump": "i", "modifier_depth": 1},
            {"start": 4, "length": 3, "file_id": 0, "jump": "o", "modifier_depth": 1},
            {"start": 9, "length": 3, "file_id": 0, "jump": "o", "modifier_depth": 1},
        ])
        with self.assertRaises(ValueError):
            decode_solidity_source_map("0:1:0:x:0")

    def test_runtime_pc_maps_only_after_exact_runtime_match_and_current_source_check(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source_name = "src/Vault.sol"
            source = (
                "pragma solidity ^0.8.20;\n"
                "contract Vault {\n"
                "    uint256 public value;\n"
                "    function setValue(uint256 n) external { value = n; }\n"
                "}\n"
            )
            source_path = root / source_name
            source_path.parent.mkdir(parents=True)
            source_path.write_text(source, encoding="utf-8")
            source_bytes = source.encode("utf-8")
            start = source_bytes.index(b"value = n")
            build_info = {
                "solcVersion": "0.8.20+commit.a1b79de6",
                "input": {"sources": {source_name: {"content": source}}},
                "output": {
                    "sources": {
                        source_name: {
                            "id": 0,
                            "ast": {
                                "nodeType": "SourceUnit",
                                "nodes": [{
                                    "nodeType": "ContractDefinition",
                                    "name": "Vault",
                                    "contractKind": "contract",
                                }],
                            },
                        },
                    },
                    "contracts": {
                        source_name: {
                            "Vault": {
                                "evm": {
                                    "deployedBytecode": {
                                        "object": "60016000556000",
                                        "sourceMap": (
                                            f"0:1:0:-:0;0:1:0:-:0;{start}:9:0:-:0;0:1:0:-:0"
                                        ),
                                    }
                                }
                            }
                        }
                    },
                },
            }
            verification = RuntimeVerification(
                "DEPLOYED", "MATCHED", 7, 7, False, None, "MATCHED"
            )
            report = map_verified_runtime_program_counters(
                root, build_info, source_name, "Vault", [4, 5, 4],
                verification, deployed_address="0x" + "11" * 20,
            )
            self.assertEqual(report["status"], "SOURCE_LOCATIONS_RESOLVED", report)
            self.assertEqual(len(report["locations"]), 2)
            mapped = report["locations"][0]
            self.assertEqual(mapped["program_counter"], 4)
            self.assertEqual(mapped["source"], source_name)
            self.assertEqual(mapped["line"], 4)
            self.assertIn("value = n", mapped["snippet"])
            self.assertEqual(report["source_identity"]["runtime_verification"], "MATCHED")

    def test_runtime_pc_mapping_refuses_unverified_runtime_or_stale_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source_name = "src/Vault.sol"
            source = "contract Vault { function f() external {} }\n"
            path = root / source_name
            path.parent.mkdir(parents=True)
            path.write_text(source, encoding="utf-8")
            build_info = {
                "input": {"sources": {source_name: {"content": source}}},
                "output": {
                    "sources": {source_name: {"id": 0, "ast": {
                        "nodeType": "SourceUnit",
                        "nodes": [{"nodeType": "ContractDefinition", "name": "Vault", "contractKind": "contract"}],
                    }}},
                    "contracts": {source_name: {"Vault": {"evm": {"deployedBytecode": {
                        "object": "00", "sourceMap": "0:1:0:-:0",
                    }}}}},
                },
            }
            not_verified = RuntimeVerification("DEPLOYED", "UNVERIFIED", 1, 1, False, "mismatch", "UNKNOWN")
            blocked = map_verified_runtime_program_counters(
                root, build_info, source_name, "Vault", [0], not_verified,
            )
            self.assertEqual(blocked["status"], "RUNTIME_IDENTITY_NOT_VERIFIED")
            path.write_text(source + "// changed\n", encoding="utf-8")
            stale = map_verified_runtime_program_counters(
                root, build_info, source_name, "Vault", [0],
                RuntimeVerification("DEPLOYED", "MATCHED", 1, 1, False, None, "MATCHED"),
            )
            self.assertEqual(stale["status"], "SOURCE_CHANGED_SINCE_COMPILATION")

    def test_runtime_pc_mapping_rejects_non_instruction_offsets(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source_name = "src/Vault.sol"
            source = "contract Vault {}\n"
            path = root / source_name
            path.parent.mkdir(parents=True)
            path.write_text(source, encoding="utf-8")
            build_info = {
                "input": {"sources": {source_name: {"content": source}}},
                "output": {
                    "sources": {source_name: {"id": 0, "ast": {
                        "nodeType": "SourceUnit",
                        "nodes": [{"nodeType": "ContractDefinition", "name": "Vault", "contractKind": "contract"}],
                    }}},
                    "contracts": {source_name: {"Vault": {"evm": {"deployedBytecode": {
                        "object": "600100", "sourceMap": "0:1:0:-:0;0:1:0:-:0",
                    }}}}},
                },
            }
            result = map_verified_runtime_program_counters(
                root, build_info, source_name, "Vault", [1],
                RuntimeVerification("DEPLOYED", "MATCHED", 3, 3, False, None, "MATCHED"),
            )
            self.assertEqual(result["status"], "SOURCE_LOCATIONS_UNAVAILABLE")
            self.assertEqual(result["unresolved"][0]["reason"], "not an instruction boundary in the verified deployed bytecode")

    def test_compiler_ast_graph_extracts_contract_functions_and_state_dependencies(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self._build_info(root)
            graph = compiler_ast_graph(root)
        self.assertEqual(graph["status"], "AST_OBSERVED")
        self.assertEqual(graph["compiler_versions"], ["0.8.30"])
        functions = {node["name"]: node for node in graph["nodes"] if node["kind"] == "function"}
        self.assertEqual(functions["deposit"]["writes"], ["src/Vault.sol:Vault::state::total"])
        self.assertEqual(functions["balance"]["reads"], ["src/Vault.sol:Vault::state::total"])
        call_edge = next(edge for edge in graph["edges"] if edge["kind"] == "compiler_call_candidate")
        self.assertEqual(call_edge["source_span"], "50:12:0")
        self.assertTrue(any(edge["kind"] == "uses_modifier" for edge in graph["edges"]))
        modifier = next(node for node in graph["nodes"] if node["kind"] == "modifier")
        self.assertEqual(modifier["reads"], ["src/Vault.sol:Vault::state::paused"])
        declaration_kinds = {node["kind"] for node in graph["nodes"]}
        self.assertTrue({"struct", "enum", "event", "error", "user_defined_value_type"}.issubset(declaration_kinds))
        self.assertTrue(any(edge["kind"] == "state_dependency_candidate" for edge in graph["edges"]))

    def test_compiler_ast_rejects_stale_source_build_info(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self._build_info(root)
            (root / "src" / "Vault.sol").write_text("contract Vault { uint256 newer; }", encoding="utf-8")
            graph = compiler_ast_graph(root)
        self.assertEqual(graph["status"], "AST_UNAVAILABLE")
        self.assertEqual(graph["nodes"], [])
        self.assertTrue(any("changed since" in item["reason"] for item in graph["rejected_sources"]))

    def test_missing_build_info_returns_consistent_unavailable_shape(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            ast = compiler_ast_graph(root)
            graph = build_full_protocol_graph(root)
        self.assertEqual(ast["status"], "AST_UNAVAILABLE")
        self.assertTrue(ast["limitations"])
        self.assertEqual(graph["state_dependency_graph"]["status"], "UNAVAILABLE")
        self.assertTrue(graph["state_dependency_graph"]["limitations"])
        self.assertEqual(graph["runtime_call_graph"]["status"], "RUNTIME_TRACE_UNAVAILABLE")

    def test_runtime_graph_uses_only_validated_canonical_trace_streams(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            audit = root / ".audit"
            audit.mkdir()
            report = {
                "run_id": "unit-fixture",
                "canonical_trace_events": [{
                    "seq": 0,
                    "backend": "anvil-calltracer",
                    "kind": "DELEGATECALL",
                    "accessor": "0x" + "1" * 40,
                    "account": "0x" + "2" * 40,
                    "depth": 0,
                    "value": "0x0",
                    "selector": "0x12345678",
                    "calldata": "0x12345678",
                    "reverted": False,
                    "storage": None,
                    "storage_support": "declared_only",
                }],
            }
            (audit / "trace.json").write_text(json.dumps(report), encoding="utf-8")
            graph = runtime_trace_graph(root)
        self.assertEqual(graph["status"], "RUNTIME_TRACE_OBSERVED")
        self.assertEqual(len(graph["edges"]), 1)
        self.assertEqual(graph["edges"][0]["source"], "0x" + "1" * 40)
        self.assertEqual(graph["edges"][0]["target"], "0x" + "2" * 40)
        self.assertEqual(graph["edges"][0]["run_id"], "unit-fixture")
        self.assertEqual(graph["edges"][0]["operation_kind"], "DelegateCall")

    def test_runtime_graph_attaches_only_current_verified_frame_source_mapping(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
            audit = root / ".audit" / "runtime-traces"
            audit.mkdir(parents=True)
            source_name = "src/Implementation.sol"
            source = "contract Implementation { function run() external {} }\n"
            source_path = root / source_name
            source_path.parent.mkdir(parents=True)
            source_path.write_text(source, encoding="utf-8")
            source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
            code_address = "0x" + "2" * 40
            report = {
                "run_id": "source-map-fixture",
                "frame_execution": {
                    "0": {
                        "code_address": code_address,
                        "storage_address": "0x" + "1" * 40,
                        "program_counters": [0, 2],
                    }
                },
                "frame_source_mappings": {
                    "0": {
                        "status": "SOURCE_LOCATIONS_RESOLVED",
                        "evidence": "SOLC_DEPLOYED_BYTECODE_SOURCE_MAP_PLUS_EXACT_RUNTIME_ARTIFACT_MATCH",
                        "source_identity": {
                            "source": source_name,
                            "contract": "Implementation",
                            "source_sha256": source_hash,
                            "deployed_address": code_address,
                            "runtime_verification": "MATCHED",
                        },
                        "locations": [{
                            "source": source_name,
                            "program_counter": 2,
                            "line": 1,
                            "column": 35,
                            "start": 34,
                            "length": 8,
                            "snippet": "function run()",
                        }],
                    }
                },
                "canonical_trace_events": [{
                    "seq": 0,
                    "backend": "anvil-calltracer",
                    "kind": "CALL",
                    "accessor": "0x" + "1" * 40,
                    "account": code_address,
                    "depth": 0,
                    "value": "0x0",
                    "selector": "0x12345678",
                    "calldata": "0x12345678",
                    "reverted": False,
                    "storage": None,
                    "storage_support": "declared_only",
                }],
            }
            report["project_root_sha256"] = hashlib.sha256(str(root.resolve()).encode("utf-8")).hexdigest()
            artifact_path = audit / "trace.json"
            artifact_raw = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
            artifact_path.write_bytes(artifact_raw)
            audit_context.emit(
                "runtime-source-map-evidence",
                root,
                tool="source-mapping",
                status="completed",
                summary="test fixture source-map attestation",
                data={
                    "artifact_path": artifact_path.relative_to(root).as_posix(),
                    "report_sha256": hashlib.sha256(artifact_raw).hexdigest(),
                    "transaction_hash": "0x" + "aa" * 32,
                    "mapping_status": "SOURCE_MAPPING_RESOLVED",
                    "project_root_sha256": hashlib.sha256(str(root.resolve()).encode("utf-8")).hexdigest(),
                },
            )
            graph = runtime_trace_graph(root)
            edge = graph["edges"][0]
            self.assertEqual(edge["source_mapping"]["status"], "SOURCE_MAPPING_VERIFIED")
            self.assertEqual(edge["source_mapping"]["locations"][0]["line"], 1)

            # Copying an attested report to another path does not copy its journal
            # authority. A matching JSON body alone is not enough.
            copied_path = audit / "copied.json"
            copied_path.write_bytes(artifact_raw)
            copied_graph = runtime_trace_graph(root)
            mapped_edges = [item for item in copied_graph["edges"] if "source_mapping" in item]
            unmapped_edges = [item for item in copied_graph["edges"] if "source_mapping" not in item]
            self.assertEqual(len(mapped_edges), 1)
            self.assertEqual(len(unmapped_edges), 1)

            # Editing the original report without a new chained attestation
            # invalidates the content digest even if the JSON remains parseable.
            tampered = json.loads(artifact_path.read_text(encoding="utf-8"))
            tampered["frame_execution"]["0"]["program_counters"] = [0]
            artifact_path.write_text(json.dumps(tampered), encoding="utf-8")
            tampered_graph = runtime_trace_graph(root)
            self.assertFalse(any("source_mapping" in item for item in tampered_graph["edges"]))

            source_path.write_text(source + "// changed\n", encoding="utf-8")
            stale_graph = runtime_trace_graph(root)
            self.assertFalse(any("source_mapping" in item for item in stale_graph["edges"]))

    def test_runtime_graph_rejects_malformed_trace_without_guessing(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            audit = root / ".audit"
            audit.mkdir()
            (audit / "trace.json").write_text(json.dumps({
                "canonical_trace_events": [{
                    "seq": 1, "backend": "anvil-calltracer", "kind": "CALL",
                    "accessor": None, "account": None, "depth": 0, "value": "0x0",
                    "selector": None, "calldata": None, "reverted": False,
                    "storage": None, "storage_support": "declared_only",
                }]
            }), encoding="utf-8")
            graph = runtime_trace_graph(root)
        self.assertEqual(graph["status"], "RUNTIME_TRACE_UNAVAILABLE")
        self.assertEqual(graph["edges"], [])
        self.assertTrue(graph["rejected"])

    def test_combined_graph_keeps_ast_and_runtime_evidence_separate(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self._build_info(root)
            (root / ".audit").mkdir()
            graph = build_full_protocol_graph(root)
        self.assertEqual(graph["compiler_ast"]["status"], "AST_OBSERVED")
        self.assertEqual(graph["runtime_call_graph"]["status"], "RUNTIME_TRACE_UNAVAILABLE")
        self.assertEqual(graph["state_dependency_graph"]["status"], "AST_CANDIDATES")


if __name__ == "__main__":
    unittest.main()
