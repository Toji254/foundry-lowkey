import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOWKEY = ROOT / "lowkey"
if str(LOWKEY) not in sys.path:
    sys.path.insert(0, str(LOWKEY))

from protocol_intelligence import build_protocol_intelligence


class ProtocolIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.nodes = [
            {
                "id": "contract:vault", "type": "declaration", "kind": "contract",
                "label": "Vault", "name": "Vault", "declaration_kind": "contract",
                "file": "src/Vault.sol", "folder": "src", "contract_id": "contract:vault",
                "origin": "first-party",
            },
            {
                "id": "contract:oracle", "type": "declaration", "kind": "contract",
                "label": "IPriceOracle", "name": "IPriceOracle", "declaration_kind": "interface",
                "file": "src/IPriceOracle.sol", "folder": "src", "contract_id": "contract:oracle",
                "origin": "first-party",
            },
            {
                "id": "function:deposit", "type": "function", "kind": "function",
                "label": "Vault.deposit()", "qualified_name": "Vault.deposit()",
                "name": "deposit", "contract": "Vault", "contract_id": "contract:vault",
                "visibility": "external", "entrypoint": True, "file": "src/Vault.sol",
                "line": 10, "evidence": "STATIC_SOURCE", "origin": "first-party", "scope": "application",
            },
            {
                "id": "function:validate", "type": "function", "kind": "function",
                "label": "Vault._validateDeposit()", "qualified_name": "Vault._validateDeposit()",
                "name": "_validateDeposit", "contract": "Vault", "contract_id": "contract:vault",
                "visibility": "internal", "entrypoint": False, "file": "src/Vault.sol",
                "line": 20, "evidence": "STATIC_SOURCE", "origin": "first-party", "scope": "application",
            },
            {
                "id": "function:withdraw", "type": "function", "kind": "function",
                "label": "Vault.withdraw()", "qualified_name": "Vault.withdraw()",
                "name": "withdraw", "contract": "Vault", "contract_id": "contract:vault",
                "visibility": "external", "entrypoint": True, "file": "src/Vault.sol",
                "line": 40, "evidence": "STATIC_SOURCE", "origin": "first-party", "scope": "application",
            },
            {
                "id": "function:oracle", "type": "function", "kind": "function",
                "label": "IPriceOracle.getPrice()", "qualified_name": "IPriceOracle.getPrice()",
                "name": "getPrice", "contract": "IPriceOracle", "contract_id": "contract:oracle",
                "visibility": "external", "entrypoint": True, "file": "src/IPriceOracle.sol",
                "line": 4, "evidence": "STATIC_SOURCE", "origin": "first-party", "scope": "application",
            },
            {
                "id": "state:shares", "type": "state", "kind": "mapping",
                "label": "shares", "name": "shares", "contract": "Vault",
                "contract_id": "contract:vault", "file": "src/Vault.sol", "line": 7,
                "type_text": "mapping(address => uint256)", "origin": "first-party", "scope": "application",
            },
            {
                "id": "state:debt", "type": "state", "kind": "state_variable",
                "label": "totalDebt", "name": "totalDebt", "contract": "Vault",
                "contract_id": "contract:vault", "file": "src/Vault.sol", "line": 8,
                "type_text": "uint256", "origin": "first-party", "scope": "application",
            },
        ]
        self.edges = [
            {
                "id": "edge:deposit-validate", "source": "function:deposit", "target": "function:validate",
                "kind": "CALLS", "resolution": "DIRECT", "evidence": "SOLC_AST",
                "file": "src/Vault.sol", "line": 12,
            },
            {
                "id": "edge:validate-oracle", "source": "function:validate", "target": "function:oracle",
                "kind": "EXTERNAL_CALL", "resolution": "UNRESOLVED", "evidence": "STATIC_SOURCE",
                "file": "src/Vault.sol", "line": 21, "method": "getPrice",
            },
            {
                "id": "edge:deposit-write-shares", "source": "function:deposit", "target": "state:shares",
                "kind": "WRITES", "resolution": "DIRECT", "evidence": "STATIC_SOURCE",
                "file": "src/Vault.sol", "line": 13,
            },
            {
                "id": "edge:validate-read-debt", "source": "function:validate", "target": "state:debt",
                "kind": "READS", "resolution": "DIRECT", "evidence": "STATIC_SOURCE",
                "file": "src/Vault.sol", "line": 22,
            },
            {
                "id": "edge:withdraw-read-shares", "source": "function:withdraw", "target": "state:shares",
                "kind": "READS", "resolution": "DIRECT", "evidence": "STATIC_SOURCE",
                "file": "src/Vault.sol", "line": 42,
            },
            {
                "id": "edge:withdraw-write-shares", "source": "function:withdraw", "target": "state:shares",
                "kind": "WRITES", "resolution": "DIRECT", "evidence": "STATIC_SOURCE",
                "file": "src/Vault.sol", "line": 43,
            },
        ]
        self.result = build_protocol_intelligence(
            project_name="example-protocol",
            nodes=self.nodes,
            edges=self.edges,
            groups=[{
                "id": "group:src", "label": "src", "folder": "src", "declarations": ["contract:vault", "contract:oracle"],
                "functions": 4, "storage": 2,
            }],
            overview_edges=[],
            inventory={
                "complete": False, "files_inspected": 2, "files_discovered": 3,
                "uninspected": [{"path": "src/Skipped.sol", "phase": "parse", "error": "unavailable"}],
                "excluded_directories": [],
            },
            summary={"declarations": 2, "functions": 4, "files": 2, "ast": {"available": True}},
            runtime_trace={"streams": 0, "observations": 0, "source_join": "UNAVAILABLE"},
        )

    def test_protocol_brief_explains_scope_and_marks_roles_as_inferred(self):
        brief = self.result["protocol_brief"]
        self.assertEqual(brief["project_name"], "example-protocol")
        self.assertIn("2 indexed contract declarations", brief["summary"])
        self.assertEqual(brief["purpose_status"], "INFERRED_FROM_SOURCE_IDENTIFIERS")
        self.assertTrue(any(role["id"] == "asset-custody" for role in brief["roles"]))
        self.assertEqual(brief["coverage"]["complete"], False)
        self.assertEqual(brief["coverage"]["files_discovered"], 3)
        self.assertIn("README content is not required", " ".join(brief["limitations"]))

    def test_protocol_brief_uses_code_area_names_not_directory_paths(self):
        brief = self.result["protocol_brief"]
        area = next(item for item in brief["source_areas"] if item["id"] == "group:src")
        self.assertEqual(area["label"], "Core contracts")
        self.assertNotIn("/", area["label"])
        self.assertNotIn("folder", area)

    def test_component_connections_exclude_file_paths_and_low_level_type_links(self):
        overview_edges = [
            {"id": "contract-call", "source": "contract:vault", "target": "contract:oracle",
             "kind": "EXTERNAL_CALL", "label": "EXTERNAL CALL", "count": 1,
             "resolution": "UNRESOLVED", "examples": []},
            {"id": "type-use", "source": "contract:vault", "target": "state:shares",
             "kind": "USES_TYPE", "label": "USES TYPE", "count": 1,
             "resolution": "DIRECT", "examples": []},
            {"id": "file-import", "source": "file:src/Vault.sol", "target": "file:src/IPriceOracle.sol",
             "kind": "IMPORTS", "label": "IMPORTS", "count": 1,
             "resolution": "DIRECT", "examples": []},
        ]
        result = build_protocol_intelligence(
            project_name="example-protocol", nodes=self.nodes, edges=self.edges,
            groups=[{"id": "group:src", "label": "src", "folder": "src",
                     "declarations": ["contract:vault", "contract:oracle"], "functions": 4, "storage": 2}],
            overview_edges=overview_edges,
            inventory={"complete": True, "files_inspected": 2, "files_discovered": 2,
                       "uninspected": [], "excluded_directories": []},
            summary={"declarations": 2, "functions": 4, "files": 2},
            runtime_trace={"streams": 0, "observations": 0},
        )
        connections = result["protocol_brief"]["component_connections"]
        self.assertEqual([item["kind"] for item in connections], ["EXTERNAL_CALL"])
        self.assertEqual(connections[0]["source_label"], "Vault")
        self.assertEqual(connections[0]["target_label"], "IPriceOracle")
        self.assertNotIn("/", connections[0]["source_label"])
        self.assertNotIn("/", connections[0]["target_label"])

    def test_entrypoint_workflow_follows_resolved_internal_calls_and_stops_at_external_boundary(self):
        workflows = {item["root_function_id"]: item for item in self.result["workflows"]}
        deposit = workflows["function:deposit"]
        step_ids = {step["function_id"] for step in deposit["steps"]}
        self.assertIn("function:validate", step_ids)
        self.assertNotIn("function:oracle", step_ids)
        self.assertIn("edge:validate-oracle", deposit["call_edge_ids"])
        self.assertIn("edge:deposit-validate", deposit["call_edge_ids"])
        self.assertEqual(deposit["kind"], "INTRA_TRANSACTION_EXECUTION_CANDIDATE")
        self.assertIn("static execution candidate", " ".join(deposit["limitations"]).lower())

    def test_shared_storage_creates_cross_entrypoint_dependency_and_candidate_journey(self):
        dependencies = self.result["state_dependencies"]
        shares = next(item for item in dependencies if item["state_id"] == "state:shares")
        self.assertEqual(set(shares["writer_entrypoint_ids"]), {"function:deposit", "function:withdraw"})
        self.assertEqual(set(shares["reader_entrypoint_ids"]), {"function:withdraw"})
        self.assertEqual(shares["sequence_status"], "NOT_ESTABLISHED_FROM_STATIC_SOURCE")

        journeys = self.result["candidate_multi_transaction_journeys"]
        self.assertTrue(any(
            item["producer_entrypoint_id"] == "function:deposit"
            and item["consumer_entrypoint_id"] == "function:withdraw"
            for item in journeys
        ))
        self.assertTrue(all(item["sequence_status"] == "ORDER_NOT_PROVEN" for item in journeys))

    def test_cross_workflow_lead_is_a_review_signal_not_a_vulnerability(self):
        leads = self.result["workflow_review_leads"]
        shared = next(item for item in leads if item["kind"] == "CROSS_ENTRYPOINT_SHARED_STATE")
        self.assertEqual(shared["priority"], "REVIEW")
        self.assertIn("not proof", " ".join(shared["limitations"]).lower())
        self.assertNotIn("confirmed vulnerability", shared["label"].lower())

    def test_interface_declarations_are_not_treated_as_executable_entrypoint_workflows(self):
        root_ids = {item["root_function_id"] for item in self.result["workflows"]}
        self.assertNotIn("function:oracle", root_ids)

    def test_runtime_observations_preserve_operation_kind_and_trace_context(self):
        runtime_edge = {
            "id": "runtime:1",
            "source": "runtime-address:0x" + "1" * 40,
            "target": "runtime-address:0x" + "2" * 40,
            "kind": "RUNTIME_CALL_OBSERVED",
            "evidence": "RUNTIME_TRACE",
            "call_kind": "DELEGATECALL",
            "details": {
                "runtime_operation": "DELEGATECALL",
                "selector": "0x12345678",
                "depth": 2,
                "backend": "anvil",
                "reverted": False,
                "run_id": "run-1",
                "artifact": "out/Vault.json",
                "stream": "stream-1",
                "seq": 7,
                "transaction_hash": "0x" + "a" * 64,
            },
        }
        result = build_protocol_intelligence(
            project_name="example-protocol",
            nodes=self.nodes,
            edges=self.edges + [runtime_edge],
            groups=[],
            overview_edges=[],
            inventory={"complete": True},
            summary={"declarations": 2, "functions": 4, "files": 2},
            runtime_trace={"streams": 1, "observations": 1, "source_join": "UNAVAILABLE"},
        )
        observation = next(item for item in result["runtime_observations"] if item["id"].startswith("runtime-observation:"))
        self.assertEqual(observation["operation_kind"], "DELEGATECALL")
        self.assertEqual(observation["selector"], "0x12345678")
        self.assertEqual(observation["depth"], 2)
        self.assertFalse(observation["reverted"])
        self.assertEqual(observation["sequence"], 7)
        self.assertFalse(observation["source_node_resolved"])

    def test_workflow_ids_are_deterministic(self):
        again = build_protocol_intelligence(
            project_name="example-protocol",
            nodes=self.nodes,
            edges=self.edges,
            groups=[],
            overview_edges=[],
            inventory={"complete": False},
            summary={"declarations": 2, "functions": 4, "files": 2},
            runtime_trace={"streams": 0, "observations": 0},
        )
        first = {item["root_function_id"]: item["id"] for item in self.result["workflows"]}
        second = {item["root_function_id"]: item["id"] for item in again["workflows"]}
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
