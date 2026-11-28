import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOWKEY = ROOT / "lowkey"
if str(LOWKEY) not in sys.path:
    sys.path.insert(0, str(LOWKEY))

from source_index import build_source_index
from source_explorer import build_explorer_model


class ProtocolIntelligenceSourceIntegrationTests(unittest.TestCase):
    def test_workflow_edges_and_dependencies_derive_from_real_solidity_source(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            src = root / "src"
            src.mkdir()
            (root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
            (src / "Vault.sol").write_text('''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IPriceOracle { function getPrice() external view returns (uint256); }
contract OracleV1 is IPriceOracle {
    function getPrice() external pure returns (uint256) { return 1; }
}
contract OracleV2 is IPriceOracle {
    function getPrice() external pure returns (uint256) { return 2; }
}
interface ITimelock {
    function schedule(bytes32 id, address target, uint256 value, bytes calldata data) external returns (bytes32);
    function execute(bytes32 id, address target, uint256 value, bytes calldata data) external payable returns (bytes memory);
}
interface IMultisig {
    function submitTransaction(address target, uint256 value, bytes calldata data) external returns (uint256);
}
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
}
contract Vault {
    IPriceOracle public oracle;
    IERC20 public token;
    mapping(address => uint256) public shares;
    uint256 public totalDeposits;
    address public owner;
    bytes32 public constant DEFAULT_ADMIN_ROLE = keccak256("DEFAULT_ADMIN_ROLE");
    mapping(bytes32 => mapping(address => bool)) private roles;
    ITimelock public timelock;
    IMultisig public multisig;
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    function deposit(uint256 amount) external {
        uint256 price = oracle.getPrice();
        _validate(amount, price);
        token.transferFrom(msg.sender, address(this), amount);
        shares[msg.sender] += amount;
        totalDeposits += amount;
    }
    function _validate(uint256 amount, uint256 price) internal pure {
        require(amount > 0 && price > 0, "bad input");
    }
    function withdraw(uint256 amount) external onlyOwner {
        require(shares[msg.sender] >= amount, "insufficient");
        shares[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }
    function approveToken(address spender, uint256 amount) external onlyOwner {
        token.approve(spender, amount);
    }
    function _checkRole(bytes32 role) internal view {
        require(roles[role][msg.sender], "missing role");
    }
    function roleWithdraw(uint256 amount) external {
        _checkRole(DEFAULT_ADMIN_ROLE);
        shares[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }
    function grantRole(bytes32 role, address account) external onlyOwner {
        roles[role][account] = true;
    }
    function revokeRole(bytes32 role, address account) external onlyOwner {
        roles[role][account] = false;
    }
    function scheduleUpgrade(address candidate) external onlyOwner {
        timelock.schedule(bytes32(0), candidate, 0, bytes(""));
    }
    function executeUpgrade(address candidate) external onlyOwner {
        timelock.execute(bytes32(0), candidate, 0, bytes(""));
    }
    function submitMultisigAction(address candidate) external {
        multisig.submitTransaction(candidate, 0, bytes(""));
    }
    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata) external { }
}
''', encoding="utf-8")
            index = build_source_index(root, use_cache=False)
            model = build_explorer_model(index, root=root)
            intelligence = model.get("protocol_intelligence") or {}
            workflows = intelligence.get("workflows") or []
            node_by_id = {node.get("id"): node for node in model.get("nodes", [])}
            deposit_id = next(
                node["id"] for node in model["nodes"]
                if node.get("type") == "function" and node.get("name") == "deposit"
            )
            deposit = next(item for item in workflows if item.get("root_function_id") == deposit_id)
            steps = deposit.get("steps") or []
            self.assertTrue(steps, "entrypoint workflow should be extracted from indexed source")
            self.assertTrue(any(step.get("file") == "src/Vault.sol" for step in steps))
            self.assertTrue(any(step.get("line") for step in steps))
            self.assertTrue(deposit.get("call_edge_ids"), "source-backed call relationships should be retained")
            self.assertEqual(deposit.get("kind"), "INTRA_TRANSACTION_EXECUTION_CANDIDATE")
            self.assertNotEqual(deposit.get("kind"), "RUNTIME_VERIFIED")
            self.assertTrue(node_by_id, "graph model should contain real indexed declarations")
            dependencies = intelligence.get("state_dependencies") or []
            self.assertTrue(any(item.get("state_id") == "state:shares" or "shares" in str(item) for item in dependencies))
            authority = intelligence.get("authority_relationships") or []
            self.assertTrue(any(item.get("modifier_name") == "onlyOwner" for item in authority))
            invariants = intelligence.get("invariant_candidates") or []
            self.assertTrue(any("shares" in str(item.get("state_label") or "").casefold() for item in invariants))
            self.assertTrue(all(not item.get("formal_verification") for item in invariants))
            asset_flows = intelligence.get("asset_flows") or []
            deposit_transfer = next(item for item in asset_flows if item.get("source_function") == "Vault.deposit(uint256)")
            self.assertEqual(deposit_transfer.get("kind"), "TOKEN_TRANSFER_ATTEMPT")
            self.assertEqual(deposit_transfer.get("method"), "transferFrom")
            self.assertEqual(deposit_transfer.get("direction"), "in")
            self.assertTrue(deposit_transfer.get("transfer_attempt"))
            self.assertFalse(deposit_transfer.get("runtime_verified"))
            self.assertTrue(deposit_transfer.get("related_accounting_write_edge_ids"))
            permissions = intelligence.get("token_permission_candidates") or []
            approval = next(item for item in permissions
                            if item.get("method") == "approve"
                            and item.get("function") == "Vault.approveToken(address,uint256)")
            self.assertEqual(approval.get("kind"), "TOKEN_PERMISSION_ATTEMPT_CANDIDATE")
            self.assertEqual(approval.get("spender_expression"), "spender")
            self.assertEqual(approval.get("amount_expression"), "amount")
            self.assertEqual(approval.get("status"), "PERMISSION_CALL_CANDIDATE_NOT_RUNTIME_VERIFIED")
            self.assertFalse(approval.get("runtime_verified"))
            self.assertEqual(sum(1 for item in permissions
                                 if item.get("function") == "Vault.approveToken(address,uint256)"), 1)
            branches = intelligence.get("branch_conditions") or []
            self.assertTrue(any("shares[msg.sender]" in item.get("expression", "") for item in branches))
            self.assertTrue(all(item.get("feasibility") == "NOT_ESTABLISHED" for item in branches))
            callbacks = intelligence.get("callback_pathways") or []
            self.assertTrue(any("tokensReceived" in item.get("callback_function_names", []) for item in callbacks))
            self.assertTrue(all(item.get("status") == "CALLBACK_NOT_RUNTIME_OBSERVED" for item in callbacks))
            reentrancy = intelligence.get("reentrancy_review_candidates") or []
            self.assertTrue(any(item.get("function") == "Vault.deposit(uint256)" for item in reentrancy))
            self.assertTrue(all(item.get("status") == "REENTRANCY_HYPOTHESIS_NOT_VERIFIED" for item in reentrancy))
            cross_contract = intelligence.get("cross_contract_call_candidates") or []
            oracle_call = next(item for item in cross_contract if item.get("method") == "getPrice")
            self.assertEqual(oracle_call.get("target_interface"), "IPriceOracle")
            self.assertEqual(oracle_call.get("implementation_resolution"), "UNRESOLVED")
            self.assertEqual(oracle_call.get("status"), "CROSS_CONTRACT_BOUNDARY_NOT_DEPLOYED_TARGET")
            candidate_names = {item.get("contract") for item in oracle_call.get("implementer_candidates", [])}
            self.assertTrue({"OracleV1", "OracleV2"}.issubset(candidate_names))
            self.assertFalse(oracle_call.get("runtime_verified"))
            self.assertTrue(any(item.get("method") == "getPrice" for item in deposit.get("cross_contract_call_candidates", [])))
            self.assertEqual(deposit.get("entry_actor", {}).get("kind"), "EXTERNAL_CALLER")
            self.assertEqual(deposit.get("step_ordering"), "BREADTH_FIRST_REACHABILITY_ONLY_NOT_SEQUENTIAL_EXECUTION")
            shares_invariant = next(item for item in invariants if "shares" in str(item.get("state_label") or "").casefold())
            self.assertTrue(shares_invariant.get("update_points"))
            self.assertTrue(shares_invariant.get("check_points"))
            self.assertTrue(all(point.get("edge_id") for point in shares_invariant.get("update_points", []) + shares_invariant.get("check_points", [])))
            explicit_authority = [item for item in authority if item.get("kind") == "EXPLICIT_AUTHORIZATION_CONDITION_CANDIDATE"]
            self.assertTrue(any("msg.sender == owner" in item.get("expression", "") for item in explicit_authority))

            # Multi-contract workflow fields are sourced from the same parsed
            # graph and explicitly distinguish static reachability from order.
            self.assertEqual(deposit.get("participating_contracts")[0].get("name"), "Vault")
            signature_labels = {item.get("qualified_signature") for item in deposit.get("function_signatures", [])}
            self.assertIn("Vault.deposit(uint256)", signature_labels)
            self.assertIn("Vault._validate(uint256,uint256)", signature_labels)
            self.assertTrue(deposit.get("failure_points"), "source require/revert evidence must be attached to workflows")
            self.assertEqual(deposit.get("exit_status"), "POSSIBLE_STATIC_TERMINAL_FUNCTIONS_NOT_EXECUTION_EXIT_PROOF")
            self.assertTrue(deposit.get("exit_candidates"))
            self.assertTrue(deposit.get("external_assumptions"))
            self.assertTrue(all(item.get("runtime_target_resolution") == "NOT_ESTABLISHED_FROM_SOURCE" for item in deposit.get("external_interactions", [])))

            authority_kinds = {item.get("kind") for item in authority}
            self.assertIn("CUSTOM_AUTHORIZATION_HELPER_CALL_CANDIDATE", authority_kinds)
            self.assertIn("ROLE_GRANT_STATE_TRANSITION_CANDIDATE", authority_kinds)
            self.assertIn("ROLE_REVOKE_STATE_TRANSITION_CANDIDATE", authority_kinds)
            self.assertIn("TIMELOCK_OPERATION_CANDIDATE", authority_kinds)
            self.assertIn("MULTISIG_OPERATION_CANDIDATE", authority_kinds)
            role_workflow = next(item for item in workflows if item.get("root_contract_id") and "roleWithdraw" in str(item.get("title")))
            self.assertTrue(any(item.get("kind") == "CUSTOM_AUTHORIZATION_HELPER_CALL_CANDIDATE" for item in role_workflow.get("authority_checks", [])))
            self.assertTrue(any("roles[role][msg.sender]" in item.get("expression", "") for item in explicit_authority))



if __name__ == "__main__":
    unittest.main()
