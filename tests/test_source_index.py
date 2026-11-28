import pathlib
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
LOWKEY = ROOT / "lowkey"
if str(LOWKEY) not in sys.path:
    sys.path.insert(0, str(LOWKEY))

from source_index import build_source_index, find_symbols


class SourceIndexTests(unittest.TestCase):
    def write(self, root: pathlib.Path, relative: str, content: str) -> pathlib.Path:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        root = pathlib.Path(temporary.name)
        self.write(root, "foundry.toml", '[profile.default]\nsrc = "src"\n')
        self.write(
            root,
            "src/IERC20.sol",
            """
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transfer(address to, uint256 amount) external returns (bool);
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
            }
            """,
        )
        self.write(
            root,
            "src/SafeERC20.sol",
            """
            pragma solidity ^0.8.20;
            import "./IERC20.sol";
            library SafeERC20 {
                function safeTransfer(IERC20 token, address to, uint256 amount) internal {
                    token.transfer(to, amount);
                }
            }
            """,
        )
        self.write(
            root,
            "src/NameA.sol",
            """
            pragma solidity ^0.8.20;
            abstract contract NameA {
                function select(uint256 value) internal virtual returns (uint256);
                function resolve(uint256 value) internal virtual returns (uint256);
            }
            """,
        )
        self.write(
            root,
            "src/NameB.sol",
            """
            pragma solidity ^0.8.20;
            abstract contract NameB {
                function select(address value) internal virtual returns (uint256);
                function resolve(uint256 value) internal virtual returns (uint256);
            }
            """,
        )
        self.write(
            root,
            "src/Multi.sol",
            """
            pragma solidity ^0.8.20;
            import "./NameA.sol";
            import "./NameB.sol";
            abstract contract Multi is NameA, NameB {
                function invoke() external view returns (uint256) {
                    return select(msg.sender);
                }
                function invokeAmbiguous(uint256 value) external view returns (uint256) {
                    return resolve(value);
                }
            }
            """,
        )
        self.write(
            root,
            "src/BaseVault.sol",
            """
            pragma solidity ^0.8.20;
            abstract contract BaseVault {
                address internal owner;
                modifier onlyOwner() { require(msg.sender == owner); _; }
                function health() internal virtual returns (uint256) { return 1; }
            }
            """,
        )
        self.write(
            root,
            "src/Vault.sol",
            """
            pragma solidity ^0.8.20;
            import "./IERC20.sol";
            import "./BaseVault.sol";
            import "./SafeERC20.sol";

            contract Vault is BaseVault {
                using SafeERC20 for IERC20;
                enum Status { Open, Closed }
                struct Position {
                    address owner;
                    uint256 debt;
                    Status status;
                }

                mapping(address => mapping(uint256 => Position)) public positions;
                IERC20 public token;
                Status public status;
                uint256 public totalDeposits = 1;
                address payable public treasury;
                uint256 internal guard;
                uint256[] public amounts;
                function(uint256) external callback;

                event Deposited(address indexed who, uint256 amount);
                event Withdrawn(address indexed who, uint256 amount);
                error Unauthorized(address caller);
                modifier nonReentrant() { guard += 1; _; }

                function health() internal override returns (uint256) { return 2; }

                function setOwner(address next) external onlyOwner {
                    owner = next;
                }

                function deposit() external payable {
                    positions[msg.sender][1].debt += msg.value;
                    emit Deposited(msg.sender, msg.value);
                }

                function withdraw(uint256 amount) external onlyOwner nonReentrant {
                    _update(msg.sender, amount);
                    token.safeTransfer(msg.sender, amount);
                    (bool ok,) = msg.sender.call{value: amount}("");
                    require(ok);
                    emit Withdrawn(msg.sender, amount);
                }

                function _update(address user, uint256 amount) internal {
                    positions[user][1].debt -= amount;
                }

                function _updateViaAlias(address user, uint256 amount) internal {
                    Position storage p = positions[user][1];
                    p.debt += amount;
                }

                function getPosition(address user) external view returns (uint256) {
                    return positions[user][1].debt;
                }

                function transferDirect(address to, uint256 amount) external {
                    token.transfer(to, amount);
                }

                function externalTransferFrom(address from, address to, uint256 amount) external {
                    token.transferFrom(from, to, amount);
                }

                function pullTokenIn(address from, uint256 amount) external {
                    token.transferFrom(from, address(this), amount);
                }

                function sendNative(uint256 amount) external {
                    treasury.transfer(amount);
                }

                function revertWithCustomError() external {
                    revert Unauthorized(msg.sender);
                }

                function typeCast(uint256 value) external pure returns (uint256) {
                    return uint256(value);
                }

                function invokeCallback(function(uint256) external cb, uint256 value) external {
                    cb(value);
                }

                function invokeStoredCallback(uint256 value) external {
                    callback(value);
                }

                function setCallback(function(uint256) external cb) external {
                    callback = cb;
                }

                function updateArray(uint256 value) external {
                    amounts.push(value);
                }

                function removeArrayItem() external {
                    amounts.pop();
                }

                function rawStorageWrite() external {
                    assembly {
                        sstore(0, 1)
                        sstore(positions.slot, 1)
                        tstore(1, 2)
                        let target := 0
                        call(gas(), target, 0, 0, 0, 0, 0)
                        selfdestruct(target)
                    }
                }

                function overloaded(uint256 value) internal pure returns (uint256) {
                    return value;
                }

                function overloaded(address value) internal pure returns (address) {
                    return value;
                }

                function testOverload() external {
                    overloaded(uint256(1));
                }

                function commentedOnly() external view {
                    // fakeCall(); positions[msg.sender][1] = Position(msg.sender, 1);
                }

                function localShadow() external pure returns (uint256) {
                    uint256 positions = 7;
                    return positions;
                }

                function structCast() external pure returns (Position memory) {
                    return Position(address(0), 1);
                }

                function abiEncoding(address who) external pure returns (bytes memory) {
                    return abi.encode(who);
                }
            }
            """,
        )
        return temporary, root

    def test_indexes_contract_functions_mapping_and_struct_fields(self):
        temporary, root = self.fixture()
        try:
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        self.assertEqual(index["parser"], "LEXICAL")
        self.assertEqual(index["summary"]["contracts"], 7)
        self.assertTrue(find_symbols(index, "Vault"))
        self.assertEqual(
            len(find_symbols(index, "Vault.withdraw(uint256)")),
            1,
        )
        mapping = find_symbols(index, "Vault.positions")
        self.assertEqual(len(mapping), 1)
        self.assertEqual(mapping[0]["kind"], "mapping")
        self.assertIn("mapping(uint256 => Position)", mapping[0]["type"])
        self.assertEqual(mapping[0]["mapping_keys"], ["address", "uint256"])
        self.assertEqual(mapping[0]["mapping_value_type"], "Position")
        self.assertIsNone(mapping[0].get("initializer"))
        self.assertFalse(any(edge["kind"] == "INITIALIZES" and edge["to"] == mapping[0]["id"] for edge in index["edges"]))
        total_deposits = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.totalDeposits")
        self.assertEqual(total_deposits.get("initializer"), "1")
        self.assertTrue(any(edge["kind"] == "INITIALIZES" and edge["to"] == total_deposits["id"] for edge in index["edges"]))
        self.assertTrue(find_symbols(index, "Vault.Position.debt"))
        self.assertTrue(find_symbols(index, "Vault.Status"))
        self.assertTrue(find_symbols(index, "Vault.Status.Open"))
        status_enum = find_symbols(index, "Vault.Status")[0]
        status_field = find_symbols(index, "Vault.Position.status")[0]
        status_state = find_symbols(index, "Vault.status")[0]
        self.assertTrue(any(edge["kind"] == "USES_TYPE" and edge["from"] == status_field["id"] and edge["to"] == status_enum["id"] for edge in index["edges"]))
        self.assertTrue(any(edge["kind"] == "USES_TYPE" and edge["from"] == status_state["id"] and edge["to"] == status_enum["id"] for edge in index["edges"]))

    def test_direct_calls_storage_access_modifiers_and_events_are_linked(self):
        temporary, root = self.fixture()
        try:
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        nodes = {item["id"]: item for item in index["nodes"]}
        functions = {item.get("qualified_name"): item["id"] for item in index["nodes"] if item.get("kind") == "function"}
        withdraw_id = functions["Vault.withdraw(uint256)"]
        update_id = functions["Vault._update(address,uint256)"]
        edges = index["edges"]

        self.assertTrue(any(edge["kind"] == "CALLS" and edge["from"] == withdraw_id and edge["to"] == update_id for edge in edges))
        library_functions = [item for item in index["nodes"] if item.get("qualified_name") == "SafeERC20.safeTransfer(IERC20,address,uint256)"]
        self.assertEqual(len(library_functions), 1)
        self.assertTrue(any(edge["kind"] == "CALLS" and edge["from"] == withdraw_id and edge["to"] == library_functions[0]["id"] and edge.get("call_kind") == "using-for extension" for edge in edges))
        direct_transfer = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.transferDirect(address,uint256)")
        interface_transfer = next(item for item in index["nodes"] if item.get("qualified_name") == "IERC20.transfer(address,uint256)")
        external_edge = next(edge for edge in edges if edge["kind"] == "EXTERNAL_CALL" and edge["from"] == direct_transfer["id"] and edge["to"] == interface_transfer["id"])
        self.assertEqual(external_edge["resolution"], "DIRECT")
        self.assertEqual(external_edge["implementation_resolution"], "UNRESOLVED")
        self.assertTrue(any(edge["kind"] == "APPLIES_MODIFIER" and edge["from"] == withdraw_id for edge in edges))
        guard_state = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.guard")
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["to"] == guard_state["id"] and edge["resolution"] == "DIRECT" for edge in edges if nodes.get(edge["from"], {}).get("kind") == "modifier"))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == withdraw_id and edge["to"] == guard_state["id"] and edge["resolution"] == "INFERRED" for edge in edges))
        self.assertTrue(any(edge["kind"] == "APPLIES_MODIFIER" and edge["from"] == withdraw_id and edge["resolution"] == "INFERRED" for edge in edges if nodes.get(edge["to"], {}).get("name") == "onlyOwner"))
        owner_setter = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.setOwner(address)")
        owner_state = next(item for item in index["nodes"] if item.get("qualified_name") == "BaseVault.owner")
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == owner_setter["id"] and edge["to"] == owner_state["id"] and edge["resolution"] == "INFERRED" for edge in edges))
        health_override = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.health()")
        base_health = next(item for item in index["nodes"] if item.get("qualified_name") == "BaseVault.health()")
        self.assertTrue(any(edge["kind"] == "OVERRIDES" and edge["from"] == health_override["id"] and edge["to"] == base_health["id"] for edge in edges))
        self.assertTrue(any(edge["kind"] == "EMITS" and edge["from"] == withdraw_id for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == update_id for edge in edges))
        self.assertFalse(any(edge["kind"] == "CALLS" and edge.get("to") == "function-name:Vault.Deposited" for edge in edges))
        revert_func = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.revertWithCustomError()")
        custom_error = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.Unauthorized")
        self.assertTrue(any(edge["kind"] == "REVERTS" and edge["from"] == revert_func["id"] and edge["to"] == custom_error["id"] for edge in edges))
        cast_func = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.typeCast(uint256)")
        self.assertFalse(any(edge["kind"] == "CALLS" and edge["from"] == cast_func["id"] and edge.get("to") == "function-name:Vault.uint256" for edge in edges))
        debt_field = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.Position.debt")
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == update_id and edge["to"] == debt_field["id"] for edge in edges))
        alias_function = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault._updateViaAlias(address,uint256)")
        positions_node = find_symbols(index, "Vault.positions")[0]
        self.assertTrue(any(edge["kind"] == "ALIASES_STORAGE" and edge["from"] == alias_function["id"] and edge["to"] == positions_node["id"] and edge.get("alias") == "p" and edge.get("keys") == ["user", "1"] for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == alias_function["id"] and edge["to"] == debt_field["id"] and edge.get("alias") == "p" for edge in edges))
        self.assertTrue(any(
            edge["kind"] == "WRITES" and edge["from"] == alias_function["id"]
            and edge.get("access_path") == "positions[user][1].debt"
            and edge.get("evidence") == "STORAGE_ALIAS_RESOLUTION"
            for edge in edges
        ))
        self.assertTrue(any(edge["kind"] == "READS" and nodes.get(edge["from"], {}).get("name") == "getPosition" for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == withdraw_id and edge["resolution"] == "INFERRED" for edge in edges))

    def test_multiple_inheritance_overload_resolution_and_true_ambiguity(self):
        temporary, root = self.fixture()
        try:
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        multi_invoke = find_symbols(index, "Multi.invoke()")[0]
        edge = next(
            item for item in index["edges"]
            if item["kind"] == "CALLS" and item["from"] == multi_invoke["id"]
            and item.get("to") == next(
                node["id"] for node in index["nodes"]
                if node.get("qualified_name") == "NameB.select(address)"
            )
        )
        self.assertEqual(edge["resolution"], "INFERRED")
        self.assertEqual(edge.get("dispatch"), "VIRTUAL")
        ambiguous_function = find_symbols(index, "Multi.invokeAmbiguous(uint256)")[0]
        ambiguous_edge = next(
            item for item in index["edges"]
            if item["kind"] == "CALLS" and item["from"] == ambiguous_function["id"]
            and item.get("symbol") == "resolve"
        )
        self.assertEqual(ambiguous_edge["resolution"], "AMBIGUOUS")
        ambiguous_targets = {
            item["id"] for item in index["nodes"]
            if item.get("qualified_name") in {"NameA.resolve(uint256)", "NameB.resolve(uint256)"}
        }
        self.assertEqual(set(ambiguous_edge["candidates"]), ambiguous_targets)
        self.assertGreaterEqual(index["summary"]["ambiguous"], 1)

    def test_assembly_erc20_approve_is_an_allowance_operation_not_an_asset_transfer(self):
        temporary, root = self.fixture()
        try:
            self.write(
                root,
                "src/AssemblyApproval.sol",
                """
                pragma solidity ^0.8.20;
                interface IERC20 {
                    function approve(address spender, uint256 value) external returns (bool);
                }
                library SafeERC20 {
                    function _safeApprove(IERC20 token, address spender, uint256 value) internal returns (bool success) {
                        bytes4 selector = IERC20.approve.selector;
                        assembly ("memory-safe") {
                            let fmp := mload(0x40)
                            mstore(0x00, selector)
                            mstore(0x04, and(spender, shr(96, not(0))))
                            mstore(0x24, value)
                            success := call(gas(), token, 0, 0x00, 0x44, 0x00, 0x20)
                            mstore(0x40, fmp)
                        }
                    }
                }
                contract ApprovalVault {
                    using SafeERC20 for IERC20;
                    function setSpender(IERC20 token, address spender, uint256 value) external returns (bool) {
                        return token._safeApprove(spender, value);
                    }
                    function approveDirect(IERC20 token, address spender, uint256 value) external {
                        token.approve(spender, value);
                    }
                }
                """,
            )
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        helper = find_symbols(index, "SafeERC20._safeApprove(IERC20,address,uint256)")[0]
        direct = find_symbols(index, "ApprovalVault.approveDirect(IERC20,address,uint256)")[0]
        approve_decl = find_symbols(index, "IERC20.approve(address,uint256)")[0]
        helper_flows = [
            edge for edge in index["edges"]
            if edge.get("kind") == "ASSET_FLOW" and edge.get("from") == helper["id"]
        ]
        approval = next(edge for edge in helper_flows if edge.get("status") == "APPROVAL_ATTEMPT")
        self.assertEqual(approval.get("operation_kind"), "TOKEN_APPROVAL")
        self.assertEqual(approval.get("direction"), "allowance")
        self.assertEqual(approval.get("method"), "approve")
        self.assertEqual(approval.get("spender"), "spender")
        self.assertEqual(approval.get("amount"), "value")
        self.assertEqual(approval.get("native_value"), "0")
        self.assertEqual(approval.get("selector"), "IERC20.approve.selector")
        self.assertFalse(any(edge.get("status") == "ASSEMBLY_UNRESOLVED" for edge in helper_flows))

        decoded_call = next(
            edge for edge in index["edges"]
            if edge.get("kind") == "EXTERNAL_CALL" and edge.get("from") == helper["id"]
            and edge.get("method") == "approve"
        )
        self.assertEqual(decoded_call["to"], approve_decl["id"])
        self.assertEqual(decoded_call["resolution"], "INFERRED")
        self.assertEqual(decoded_call.get("call_kind"), "typed-token-interface-call")
        self.assertEqual(decoded_call.get("native_value"), "0")
        self.assertEqual(decoded_call.get("spender"), "spender")
        self.assertEqual(decoded_call.get("amount"), "value")

        direct_approval = next(
            edge for edge in index["edges"]
            if edge.get("kind") == "ASSET_FLOW" and edge.get("from") == direct["id"]
            and edge.get("status") == "APPROVAL_ATTEMPT"
        )
        self.assertEqual(direct_approval.get("operation_kind"), "TOKEN_APPROVAL")
        self.assertEqual(direct_approval.get("spender"), "spender")
        self.assertEqual(direct_approval.get("amount"), "value")
        self.assertEqual(direct_approval.get("direction"), "allowance")

    def test_erc721_and_erc1155_approvals_and_transfers_keep_standard_specific_arguments(self):
        temporary, root = self.fixture()
        try:
            self.write(
                root,
                "src/NFTAssets.sol",
                """
                pragma solidity ^0.8.20;
                interface IERC721 {
                    function approve(address spender, uint256 tokenId) external;
                    function safeTransferFrom(address from, address to, uint256 tokenId) external;
                }
                interface IERC1155 {
                    function setApprovalForAll(address operator, bool approved) external;
                    function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes calldata data) external;
                    function safeBatchTransferFrom(address from, address to, uint256[] calldata ids, uint256[] calldata amounts, bytes calldata data) external;
                }
                contract AssetVault {
                    function approveNft(IERC721 nft, address spender, uint256 tokenId) external {
                        nft.approve(spender, tokenId);
                    }
                    function transferNft(IERC721 nft, address from, address to, uint256 tokenId) external {
                        nft.safeTransferFrom(from, to, tokenId);
                    }
                    function approveOperator(IERC1155 multi, address operator, bool approved) external {
                        multi.setApprovalForAll(operator, approved);
                    }
                    function move1155(IERC1155 multi, address from, address to, uint256 id, uint256 amount) external {
                        multi.safeTransferFrom(from, to, id, amount, "");
                    }
                    function batch1155(IERC1155 multi, address from, address to, uint256[] calldata ids, uint256[] calldata amounts) external {
                        multi.safeBatchTransferFrom(from, to, ids, amounts, "");
                    }
                }
                """,
            )
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        def asset_edge(function_name):
            function = find_symbols(index, function_name)[0]
            return next(
                edge for edge in index["edges"]
                if edge.get("kind") == "ASSET_FLOW" and edge.get("from") == function["id"]
            )

        nft_approval = asset_edge("AssetVault.approveNft(IERC721,address,uint256)")
        self.assertEqual(nft_approval.get("asset"), "erc721")
        self.assertEqual(nft_approval.get("operation_kind"), "NFT_APPROVAL")
        self.assertEqual(nft_approval.get("direction"), "nft-approval")
        self.assertEqual(nft_approval.get("spender"), "spender")
        self.assertEqual(nft_approval.get("token_id"), "tokenId")
        self.assertEqual(nft_approval.get("amount"), "")

        nft_transfer = asset_edge("AssetVault.transferNft(IERC721,address,address,uint256)")
        self.assertEqual(nft_transfer.get("asset"), "erc721")
        self.assertEqual(nft_transfer.get("operation_kind"), "ERC721_TRANSFER")
        self.assertEqual(nft_transfer.get("sender"), "from")
        self.assertEqual(nft_transfer.get("recipient"), "to")
        self.assertEqual(nft_transfer.get("token_id"), "tokenId")
        self.assertEqual(nft_transfer.get("amount"), "")

        operator_approval = asset_edge("AssetVault.approveOperator(IERC1155,address,bool)")
        self.assertEqual(operator_approval.get("asset"), "erc1155")
        self.assertEqual(operator_approval.get("operation_kind"), "NFT_OPERATOR_APPROVAL")
        self.assertEqual(operator_approval.get("direction"), "operator-approval")
        self.assertEqual(operator_approval.get("spender"), "operator")
        self.assertEqual(operator_approval.get("approved"), "approved")

        multi_transfer = asset_edge("AssetVault.move1155(IERC1155,address,address,uint256,uint256)")
        self.assertEqual(multi_transfer.get("asset"), "erc1155")
        self.assertEqual(multi_transfer.get("operation_kind"), "ERC1155_TRANSFER")
        self.assertEqual(multi_transfer.get("token_id"), "id")
        self.assertEqual(multi_transfer.get("amount"), "amount")
        self.assertEqual(multi_transfer.get("sender"), "from")
        self.assertEqual(multi_transfer.get("recipient"), "to")

        batch_transfer = asset_edge("AssetVault.batch1155(IERC1155,address,address,uint256[],uint256[])")
        self.assertEqual(batch_transfer.get("asset"), "erc1155")
        self.assertEqual(batch_transfer.get("operation_kind"), "ERC1155_BATCH_TRANSFER")
        self.assertEqual(batch_transfer.get("token_ids"), "ids")
        self.assertEqual(batch_transfer.get("amounts"), "amounts")

    def test_typed_erc20_erc721_and_erc1155_mint_burn_are_not_normal_transfers(self):
        temporary, root = self.fixture()
        try:
            self.write(
                root,
                "src/SupplyOperations.sol",
                """
                pragma solidity ^0.8.20;
                interface IERC20 { function transfer(address to, uint256 amount) external returns (bool); }
                interface IERC721 { function safeTransferFrom(address from, address to, uint256 tokenId) external; }
                interface IERC1155 { function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes calldata data) external; }
                interface IERC20Mintable is IERC20 {
                    function mint(address to, uint256 amount) external;
                    function burn(uint256 amount) external;
                    function burnFrom(address from, uint256 amount) external;
                }
                interface IERC721Mintable is IERC721 {
                    function safeMint(address to, uint256 tokenId) external;
                    function burn(uint256 tokenId) external;
                }
                interface IERC1155Mintable is IERC1155 {
                    function mint(address to, uint256 id, uint256 amount, bytes calldata data) external;
                    function mintBatch(address to, uint256[] calldata ids, uint256[] calldata amounts, bytes calldata data) external;
                    function burn(address from, uint256 id, uint256 amount) external;
                    function burnBatch(address from, uint256[] calldata ids, uint256[] calldata amounts) external;
                    function _burnBatch(address from, uint256[] calldata ids, uint256[] calldata amounts) external;
                }
                contract SupplyManager {
                    function mint20(IERC20Mintable token, address to, uint256 amount) external { token.mint(to, amount); }
                    function burn20(IERC20Mintable token, address from, uint256 amount) external { token.burnFrom(from, amount); }
                    function mint721(IERC721Mintable token, address to, uint256 tokenId) external { token.safeMint(to, tokenId); }
                    function burn721(IERC721Mintable token, uint256 tokenId) external { token.burn(tokenId); }
                    function mint1155(IERC1155Mintable token, address to, uint256 id, uint256 amount) external { token.mint(to, id, amount, ""); }
                    function mint1155Batch(IERC1155Mintable token, address to, uint256[] calldata ids, uint256[] calldata amounts) external { token.mintBatch(to, ids, amounts, ""); }
                    function burn1155(IERC1155Mintable token, address from, uint256 id, uint256 amount) external { token.burn(from, id, amount); }
                    function burn1155Batch(IERC1155Mintable token, address from, uint256[] calldata ids, uint256[] calldata amounts) external { token.burnBatch(from, ids, amounts); }
                    function burn1155BatchInternalName(IERC1155Mintable token, address from, uint256[] calldata ids, uint256[] calldata amounts) external { token._burnBatch(from, ids, amounts); }
                }
                """,
            )
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        def asset_edge(signature):
            function = find_symbols(index, signature)[0]
            return next(
                edge for edge in index["edges"]
                if edge.get("kind") == "ASSET_FLOW" and edge.get("from") == function["id"]
            )

        mint20 = asset_edge("SupplyManager.mint20(IERC20Mintable,address,uint256)")
        self.assertEqual((mint20.get("operation_kind"), mint20.get("status"), mint20.get("recipient"), mint20.get("amount")),
                         ("TOKEN_MINT", "MINT_ATTEMPT", "to", "amount"))
        burn20 = asset_edge("SupplyManager.burn20(IERC20Mintable,address,uint256)")
        self.assertEqual((burn20.get("operation_kind"), burn20.get("status"), burn20.get("sender"), burn20.get("amount")),
                         ("TOKEN_BURN", "BURN_ATTEMPT", "from", "amount"))

        mint721 = asset_edge("SupplyManager.mint721(IERC721Mintable,address,uint256)")
        self.assertEqual((mint721.get("operation_kind"), mint721.get("token_id"), mint721.get("recipient")),
                         ("ERC721_MINT", "tokenId", "to"))
        burn721 = asset_edge("SupplyManager.burn721(IERC721Mintable,uint256)")
        self.assertEqual((burn721.get("operation_kind"), burn721.get("token_id")),
                         ("ERC721_BURN", "tokenId"))

        mint1155 = asset_edge("SupplyManager.mint1155(IERC1155Mintable,address,uint256,uint256)")
        self.assertEqual((mint1155.get("operation_kind"), mint1155.get("token_id"), mint1155.get("amount")),
                         ("ERC1155_MINT", "id", "amount"))
        batch_mint = asset_edge("SupplyManager.mint1155Batch(IERC1155Mintable,address,uint256[],uint256[])")
        self.assertEqual((batch_mint.get("operation_kind"), batch_mint.get("token_ids"), batch_mint.get("amounts")),
                         ("ERC1155_BATCH_MINT", "ids", "amounts"))
        burn1155 = asset_edge("SupplyManager.burn1155(IERC1155Mintable,address,uint256,uint256)")
        self.assertEqual((burn1155.get("operation_kind"), burn1155.get("sender"), burn1155.get("token_id")),
                         ("ERC1155_BURN", "from", "id"))
        batch_burn = asset_edge("SupplyManager.burn1155Batch(IERC1155Mintable,address,uint256[],uint256[])")
        self.assertEqual((batch_burn.get("operation_kind"), batch_burn.get("token_ids"), batch_burn.get("amounts")),
                         ("ERC1155_BATCH_BURN", "ids", "amounts"))
        underscored_batch_burn = asset_edge("SupplyManager.burn1155BatchInternalName(IERC1155Mintable,address,uint256[],uint256[])")
        self.assertEqual((underscored_batch_burn.get("operation_kind"), underscored_batch_burn.get("token_ids"), underscored_batch_burn.get("amounts")),
                         ("ERC1155_BATCH_BURN", "ids", "amounts"))
        self.assertTrue(all(edge.get("status") in {"MINT_ATTEMPT", "BURN_ATTEMPT"} for edge in
                            (mint20, burn20, mint721, burn721, mint1155, batch_mint, burn1155, batch_burn)))

    def test_flow_distinguishes_payable_capability_from_transfer_attempts(self):
        temporary, root = self.fixture()
        try:
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        nodes = {item["id"]: item for item in index["nodes"]}
        flow_edges = [edge for edge in index["edges"] if edge["kind"] == "ASSET_FLOW"]
        deposit = next(item for item in nodes.values() if item.get("qualified_name") == "Vault.deposit()")
        withdraw = next(item for item in nodes.values() if item.get("qualified_name") == "Vault.withdraw(uint256)")

        self.assertTrue(any(edge["from"] == deposit["id"] and edge["asset"] == "eth" and edge["direction"] == "in" and edge["status"] == "CAPABILITY" for edge in flow_edges))
        self.assertTrue(any(edge["from"] == withdraw["id"] and edge["asset"] == "eth" and edge["direction"] == "out" and edge["status"] == "TRANSFER_ATTEMPT" for edge in flow_edges))
        self.assertTrue(any(edge["from"] == withdraw["id"] and edge["asset"] == "erc20" and edge["direction"] == "out" for edge in flow_edges))
        direct_transfer = next(item for item in nodes.values() if item.get("qualified_name") == "Vault.transferDirect(address,uint256)")
        external_pull = next(item for item in nodes.values() if item.get("qualified_name") == "Vault.externalTransferFrom(address,address,uint256)")
        inbound_pull = next(item for item in nodes.values() if item.get("qualified_name") == "Vault.pullTokenIn(address,uint256)")
        native_send = next(item for item in nodes.values() if item.get("qualified_name") == "Vault.sendNative(uint256)")
        self.assertTrue(any(edge["from"] == external_pull["id"] and edge["asset"] == "erc20" and edge["direction"] == "unresolved" for edge in flow_edges))
        self.assertTrue(any(edge["from"] == inbound_pull["id"] and edge["asset"] == "erc20" and edge["direction"] == "in" for edge in flow_edges))
        self.assertFalse(any(edge["from"] == direct_transfer["id"] and edge["asset"] == "eth" for edge in flow_edges))
        self.assertTrue(any(edge["from"] == native_send["id"] and edge["asset"] == "eth" and edge["direction"] == "out" for edge in flow_edges))
        self.assertFalse(any(edge["kind"] == "EXTERNAL_CALL" and edge["from"] == native_send["id"] and edge.get("method") == "transfer" for edge in index["edges"]))

    def test_overloads_are_reported_as_ambiguous_without_a_signature(self):
        temporary, root = self.fixture()
        try:
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        self.assertEqual(len(find_symbols(index, "Vault.overloaded")), 2)
        self.assertEqual(len(find_symbols(index, "Vault.overloaded(uint256)")), 1)
        index_edges = index["edges"]
        overload_test = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.testOverload()")
        overload_target = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.overloaded(uint256)")
        self.assertTrue(any(edge["kind"] == "CALLS" and edge["from"] == overload_test["id"] and edge["to"] == overload_target["id"] and edge["resolution"] == "DIRECT" for edge in index_edges))

    def test_effects_from_modifiers_on_internal_helpers_reach_the_external_entrypoint(self):
        temporary, root = self.fixture()
        try:
            self.write(
                root,
                "src/NestedModifierVault.sol",
                """
                pragma solidity ^0.8.20;
                contract NestedModifierVault {
                    uint256 public guard;
                    uint256 public accounting;

                    modifier updateGuard() {
                        guard += 1;
                        _;
                        guard += 2;
                    }

                    function _performAccounting() internal updateGuard {
                        accounting += 1;
                    }

                    function execute() external {
                        _performAccounting();
                    }
                }
                """,
            )
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        execute = find_symbols(index, "NestedModifierVault.execute()")[0]
        helper = find_symbols(index, "NestedModifierVault._performAccounting()")[0]
        modifier = find_symbols(index, "NestedModifierVault.updateGuard")[0]
        guard = find_symbols(index, "NestedModifierVault.guard")[0]
        accounting = find_symbols(index, "NestedModifierVault.accounting")[0]

        direct_modifier_writes = [
            edge for edge in index["edges"]
            if edge.get("from") == modifier["id"]
            and edge.get("to") == guard["id"]
            and edge.get("kind") == "WRITES"
        ]
        propagated_guard_writes = [
            edge for edge in index["edges"]
            if edge.get("from") == execute["id"]
            and edge.get("to") == guard["id"]
            and edge.get("kind") == "WRITES"
            and edge.get("evidence") == "MODIFIER_EXECUTION_PROPAGATION"
        ]
        propagated_helper_write = [
            edge for edge in index["edges"]
            if edge.get("from") == execute["id"]
            and edge.get("to") == accounting["id"]
            and edge.get("kind") == "WRITES"
            and edge.get("evidence") == "CALL_GRAPH_PROPAGATION"
        ]

        self.assertEqual(len(direct_modifier_writes), 2)
        self.assertEqual(len(propagated_guard_writes), 2)
        self.assertTrue(all(
            edge.get("via") == [execute["id"], helper["id"], modifier["id"]]
            for edge in propagated_guard_writes
        ))
        self.assertEqual(len(propagated_helper_write), 1)
        self.assertEqual(index["effect_propagation"]["max_depth"], 10)
        self.assertTrue(index["effect_propagation"]["depth_complete"])

    def test_effect_propagation_reports_depth_truncation_without_claiming_full_completeness(self):
        temporary, root = self.fixture()
        try:
            functions = [
                "function execute() external { _step1(); }",
                *[
                    f"function _step{i}() internal {{ _step{i + 1}(); }}"
                    for i in range(1, 11)
                ],
                "function _step11() internal { marker = 1; }",
            ]
            self.write(
                root,
                "src/DepthVault.sol",
                """
                pragma solidity ^0.8.20;
                contract DepthVault {
                    uint256 public marker;
                """
                + "\n".join(functions)
                + """
                }
                """,
            )
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        execute = find_symbols(index, "DepthVault.execute()")[0]
        final_step = find_symbols(index, "DepthVault._step11()")[0]
        marker = find_symbols(index, "DepthVault.marker")[0]
        self.assertTrue(any(
            edge.get("from") == final_step["id"]
            and edge.get("to") == marker["id"]
            and edge.get("kind") == "WRITES"
            for edge in index["edges"]
        ))
        self.assertFalse(any(
            edge.get("from") == execute["id"]
            and edge.get("to") == marker["id"]
            and edge.get("kind") == "WRITES"
            for edge in index["edges"]
        ))
        self.assertGreater(index["effect_propagation"]["truncated_frontiers"], 0)
        self.assertFalse(index["effect_propagation"]["depth_complete"])
        self.assertEqual(
            index["effect_propagation"]["scope"],
            "RESOLVED_STATIC_CALL_AND_MODIFIER_EDGES",
        )

    def test_dynamic_function_pointers_and_assembly_storage_are_unresolved(self):
        temporary, root = self.fixture()
        try:
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        invoke = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.invokeCallback(function,uint256)")
        stored = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.invokeStoredCallback(uint256)")
        self.assertFalse(any(item.get("qualified_name") == "Vault.fallback(uint256)" for item in index["nodes"]))
        edges = index["edges"]
        self.assertTrue(any(edge["kind"] == "CALLS" and edge["from"] == invoke["id"] and edge["resolution"] == "UNRESOLVED" and edge.get("call_kind") == "dynamic-function-pointer" for edge in edges))
        self.assertTrue(any(edge["kind"] == "CALLS" and edge["from"] == stored["id"] and edge["resolution"] == "UNRESOLVED" and edge.get("call_kind") == "dynamic-function-pointer" for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge.get("operation") == "sstore" and edge.get("persistence") == "persistent" and edge["resolution"] == "UNRESOLVED" for edge in edges))
        self.assertTrue(any(edge["kind"] == "TRANSIENT_WRITES" and edge.get("operation") == "tstore" and edge.get("persistence") == "transient" and edge["resolution"] == "UNRESOLVED" for edge in edges))
        self.assertTrue(any(edge["kind"] == "EXTERNAL_CALL" and edge.get("operation") == "call" and edge["from"] == next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.rawStorageWrite()")["id"] for edge in edges))
        raw_storage = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.rawStorageWrite()")
        self.assertTrue(any(edge["kind"] == "ASSET_FLOW" and edge["from"] == raw_storage["id"] and edge.get("operation") == "selfdestruct" and edge.get("direction") == "unresolved" and edge.get("status") == "ASSEMBLY_UNRESOLVED" for edge in edges))
        self.assertFalse(any(edge["kind"] == "ASSET_FLOW" and edge["from"] == raw_storage["id"] and edge.get("status") == "FORK_SEMANTIC_DEPENDENT" for edge in edges))
        self.assertFalse(any(edge["from"] == raw_storage["id"] and edge["to"] == next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.positions")["id"] and edge["kind"] in {"READS", "WRITES"} for edge in edges))

        callback_node = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.callback")
        self.assertTrue(any(edge["kind"] == "READS" and edge["to"] == callback_node["id"] and edge["from"] == stored["id"] for edge in edges))
        setter = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.setCallback(function)")
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["to"] == callback_node["id"] and edge["from"] == setter["id"] for edge in edges))
        amounts = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.amounts")
        update_array = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.updateArray(uint256)")
        remove_array = next(item for item in index["nodes"] if item.get("qualified_name") == "Vault.removeArrayItem()")
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["to"] == amounts["id"] and edge["from"] == update_array["id"] for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["to"] == amounts["id"] and edge["from"] == remove_array["id"] for edge in edges))
        self.assertTrue(any(edge["kind"] == "READS" and edge["to"] == amounts["id"] and edge["from"] == remove_array["id"] for edge in edges))

    def test_mutation_inventory_covers_initializers_constructors_modifiers_arrays_deletes_and_transient_state(self):
        temporary, root = self.fixture()
        try:
            self.write(
                root,
                "src/MutationVault.sol",
                """
                pragma solidity ^0.8.28;
                contract MutationVault {
                    struct RiskConfig { uint256 threshold; }
                    struct Position {
                        uint256 debt;
                        RiskConfig risk;
                        uint256[] samples;
                        mapping(address => uint256) allowances;
                    }
                    uint256 public totalSupply = 100;
                    address public owner;
                    uint256 public lastCheckpoint;
                    uint256 transient transientCounter;
                    uint256[] public queue;
                    mapping(address => mapping(uint256 => Position)) public positions;

                    modifier checkpoint() {
                        lastCheckpoint = block.timestamp;
                        _;
                    }

                    constructor() {
                        owner = msg.sender;
                    }

                    function update(uint256 id, uint256 amount) external checkpoint {
                        Position storage p = positions[msg.sender][id];
                        p.debt -= amount;
                        queue.push(amount);
                        transientCounter += 1;
                    }

                    function clear(uint256 id) external {
                        delete positions[msg.sender][id];
                        queue.pop();
                    }

                    function nested(uint256 id, uint256 amount) external {
                        positions[msg.sender][id].risk.threshold = amount;
                        positions[msg.sender][id].samples.push(amount);
                        positions[msg.sender][id].samples[0] = amount;
                        positions[msg.sender][id].allowances[address(1)] = amount;
                        (owner, lastCheckpoint) = (msg.sender, amount);
                    }

                    function rawTransient() external {
                        assembly {
                            tstore(0, 1)
                            sstore(0, 2)
                        }
                    }

                    function memoryOnly() external pure {
                        uint256 localValue = 1;
                        localValue = 2;
                    }
                }
                """,
            )
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        nodes = {item["id"]: item for item in index["nodes"]}
        edges = index["edges"]
        total_supply = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.totalSupply")
        owner = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.owner")
        positions = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.positions")
        queue = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.queue")
        transient_counter = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.transientCounter")
        constructor = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.constructor()")
        update = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.update(uint256,uint256)")
        clear = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.clear(uint256)")
        nested = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.nested(uint256,uint256)")
        memory_only = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.memoryOnly()")
        modifier = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.checkpoint()")

        self.assertEqual(total_supply.get("storage_class"), "persistent")
        self.assertTrue(any(edge["kind"] == "INITIALIZES" and edge["to"] == total_supply["id"] and edge.get("operation") == "INITIALIZER" for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == constructor["id"] and edge["to"] == owner["id"] for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == modifier["id"] and edge["to"] == next(item["id"] for item in nodes.values() if item.get("qualified_name") == "MutationVault.lastCheckpoint") for edge in edges))
        self.assertTrue(any(
            edge["kind"] == "WRITES"
            and edge["from"] == update["id"]
            and edge["to"] == positions["id"]
            and edge.get("access_path") == "positions[msg.sender][id].debt"
            and edge.get("index_kinds") == ["mapping", "mapping"]
            and edge.get("index_types") == ["address", "uint256"]
            and edge.get("mapping_key_types") == ["address", "uint256"]
            and edge.get("mapping_depth") == 2
            for edge in edges
        ))
        self.assertTrue(any(edge["kind"] == "DELETES" and edge["from"] == clear["id"] and edge["to"] == positions["id"] and edge.get("access_path") == "positions[msg.sender][id]" for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == update["id"] and edge["to"] == queue["id"] and edge.get("operation") == "array.push" for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["from"] == clear["id"] and edge["to"] == queue["id"] and edge.get("operation") == "array.pop" for edge in edges))
        self.assertTrue(any(
            edge["kind"] == "WRITES" and edge["from"] == nested["id"]
            and edge.get("access_path") == "positions[msg.sender][id].risk.threshold"
            for edge in edges
        ))
        self.assertTrue(any(
            edge["kind"] == "WRITES" and edge["from"] == nested["id"]
            and edge.get("access_path") == "positions[msg.sender][id].samples"
            and edge.get("operation") == "array.push"
            and edge.get("index_kinds") == ["mapping", "mapping"]
            and edge.get("index_types") == ["address", "uint256"]
            and edge.get("mapping_depth") == 2
            and edge.get("terminal_type") == "uint256[]"
            for edge in edges
        ))
        self.assertTrue(any(
            edge["kind"] == "WRITES" and edge["from"] == nested["id"]
            and edge.get("access_path") == "positions[msg.sender][id].samples[0]"
            and edge.get("index_kinds") == ["mapping", "mapping", "array"]
            and edge.get("index_types") == ["address", "uint256", "uint256"]
            and edge.get("mapping_key_types") == ["address", "uint256"]
            and edge.get("mapping_depth") == 2
            and edge.get("terminal_type") == "uint256"
            for edge in edges
        ))
        self.assertTrue(any(
            edge["kind"] == "WRITES" and edge["from"] == nested["id"]
            and edge.get("access_path") == "positions[msg.sender][id].allowances[address(1)]"
            and edge.get("index_kinds") == ["mapping", "mapping", "mapping"]
            and edge.get("index_types") == ["address", "uint256", "address"]
            and edge.get("mapping_depth") == 3
            and edge.get("terminal_type") == "uint256"
            for edge in edges
        ))
        self.assertTrue(any(
            edge["kind"] == "WRITES" and edge["from"] == nested["id"]
            and edge["to"] == owner["id"] and edge.get("operation") == "tuple="
            for edge in edges
        ))
        self.assertTrue(any(
            edge["kind"] == "WRITES" and edge["from"] == nested["id"]
            and edge["to"] == next(item["id"] for item in nodes.values() if item.get("qualified_name") == "MutationVault.lastCheckpoint")
            and edge.get("mutation_kind") == "TUPLE_ASSIGNMENT"
            for edge in edges
        ))
        self.assertTrue(any(edge["kind"] == "TRANSIENT_WRITES" and edge["from"] == update["id"] and edge["to"] == transient_counter["id"] for edge in edges))
        self.assertTrue(any(edge["kind"] == "TRANSIENT_WRITES" and edge["operation"] == "tstore" and edge["persistence"] == "transient" for edge in edges))
        self.assertTrue(any(edge["kind"] == "WRITES" and edge["operation"] == "sstore" and edge["persistence"] == "persistent" and edge["resolution"] == "UNRESOLVED" for edge in edges))
        last_checkpoint = next(item for item in nodes.values() if item.get("qualified_name") == "MutationVault.lastCheckpoint")
        self.assertTrue(any(
            edge["kind"] == "WRITES" and edge["from"] == update["id"]
            and edge["to"] == last_checkpoint["id"]
            and edge.get("evidence") == "MODIFIER_EXECUTION_PROPAGATION"
            for edge in edges
        ))
        storage_ids = {positions["id"], queue["id"], owner["id"], total_supply["id"], transient_counter["id"]}
        self.assertFalse(any(edge["from"] == memory_only["id"] and edge["to"] in storage_ids and edge["kind"] in {"WRITES", "DELETES", "TRANSIENT_WRITES"} for edge in edges))

    def test_comments_do_not_create_call_or_storage_edges(self):
        temporary, root = self.fixture()
        try:
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        function = find_symbols(index, "Vault.commentedOnly")[0]
        edges = [edge for edge in index["edges"] if edge["from"] == function["id"]]
        self.assertFalse(any(edge["kind"] == "CALLS" and "fakeCall" in edge.get("to", "") for edge in edges))
        self.assertFalse(any(edge["kind"] in {"READS", "WRITES"} and "positions" in edge.get("variable", "") for edge in edges))

    def test_local_shadow_and_abi_intrinsics_do_not_create_false_edges(self):
        temporary, root = self.fixture()
        try:
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        mapping = find_symbols(index, "Vault.positions")[0]
        local_shadow = find_symbols(index, "Vault.localShadow()")[0]
        abi_encoding = find_symbols(index, "Vault.abiEncoding(address)")[0]
        struct_cast = find_symbols(index, "Vault.structCast()")[0]
        self.assertFalse(any(edge["from"] == local_shadow["id"] and edge["to"] == mapping["id"] and edge["kind"] in {"READS", "WRITES"} for edge in index["edges"]))
        self.assertFalse(any(edge["from"] == abi_encoding["id"] and edge["kind"] == "EXTERNAL_CALL" and edge.get("receiver") == "abi" for edge in index["edges"]))
        self.assertFalse(any(edge["from"] == struct_cast["id"] and edge["kind"] == "CALLS" and edge.get("to") == "function-name:Vault.Position" for edge in index["edges"]))

    def test_constants_and_immutables_are_not_reported_as_persistent_storage_reads(self):
        temporary, root = self.fixture()
        try:
            self.write(
                root,
                "src/ValueKinds.sol",
                """
                pragma solidity ^0.8.20;
                contract ValueKinds {
                    uint256 public constant SCALE = 1e18;
                    uint256 public immutable deployedAt;

                    constructor() {
                        deployedAt = block.timestamp;
                    }

                    function readValues() external view returns (uint256) {
                        return SCALE + deployedAt;
                    }
                }
                """,
            )
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        nodes = {item["id"]: item for item in index["nodes"]}
        scale = next(item for item in nodes.values() if item.get("qualified_name") == "ValueKinds.SCALE")
        deployed_at = next(item for item in nodes.values() if item.get("qualified_name") == "ValueKinds.deployedAt")
        constructor = find_symbols(index, "ValueKinds.constructor()")[0]
        reader = find_symbols(index, "ValueKinds.readValues()")[0]

        self.assertEqual(scale.get("storage_class"), "constant")
        self.assertEqual(deployed_at.get("storage_class"), "immutable")
        self.assertTrue(any(
            edge.get("kind") == "INITIALIZES" and edge.get("to") == scale["id"]
            for edge in index["edges"]
        ))
        self.assertTrue(any(
            edge.get("kind") == "INITIALIZES"
            and edge.get("from") == constructor["id"]
            and edge.get("to") == deployed_at["id"]
            for edge in index["edges"]
        ))
        self.assertTrue(any(
            edge.get("kind") == "READS_CONSTANT"
            and edge.get("from") == reader["id"]
            and edge.get("to") == scale["id"]
            for edge in index["edges"]
        ))
        self.assertTrue(any(
            edge.get("kind") == "READS_IMMUTABLE"
            and edge.get("from") == reader["id"]
            and edge.get("to") == deployed_at["id"]
            for edge in index["edges"]
        ))
        self.assertFalse(any(
            edge.get("kind") == "READS"
            and edge.get("from") == reader["id"]
            and edge.get("to") in {scale["id"], deployed_at["id"]}
            for edge in index["edges"]
        ))
        self.assertFalse(any(
            edge.get("kind") == "WRITES" and edge.get("to") == deployed_at["id"]
            for edge in index["edges"]
        ))
        self.assertGreaterEqual(index["summary"]["persistent_storage"], 0)
        self.assertGreaterEqual(index["summary"]["transient_storage"], 0)
        self.assertGreaterEqual(index["summary"]["constants"], 1)
        self.assertGreaterEqual(index["summary"]["immutables"], 1)

    def test_receive_fallback_and_constructor_keep_their_special_function_kind(self):
        temporary, root = self.fixture()
        try:
            self.write(
                root,
                "src/Entrypoints.sol",
                """
                pragma solidity ^0.8.20;
                contract Entrypoints {
                    constructor() {}
                    receive() external payable {}
                    fallback() external payable {}
                    function execute() external {}
                }
                """,
            )
            index = build_source_index(root, use_cache=False)
        finally:
            temporary.cleanup()

        functions = {
            item["name"]: item
            for item in index["nodes"]
            if item.get("contract") == "Entrypoints" and item.get("kind") == "function"
        }
        self.assertEqual(functions["receive"]["special_function_kind"], "receive")
        self.assertEqual(functions["fallback"]["special_function_kind"], "fallback")
        self.assertEqual(functions["constructor"]["special_function_kind"], "constructor")
        self.assertIsNone(functions["execute"]["special_function_kind"])

    def test_repeated_queries_use_the_content_addressed_cache(self):
        temporary, root = self.fixture()
        try:
            (root / "remappings.txt").write_text("alpha/=lib/alpha/\n", encoding="utf-8")
            build_source_index(root)
            second = build_source_index(root)
            (root / "remappings.txt").write_text("alpha/=vendor/alpha/\n", encoding="utf-8")
            third = build_source_index(root)
        finally:
            temporary.cleanup()
        self.assertEqual(second["cache"]["status"], "HIT")
        self.assertEqual(third["cache"]["status"], "MISS")


if __name__ == "__main__":
    unittest.main()
