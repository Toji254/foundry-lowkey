from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
import unittest
import urllib.request
from pathlib import Path

from lowkey import lk
from lowkey.protocol_graph import runtime_trace_graph


ANVIL_KEY_IS_NOT_USED = True


def _rpc(url: str, method: str, params=None):
    payload = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params or [],
    }).encode("utf-8")
    request = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        result = json.loads(response.read().decode("utf-8"))
    if result.get("error") is not None:
        raise RuntimeError(f"{method}: {result['error']}")
    return result.get("result")


def _wait_receipt(url: str, tx_hash: str):
    for _ in range(100):
        receipt = _rpc(url, "eth_getTransactionReceipt", [tx_hash])
        if receipt:
            return receipt
        time.sleep(0.05)
    raise AssertionError(f"Anvil did not mine transaction {tx_hash}")


@unittest.skipUnless(
    shutil.which("anvil") and shutil.which("solc") and shutil.which("cast"),
    "Anvil, solc and Cast are required for the real source-mapping integration test",
)
class RuntimeSourceMappingIntegrationTests(unittest.TestCase):
    def test_compile_deploy_delegatecall_trace_maps_to_current_solidity_source(self):
        source_name = "src/TraceFixture.sol"
        source = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Implementation {
    uint256 public value;

    function setValue(uint256 nextValue) external {
        value = nextValue;
    }
}

contract Proxy {
    bytes32 private constant IMPLEMENTATION_SLOT =
        bytes32(uint256(keccak256("lowkey.proxy.implementation")) - 1);

    constructor(address implementation) {
        bytes32 slot = IMPLEMENTATION_SLOT;
        assembly { sstore(slot, implementation) }
    }

    fallback() external payable {
        bytes32 slot = IMPLEMENTATION_SLOT;
        assembly {
            let implementation := sload(slot)
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch success
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
"""
        with self.subTest("compile_and_trace"):
            with __import__("tempfile").TemporaryDirectory(prefix="lk-source-map-") as raw:
                root = Path(raw).resolve()
                (root / "foundry.toml").write_text(
                    '[profile.default]\nsrc = "src"\nout = "out"\n',
                    encoding="utf-8",
                )
                source_path = root / source_name
                source_path.parent.mkdir(parents=True)
                source_path.write_text(source, encoding="utf-8")
                (root / "out" / "build-info").mkdir(parents=True)

                standard_input = {
                    "language": "Solidity",
                    "sources": {source_name: {"content": source}},
                    "settings": {
                        "optimizer": {"enabled": False},
                        "outputSelection": {
                            "*": {
                                "*": [
                                    "abi",
                                    "metadata",
                                    "evm.bytecode.object",
                                    "evm.deployedBytecode.object",
                                    "evm.deployedBytecode.sourceMap",
                                    "evm.deployedBytecode.immutableReferences",
                                    "evm.deployedBytecode.linkReferences",
                                ],
                                "": ["ast"],
                            }
                        },
                    },
                }
                compile_result = subprocess.run(
                    [shutil.which("solc"), "--standard-json"],
                    input=json.dumps(standard_input),
                    text=True,
                    capture_output=True,
                    timeout=40,
                    check=False,
                )
                self.assertEqual(
                    compile_result.returncode, 0,
                    compile_result.stderr[-2000:],
                )
                start = compile_result.stdout.find("{")
                self.assertGreaterEqual(start, 0, compile_result.stdout[-2000:])
                compiled = json.loads(compile_result.stdout[start:])
                errors = [
                    item for item in compiled.get("errors", [])
                    if item.get("severity") == "error"
                ]
                self.assertEqual(errors, [])
                output = compiled["contracts"][source_name]

                build_info = {
                    "id": "lowkey-source-map-integration",
                    "solcVersion": "0.8.20",
                    "input": standard_input,
                    "output": compiled,
                }
                build_info_path = root / "out" / "build-info" / "trace-fixture.json"
                build_info_path.write_text(json.dumps(build_info), encoding="utf-8")

                artifacts = {}
                for contract_name in ("Implementation", "Proxy"):
                    contract_output = output[contract_name]
                    evm = contract_output["evm"]
                    artifact = {
                        "contractName": contract_name,
                        "sourceName": source_name,
                        "abi": contract_output["abi"],
                        "bytecode": evm["bytecode"]["object"],
                        "deployedBytecode": {
                            "object": evm["deployedBytecode"]["object"],
                            "immutableReferences": evm["deployedBytecode"].get("immutableReferences") or {},
                            "linkReferences": evm["deployedBytecode"].get("linkReferences") or {},
                        },
                    }
                    artifact_path = root / "out" / "TraceFixture.sol" / f"{contract_name}.json"
                    artifact_path.parent.mkdir(parents=True, exist_ok=True)
                    artifact_path.write_text(json.dumps(artifact), encoding="utf-8")
                    artifacts[contract_name] = artifact

                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
                url = f"http://127.0.0.1:{port}"
                process = subprocess.Popen(
                    [
                        shutil.which("anvil"), "--silent", "--steps-tracing",
                        "--host", "127.0.0.1", "--port", str(port),
                        "--chain-id", "31337",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    for _ in range(120):
                        if process.poll() is not None:
                            self.fail("Anvil exited before becoming ready.")
                        try:
                            accounts = _rpc(url, "eth_accounts", [])
                            if accounts:
                                break
                        except Exception:
                            time.sleep(0.05)
                    else:
                        self.fail("Anvil did not become ready.")
                    sender = accounts[0]

                    def deploy(bytecode: str, suffix: str = "") -> str:
                        tx_hash = _rpc(url, "eth_sendTransaction", [{
                            "from": sender,
                            "data": "0x" + bytecode + suffix,
                            "gas": "0x989680",
                        }])
                        receipt = _wait_receipt(url, tx_hash)
                        self.assertEqual(receipt.get("status"), "0x1")
                        address = receipt.get("contractAddress")
                        self.assertRegex(address or "", r"^0x[0-9a-fA-F]{40}$")
                        return address

                    implementation = deploy(artifacts["Implementation"]["bytecode"])
                    proxy_constructor_arg = implementation[2:].lower().rjust(64, "0")
                    proxy = deploy(artifacts["Proxy"]["bytecode"], proxy_constructor_arg)

                    selector_result = subprocess.run(
                        [shutil.which("cast"), "sig", "setValue(uint256)"],
                        text=True,
                        capture_output=True,
                        timeout=10,
                        check=False,
                    )
                    self.assertEqual(selector_result.returncode, 0, selector_result.stderr)
                    selector = selector_result.stdout.strip()
                    self.assertRegex(selector, r"^0x[0-9a-fA-F]{8}$")
                    calldata = selector + (42).to_bytes(32, "big").hex()
                    tx_hash = _rpc(url, "eth_sendTransaction", [{
                        "from": sender, "to": proxy, "data": calldata, "gas": "0x989680",
                    }])
                    receipt = _wait_receipt(url, tx_hash)
                    self.assertEqual(receipt.get("status"), "0x1")

                    report = lk._trace_source_mapping_report(
                        {"rpc": url, "target": proxy}, str(root), url, tx_hash,
                    )
                    self.assertIn(
                        report["status"],
                        {"SOURCE_MAPPING_RESOLVED", "SOURCE_MAPPING_PARTIAL"},
                        report,
                    )
                    implementation_frames = [
                        value for value in report.get("frame_execution", {}).values()
                        if str(value.get("code_address") or "").lower() == implementation.lower()
                    ]
                    self.assertTrue(implementation_frames, report)
                    mapped_implementation = [
                        value for value in report.get("frame_source_mappings", {}).values()
                        if (value.get("source_identity") or {}).get("deployed_address", "").lower()
                        == implementation.lower()
                    ]
                    self.assertTrue(mapped_implementation, report)
                    locations = mapped_implementation[0].get("locations") or []
                    self.assertTrue(locations, mapped_implementation[0])
                    self.assertTrue(
                        all(item.get("source") == source_name and item.get("line", 0) > 0 for item in locations),
                        locations,
                    )
                    self.assertTrue(
                        any("value = nextValue" in item.get("snippet", "") for item in locations),
                        locations,
                    )

                    evidence_path = lk._save_runtime_source_mapping_artifact(root, report)
                    self.assertTrue(evidence_path.is_file())
                    graph = runtime_trace_graph(root)
                    mapped_edges = [
                        edge for edge in graph["edges"]
                        if edge.get("source_mapping", {}).get("status") == "SOURCE_MAPPING_VERIFIED"
                    ]
                    self.assertTrue(mapped_edges, graph)
                    self.assertTrue(
                        any(
                            item.get("source") == source_name
                            for edge in mapped_edges
                            for item in edge["source_mapping"].get("locations", [])
                        ),
                        mapped_edges,
                    )
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
