from __future__ import annotations

import contextlib
import io
import json
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.request

from lowkey import evm_reachability as reachability
from lowkey import proxy_engine


PROXY_SOURCE = r'''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Implementation {
    uint256 public stored;
    function ping() external returns (uint256) { stored += 1; return 42; }
    function alternate() external pure returns (uint256) { return 13; }
    function fail() external pure returns (uint256) { require(false, "implementation failure"); return 0; }
}
contract Proxy {
    address immutable alternateImplementation;
    constructor(address implementation, address alternate) {
        alternateImplementation = alternate;
        assembly {
            sstore(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, implementation)
        }
    }
    fallback() external payable {
        if (msg.sig != Implementation.ping.selector && msg.sig != Implementation.fail.selector && msg.sig != Implementation.alternate.selector) {
            revert("selector not routed");
        }
        address implementation;
        if (msg.sig == Implementation.alternate.selector) {
            implementation = alternateImplementation;
        } else {
            assembly {
                implementation := sload(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc)
            }
        }
        assembly {
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch success
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
interface IBeacon { function implementation() external view returns (address); }
contract Beacon {
    address public immutable implementation;
    constructor(address value) { implementation = value; }
}
contract BeaconProxy {
    address public immutable beacon;
    constructor(address value) { beacon = value; }
    fallback() external payable {
        address implementation = IBeacon(beacon).implementation();
        assembly {
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch success
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
contract DelegateRouter {
    address public immutable target;
    constructor(address value) { target = value; }
    fallback() external payable {
        address implementation = target;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch success
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
contract NestedProxy {
    address public immutable router;
    constructor(address value) { router = value; }
    fallback() external payable {
        address implementation = router;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch success
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
'''


def _rpc(url: str, method: str, params=None):
    request = urllib.request.Request(
        url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=3) as response:
        body = json.loads(response.read().decode())
    if body.get("error") is not None:
        raise RuntimeError(f"{method}: {body['error']}")
    return body.get("result")


def _selector(signature: str) -> str:
    return proxy_engine.function_selector(signature)


class CallTraceAnalysisTests(unittest.TestCase):
    def _trace(self, *, selector="0x12345678", target="0x" + "22" * 20, root_to="0x" + "11" * 20, root_from="0x" + "33" * 20, root_input=None, root_error=None):
        proxy = "0x" + "11" * 20
        caller = "0x" + "33" * 20
        implementation = "0x" + "22" * 20
        calldata = root_input or selector
        trace = {
            "type": "CALL",
            "from": root_from,
            "to": root_to,
            "input": calldata,
            "value": "0x0",
            "error": root_error,
            "calls": [{
                "type": "DELEGATECALL",
                "from": proxy,
                "to": target,
                "input": calldata,
                "value": "0x0",
            }],
        }
        result = reachability.analyze_call_trace(
            trace,
            proxy=proxy,
            expected_implementation=implementation,
            calldata=selector,
            caller=caller,
            value=0,
            block_number=5,
            block_hash="0x" + "aa" * 32,
            chain_id=31337,
        )
        return result

    def test_exact_proxy_selector_caller_and_delegate_target_are_verified(self):
        result = self._trace()
        self.assertEqual(result["status"], "RUNTIME_ROUTING_VERIFIED")
        self.assertTrue(result["runtime_routing_verified"])
        self.assertEqual(result["selector"], "0x12345678")
        self.assertEqual(result["matched_delegatecall_frames"][0]["to"], "0x" + "22" * 20)

    def test_wrong_delegate_target_is_not_verified(self):
        result = self._trace(target="0x" + "44" * 20)
        self.assertEqual(result["status"], "DIFFERENT_DELEGATECALL_TARGET_OBSERVED")
        self.assertFalse(result["runtime_routing_verified"])

    def test_wrong_root_proxy_or_caller_is_not_verified(self):
        wrong_proxy = self._trace(root_to="0x" + "55" * 20)
        wrong_caller = self._trace(root_from="0x" + "66" * 20)
        self.assertEqual(wrong_proxy["status"], "ROOT_CONTEXT_MISMATCH")
        self.assertEqual(wrong_caller["status"], "ROOT_CONTEXT_MISMATCH")
        self.assertFalse(wrong_proxy["runtime_routing_verified"])
        self.assertFalse(wrong_caller["runtime_routing_verified"])

    def test_reverted_execution_can_still_prove_the_delegatecall_route(self):
        result = self._trace(root_error="execution reverted")
        self.assertTrue(result["runtime_routing_verified"])
        self.assertEqual(result["execution_outcome"], "REVERTED")
        self.assertEqual(result["root_error"], "execution reverted")

    def test_nested_delegatecall_chain_in_proxy_storage_context_is_verified(self):
        proxy = "0x" + "11" * 20
        router = "0x" + "44" * 20
        implementation = "0x" + "22" * 20
        caller = "0x" + "33" * 20
        trace = {
            "type": "CALL", "from": caller, "to": proxy,
            "input": "0x12345678", "value": "0x0",
            "calls": [{
                "type": "DELEGATECALL", "from": proxy, "to": router,
                "input": "0x12345678", "value": "0x0",
                "calls": [{
                    "type": "DELEGATECALL", "from": proxy, "to": implementation,
                    "input": "0x12345678", "value": "0x0",
                }],
            }],
        }
        result = reachability.analyze_call_trace(
            trace,
            proxy=proxy,
            expected_implementation=implementation,
            calldata="0x12345678",
            caller=caller,
        )
        self.assertEqual(result["status"], "RUNTIME_ROUTING_VERIFIED")
        self.assertTrue(result["runtime_routing_verified"])
        self.assertEqual(result["matched_delegatecall_frames"][0]["depth"], 2)
        self.assertEqual(result["matched_delegatecall_frames"][0]["frame_path"][-1]["to"], router)
        self.assertEqual(result["observed_implementation_addresses"], sorted([router, implementation]))

    def test_other_selector_does_not_inherit_successful_selector_evidence(self):
        trace = {
            "type": "CALL", "from": "0x" + "33" * 20,
            "to": "0x" + "11" * 20, "input": "0x87654321", "value": "0x0",
            "error": "revert", "calls": [],
        }
        result = reachability.analyze_call_trace(
            trace,
            proxy="0x" + "11" * 20,
            expected_implementation="0x" + "22" * 20,
            calldata="0x12345678",
            caller="0x" + "33" * 20,
        )
        self.assertFalse(result["runtime_routing_verified"])
        self.assertEqual(result["status"], "ROOT_CONTEXT_MISMATCH")


class TraceProviderCapabilityTests(unittest.TestCase):
    def test_provider_without_debug_trace_support_is_unverified_not_static_success(self):
        class FakeTraceClient:
            block_tag = "0x10"
            chain_id = 31337

            def pin(self, requested_block=None):
                return {"chain_id": 31337, "block_number": 16, "block_hash": "0x" + "aa" * 32}

            def code(self, address):
                return "0x6000"

            def request(self, method, params=None):
                if method == "eth_getBlockByNumber":
                    return {"hash": "0x" + "aa" * 32}
                if method in {"debug_traceCall", "trace_call"}:
                    raise proxy_engine.ProxyError(f"RPC {method} error: method not found")
                raise AssertionError(method)

            def verify_snapshot(self):
                return True

        with patch.object(proxy_engine, "RpcClient", return_value=FakeTraceClient()):
            result = proxy_engine.verify_runtime_routing(
                "https://rpc.example",
                "0x" + "11" * 20,
                "0x" + "22" * 20,
                "0x12345678",
                caller="0x" + "33" * 20,
            )
        self.assertEqual(result["status"], "TRACE_UNSUPPORTED")
        self.assertFalse(result["runtime_routing_verified"])
        self.assertEqual(result["verification_type"], "RUNTIME_TRACE_EVIDENCE")


class ParityTraceProviderTests(unittest.TestCase):
    def test_parity_trace_call_fallback_is_runtime_evidence_not_static_substitution(self):
        proxy = "0x" + "11" * 20
        implementation = "0x" + "22" * 20
        caller = "0x" + "33" * 20
        trace_rows = [
            {
                "type": "call",
                "traceAddress": [],
                "action": {"callType": "call", "from": caller, "to": proxy, "input": "0x12345678", "value": "0x0"},
                "result": {"gasUsed": "0x100", "output": "0x"},
            },
            {
                "type": "call",
                "traceAddress": [0],
                "action": {"callType": "delegatecall", "from": proxy, "to": implementation, "input": "0x12345678", "value": "0x0"},
                "result": {"gasUsed": "0x80", "output": "0x"},
            },
        ]
        class FakeTraceClient:
            block_tag = "0x10"
            chain_id = 31337
            def pin(self, requested_block=None):
                return {"chain_id": 31337, "block_number": 16, "block_hash": "0x" + "aa" * 32}
            def code(self, address):
                return "0x6000"
            def verify_snapshot(self):
                return True
            def request(self, method, params=None):
                if method == "eth_getBlockByNumber":
                    return {"hash": "0x" + "aa" * 32}
                if method == "debug_traceCall":
                    raise proxy_engine.ProxyError("RPC debug_traceCall error: method not found")
                if method == "trace_call":
                    return trace_rows
                raise AssertionError(method)
        with patch.object(proxy_engine, "RpcClient", return_value=FakeTraceClient()):
            result = proxy_engine.verify_runtime_routing(
                "https://rpc.example", proxy, implementation, "0x12345678", caller=caller,
            )
        self.assertEqual(result["status"], "RUNTIME_ROUTING_VERIFIED")
        self.assertTrue(result["runtime_routing_verified"])
        self.assertEqual(result["trace_method"], "trace_call")
        self.assertEqual(result["trace_kind"], "PARITY_TRACE_CALL")
        self.assertTrue(result["trace_evidence"]["transaction_broadcast"] is False)



@unittest.skipUnless(shutil.which("anvil") and shutil.which("solc"), "anvil and solc are required for local EVM runtime trace acceptance")
class LocalAnvilRuntimeTraceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="lowkey-proxy-runtime-trace-")
        self.root = pathlib.Path(self.temp.name)
        self.source = self.root / "Proxy.sol"
        self.source.write_text(PROXY_SOURCE, encoding="utf-8")
        compiled = subprocess.run(
            ["solc", "--combined-json", "abi,bin", str(self.source)],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=True,
        )
        artifacts = json.loads(compiled.stdout)["contracts"]
        self.impl_artifact = artifacts["Proxy.sol:Implementation"]
        self.proxy_artifact = artifacts["Proxy.sol:Proxy"]
        self.beacon_artifact = artifacts["Proxy.sol:Beacon"]
        self.beacon_proxy_artifact = artifacts["Proxy.sol:BeaconProxy"]
        self.router_artifact = artifacts["Proxy.sol:DelegateRouter"]
        self.nested_proxy_artifact = artifacts["Proxy.sol:NestedProxy"]
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()
        self.rpc = f"http://127.0.0.1:{self.port}"
        self.anvil = subprocess.Popen(
            ["anvil", "--port", str(self.port), "--chain-id", "31337", "--silent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        for _ in range(100):
            try:
                self.accounts = _rpc(self.rpc, "eth_accounts", [])
                if self.accounts:
                    break
            except Exception:
                time.sleep(0.05)
        else:
            self.fail("Anvil did not become ready")
        self.caller = self.accounts[0]
        self.impl = self._deploy(self.impl_artifact["bin"])
        self.decoy = self._deploy(self.impl_artifact["bin"])
        constructor = self._constructor_address(self.impl) + self._constructor_address(self.decoy)
        self.proxy = self._deploy(self.proxy_artifact["bin"] + constructor)

    def tearDown(self):
        if getattr(self, "anvil", None) is not None:
            self.anvil.terminate()
            try:
                self.anvil.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.anvil.kill()
        self.temp.cleanup()

    def _deploy(self, bytecode: str) -> str:
        tx_hash = _rpc(self.rpc, "eth_sendTransaction", [{
            "from": self.caller,
            "data": "0x" + bytecode,
            "gas": "0x600000",
        }])
        for _ in range(100):
            receipt = _rpc(self.rpc, "eth_getTransactionReceipt", [tx_hash])
            if receipt:
                self.assertEqual(receipt.get("status"), "0x1")
                return receipt["contractAddress"]
            time.sleep(0.05)
        self.fail("deployment receipt timed out")

    def _constructor_address(self, address: str) -> str:
        return "0" * 24 + address[2:].lower()

    def test_selector_dispatcher_routes_different_selectors_to_different_implementations(self):
        ping = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, self.impl, _selector("ping()"), caller=self.caller,
        )
        alternate_to_original = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, self.impl, _selector("alternate()"), caller=self.caller,
        )
        alternate_to_decoy = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, self.decoy, _selector("alternate()"), caller=self.caller,
        )
        self.assertTrue(ping["runtime_routing_verified"])
        self.assertFalse(alternate_to_original["runtime_routing_verified"])
        self.assertEqual(alternate_to_original["status"], "DIFFERENT_DELEGATECALL_TARGET_OBSERVED")
        self.assertTrue(alternate_to_decoy["runtime_routing_verified"])

    def test_wrong_implementation_slot_target_is_observed_not_misreported(self):
        wrong_slot_proxy = self._deploy(
            self.proxy_artifact["bin"]
            + self._constructor_address(self.decoy)
            + self._constructor_address(self.impl)
        )
        result = proxy_engine.verify_runtime_routing(
            self.rpc, wrong_slot_proxy, self.impl, _selector("ping()"), caller=self.caller,
        )
        self.assertFalse(result["runtime_routing_verified"])
        self.assertEqual(result["status"], "DIFFERENT_DELEGATECALL_TARGET_OBSERVED")
        self.assertEqual(result["other_proxy_delegatecall_frames"][0]["to"].lower(), self.decoy.lower())

    def test_expected_implementation_without_code_is_inconclusive(self):
        no_code = "0x" + "de" * 20
        result = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, no_code, _selector("ping()"), caller=self.caller,
        )
        self.assertFalse(result["runtime_routing_verified"])
        self.assertEqual(result["status"], "EXPECTED_IMPLEMENTATION_HAS_NO_CODE")

    def test_beacon_proxy_trace_reaches_beacon_resolved_implementation(self):
        beacon = self._deploy(self.beacon_artifact["bin"] + self._constructor_address(self.impl))
        beacon_proxy = self._deploy(self.beacon_proxy_artifact["bin"] + self._constructor_address(beacon))
        result = proxy_engine.verify_runtime_routing(
            self.rpc, beacon_proxy, self.impl, _selector("ping()"), caller=self.caller,
        )
        self.assertTrue(result["runtime_routing_verified"], result)
        self.assertTrue(any(frame.get("type") == "STATICCALL" for frame in result["all_frames"]))
        self.assertEqual(result["observed_implementation_addresses"], [self.impl.lower()])

    def test_minimal_clone_trace_reaches_its_embedded_implementation(self):
        runtime = "363d3d373d3d3d363d73" + self.impl[2:].lower() + "5af43d82803e903d91602b57fd5bf3"
        creation = "3d602d80600a3d3981f3" + runtime
        clone = self._deploy(creation)
        result = proxy_engine.verify_runtime_routing(
            self.rpc, clone, self.impl, _selector("ping()"), caller=self.caller,
        )
        self.assertTrue(result["runtime_routing_verified"], result)
        self.assertEqual(result["observed_implementation_addresses"], [self.impl.lower()])

    def test_nested_proxy_router_delegatecall_chain_is_verified(self):
        router = self._deploy(self.router_artifact["bin"] + self._constructor_address(self.impl))
        nested = self._deploy(self.nested_proxy_artifact["bin"] + self._constructor_address(router))
        result = proxy_engine.verify_runtime_routing(
            self.rpc, nested, self.impl, _selector("ping()"), caller=self.caller,
        )
        self.assertTrue(result["runtime_routing_verified"], result)
        self.assertGreaterEqual(result["matched_delegatecall_frames"][0]["depth"], 2)
        self.assertEqual(result["observed_implementation_addresses"], sorted([router.lower(), self.impl.lower()]))

    def test_debug_trace_call_observes_expected_implementation_for_exact_selector(self):
        calldata = _selector("ping()")
        result = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, self.impl, calldata, caller=self.caller, value=0,
        )
        self.assertEqual(result["status"], "RUNTIME_ROUTING_VERIFIED", result)
        self.assertTrue(result["runtime_routing_verified"])
        self.assertEqual(result["matched_delegatecall_frames"][0]["to"].lower(), self.impl.lower())
        self.assertFalse(result["trace_evidence"]["transaction_broadcast"])
        self.assertFalse(result["trace_evidence"]["state_persisted"])
        self.assertIn("block_hash", result["snapshot"])
        # debug_traceCall must not persist the implementation's storage write.
        raw = _rpc(self.rpc, "eth_getStorageAt", [self.proxy, "0x0", "latest"])
        self.assertEqual(int(raw, 16), 0)

    def test_debug_trace_transaction_verifies_an_already_mined_local_proxy_call(self):
        tx_hash = _rpc(self.rpc, "eth_sendTransaction", [{
            "from": self.caller,
            "to": self.proxy,
            "data": _selector("ping()"),
            "gas": "0x500000",
        }])
        receipt = None
        for _ in range(100):
            receipt = _rpc(self.rpc, "eth_getTransactionReceipt", [tx_hash])
            if receipt:
                break
            time.sleep(0.05)
        self.assertIsNotNone(receipt)
        result = proxy_engine.verify_runtime_transaction_routing(
            self.rpc, tx_hash, self.proxy, self.impl,
        )
        self.assertEqual(result["status"], "RUNTIME_ROUTING_VERIFIED", result)
        self.assertTrue(result["runtime_routing_verified"])
        self.assertEqual(result["trace_method"], "debug_traceTransaction")
        self.assertEqual(result["transaction_hash"], tx_hash.lower())
        self.assertTrue(result["trace_evidence"]["transaction_previously_broadcast"])
        self.assertFalse(result["trace_evidence"]["this_command_broadcast"])
        self.assertEqual(result["selector"], _selector("ping()"))

    def test_selector_dependent_branch_is_not_generalized_to_other_selector(self):
        good = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, self.impl, _selector("ping()"), caller=self.caller,
        )
        other = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, self.impl, _selector("stored()"), caller=self.caller,
        )
        self.assertTrue(good["runtime_routing_verified"])
        self.assertFalse(other["runtime_routing_verified"])
        self.assertEqual(other["status"], "EXPECTED_DELEGATECALL_NOT_OBSERVED")

    def test_reverting_implementation_reports_route_and_revert_separately(self):
        result = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, self.impl, _selector("fail()"), caller=self.caller,
        )
        self.assertTrue(result["runtime_routing_verified"], result)
        self.assertEqual(result["execution_outcome"], "REVERTED")

    def test_wrong_expected_implementation_is_not_verified(self):
        result = proxy_engine.verify_runtime_routing(
            self.rpc, self.proxy, self.decoy, _selector("ping()"), caller=self.caller,
        )
        self.assertFalse(result["runtime_routing_verified"])
        self.assertEqual(result["status"], "DIFFERENT_DELEGATECALL_TARGET_OBSERVED")

    def test_cli_trace_action_returns_selector_scoped_runtime_evidence(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = proxy_engine.run_cli(
                {"target": self.proxy},
                [
                    "trace", self.proxy,
                    "--calldata", _selector("ping()"),
                    "--from", self.caller,
                    "--rpc-url", self.rpc,
                    "--json",
                ],
                rpc_resolver=lambda config, explicit_rpc=None, target=None: explicit_rpc or self.rpc,
                root_resolver=lambda: self.root,
            )
        self.assertEqual(status, 0, output.getvalue())
        payload = json.loads(output.getvalue())
        trace = payload["checks"]["runtime_routing_trace"]
        self.assertTrue(trace["runtime_routing_verified"])
        self.assertEqual(trace["selector"], _selector("ping()"))
        self.assertEqual(trace["trace_method"], "debug_traceCall")
        self.assertFalse(trace["trace_evidence"]["transaction_broadcast"])

    def test_inspect_proxy_accepts_selector_scoped_runtime_probe(self):
        result = proxy_engine.inspect_proxy(
            self.rpc,
            self.proxy,
            runtime_probe={"calldata": _selector("ping()"), "caller": self.caller, "value": 0},
        )
        self.assertTrue(result["runtime_routing_verified"], result)
        self.assertEqual(result["routing_classification"], "RUNTIME_ROUTING_VERIFIED")
        self.assertEqual(result["routing_verification_method"], "DEBUG_TRACE_CALL_CALL_TRACER")
        trace = result["checks"]["runtime_routing_trace"]
        self.assertEqual(trace["selector"], _selector("ping()"))


if __name__ == "__main__":
    unittest.main()
