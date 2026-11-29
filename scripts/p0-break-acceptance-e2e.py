#!/usr/bin/env python3
"""Installed-CLI P0 acceptance: address[] setup, six-decimal vault, no-return USDT approval."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from _managed_test_lab import managed_test_lab

RPC = None
DEPLOYER_ADDRESS = None

SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract FallbackAccessTarget {
    mapping(address => uint256) public contributions;
    address payable public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "caller is not the owner");
        _;
    }

    constructor() payable {
        owner = payable(msg.sender);
        contributions[msg.sender] = 1000 ether;
    }

    // Seed one caller-specific scenario slot through an ordinary owner call.
    function primeUserCredit(address user, uint256 amount) external onlyOwner {
        contributions[user] = amount;
    }

    function contribute() external payable {
        require(msg.value < 0.001 ether, "too much");
        // Lowkey's one-wei automatic setup probe yields two wei of credit here.
        contributions[msg.sender] += msg.value + 1;
    }

    receive() external payable {
        require(msg.value > 0 && contributions[msg.sender] > 1, "not a contributor");
        owner = payable(msg.sender);
    }

    function withdraw() external onlyOwner {
        payable(msg.sender).transfer(address(this).balance);
    }
}

struct TupleLevel0 { uint256 value; }
struct TupleLevel1 { TupleLevel0 inner; }
struct TupleLevel2 { TupleLevel1 inner; }
struct TupleLevel3 { TupleLevel2 inner; }
struct TupleLevel4 { TupleLevel3 inner; }
struct TupleLevel5 { TupleLevel4 inner; }
struct TupleLevel6 { TupleLevel5 inner; }
struct TupleLevel7 { TupleLevel6 inner; }
struct TupleLevel8 { TupleLevel7 inner; }
struct TupleLevel9 { TupleLevel8 inner; }
struct TupleLevel10 { TupleLevel9 inner; }
struct TupleLevel11 { TupleLevel10 inner; }

contract UnsupportedNestedTupleTarget {
    uint256 public value;

    function deposit(TupleLevel11 calldata input) external payable {
        input;
        value += msg.value;
    }

    function withdraw() external {
        value += 1;
    }
}

contract AddressArraySetupTarget {
    mapping(address => uint256) public balances;

    function deposit(address[] calldata recipients) external payable {
        require(recipients.length > 0, "NO_RECIPIENTS");
        for (uint256 i; i < recipients.length; ++i) {
            balances[recipients[i]] += msg.value;
        }
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "NO_BALANCE");
        balances[msg.sender] = 0;
        (bool sent,) = payable(msg.sender).call{value: amount}("");
        require(sent, "SEND_FAILED");
    }

    receive() external payable {}
}

contract FixedArraySetupTarget {
    mapping(address => uint256) public balances;

    function deposit(address[2] calldata recipients) external payable {
        for (uint256 i; i < 2; ++i) {
            balances[recipients[i]] += msg.value;
        }
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "NO_BALANCE");
        balances[msg.sender] = 0;
        (bool sent,) = payable(msg.sender).call{value: amount}("");
        require(sent, "SEND_FAILED");
    }

    receive() external payable {}
}

contract MockUSDC6 {
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "BALANCE");
        require(allowance[from][msg.sender] >= amount, "ALLOWANCE");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        allowance[from][msg.sender] -= amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "BALANCE");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract MockUSDT6NoReturnReset {
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function primeAllowance(address owner, address spender, uint256 amount) external {
        allowance[owner][spender] = amount;
    }

    function approve(address spender, uint256 amount) external {
        uint256 current = allowance[msg.sender][spender];
        require(amount == 0 || current == 0, "RESET_REQUIRED");
        allowance[msg.sender][spender] = amount;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "BALANCE");
        require(allowance[from][msg.sender] >= amount, "ALLOWANCE");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        allowance[from][msg.sender] -= amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "BALANCE");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract USDCVault {
    MockUSDC6 public immutable asset;
    mapping(address => uint256) public balances;

    constructor(address token) { asset = MockUSDC6(token); }

    function deposit(uint256 amount) external {
        require(amount == 1_000_000, "SCALE_MISMATCH");
        require(asset.transferFrom(msg.sender, address(this), amount), "TRANSFER_IN");
        balances[msg.sender] += amount;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "NO_BALANCE");
        balances[msg.sender] = 0;
        require(asset.transfer(msg.sender, amount), "TRANSFER_OUT");
    }
}

contract USDTVault {
    MockUSDT6NoReturnReset public immutable asset;
    mapping(address => uint256) public balances;

    constructor(address token) { asset = MockUSDT6NoReturnReset(token); }

    function deposit(uint256 amount) external {
        require(asset.transferFrom(msg.sender, address(this), amount), "TRANSFER_IN");
        balances[msg.sender] += amount;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "NO_BALANCE");
        balances[msg.sender] = 0;
        require(asset.transfer(msg.sender, amount), "TRANSFER_OUT");
    }
}
contract MockNoMetadataToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "BALANCE");
        require(allowance[from][msg.sender] >= amount, "ALLOWANCE");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        allowance[from][msg.sender] -= amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "BALANCE");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract MockMalformedDecimalsToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    fallback() external {
        if (msg.sig == 0x313ce567) {
            assembly {
                mstore(0, 6)
                return(1, 31)
            }
        }
        revert("UNKNOWN_SELECTOR");
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "BALANCE");
        require(allowance[from][msg.sender] >= amount, "ALLOWANCE");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        allowance[from][msg.sender] -= amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "BALANCE");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract MalformedDecimalsVault {
    MockMalformedDecimalsToken public immutable asset;
    mapping(address => uint256) public balances;

    constructor(address token) { asset = MockMalformedDecimalsToken(token); }

    function deposit(uint256 amount) external {
        require(asset.transferFrom(msg.sender, address(this), amount), "TRANSFER_IN");
        balances[msg.sender] += amount;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "NO_BALANCE");
        balances[msg.sender] = 0;
        require(asset.transfer(msg.sender, amount), "TRANSFER_OUT");
    }
}

contract NoMetadataVault {
    MockNoMetadataToken public immutable asset;
    mapping(address => uint256) public balances;

    constructor(address token) { asset = MockNoMetadataToken(token); }

    function deposit(uint256 amount) external {
        require(asset.transferFrom(msg.sender, address(this), amount), "TRANSFER_IN");
        balances[msg.sender] += amount;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "NO_BALANCE");
        balances[msg.sender] = 0;
        require(asset.transfer(msg.sender, amount), "TRANSFER_OUT");
    }
}
"""


def run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int = 240) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(argv, cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise AssertionError(
            f"Command failed ({result.returncode}): {argv!r}\n"
            f"--- stdout ---\n{result.stdout[-12000:]}\n"
            f"--- stderr ---\n{result.stderr[-12000:]}"
        )
    return result


def deploy(forge: str, root: Path, env: dict[str, str], contract: str, *args: str) -> str:
    output = run([
        forge, "create", f"src/P0Targets.sol:{contract}",
        "--rpc-url", RPC, "--unlocked", "--from", DEPLOYER_ADDRESS, "--broadcast", "--json",
        *(["--constructor-args", *args] if args else []),
    ], root, env)
    payload = json.loads(output.stdout)
    address = payload.get("deployedTo")
    if not isinstance(address, str) or not address.startswith("0x"):
        raise AssertionError(f"forge create did not return deployedTo for {contract}: {payload}")
    return address


def exercise(
    lk: str,
    root: Path,
    env: dict[str, str],
    contract: str,
    address: str,
    expected_markers: list[str],
    evidence_root: Path,
) -> dict[str, object]:
    run([lk, "target", "reset"], root, env)
    run([lk, "target", contract, address], root, env)
    runs_dir = root / ".audit" / "break" / "runs"
    if runs_dir.exists():
        shutil.rmtree(runs_dir)
    output = run([lk, "break", "--family", "accounting", "--function", "withdraw", "--rounds", "1"], root, env, timeout=360)
    reports = sorted(runs_dir.glob("*_campaign_*.json")) if runs_dir.is_dir() else []
    if not reports:
        raise AssertionError(f"lk break did not write campaign evidence under {runs_dir}\\n{output.stdout[-10000:]}")
    report_path = reports[-1]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    results = report.get("results") or []
    if len(results) != 1:
        raise AssertionError(f"Expected one accounting result for {contract}, got {len(results)}: {report}")
    result = results[0]
    scenario_evidence = evidence_root / contract
    scenario_evidence.mkdir(parents=True, exist_ok=True)
    for evidence_file in runs_dir.glob("*.json"):
        shutil.copy2(evidence_file, scenario_evidence / evidence_file.name)
    harness_archive = (result.get("detail") or {}).get("harness_archive")
    if harness_archive and Path(harness_archive).is_file():
        shutil.copy2(harness_archive, scenario_evidence / Path(harness_archive).name)
    if result.get("status") != "OBSERVED":
        raise AssertionError(f"{contract} did not reach OBSERVED: {json.dumps(result, indent=2)}")
    tail = str((result.get("detail") or {}).get("raw_tail") or "")
    for marker in expected_markers:
        if marker not in tail:
            raise AssertionError(
                f"{contract} evidence missing {marker!r}.\\n"
                f"Raw tail:\\n{tail}\\nCLI output:\\n{output.stdout[-10000:]}"
            )
    print(f"PASS: {contract} reached OBSERVED through installed lk break; evidence: {scenario_evidence}")
    return {
        "contract": contract,
        "status": result.get("status"),
        "expected_markers": expected_markers,
        "evidence_path": scenario_evidence.as_posix(),
        "campaign_report": report_path.name,
    }



def exercise_unsupported_tuple_refusal(
    lk: str,
    root: Path,
    env: dict[str, str],
    address: str,
    evidence_root: Path,
) -> dict[str, object]:
    """Execute a real target ABI rejection; no malformed call may be attempted."""
    contract = "UnsupportedNestedTupleTarget"
    run([lk, "target", "reset"], root, env)
    run([lk, "target", contract, address], root, env)
    result = subprocess.run(
        [lk, "break", "--family", "accounting", "--function", "withdraw", "--rounds", "1"],
        cwd=root, env=env, text=True, capture_output=True, timeout=180, check=False,
    )
    output = result.stdout + chr(10) + result.stderr
    if result.returncode == 0:
        raise AssertionError(
            "Unsupported nested tuple was silently accepted; expected non-zero refusal.\n"
            + output[-12000:]
        )
    if result.returncode != 2:
        raise AssertionError(
            f"Unsupported nested tuple refusal must exit 2, got {result.returncode}.\n"
            + output[-12000:]
        )
    prefix = "REFUSAL: "
    refusal_lines = [line.strip()[len(prefix):] for line in output.splitlines() if line.strip().startswith(prefix)]
    if len(refusal_lines) != 1:
        raise AssertionError(f"Expected exactly one machine-readable refusal, found {len(refusal_lines)}.\n{output[-12000:]}")
    try:
        refusal = json.loads(refusal_lines[0])
    except json.JSONDecodeError as exc:
        raise AssertionError(f"Refusal is not valid JSON: {refusal_lines[0]!r}") from exc
    expected_fields = {"target", "family", "reason", "detail", "minimal_cmd", "backend"}
    if set(refusal) != expected_fields:
        raise AssertionError(f"Refusal fields mismatch: {sorted(refusal)}")
    if (
        refusal["target"].lower() != address.lower()
        or refusal["family"] != "accounting"
        or refusal["reason"] != "unsupported_abi"
        or refusal["backend"] is not None
        or "depth limit" not in refusal["detail"]
        or "lk break" not in refusal["minimal_cmd"]
    ):
        raise AssertionError(f"Refusal does not identify the actual unsupported ABI: {refusal}")
    if "SETUP_SUCCESS" in output or "Compiler run successful" in output:
        raise AssertionError("Unsupported ABI unexpectedly generated/ran a harness.")
    runs_dir = root / ".audit" / "break" / "runs"
    reports = sorted(runs_dir.glob("*_campaign_*.json")) if runs_dir.is_dir() else []
    if not reports:
        raise AssertionError("Refused ABI experiment did not persist its campaign report.")
    report = json.loads(reports[-1].read_text(encoding="utf-8"))
    results = report.get("results") or []
    if len(results) != 1 or results[0].get("status") != "BLOCKED":
        raise AssertionError(f"Campaign report does not preserve the BLOCKED result: {report}")
    if (results[0].get("detail") or {}).get("reason_code") != "unsupported_abi":
        raise AssertionError(f"Campaign report reason code is incorrect: {report}")
    destination = evidence_root / contract
    destination.mkdir(parents=True, exist_ok=False)
    shutil.copy2(reports[-1], destination / reports[-1].name)
    (destination / "refusal.json").write_text(
        json.dumps(refusal, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
    )
    print(f"PASS: {contract} refused unsupported nested ABI with schema-valid reason and exit 2.")
    return {
        "contract": contract,
        "status": "BLOCKED",
        "reason_code": "unsupported_abi",
        "exit_code": result.returncode,
        "refusal": refusal,
        "evidence_path": destination.as_posix(),
        "campaign_report": reports[-1].name,
    }

def exercise_fallback_takeover(
    lk: str,
    cast: str,
    forge: str,
    root: Path,
    env: dict[str, str],
    evidence_root: Path,
) -> dict[str, object]:
    """Prove the Fallback receive() authority write with a matched local control."""
    contract = "FallbackAccessTarget"
    address = deploy(forge, root, env, contract)
    run([lk, "target", "reset"], root, env)
    run([lk, "target", contract, address], root, env)

    # Configure a deterministic node-level clock before Lowkey snapshots the
    # matched scenarios. The 1-second block timestamp interval is part of the
    # Anvil test environment, not scenario preparation; the control and attack
    # both revert to the same snapshot and therefore mine their setup block at
    # the same timestamp. This is deliberately outside prepare_argv.
    run(
        [cast, "rpc", "anvil_setBlockTimestampInterval", "1", "--rpc-url", RPC],
        root, env,
    )
    print("ANVIL TEST CLOCK: fixed 1-second block timestamp interval")

    account_output = run(
        [cast, "rpc", "eth_accounts", "--rpc-url", RPC], root, env
    ).stdout.strip()
    try:
        accounts = json.loads(account_output)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"Anvil did not return a JSON account list: {account_output!r}") from exc
    if not isinstance(accounts, list) or len(accounts) < 2:
        raise AssertionError("Fallback control requires two unlocked Anvil accounts.")
    deployer, attacker = str(accounts[0]).lower(), str(accounts[1]).lower()

    # contributions is the first state variable, so its mapping base slot is 0.
    encoded_slot = run(
        [cast, "abi-encode", "f(address,uint256)", attacker, "0"], root, env
    ).stdout.strip()
    mapping_slot = run([cast, "keccak", encoded_slot], root, env).stdout.strip()
    if not mapping_slot.startswith("0x") or len(mapping_slot) != 66:
        raise AssertionError(f"Could not derive contribution mapping slot: {mapping_slot!r}")

    # The gate copies the project to a clean directory before executing local
    # command inputs, so include the helper in that copied project.
    helper_source = Path(__file__).with_name("p0-fallback-sequential-control.py")
    if not helper_source.is_file():
        raise AssertionError(f"Sequential-control helper is missing: {helper_source}")
    helper_relative = Path("scripts") / helper_source.name
    helper_copy = root / helper_relative
    helper_copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(helper_source, helper_copy)
    helper = helper_relative.as_posix()

    manifest_path = root / "p0-fallback-control.json"
    probe_argv = [sys.executable, helper, "probe", address, attacker]

    def prepare_argv(amount: int) -> list[str]:
        return [sys.executable, helper, "prepare", address, attacker, str(amount)]

    manifest = {
        "target_address": address.lower(),
        "function": "receive()",
        "family": "access",
        "same_calls_id": "p0-fallback-receive-access-v1",
        "non_economic": True,
        "prestate_addresses": [address.lower(), deployer, attacker],
        "prestate_slots": [
            {"address": address.lower(), "slot": "0x" + format(1, "064x")},
        ],
        "scenario_parameters": [
            {
                "name": "attacker_contribution",
                "address": address.lower(),
                "slot": mapping_slot.lower(),
                "control_value": 1,
                "attack_value": 2,
                "description": (
                    "Only the attacker contribution mapping value differs; both "
                    "values are checked on-chain before the matched receive() call."
                ),
            }
        ],
        "metric_addresses": [attacker],
        "trace_expectations": [
            {
                "address": address.lower(),
                "description": "Control and attack each execute one identical receive() call.",
                "control_min_calls": 1,
                "control_max_calls": 1,
                "attack_min_calls": 1,
                "attack_max_calls": 1,
            }
        ],
        "prepare_timeout_seconds": 45,
        "timeout_seconds": 45,
        "semantic_timeout_seconds": 30,
        "control": {
            "prepare_argv": prepare_argv(1),
            "argv": probe_argv,
            "expected_receipt_status": "0x0",
        },
        "attack": {
            "prepare_argv": prepare_argv(2),
            "argv": probe_argv,
            "expected_receipt_status": "0x1",
            "semantic_check_argv": [
                sys.executable, helper, "assert-owner", address, attacker
            ],
            "semantic_check_test": "fallback_owner_takeover",
        },
    }
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    run(
        [lk, "control", manifest_path.name, "--root", str(root), "--freeze"],
        root, env, timeout=90,
    )

    output = run(
        [
            lk, "break", "--family", "access", "--function", "receive",
            "--rounds", "1", "--control-manifest", manifest_path.name,
        ],
        root, env, timeout=240,
    )
    destination = evidence_root / contract
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(manifest_path, destination / "control-manifest.json")
    helper_evidence = root / helper
    if helper_evidence.is_file():
        shutil.copy2(helper_evidence, destination / helper_evidence.name)
    freeze_path = root / ".audit" / "godmode" / "control.freeze.json"
    if freeze_path.is_file():
        shutil.copy2(freeze_path, destination / "control.freeze.json")
    control_report_path = root / ".audit" / "godmode" / "control.json"
    control_report = {}
    if control_report_path.is_file():
        shutil.copy2(control_report_path, destination / "control-report.json")
        try:
            control_report = json.loads(control_report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, json.JSONDecodeError):
            control_report = {}
    if "LOWKEY // SIMULATED BREAK CONDITION REACHED" not in output.stdout:
        raise AssertionError(
            "Fallback takeover did not pass the matched-control gate as SIMULATED_BREAK.\n"
            + "\nCONTROL REPORT:\n"
            + json.dumps({
                "status": control_report.get("status"),
                "same_prestate_verified": control_report.get("same_prestate_verified"),
                "control_delta": control_report.get("control_delta"),
                "semantic_invariant_verified": control_report.get("semantic_invariant_verified"),
                "reasons": control_report.get("reasons"),
                "rejection_codes": control_report.get("rejection_codes"),
                "runs": control_report.get("runs"),
            }, indent=2, sort_keys=True)
            + "\n"
            + output.stdout[-16000:]
        )

    runs_dir = root / ".audit" / "break" / "runs"
    evidence_files = sorted(
        runs_dir.glob(f"*_access_authority_{contract}_receive_*.json")
    )
    if not evidence_files:
        raise AssertionError(
            f"Fallback authority-write evidence was not saved under {runs_dir}.\n"
            + output.stdout[-12000:]
        )
    evidence_path = evidence_files[-1]
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    before = str(evidence.get("authority_before") or "").lower()
    after = str(evidence.get("authority_after") or "").lower()
    observed_attacker = str(evidence.get("attacker") or "").lower()
    gate = evidence.get("control_gate") or {}
    fidelity = gate.get("fidelity") or {}
    if not before or not observed_attacker or before == observed_attacker or after != observed_attacker:
        raise AssertionError(
            "Fallback evidence did not prove an unauthorized owner change: "
            + json.dumps(evidence, indent=2)
        )
    if evidence.get("break_condition") is not True:
        raise AssertionError("Fallback evidence omitted break_condition=true.")
    if evidence.get("verdict") != "SIMULATED_BREAK" or gate.get("status") != "passed":
        raise AssertionError(
            "Fallback candidate did not pass matched control with simulation-only cap: "
            + json.dumps({"verdict": evidence.get("verdict"), "control_gate": gate}, indent=2)
        )
    if fidelity.get("confirmation_eligible") is not False:
        raise AssertionError("A local Anvil fixture was incorrectly marked confirmation-eligible.")

    restored_owner = run(
        [cast, "call", address, "owner()(address)", "--rpc-url", RPC], root, env
    ).stdout.strip().lower()
    restored_contribution = run(
        [cast, "call", address, "contributions(address)(uint256)", attacker, "--rpc-url", RPC],
        root, env,
    ).stdout.strip().splitlines()[0]
    if restored_owner != before:
        raise AssertionError(f"Authority probe did not restore owner: before={before}, after={restored_owner}")
    try:
        contribution_value = int(restored_contribution, 0)
    except ValueError as exc:
        raise AssertionError(f"Could not decode restored contribution value: {restored_contribution!r}") from exc
    if contribution_value != 0:
        raise AssertionError(f"Authority probe left contribution state behind: {contribution_value}")

    destination = evidence_root / contract
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(evidence_path, destination / evidence_path.name)
    shutil.copy2(manifest_path, destination / "control-manifest.json")
    freeze_path = root / ".audit" / "godmode" / "control.freeze.json"
    if freeze_path.is_file():
        shutil.copy2(freeze_path, destination / "control.freeze.json")
    return {
        "contract": contract,
        "status": "SIMULATED_BREAK",
        "entry": "receive()",
        "authority_before": before,
        "authority_after": after,
        "attacker": observed_attacker,
        "control_gate": gate.get("status"),
        "confirmation_eligible": False,
        "snapshot_restored": True,
        "attacker_contribution_after_restore": contribution_value,
        "evidence_path": (destination / evidence_path.name).as_posix(),
    }


def source_tree_fingerprint(repo_root: Path) -> dict[str, object]:
    """Bind local evidence to the commit plus any intentional working-tree source edits."""
    import hashlib

    status = subprocess.check_output(
        ["git", "status", "--porcelain=v1", "--untracked-files=all", "-z"],
        cwd=repo_root,
    )
    diff = subprocess.check_output(
        ["git", "diff", "--binary", "HEAD", "--"],
        cwd=repo_root,
    )
    dirty_paths: list[str] = []
    untracked_paths: list[str] = []
    for record in status.decode("utf-8", errors="replace").split("\0"):
        if not record:
            continue
        path = record[3:]
        dirty_paths.append(path)
        if record.startswith("??"):
            untracked_paths.append(path)

    digest = hashlib.sha256()
    digest.update(b"LOWKEY-SOURCE-TREE-V1\0")
    digest.update(status)
    digest.update(b"\0TRACKED-DIFF\0")
    digest.update(diff)
    for path in sorted(untracked_paths):
        source = repo_root / path
        if source.is_file() and not source.is_symlink():
            digest.update(b"\0UNTRACKED-FILE\0")
            digest.update(path.encode("utf-8"))
            digest.update(b"\0")
            digest.update(source.read_bytes())
        elif source.is_symlink():
            digest.update(b"\0UNTRACKED-SYMLINK\0")
            digest.update(path.encode("utf-8"))
            digest.update(b"\0")
            digest.update(str(source.readlink()).encode("utf-8"))
    return {
        "working_tree_dirty": bool(dirty_paths),
        "working_tree_dirty_paths": sorted(dirty_paths),
        "working_tree_sha256": digest.hexdigest(),
    }


def execute_mutation_kill(
    forge: str,
    root: Path,
    env: dict[str, str],
    harness: Path,
    evidence_root: Path,
    mutation_id: str,
    old: str,
    new: str,
    expected_failure: str,
) -> dict[str, object]:
    original = harness.read_bytes()
    text = original.decode("utf-8")
    if text.count(old) != 1:
        raise AssertionError(
            f"{mutation_id}: expected exactly one mutation point, found {text.count(old)}"
        )
    if text.count('console2.log("SETUP_SUCCESS", setupSuccess);') != 1:
        raise AssertionError(f"{mutation_id}: generated harness has no unique setup acceptance point")
    mutated = text.replace(old, new, 1)
    mutated = mutated.replace(
        'console2.log("SETUP_SUCCESS", setupSuccess);',
        'console2.log("SETUP_SUCCESS", setupSuccess);\n'
        '        require(setupSuccess, "P0_SETUP_REQUIRED");',
        1,
    )
    if mutated == text:
        raise AssertionError(f"{mutation_id}: mutation did not change harness bytes")

    mutation_dir = evidence_root / "mutations"
    mutation_dir.mkdir(parents=True, exist_ok=True)
    import hashlib
    report: dict[str, object] = {
        "mutation_id": mutation_id,
        "harness": harness.name,
        "original_sha256": hashlib.sha256(original).hexdigest(),
        "mutated_sha256": hashlib.sha256(mutated.encode("utf-8")).hexdigest(),
        "expected_failure": expected_failure,
        "command": [
            forge, "test", "--match-path", harness.relative_to(root).as_posix(),
            "--fork-url", RPC, "--via-ir", "--optimize", "-vvv",
        ],
    }
    try:
        harness.write_text(mutated, encoding="utf-8")
        result = subprocess.run(
            report["command"],  # type: ignore[arg-type]
            cwd=root, env=env, text=True, capture_output=True, timeout=240, check=False,
        )
        output = result.stdout + "\n" + result.stderr
        report["exit_code"] = result.returncode
        report["output_tail"] = output[-14000:]
        report["killed"] = (
            result.returncode != 0
            and "P0_SETUP_REQUIRED" in output
            and expected_failure in output
            and "Compiler run successful" in output
        )
        if not report["killed"]:
            raise AssertionError(
                f"{mutation_id}: mutant was not killed by the expected runtime assertion. "
                f"exit={result.returncode}; output tail:\n{output[-10000:]}"
            )
    finally:
        harness.write_bytes(original)

    report_path = mutation_dir / f"{mutation_id}.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + chr(10), encoding="utf-8")
    return report

def main() -> int:
    global RPC, DEPLOYER_ADDRESS
    forge = shutil.which("forge")
    cast = shutil.which("cast") or str(Path.home() / ".foundry" / "bin" / "cast")
    lk = shutil.which("lk") or str(Path.home() / ".foundry" / "bin" / "lk")
    if not forge or not (Path(lk).is_file() or shutil.which(lk)) or not (Path(cast).is_file() or shutil.which(cast)):
        raise AssertionError("forge, cast or installed lk is unavailable")
    forge_std = Path(os.environ.get("LOWKEY_FORGE_STD_PATH", "/tmp/lowkey-fixture/lib/forge-std"))
    if not forge_std.is_dir():
        raise AssertionError(f"forge-std dependency is unavailable: {forge_std}")

    install_manifest_path = Path.home() / ".lowkey" / "install-manifest.json"
    if not install_manifest_path.is_file():
        raise AssertionError(f"Installed Lowkey manifest is missing: {install_manifest_path}")
    install_manifest = json.loads(install_manifest_path.read_text(encoding="utf-8"))
    installed_git_sha = install_manifest.get("git_sha")
    expected_git_sha = os.environ.get("GITHUB_SHA")
    if not expected_git_sha:
        sha_result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=Path.cwd(),
            text=True, capture_output=True, check=True,
        )
        expected_git_sha = sha_result.stdout.strip()
    if expected_git_sha and installed_git_sha != expected_git_sha:
        raise AssertionError(
            f"Installed Lowkey SHA does not match this workflow: "
            f"installed={installed_git_sha!r}, expected={expected_git_sha!r}"
        )

    env = os.environ.copy()
    env.pop("LOWKEY_RPC_URL", None)
    env.pop("FOUNDRY_ETH_RPC_URL", None)
    run_id = os.environ.get("GITHUB_RUN_ID") or f"local-{uuid.uuid4().hex}"
    evidence_root = Path.cwd() / ".audit" / "p0-break-acceptance" / run_id
    if evidence_root.exists():
        raise AssertionError(f"Refusing to overwrite existing P0 evidence: {evidence_root}")
    evidence_root.mkdir(parents=True, exist_ok=False)

    with tempfile.TemporaryDirectory(prefix="lowkey-p0-break-e2e-") as temp:
        root = Path(temp).resolve()
        (root / "src").mkdir()
        (root / "lib").mkdir()
        (root / "lib" / "forge-std").symlink_to(forge_std, target_is_directory=True)
        (root / "foundry.toml").write_text(
            """[profile.default]
src = "src"
test = "test"
out = "out"
libs = ["lib"]
solc_version = "0.8.20"
""",
            encoding="utf-8",
        )
        (root / "src" / "P0Targets.sol").write_text(SOURCE, encoding="utf-8")

        with managed_test_lab(lk, cast, root, env, "p0-acceptance") as lab:
            RPC = lab.rpc_url
            DEPLOYER_ADDRESS = lab.deployer
            env = lab.env
            run([forge, "build"], root, env)

            array_target = deploy(forge, root, env, "AddressArraySetupTarget")
            fixed_array_target = deploy(forge, root, env, "FixedArraySetupTarget")
            unsupported_tuple_target = deploy(forge, root, env, "UnsupportedNestedTupleTarget")
            usdc = deploy(forge, root, env, "MockUSDC6")
            usdc_vault = deploy(forge, root, env, "USDCVault", usdc)
            usdt = deploy(forge, root, env, "MockUSDT6NoReturnReset")
            usdt_vault = deploy(forge, root, env, "USDTVault", usdt)
            no_metadata_token = deploy(forge, root, env, "MockNoMetadataToken")
            no_metadata_vault = deploy(forge, root, env, "NoMetadataVault", no_metadata_token)
            malformed_token = deploy(forge, root, env, "MockMalformedDecimalsToken")
            malformed_vault = deploy(forge, root, env, "MalformedDecimalsVault", malformed_token)
            attacker = "0xBEEF000000000000000000000000000000000042"
            run([
                cast, "send", usdt, "primeAllowance(address,address,uint256)",
                attacker, usdt_vault, "1",
                "--rpc-url", RPC, "--unlocked", "--from", DEPLOYER_ADDRESS,
            ], root, env)

            cases = []
            cases.append(exercise(lk, root, env, "AddressArraySetupTarget", array_target, [
                "SETUP_SUCCESS true",
            ], evidence_root))
            cases.append(exercise(lk, root, env, "FixedArraySetupTarget", fixed_array_target, [
                "SETUP_SUCCESS true",
            ], evidence_root))
            tuple_refusal = exercise_unsupported_tuple_refusal(
                lk, root, env, unsupported_tuple_target, evidence_root
            )
            cases.append(exercise(lk, root, env, "USDCVault", usdc_vault, [
                "SETUP_SUCCESS true",
                "ASSET_GETTER_DISCOVERED true",
                "ASSET_DECIMALS_VERIFIED true",
                "ASSET_DECIMALS_SOURCE erc20.decimals()",
                "ASSET_DECIMALS 6",
                "ASSET_DECIMALS_SCALE 1000000",
                "TOKEN_FUNDING_AMOUNT 1000000",
                "TOKEN_APPROVAL_ATTEMPTED true",
                "TOKEN_APPROVAL_SUCCESS true",
            ], evidence_root))
            cases.append(exercise(lk, root, env, "USDTVault", usdt_vault, [
                "SETUP_SUCCESS true",
                "ASSET_GETTER_DISCOVERED true",
                "ASSET_DECIMALS_VERIFIED true",
                "ASSET_DECIMALS_SOURCE erc20.decimals()",
                "ASSET_DECIMALS 6",
                "ASSET_DECIMALS_SCALE 1000000",
                "TOKEN_FUNDING_AMOUNT 1000000",
                "TOKEN_APPROVAL_ATTEMPTED true",
                "TOKEN_APPROVAL_RESET_ATTEMPTED true",
                "TOKEN_APPROVAL_SUCCESS true",
            ], evidence_root))
            cases.append(exercise(lk, root, env, "NoMetadataVault", no_metadata_vault, [
                "SETUP_SUCCESS true",
                "ASSET_GETTER_DISCOVERED true",
                "ASSET_DECIMALS_VERIFIED false",
                "ASSET_DECIMALS_FALLBACK_18 true",
                "ASSET_DECIMALS_SOURCE fallback_18_unverified",
                "ASSET_DECIMALS 18",
                "ASSET_DECIMALS_SCALE 1000000000000000000",
                "TOKEN_FUNDING_AMOUNT 1000000000000000000",
                "TOKEN_APPROVAL_ATTEMPTED true",
                "TOKEN_APPROVAL_SUCCESS true",
            ], evidence_root))
            cases.append(exercise(lk, root, env, "MalformedDecimalsVault", malformed_vault, [
                "SETUP_SUCCESS true",
                "ASSET_GETTER_DISCOVERED true",
                "ASSET_DECIMALS_VERIFIED false",
                "ASSET_DECIMALS_FALLBACK_18 true",
                "ASSET_DECIMALS_SOURCE fallback_18_unverified",
                "ASSET_DECIMALS 18",
                "ASSET_DECIMALS_SCALE 1000000000000000000",
                "TOKEN_FUNDING_AMOUNT 1000000000000000000",
            ], evidence_root))
            cases.append(exercise_fallback_takeover(
                lk, cast, forge, root, env, evidence_root
            ))

            archive_dir = root / ".audit" / "break" / "harnesses"
            test_dir = root / "test" / ".lowkey"
            test_dir.mkdir(parents=True, exist_ok=True)
            usdc_archives = list(archive_dir.glob("Lowkey_Break_USDCVault_withdraw_accounting_*.t.sol"))
            usdt_archives = list(archive_dir.glob("Lowkey_Break_USDTVault_withdraw_accounting_*.t.sol"))
            if len(usdc_archives) != 1 or len(usdt_archives) != 1:
                raise AssertionError(
                    f"Expected one archived USDC/USDT harness, got {len(usdc_archives)} and {len(usdt_archives)}"
                )
            usdc_harness = test_dir / usdc_archives[0].name
            usdt_harness = test_dir / usdt_archives[0].name
            shutil.copy2(usdc_archives[0], usdc_harness)
            shutil.copy2(usdt_archives[0], usdt_harness)
            decimal_mutation = execute_mutation_kill(
                forge, root, env, usdc_harness, evidence_root,
                "P0-MUT-DECIMAL-SCALE",
                "tokenFundingAmount = 10 ** assetDecimals;",
                "tokenFundingAmount = 1e18;",
                "SCALE_MISMATCH",
            )
            approval_mutation = execute_mutation_kill(
                forge, root, env, usdt_harness, evidence_root,
                "P0-MUT-BOOLEAN-ONLY-APPROVAL",
                """        if (!ok) return false;
        if (data.length == 0) return true;
        if (data.length != 32) return false;
        uint256 returned = abi.decode(data, (uint256));
        return returned == 1;""",
                """        if (!ok || data.length != 32) return false;
        return abi.decode(data, (bool));""",
                "P0_SETUP_REQUIRED",
            )

    if (
        len(cases) != 7
        or any(case.get("status") not in {"OBSERVED", "BREAK", "SIMULATED_BREAK"} for case in cases)
        or cases[-1].get("status") != "SIMULATED_BREAK"
        or cases[-1].get("control_gate") != "passed"
        or cases[-1].get("confirmation_eligible") is not False
        or not cases[-1].get("snapshot_restored")
    ):
        raise AssertionError(f"P0 acceptance did not observe all seven cases: {cases}")
    tree_identity = source_tree_fingerprint(Path.cwd())
    generated_harnesses = []
    import hashlib
    for harness_path in sorted(evidence_root.rglob("*.t.sol")):
        generated_harnesses.append({
            "path": harness_path.relative_to(evidence_root).as_posix(),
            "sha256": hashlib.sha256(harness_path.read_bytes()).hexdigest(),
        })
    report = {
        "gate": "P0 installed-lk break acceptance",
        "status": "PASS",
        "source_sha": expected_git_sha,
        "installed_git_sha": installed_git_sha,
        **tree_identity,
        "generated_harnesses": generated_harnesses,
        "toolchain": {
            "forge": subprocess.check_output([forge, "--version"], text=True).strip(),
            "cast": subprocess.check_output([cast, "--version"], text=True).strip(),
            "lk": subprocess.check_output([lk, "--version"], cwd=Path.cwd(), env=env, text=True).strip(),
        },
        "workflow_run_id": os.environ.get("GITHUB_RUN_ID"),
        "expected_case_count": 7,
        "observed_case_count": len(cases),
        "managed_network": {
            "session_id": lab.session_id,
            "rpc_url": lab.rpc_url,
            "chain_id": 31337,
            "process_owned": True,
            "rpc_healthy": True,
            "genesis_match": True,
        },
        "refusal_cases": [tuple_refusal],
        "mutations": [decimal_mutation, approval_mutation],
        "cases": cases,
    }
    (evidence_root / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + chr(10),
        encoding="utf-8",
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    print("PASS: dynamic/fixed ABI arrays, decimal-aware token setup, malformed metadata and matched-control semantic takeover passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
