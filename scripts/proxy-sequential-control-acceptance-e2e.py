#!/usr/bin/env python3
"""P0 acceptance: paired vulnerable/secure proxy execution through lk's frozen control gate."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from _managed_test_lab import managed_test_lab
from typing import Any

RPC = None
DEPLOYER_ADDRESS = None
OWNER = None
ATTACKER = None
IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
FORGE_STD = Path(os.environ.get("LOWKEY_FORGE_STD_PATH", "/tmp/lowkey-fixture/lib/forge-std"))


def run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int = 360) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(argv, cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise AssertionError(
            f"Command failed ({result.returncode}): {argv!r}\n"
            f"--- stdout ---\n{result.stdout[-16000:]}\n--- stderr ---\n{result.stderr[-16000:]}"
        )
    return result


def deploy(forge: str, root: Path, env: dict[str, str], contract: str, *args: str) -> str:
    command = [forge, "create", f"src/ProxySequentialFixtures.sol:{contract}",
               "--rpc-url", RPC, "--unlocked", "--from", DEPLOYER_ADDRESS, "--broadcast", "--json"]
    if args:
        command.extend(["--constructor-args", *args])
    result = run(command, root, env)
    address = json.loads(result.stdout).get("deployedTo")
    if not isinstance(address, str) or len(address) != 42 or not address.startswith("0x"):
        raise AssertionError(f"forge create did not return {contract} address: {result.stdout[-4000:]}")
    return address.lower()


def rpc_storage(cast: str, root: Path, env: dict[str, str], address: str, slot: str) -> str:
    value = run([cast, "storage", address, slot, "--rpc-url", RPC], root, env).stdout.strip().lower()
    if not value.startswith("0x") or len(value) != 66:
        raise AssertionError(f"Malformed storage response for {address}:{slot}: {value!r}")
    return value


def address_word(address: str) -> str:
    return "0x" + ("0" * 24) + address[2:].lower()


def make_manifest(target: str, function_signature: str, actor: str, proxy: str, scenario_address: str, scenario_slot: str,
                  control_value: str, attack_value: str, prefix: str, test_name: str,
                  fork_block: int, forge: str) -> dict[str, Any]:
    selector_by_signature = {
        "upgradeTo(address)": "0x3659cfe6",
        "upgradeAndCall(address,address,bytes)": "0x9623609d",
    }
    selector = selector_by_signature.get(function_signature)
    if selector is None:
        raise AssertionError(f"Unsupported P0 proxy upgrade selector: {function_signature}")
    argv = [forge, "test", "--match-path", "test/ProxySequentialControls.t.sol",
            "--match-test", test_name, "--fork-url", RPC, "-vv"]
    return {
        "trace_backend": "forge-state-diff",
        "paired_forge_experiment": True,
        "target_authenticity": "fixture",
        "family": "proxy",
        "non_economic": True,
        "expected_chain_id": 31337,
        "expected_fork_block": fork_block,
        "target_address": target,
        "function": function_signature,
        "same_calls_id": f"p0-{prefix}-same-target-same-call-v1",
        "metric_name": "successful_unauthorized_upgrade_calls",
        "prestate_addresses": list(dict.fromkeys(x.lower() for x in (target, proxy, actor, scenario_address))),
        # Compare the same concrete storage locations in both traces. UUPS
        # owner slot zero is explicitly read in both branches because only the
        # secure implementation naturally reads it during authorization.
        "prestate_slots": [
            {"address": scenario_address, "slot": scenario_slot},
            {"address": proxy, "slot": IMPLEMENTATION_SLOT},
            {"address": actor, "slot": "0x0"},
        ] + ([{"address": proxy, "slot": "0x0"}] if target.lower() == proxy.lower() else []),
        "metric_addresses": [actor],
        "metric_storage": {
            "address": actor, "slot": "0x0", "kind": "uint256_delta",
            "description": "ProxyUpgradeActor.successfulCalls; increments only when the attempted upgrade call succeeds.",
        },
        "scenario_parameters": [{
            "name": "authorization_scenario", "address": scenario_address, "slot": scenario_slot,
            "control_value": control_value, "attack_value": attack_value,
            "description": "The only declared scenario difference; selected through the fixture owner's gated configuration method before tracing.",
        }],
        "trace_expectations": [{
            "address": target, "selector": selector,
            "control_min_calls": 1, "control_max_calls": 1,
            "attack_min_calls": 1, "attack_max_calls": 1,
            "description": "Count the actual upgrade selector only; read-only implementation getters remain in the full trace but do not inflate the upgrade-call count.",
        }],
        "evidence_requirements": {"call_tree": "exact", "calldata": "exact", "storage": "derived"},
        "require_trace_storage": True,
        "control": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": f".audit/godmode/control-{prefix}-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": test_name,
        },
        "attack": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": f".audit/godmode/attack-{prefix}-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": test_name,
        },
        "fidelity_sources": ["test/ProxySequentialControls.t.sol", "src/ProxySequentialFixtures.sol",
                             "src/LowkeyForgeStateDiffRecorder.sol"],
        "notes": "Fixture-only paired control. vm.prank and a synthetic replacement are lab mechanisms; this evidence is simulated and cannot confirm a real deployment vulnerability.",
    }


def make_transparent_hybrid_manifest(
    forge: str,
    fork_block: int,
    proxy: str,
    actor: str,
    secure_implementation: str,
    vulnerable_implementation: str,
) -> dict[str, Any]:
    """Freeze a same-proxy/same-actor UUPS second-surface experiment.

    The only declared scenario variable is the proxy implementation slot:
    secure UUPS logic rejects the non-admin actor, while vulnerable UUPS logic
    allows the same upgradeTo(address) calldata through the Transparent proxy.
    """
    selector = "0x3659cfe6"  # upgradeTo(address)
    argv = [
        forge, "test",
        "--match-path", "test/ProxySequentialControls.t.sol",
        "--match-test", "test_paired_transparent_uups_second_surface",
        "--fork-url", RPC,
        "--fork-block-number", str(fork_block),
        "-vv",
    ]
    return {
        "trace_backend": "forge-state-diff",
        "paired_forge_experiment": True,
        "target_authenticity": "fixture",
        "family": "proxy",
        "proxy_family": "TRANSPARENT",
        "non_economic": True,
        "expected_chain_id": 31337,
        "expected_fork_block": fork_block,
        "target_address": proxy,
        "function": "upgradeTo(address)",
        "same_calls_id": "p0-transparent-uups-second-surface-v1",
        "metric_name": "successful_non_admin_uups_upgrade_calls",
        "prestate_addresses": [proxy.lower(), actor.lower()],
        "prestate_slots": [
            {"address": proxy, "slot": "0x0"},
            {"address": proxy, "slot": IMPLEMENTATION_SLOT},
            {"address": actor, "slot": "0x0"},
        ],
        "metric_addresses": [actor],
        "metric_storage": {
            "address": actor,
            "slot": "0x0",
            "kind": "uint256_delta",
            "description": "ProxyUpgradeActor.successfulCalls; increments only when the non-admin UUPS call through the Transparent fallback succeeds.",
        },
        "scenario_parameters": [{
            "name": "transparent_implementation",
            "address": proxy,
            "slot": IMPLEMENTATION_SLOT,
            "control_value": address_word(secure_implementation),
            "attack_value": address_word(vulnerable_implementation),
            "description": "The sole declared scenario difference: the owner-installed UUPS implementation behind the same Transparent proxy.",
        }],
        "trace_expectations": [{
            "address": proxy,
            "selector": selector,
            "control_min_calls": 1,
            "control_max_calls": 1,
            "attack_min_calls": 1,
            "attack_max_calls": 1,
            "description": "Both scenarios send identical upgradeTo(address) calldata through the same Transparent proxy from the same ProxyUpgradeActor; only the delegated UUPS implementation differs.",
        }],
        "evidence_requirements": {"call_tree": "exact", "calldata": "exact", "storage": "derived"},
        "require_trace_storage": True,
        "control": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/control-transparent-hybrid-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": "test_paired_transparent_uups_second_surface",
        },
        "attack": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/attack-transparent-hybrid-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": "test_paired_transparent_uups_second_surface",
        },
        "fidelity_sources": [
            "test/ProxySequentialControls.t.sol",
            "src/ProxySequentialFixtures.sol",
            "src/LowkeyForgeStateDiffRecorder.sol",
        ],
        "notes": (
            "Fixture-only Transparent proxy hybrid experiment. The immutable ProxyAdmin address "
            "is denied implementation-facing selectors, an ordinary caller is delegated, and the "
            "paired attack checks whether a UUPS upgradeTo(address) route remains reachable through "
            "the Transparent fallback. Fixture and caller simulation cap the result at SIMULATED_BREAK."
        ),
    }


def run_transparent_hybrid_campaign(
    lk: str,
    root: Path,
    env: dict[str, str],
    manifest_name: str,
    evidence_root: Path,
) -> dict[str, Any]:
    campaign_name = "transparent-hybrid"
    destination = evidence_root / campaign_name
    destination.mkdir(parents=True, exist_ok=True)
    manifest_path = root / manifest_name
    if not manifest_path.is_file():
        raise AssertionError(f"Transparent hybrid manifest is missing: {manifest_path}")
    shutil.copy2(manifest_path, destination / "control-manifest.json")

    freeze_path = ".audit/godmode/transparent-hybrid.freeze.json"
    validation_report_path = ".audit/godmode/transparent-hybrid-validation.json"
    report_path = ".audit/godmode/transparent-hybrid-control.json"
    raw_paths = {
        "control": root / ".audit" / "godmode" / "control-transparent-hybrid-state-diff.json",
        "attack": root / ".audit" / "godmode" / "attack-transparent-hybrid-state-diff.json",
    }
    common = [
        lk, "proxy", "campaign",
        "--manifest", manifest_name,
        "--root", str(root),
        "--rpc-url", RPC,
        "--freeze-file", freeze_path,
    ]

    def capture_step(name: str, argv: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            argv, cwd=root, env=env, text=True, capture_output=True,
            timeout=timeout, check=False,
        )
        (destination / f"{name}-stdout.txt").write_text(result.stdout or "", encoding="utf-8")
        (destination / f"{name}-stderr.txt").write_text(result.stderr or "", encoding="utf-8")
        if result.returncode != 0:
            raise AssertionError(
                f"Transparent hybrid {name} command failed ({result.returncode}): {argv!r}\n"
                f"stdout:\n{(result.stdout or '')[-12000:]}\n"
                f"stderr:\n{(result.stderr or '')[-12000:]}"
            )
        return result

    try:
        capture_step(
            "freeze",
            common + ["--freeze"],
            360,
        )
        frozen = root / freeze_path
        if not frozen.is_file():
            raise AssertionError("Transparent hybrid frozen manifest was not written.")
        shutil.copy2(frozen, destination / "freeze.json")

        capture_step(
            "validate",
            common + ["--validate", "--output", validation_report_path],
            360,
        )
        validation = root / validation_report_path
        if not validation.is_file():
            raise AssertionError("Transparent hybrid freeze-validation report was not written.")
        validation_payload = json.loads(validation.read_text(encoding="utf-8"))
        if validation_payload.get("status") != "PROPOSED" or validation_payload.get("freeze_valid") is not True or validation_payload.get("execution_attempted") is not False:
            raise AssertionError(f"Transparent hybrid manifest did not validate without execution: {validation_payload}")
        shutil.copy2(validation, destination / "freeze-validation.json")

        # Save stdout/stderr and both raw state-diff files before interpreting
        # the verdict, so a failed evidence gate remains diagnosable after the
        # enclosing TemporaryDirectory is removed.
        execution = subprocess.run(
            common + ["--output", report_path, "--non-economic"],
            cwd=root, env=env, text=True, capture_output=True,
            timeout=900, check=False,
        )
        (destination / "execute-stdout.txt").write_text(execution.stdout or "", encoding="utf-8")
        (destination / "execute-stderr.txt").write_text(execution.stderr or "", encoding="utf-8")
        for scenario, raw_path in raw_paths.items():
            if raw_path.is_file():
                shutil.copy2(raw_path, destination / f"{scenario}-state-diff.json")
        report_file = root / report_path
        if report_file.is_file():
            shutil.copy2(report_file, destination / "control-report.json")
        if execution.returncode != 0:
            raise AssertionError(
                f"Transparent hybrid execution command failed ({execution.returncode}).\n"
                f"stdout:\n{(execution.stdout or '')[-12000:]}\n"
                f"stderr:\n{(execution.stderr or '')[-12000:]}"
            )
        if not report_file.is_file():
            raise AssertionError("Lowkey proxy campaign did not write the Transparent hybrid report.")
        if not all(raw_path.is_file() for raw_path in raw_paths.values()):
            missing = [name for name, raw_path in raw_paths.items() if not raw_path.is_file()]
            raise AssertionError(f"Transparent hybrid raw state-diff artifacts are missing: {missing}")

        report = json.loads(report_file.read_text(encoding="utf-8"))
        if report.get("status") != "SIMULATED_BREAK" or report.get("legacy_status") != "SIMULATED_BREAK":
            raise AssertionError(f"Transparent hybrid fixture must remain SIMULATED_BREAK: {report}")
        if report.get("target_authenticity") != "fixture" or report.get("control_delta") != 1:
            raise AssertionError(f"Transparent hybrid campaign lacks fixture fidelity or the expected metric delta: {report}")
        runs = report.get("runs") or {}
        control, attack = runs.get("control") or {}, runs.get("attack") or {}
        if control.get("trace_error") or attack.get("trace_error"):
            raise AssertionError(f"Transparent hybrid campaign has a trace error: {runs}")
        if control.get("metric") != 0 or attack.get("metric") != 1:
            raise AssertionError(f"Transparent hybrid metrics must be secure=0/vulnerable=1: {runs}")
        if control.get("execution_verified") is not True or attack.get("execution_verified") is not True:
            raise AssertionError(f"Transparent hybrid Forge executions were not independently verified: {runs}")
        for field in (
            "state_diff_pair_verified",
            "same_entry_call_verified",
            "same_prestate_verified",
            "same_chain_verified",
            "same_block_verified",
            "same_fork_anchor_verified",
            "trace_delta_verified",
            "evidence_requirements_verified",
            "semantic_invariant_verified",
        ):
            if report.get(field) is not True:
                raise AssertionError(f"Transparent hybrid pair did not verify {field}: {report}")
        proof_axes = report.get("proof_axes") or {}
        if proof_axes.get("fidelity") not in {"synthetic_state", "simulated_caller"}:
            raise AssertionError(f"Transparent hybrid fidelity was not simulation-specific: {proof_axes}")
        if proof_axes.get("confirmation_eligible") is not False:
            raise AssertionError(f"Fixture-only Transparent hybrid evidence became confirmation eligible: {proof_axes}")
        return report
    except Exception as exc:
        (destination / "failure-diagnostics.txt").write_text(
            f"{type(exc).__name__}: {exc}\n",
            encoding="utf-8",
        )
        # Preserve anything that exists even when freeze, validation or
        # execution fails before the normal evidence-copy stage.
        for scenario, raw_path in raw_paths.items():
            if raw_path.is_file() and not (destination / f"{scenario}-state-diff.json").is_file():
                shutil.copy2(raw_path, destination / f"{scenario}-state-diff.json")
        report_file = root / report_path
        if report_file.is_file() and not (destination / "control-report.json").is_file():
            shutil.copy2(report_file, destination / "control-report.json")
        raise



def make_uups_uuid_lockout_manifest(
    forge: str,
    fork_block: int,
    proxy: str,
    actor: str,
    secure_implementation: str,
    vulnerable_implementation: str,
) -> dict[str, Any]:
    """Freeze a same-proxy/same-actor UUPS UUID validation and lockout experiment.

    The sole declared scenario variable is the proxy implementation slot:
    secure UUPS logic rejects a wrong UUID, while weak UUPS logic accepts it and strands the proxy.
    """
    selector = "0x3659cfe6"  # upgradeTo(address)
    argv = [
        forge, "test",
        "--match-path", "test/ProxySequentialControls.t.sol",
        "--match-test", "test_paired_uups_uuid_mismatch_prevents_upgrade_lockout",
        "--fork-url", RPC,
        "--fork-block-number", str(fork_block),
        "-vv",
    ]
    return {
        "trace_backend": "forge-state-diff",
        "paired_forge_experiment": True,
        "target_authenticity": "fixture",
        "family": "proxy",
        "proxy_family": "UUPS",
        "non_economic": True,
        "expected_chain_id": 31337,
        "expected_fork_block": fork_block,
        "target_address": proxy,
        "function": "upgradeTo(address)",
        "same_calls_id": "p0-uups-uuid-lockout-v1",
        "metric_name": "invalid_uuid_upgrade_accepted",
        "prestate_addresses": [proxy.lower(), actor.lower()],
        "prestate_slots": [
            {"address": proxy, "slot": "0x0"},
            {"address": proxy, "slot": IMPLEMENTATION_SLOT},
            {"address": actor, "slot": "0x0"},
            {"address": actor, "slot": "0x1"},
        ],
        "metric_addresses": [actor],
        "metric_storage": {
            "address": actor,
            "slot": "0x0",
            "kind": "uint256_delta",
            "description": "UUPSLockoutActor.invalidUuidUpgradeAccepted; increments only when the authorized actor's mismatched-UUID upgrade call succeeds.",
        },
        "scenario_parameters": [{
            "name": "uups_uuid_implementation",
            "address": proxy,
            "slot": IMPLEMENTATION_SLOT,
            "control_value": address_word(secure_implementation),
            "attack_value": address_word(vulnerable_implementation),
            "description": "The sole scenario difference: strict UUID equality versus presence-only UUID validation behind the same proxy.",
        }],
        "trace_expectations": [{
            "address": proxy,
            "selector": selector,
            "control_min_calls": 1,
            "control_max_calls": 1,
            "attack_min_calls": 1,
            "attack_max_calls": 1,
            "description": "Both scenarios send identical upgradeTo(address) calldata through the same UUPS proxy from the same authorized UUPSLockoutActor.",
        }],
        "evidence_requirements": {"call_tree": "exact", "calldata": "exact", "storage": "derived"},
        "require_trace_storage": True,
        "control": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/control-uups-uuid-lockout-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": "test_paired_uups_uuid_mismatch_prevents_upgrade_lockout",
        },
        "attack": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/attack-uups-uuid-lockout-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": "test_paired_uups_uuid_mismatch_prevents_upgrade_lockout",
        },
        "fidelity_sources": [
            "test/ProxySequentialControls.t.sol",
            "src/ProxySequentialFixtures.sol",
            "src/LowkeyForgeStateDiffRecorder.sol",
        ],
        "notes": "Fixture-only UUPS UUID mismatch and post-upgrade lockout experiment. The secure path rejects a wrong UUID; weak validation accepts it and strands the proxy. The result remains SIMULATED_BREAK.",
    }



def run_uups_uuid_lockout_campaign(
    lk: str,
    root: Path,
    env: dict[str, str],
    manifest_name: str,
    evidence_root: Path,
) -> dict[str, Any]:
    campaign_name = "uups-uuid-lockout"
    destination = evidence_root / campaign_name
    destination.mkdir(parents=True, exist_ok=True)
    manifest_path = root / manifest_name
    if not manifest_path.is_file():
        raise AssertionError(f"UUPS UUID lockout manifest is missing: {manifest_path}")
    shutil.copy2(manifest_path, destination / "control-manifest.json")

    freeze_path = ".audit/godmode/uups-uuid-lockout.freeze.json"
    validation_report_path = ".audit/godmode/uups-uuid-lockout-validation.json"
    report_path = ".audit/godmode/uups-uuid-lockout-control.json"
    raw_paths = {
        "control": root / ".audit" / "godmode" / "control-uups-uuid-lockout-state-diff.json",
        "attack": root / ".audit" / "godmode" / "attack-uups-uuid-lockout-state-diff.json",
    }
    common = [
        lk, "proxy", "campaign",
        "--manifest", manifest_name,
        "--root", str(root),
        "--rpc-url", RPC,
        "--freeze-file", freeze_path,
    ]

    def capture_step(name: str, argv: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            argv, cwd=root, env=env, text=True, capture_output=True,
            timeout=timeout, check=False,
        )
        (destination / f"{name}-stdout.txt").write_text(result.stdout or "", encoding="utf-8")
        (destination / f"{name}-stderr.txt").write_text(result.stderr or "", encoding="utf-8")
        if result.returncode != 0:
            raise AssertionError(
                f"UUPS UUID lockout {name} command failed ({result.returncode}): {argv!r}\n"
                f"stdout:\n{(result.stdout or '')[-12000:]}\n"
                f"stderr:\n{(result.stderr or '')[-12000:]}"
            )
        return result

    try:
        capture_step(
            "freeze",
            common + ["--freeze"],
            360,
        )
        frozen = root / freeze_path
        if not frozen.is_file():
            raise AssertionError("UUPS UUID lockout frozen manifest was not written.")
        shutil.copy2(frozen, destination / "freeze.json")

        capture_step(
            "validate",
            common + ["--validate", "--output", validation_report_path],
            360,
        )
        validation = root / validation_report_path
        if not validation.is_file():
            raise AssertionError("UUPS UUID lockout freeze-validation report was not written.")
        validation_payload = json.loads(validation.read_text(encoding="utf-8"))
        if validation_payload.get("status") != "PROPOSED" or validation_payload.get("freeze_valid") is not True or validation_payload.get("execution_attempted") is not False:
            raise AssertionError(f"UUPS UUID lockout manifest did not validate without execution: {validation_payload}")
        shutil.copy2(validation, destination / "freeze-validation.json")

        # Save stdout/stderr and both raw state-diff files before interpreting
        # the verdict, so a failed evidence gate remains diagnosable after the
        # enclosing TemporaryDirectory is removed.
        execution = subprocess.run(
            common + ["--output", report_path, "--non-economic"],
            cwd=root, env=env, text=True, capture_output=True,
            timeout=900, check=False,
        )
        (destination / "execute-stdout.txt").write_text(execution.stdout or "", encoding="utf-8")
        (destination / "execute-stderr.txt").write_text(execution.stderr or "", encoding="utf-8")
        for scenario, raw_path in raw_paths.items():
            if raw_path.is_file():
                shutil.copy2(raw_path, destination / f"{scenario}-state-diff.json")
        report_file = root / report_path
        if report_file.is_file():
            shutil.copy2(report_file, destination / "control-report.json")
        if execution.returncode != 0:
            raise AssertionError(
                f"UUPS UUID lockout execution command failed ({execution.returncode}).\n"
                f"stdout:\n{(execution.stdout or '')[-12000:]}\n"
                f"stderr:\n{(execution.stderr or '')[-12000:]}"
            )
        if not report_file.is_file():
            raise AssertionError("Lowkey proxy campaign did not write the UUPS UUID lockout report.")
        if not all(raw_path.is_file() for raw_path in raw_paths.values()):
            missing = [name for name, raw_path in raw_paths.items() if not raw_path.is_file()]
            raise AssertionError(f"UUPS UUID lockout raw state-diff artifacts are missing: {missing}")

        report = json.loads(report_file.read_text(encoding="utf-8"))
        if report.get("status") != "SIMULATED_BREAK" or report.get("legacy_status") != "SIMULATED_BREAK":
            raise AssertionError(f"UUPS UUID lockout fixture must remain SIMULATED_BREAK: {report}")
        if report.get("target_authenticity") != "fixture" or report.get("control_delta") != 1:
            raise AssertionError(f"UUPS UUID lockout campaign lacks fixture fidelity or the expected metric delta: {report}")
        runs = report.get("runs") or {}
        control, attack = runs.get("control") or {}, runs.get("attack") or {}
        if control.get("trace_error") or attack.get("trace_error"):
            raise AssertionError(f"UUPS UUID lockout campaign has a trace error: {runs}")
        if control.get("metric") != 0 or attack.get("metric") != 1:
            raise AssertionError(f"UUPS UUID lockout metrics must be secure=0/vulnerable=1: {runs}")
        if control.get("execution_verified") is not True or attack.get("execution_verified") is not True:
            raise AssertionError(f"UUPS UUID lockout Forge executions were not independently verified: {runs}")
        for field in (
            "state_diff_pair_verified",
            "same_entry_call_verified",
            "same_prestate_verified",
            "same_chain_verified",
            "same_block_verified",
            "same_fork_anchor_verified",
            "trace_delta_verified",
            "evidence_requirements_verified",
            "semantic_invariant_verified",
        ):
            if report.get(field) is not True:
                raise AssertionError(f"UUPS UUID lockout pair did not verify {field}: {report}")
        proof_axes = report.get("proof_axes") or {}
        if proof_axes.get("fidelity") not in {"synthetic_state", "simulated_caller"}:
            raise AssertionError(f"UUPS UUID lockout fidelity was not simulation-specific: {proof_axes}")
        if proof_axes.get("confirmation_eligible") is not False:
            raise AssertionError(f"Fixture-only UUPS UUID lockout evidence became confirmation eligible: {proof_axes}")
        return report
    except Exception as exc:
        (destination / "failure-diagnostics.txt").write_text(
            f"{type(exc).__name__}: {exc}\n",
            encoding="utf-8",
        )
        # Preserve anything that exists even when freeze, validation or
        # execution fails before the normal evidence-copy stage.
        for scenario, raw_path in raw_paths.items():
            if raw_path.is_file() and not (destination / f"{scenario}-state-diff.json").is_file():
                shutil.copy2(raw_path, destination / f"{scenario}-state-diff.json")
        report_file = root / report_path
        if report_file.is_file() and not (destination / "control-report.json").is_file():
            shutil.copy2(report_file, destination / "control-report.json")
        raise



def make_implementation_initializer_manifest(
    forge: str,
    fork_block: int,
    implementation: str,
    actor: str,
) -> dict[str, Any]:
    test_name = "test_paired_implementation_initializer_lock_prevents_takeover"
    selector = "0xc4d66de8"  # initialize(address)
    argv = [
        forge, "test", "--match-path", "test/ProxySequentialControls.t.sol",
        "--match-test", test_name, "--fork-url", RPC,
        "--fork-block-number", str(fork_block), "-vv",
    ]
    return {
        "trace_backend": "forge-state-diff",
        "paired_forge_experiment": True,
        "target_authenticity": "fixture",
        "family": "proxy",
        "proxy_family": "IMPLEMENTATION_INITIALIZATION",
        "non_economic": True,
        "expected_chain_id": 31337,
        "expected_fork_block": fork_block,
        "target_address": implementation,
        "function": "initialize(address)",
        "same_calls_id": "p0-implementation-initializer-lock-v1",
        "metric_name": "implementation_takeover_accepted",
        "prestate_addresses": [implementation.lower(), actor.lower()],
        "prestate_slots": [
            # initializedVersion and owner are Solidity-packed in implementation slot zero.
            {"address": implementation, "slot": "0x0"},
            {"address": actor, "slot": "0x0"},
        ],
        "metric_addresses": [actor],
        "metric_storage": {
            "address": actor, "slot": "0x0", "kind": "uint256_delta",
            "description": "ImplementationInitializationActor.takeoverAccepted; increments only when direct initialize(address) succeeds.",
        },
        "scenario_parameters": [{
            "name": "implementation_initialization_lock",
            "address": implementation,
            "slot": "0x0",
            "control_value": "0x" + ("0" * 62) + "ff",
            "attack_value": "0x" + ("0" * 64),
            "description": "The sole scenario difference: initializedVersion is locked to uint8 max versus zero on the same deployed implementation.",
        }],
        "trace_expectations": [{
            "address": implementation, "selector": selector,
            "control_min_calls": 1, "control_max_calls": 1,
            "attack_min_calls": 1, "attack_max_calls": 1,
            "description": "The same unrelated actor sends identical initialize(address) calldata directly to the same implementation in both branches.",
        }],
        "evidence_requirements": {"call_tree": "exact", "calldata": "exact", "storage": "derived"},
        "require_trace_storage": True,
        "control": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/control-implementation-initializer-state-diff.json",
            "argv": argv, "semantic_check_argv": argv, "semantic_check_test": test_name,
        },
        "attack": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/attack-implementation-initializer-state-diff.json",
            "argv": argv, "semantic_check_argv": argv, "semantic_check_test": test_name,
        },
        "fidelity_sources": [
            "test/ProxySequentialControls.t.sol",
            "src/ProxySequentialFixtures.sol",
            "src/LowkeyForgeStateDiffRecorder.sol",
        ],
        "notes": (
            "Fixture-only direct implementation initializer-locking paired control. "
            "The secure branch applies the initialized-version lock before the call; the vulnerable "
            "branch restores the same deployment's uninitialized state. Result remains SIMULATED_BREAK."
        ),
    }





def make_uups_reinitializer_replay_manifest(
    forge: str,
    cast: str,
    root: Path,
    env: dict[str, str],
    fork_block: int,
    proxy: str,
    actor: str,
    secure_implementation: str,
    vulnerable_implementation: str,
) -> dict[str, Any]:
    signature = "reinitializeV2(address)"
    selector = run([cast, "sig", signature], root, env).stdout.strip().lower()
    if (
        len(selector) != 10
        or not selector.startswith("0x")
        or any(character not in "0123456789abcdef" for character in selector[2:])
    ):
        raise AssertionError(f"cast returned an invalid selector for {signature}: {selector!r}")

    test_name = "test_paired_uups_reinitializer_replay"
    argv = [
        forge, "test", "--match-path", "test/ProxySequentialControls.t.sol",
        "--match-test", test_name, "--fork-url", RPC,
        "--fork-block-number", str(fork_block), "-vv",
    ]
    return {
        "trace_backend": "forge-state-diff",
        "paired_forge_experiment": True,
        "target_authenticity": "fixture",
        "family": "proxy",
        "proxy_family": "UUPS",
        "non_economic": True,
        "expected_chain_id": 31337,
        "expected_fork_block": fork_block,
        "target_address": proxy,
        "function": signature,
        "same_calls_id": "p0-uups-reinitializer-replay-v1",
        "metric_name": "successful_reinitializer_replays",
        # The secure and vulnerable implementation addresses are alternative
        # scenario values: each individual trace calls only the implementation
        # selected by its proxy implementation slot. Require the shared proxy
        # and actor in both traces; the slot value below records the sole
        # permitted difference between the branches.
        "prestate_addresses": list(dict.fromkeys(
            value.lower() for value in (proxy, actor)
        )),
        "prestate_slots": [
            {"address": proxy, "slot": "0x0"},
            {"address": proxy, "slot": "0x1"},
            {"address": proxy, "slot": IMPLEMENTATION_SLOT},
            {"address": actor, "slot": "0x0"},
        ],
        "metric_addresses": [actor],
        "metric_storage": {
            "address": actor,
            "slot": "0x0",
            "kind": "uint256_delta",
            "description": "ProxyUpgradeActor.successfulCalls; increments only when the repeated reinitializeV2(address) call succeeds.",
        },
        "scenario_parameters": [{
            "name": "reinitializer_implementation",
            "address": proxy,
            "slot": IMPLEMENTATION_SLOT,
            "control_value": address_word(secure_implementation),
            "attack_value": address_word(vulnerable_implementation),
            "description": "The sole scenario difference: secure code enforces initializedVersion < 2; vulnerable code omits the replay guard.",
        }],
        "trace_expectations": [{
            "address": proxy,
            "selector": selector,
            "control_min_calls": 1,
            "control_max_calls": 1,
            "attack_min_calls": 1,
            "attack_max_calls": 1,
            "description": "The same actor submits identical reinitializeV2(address) calldata through the same UUPS proxy after both branches complete V1 and V2 setup.",
        }],
        "evidence_requirements": {"call_tree": "exact", "calldata": "exact", "storage": "derived"},
        "require_trace_storage": True,
        "control": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/control-uups-reinitializer-replay-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": test_name,
        },
        "attack": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/attack-uups-reinitializer-replay-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": test_name,
        },
        "fidelity_sources": [
            "test/ProxySequentialControls.t.sol",
            "src/ProxySequentialFixtures.sol",
            "src/LowkeyForgeStateDiffRecorder.sol",
        ],
        "notes": (
            "Fixture-only UUPS reinitializer replay pair. Both branches complete the same V1 and V2 setup; "
            "the same actor then repeats the same V2 calldata. Only the secure implementation rejects "
            "the replay through a monotonic version guard. This result remains SIMULATED_BREAK."
        ),
    }



def packed_owner_version_word(owner: str, version: int) -> str:
    if not isinstance(owner, str) or len(owner) != 42 or not owner.startswith("0x"):
        raise AssertionError(f"Invalid owner address for packed initialization state: {owner!r}")
    if not isinstance(version, int) or not 0 <= version <= 255:
        raise AssertionError(f"Invalid initialized version: {version!r}")
    return "0x" + ("00" * 11) + f"{version:02x}" + owner[2:].lower()


def make_proxy_initialization_order_manifest(
    forge: str,
    cast: str,
    root: Path,
    env: dict[str, str],
    fork_block: int,
    proxy: str,
    implementation: str,
    actor: str,
    intended_owner: str,
) -> dict[str, Any]:
    signature = "initialize(address)"
    selector = run([cast, "sig", signature], root, env).stdout.strip().lower()
    if (
        len(selector) != 10
        or not selector.startswith("0x")
        or any(character not in "0123456789abcdef" for character in selector[2:])
    ):
        raise AssertionError(f"cast returned an invalid selector for {signature}: {selector!r}")

    test_name = "test_paired_proxy_initialization_ordering"
    argv = [
        forge, "test", "--match-path", "test/ProxySequentialControls.t.sol",
        "--match-test", test_name, "--fork-url", RPC,
        "--fork-block-number", str(fork_block), "-vv",
    ]
    return {
        "trace_backend": "forge-state-diff",
        "paired_forge_experiment": True,
        "target_authenticity": "fixture",
        "family": "proxy",
        "proxy_family": "UUPS",
        "non_economic": True,
        "expected_chain_id": 31337,
        "expected_fork_block": fork_block,
        "target_address": proxy,
        "function": signature,
        "same_calls_id": "p0-proxy-initialization-order-v1",
        "metric_name": "unauthorized_proxy_initialization_takeovers",
        "prestate_addresses": list(dict.fromkeys(
            value.lower() for value in (proxy, implementation, actor)
        )),
        "prestate_slots": [
            {"address": proxy, "slot": "0x0"},
            {"address": proxy, "slot": IMPLEMENTATION_SLOT},
            {"address": implementation, "slot": "0x0"},
            {"address": actor, "slot": "0x0"},
        ],
        "metric_addresses": [actor],
        "metric_storage": {
            "address": actor,
            "slot": "0x0",
            "kind": "uint256_delta",
            "description": "ImplementationInitializationActor.takeoverAccepted; increments only when the attacker initializes the proxy.",
        },
        "scenario_parameters": [{
            "name": "proxy_initialization_order",
            "address": proxy,
            "slot": "0x0",
            "control_value": packed_owner_version_word(intended_owner, 1),
            "attack_value": "0x" + ("0" * 64),
            "description": "The only permitted prestate difference: in the control the intended owner initialized the proxy first; in the attack the proxy remained uninitialized until the attacker call.",
        }],
        "trace_expectations": [{
            "address": proxy,
            "selector": selector,
            "control_min_calls": 1,
            "control_max_calls": 1,
            "attack_min_calls": 1,
            "attack_max_calls": 1,
            "description": "The same actor submits identical initialize(address) calldata to the same proxy; only the ordering/prestate of the legitimate initialization differs.",
        }],
        "evidence_requirements": {"call_tree": "exact", "calldata": "exact", "storage": "derived"},
        "require_trace_storage": True,
        "control": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/control-proxy-initialization-order-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": test_name,
        },
        "attack": {
            "harness": "test/ProxySequentialControls.t.sol",
            "support_files": ["src/ProxySequentialFixtures.sol", "src/LowkeyForgeStateDiffRecorder.sol"],
            "state_diff_file": ".audit/godmode/attack-proxy-initialization-order-state-diff.json",
            "argv": argv,
            "semantic_check_argv": argv,
            "semantic_check_test": test_name,
        },
        "fidelity_sources": [
            "test/ProxySequentialControls.t.sol",
            "src/ProxySequentialFixtures.sol",
            "src/LowkeyForgeStateDiffRecorder.sol",
        ],
        "notes": (
            "Fixture-only proxy initialization ordering pair. The intended owner initializes before the attacker in the control; "
            "the same deployed proxy is reset to the same baseline and the attacker initializes first in the attack. "
            "The implementation itself remains constructor-locked in both branches. The result remains SIMULATED_BREAK."
        ),
    }


def run_proxy_paired_campaign(
    lk: str,
    root: Path,
    env: dict[str, str],
    manifest_name: str,
    evidence_root: Path,
    *,
    campaign_name: str,
    campaign_title: str,
) -> dict[str, Any]:
    destination = evidence_root / campaign_name
    destination.mkdir(parents=True, exist_ok=True)
    manifest_path = root / manifest_name
    if not manifest_path.is_file():
        raise AssertionError(f"{campaign_title} manifest is missing: {manifest_path}")
    shutil.copy2(manifest_path, destination / "control-manifest.json")

    freeze_path = f".audit/godmode/{campaign_name}.freeze.json"
    validation_report_path = f".audit/godmode/{campaign_name}-validation.json"
    report_path = f".audit/godmode/{campaign_name}-control.json"
    raw_paths = {
        "control": root / ".audit" / "godmode" / f"control-{campaign_name}-state-diff.json",
        "attack": root / ".audit" / "godmode" / f"attack-{campaign_name}-state-diff.json",
    }
    common = [
        lk, "proxy", "campaign",
        "--manifest", manifest_name,
        "--root", str(root),
        "--rpc-url", RPC,
        "--freeze-file", freeze_path,
    ]

    def capture_step(name: str, argv: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            argv, cwd=root, env=env, text=True, capture_output=True,
            timeout=timeout, check=False,
        )
        (destination / f"{name}-stdout.txt").write_text(result.stdout or "", encoding="utf-8")
        (destination / f"{name}-stderr.txt").write_text(result.stderr or "", encoding="utf-8")
        if result.returncode != 0:
            raise AssertionError(
                f"{campaign_title} {name} command failed ({result.returncode}): {argv!r}\n"
                f"stdout:\n{(result.stdout or '')[-12000:]}\n"
                f"stderr:\n{(result.stderr or '')[-12000:]}"
            )
        return result

    try:
        capture_step(
            "freeze",
            common + ["--freeze"],
            360,
        )
        frozen = root / freeze_path
        if not frozen.is_file():
            raise AssertionError(f"{campaign_title} frozen manifest was not written.")
        shutil.copy2(frozen, destination / "freeze.json")

        capture_step(
            "validate",
            common + ["--validate", "--output", validation_report_path],
            360,
        )
        validation = root / validation_report_path
        if not validation.is_file():
            raise AssertionError(f"{campaign_title} freeze-validation report was not written.")
        validation_payload = json.loads(validation.read_text(encoding="utf-8"))
        if validation_payload.get("status") != "PROPOSED" or validation_payload.get("freeze_valid") is not True or validation_payload.get("execution_attempted") is not False:
            raise AssertionError(f"{campaign_title} manifest did not validate without execution: {validation_payload}")
        shutil.copy2(validation, destination / "freeze-validation.json")

        # Save stdout/stderr and both raw state-diff files before interpreting
        # the verdict, so a failed evidence gate remains diagnosable after the
        # enclosing TemporaryDirectory is removed.
        execution = subprocess.run(
            common + ["--output", report_path, "--non-economic"],
            cwd=root, env=env, text=True, capture_output=True,
            timeout=900, check=False,
        )
        (destination / "execute-stdout.txt").write_text(execution.stdout or "", encoding="utf-8")
        (destination / "execute-stderr.txt").write_text(execution.stderr or "", encoding="utf-8")
        for scenario, raw_path in raw_paths.items():
            if raw_path.is_file():
                shutil.copy2(raw_path, destination / f"{scenario}-state-diff.json")
        report_file = root / report_path
        if report_file.is_file():
            shutil.copy2(report_file, destination / "control-report.json")
        if execution.returncode != 0:
            raise AssertionError(
                f"{campaign_title} execution command failed ({execution.returncode}).\n"
                f"stdout:\n{(execution.stdout or '')[-12000:]}\n"
                f"stderr:\n{(execution.stderr or '')[-12000:]}"
            )
        if not report_file.is_file():
            raise AssertionError(f"Lowkey proxy campaign did not write the {campaign_title} report.")
        if not all(raw_path.is_file() for raw_path in raw_paths.values()):
            missing = [name for name, raw_path in raw_paths.items() if not raw_path.is_file()]
            raise AssertionError(f"{campaign_title} raw state-diff artifacts are missing: {missing}")

        report = json.loads(report_file.read_text(encoding="utf-8"))
        if report.get("status") != "SIMULATED_BREAK" or report.get("legacy_status") != "SIMULATED_BREAK":
            raise AssertionError(f"{campaign_title} fixture must remain SIMULATED_BREAK: {report}")
        if report.get("target_authenticity") != "fixture" or report.get("control_delta") != 1:
            raise AssertionError(f"{campaign_title} campaign lacks fixture fidelity or the expected metric delta: {report}")
        runs = report.get("runs") or {}
        control, attack = runs.get("control") or {}, runs.get("attack") or {}
        if control.get("trace_error") or attack.get("trace_error"):
            raise AssertionError(f"{campaign_title} campaign has a trace error: {runs}")
        if control.get("metric") != 0 or attack.get("metric") != 1:
            raise AssertionError(f"{campaign_title} metrics must be secure=0/vulnerable=1: {runs}")
        if control.get("execution_verified") is not True or attack.get("execution_verified") is not True:
            raise AssertionError(f"{campaign_title} Forge executions were not independently verified: {runs}")
        for field in (
            "state_diff_pair_verified",
            "same_entry_call_verified",
            "same_prestate_verified",
            "same_chain_verified",
            "same_block_verified",
            "same_fork_anchor_verified",
            "trace_delta_verified",
            "evidence_requirements_verified",
            "semantic_invariant_verified",
        ):
            if report.get(field) is not True:
                raise AssertionError(f"{campaign_title} pair did not verify {field}: {report}")
        proof_axes = report.get("proof_axes") or {}
        if proof_axes.get("fidelity") not in {"synthetic_state", "simulated_caller"}:
            raise AssertionError(f"{campaign_title} fidelity was not simulation-specific: {proof_axes}")
        if proof_axes.get("confirmation_eligible") is not False:
            raise AssertionError(f"Fixture-only {campaign_title} evidence became confirmation eligible: {proof_axes}")
        return report
    except Exception as exc:
        (destination / "failure-diagnostics.txt").write_text(
            f"{type(exc).__name__}: {exc}\n",
            encoding="utf-8",
        )
        # Preserve anything that exists even when freeze, validation or
        # execution fails before the normal evidence-copy stage.
        for scenario, raw_path in raw_paths.items():
            if raw_path.is_file() and not (destination / f"{scenario}-state-diff.json").is_file():
                shutil.copy2(raw_path, destination / f"{scenario}-state-diff.json")
        report_file = root / report_path
        if report_file.is_file() and not (destination / "control-report.json").is_file():
            shutil.copy2(report_file, destination / "control-report.json")
        raise




def check_pair_result(root: Path, report_prefix: str, evidence_dir: Path) -> dict[str, Any]:
    control_report = root / ".audit" / "godmode" / "control.json"
    if not control_report.is_file():
        raise AssertionError("Independent control runner did not write .audit/godmode/control.json.")
    payload = json.loads(control_report.read_text(encoding="utf-8"))
    destination = evidence_dir / report_prefix
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(control_report, destination / "control-report.json")
    runs = payload.get("runs") or {}
    for scenario_name in ("control", "attack"):
        row = runs.get(scenario_name) or {}
        artifact_name = row.get("state_diff_file")
        if isinstance(artifact_name, str) and artifact_name:
            artifact_path = (root / artifact_name).resolve()
            if artifact_path.is_relative_to(root.resolve()) and artifact_path.is_file():
                shutil.copy2(artifact_path, destination / f"{scenario_name}-state-diff.json")
    control_metric = (runs.get("control") or {}).get("metric")
    attack_metric = (runs.get("attack") or {}).get("metric")
    if control_metric != 0 or attack_metric != 1 or payload.get("control_delta") != 1:
        raise AssertionError(
            f"Paired proxy metrics do not show secure=0/vulnerable=1: "
            f"control={control_metric}, attack={attack_metric}, report={payload}"
        )
    if (runs.get("control") or {}).get("execution_verified") is not True or (runs.get("attack") or {}).get("execution_verified") is not True:
        raise AssertionError(f"Independent runner did not verify both Forge executions: {runs}")
    if payload.get("status") != "SIMULATED_BREAK" or payload.get("legacy_status") != "SIMULATED_BREAK":
        raise AssertionError(f"Fixture-only paired report must remain SIMULATED_BREAK: {payload}")
    for field in ("state_diff_pair_verified", "same_entry_call_verified", "same_prestate_verified",
                  "same_chain_verified", "same_block_verified", "same_fork_anchor_verified",
                  "trace_delta_verified", "evidence_requirements_verified", "semantic_invariant_verified"):
        if payload.get(field) is not True:
            raise AssertionError(f"Independent paired control did not verify {field}: {payload}")
    return payload


def run_controlled_break(lk: str, root: Path, env: dict[str, str], contract: str, target: str,
                         function: str, manifest_name: str, proxy: str, cast: str,
                         expected_slot: str, evidence_root: Path) -> dict[str, Any]:
    run([lk, "control", manifest_name, "--freeze", "--root", str(root), "--rpc-url", RPC], root, env)
    validate_path = root / ".audit" / "godmode" / "freeze-validation.json"
    run([lk, "control", manifest_name, "--validate", "--root", str(root), "--rpc-url", RPC,
         "--output", ".audit/godmode/freeze-validation.json"], root, env)
    if not validate_path.is_file():
        raise AssertionError("Frozen manifest validation report is missing.")
    validation = json.loads(validate_path.read_text(encoding="utf-8"))
    if validation.get("status") != "PROPOSED" or validation.get("freeze_valid") is not True or validation.get("execution_attempted") is not False:
        raise AssertionError(f"Control manifest did not validate without execution: {validation}")

    run([lk, "target", "reset"], root, env)
    run([lk, "target", contract, target], root, env)
    runs_dir = root / ".audit" / "break" / "runs"
    if runs_dir.exists():
        shutil.rmtree(runs_dir)
    command = [lk, "break", "--family", "proxy", "--function", function, "--rounds", "1",
               "--control-manifest", manifest_name]
    if contract == "PairedProxyAdmin":
        command.extend(["--proxy-address", proxy])
    output = run(command, root, env, timeout=900)
    reports = sorted(runs_dir.glob("*_campaign_*.json")) if runs_dir.is_dir() else []
    if not reports:
        raise AssertionError(f"lk break wrote no report for {contract}: {output.stdout[-12000:]}")
    campaign = json.loads(reports[-1].read_text(encoding="utf-8"))
    results = campaign.get("results") or []
    if len(results) != 1:
        raise AssertionError(f"Expected one {contract} result, observed {len(results)}: {campaign}")
    result = results[0]
    destination = evidence_root / contract
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(reports[-1], destination / "break-campaign.json")
    paired_report = check_pair_result(root, contract, evidence_root)
    detail = result.get("detail") or {}
    gate = detail.get("control_gate") or {}
    fidelity = gate.get("fidelity") or {}
    if result.get("status") != "SIMULATED_BREAK":
        raise AssertionError(
            f"{contract}: expected paired candidate to remain SIMULATED_BREAK, got {result.get('status')}. "
            f"Evidence: {json.dumps(result, indent=2)}\n{output.stdout[-12000:]}"
        )
    if str(result.get("address") or "").lower() != target.lower():
        raise AssertionError(f"{contract}: finding target does not match independent manifest target.")
    if detail.get("candidate_break_condition") is not True or result.get("break_condition") is not True:
        raise AssertionError(f"{contract}: candidate break telemetry was lost after the control gate.")
    if gate.get("status") != "passed" or gate.get("promotion_stage") != "SIMULATED_ONLY":
        raise AssertionError(f"{contract}: independent gate did not pass at simulated-only stage: {gate}")
    if fidelity.get("confirmation_eligible") is not False:
        raise AssertionError(f"{contract}: fixture/caller-impersonation fidelity was incorrectly confirmation eligible: {fidelity}")

    source_slot = rpc_storage(cast, root, env, proxy, IMPLEMENTATION_SLOT)
    if source_slot != expected_slot.lower():
        raise AssertionError(f"{contract}: source Anvil implementation slot changed: expected={expected_slot} actual={source_slot}")

    destination = evidence_root / contract
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / manifest_name, destination / "control-manifest.json")
    shutil.copy2(validate_path, destination / "freeze-validation.json")
    evidence_path = result.get("evidence_path")
    evidence_file = Path(evidence_path) if evidence_path else None
    if evidence_file is not None and not evidence_file.is_absolute():
        evidence_file = root / evidence_file
    if evidence_file is None or not evidence_file.is_file():
        raise AssertionError(f"{contract}: break evidence archive is missing: {evidence_path!r}")
    shutil.copy2(evidence_file, destination / "break-evidence.json")
    (destination / "cli-output.txt").write_text(output.stdout + (("\n" + output.stderr) if output.stderr else ""), encoding="utf-8")
    return {
        "contract": contract, "target": target, "function": result.get("function"),
        "status": result.get("status"), "break_condition": result.get("break_condition"),
        "control_gate": gate, "paired_control": paired_report,
        "source_anvil_implementation_unchanged": True, "evidence_path": str(destination),
    }


def main() -> int:
    global RPC, DEPLOYER_ADDRESS, OWNER, ATTACKER
    repo_root = Path(__file__).resolve().parents[1]
    forge = shutil.which("forge") or str(Path.home() / ".foundry" / "bin" / "forge")
    cast = shutil.which("cast") or str(Path.home() / ".foundry" / "bin" / "cast")
    lk = shutil.which("lk") or str(Path.home() / ".foundry" / "bin" / "lk")
    if not all(Path(item).is_file() or shutil.which(item) for item in (forge, cast, lk)):
        raise AssertionError("forge, cast or installed lk is unavailable.")
    if not FORGE_STD.is_dir():
        raise AssertionError(f"CI forge-std dependency is missing: {FORGE_STD}")
    install_path = Path.home() / ".lowkey" / "install-manifest.json"
    if not install_path.is_file():
        raise AssertionError(f"Installed Lowkey manifest is missing: {install_path}")
    installed = json.loads(install_path.read_text(encoding="utf-8"))
    expected_sha = os.environ.get("GITHUB_SHA")
    if expected_sha and installed.get("git_sha") != expected_sha:
        raise AssertionError(f"Installed Lowkey SHA mismatch: {installed.get('git_sha')!r} != {expected_sha!r}")

    env = os.environ.copy()
    env.pop("LOWKEY_RPC_URL", None)
    env.pop("FOUNDRY_ETH_RPC_URL", None)
    with tempfile.TemporaryDirectory(prefix="lowkey-proxy-sequential-") as temp:
        root = Path(temp).resolve()
        (root / "src").mkdir()
        (root / "test").mkdir()
        (root / "lib").mkdir()
        (root / ".audit" / "godmode").mkdir(parents=True)
        (root / "lib" / "forge-std").symlink_to(FORGE_STD, target_is_directory=True)
        fixture_root = repo_root / "tests" / "fixtures" / "acceptance" / "proxy-sequential"
        shutil.copy2(fixture_root / "src" / "ProxySequentialFixtures.sol", root / "src" / "ProxySequentialFixtures.sol")
        shutil.copy2(fixture_root / "test" / "ProxySequentialControls.t.sol", root / "test" / "ProxySequentialControls.t.sol")
        shutil.copy2(repo_root / "docs" / "LowkeyForgeStateDiffRecorder.sol", root / "src" / "LowkeyForgeStateDiffRecorder.sol")
        (root / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\nlibs = ["lib"]\n'
            'solc_version = "0.8.20"\noptimizer = true\noptimizer_runs = 200\n'
            'fs_permissions = [{ access = "read-write", path = "./.audit/godmode" }]\n',
            encoding="utf-8",
        )
        with managed_test_lab(lk, cast, root, env, "proxy-sequential-acceptance") as lab:
            RPC = lab.rpc_url
            DEPLOYER_ADDRESS = lab.deployer
            OWNER = lab.deployer
            ATTACKER = lab.attacker
            env = lab.env
            evidence_root = repo_root / ".audit" / "proxy-sequential-acceptance" / f"local-{lab.session_id}"
            evidence_root.mkdir(parents=True, exist_ok=False)

            chain_id = int(run([cast, "chain-id", "--rpc-url", RPC], root, env).stdout.strip(), 0)
            if chain_id != 31337:
                raise AssertionError(f"Refusing to execute proxy campaign on chain ID {chain_id}; expected loopback Anvil 31337.")
            run([forge, "build"], root, env, timeout=600)
            secure_impl = deploy(forge, root, env, "SecureUUPSImplementation")
            vulnerable_impl = deploy(forge, root, env, "VulnerableUUPSImplementation")
            uups_proxy = deploy(forge, root, env, "LowkeyUUPSProxy", vulnerable_impl)
            actor = deploy(forge, root, env, "ProxyUpgradeActor")
            admin = deploy(forge, root, env, "PairedProxyAdmin", OWNER)
            transparent_proxy = deploy(forge, root, env, "LowkeyTransparentProxy", secure_impl, admin, OWNER)
            uuid_secure_impl = deploy(forge, root, env, "UUPSUUIDSecureImplementation")
            uuid_vulnerable_impl = deploy(forge, root, env, "UUPSUUIDVulnerableImplementation")
            uuid_actor = deploy(forge, root, env, "UUPSLockoutActor")
            uuid_proxy = deploy(
                forge, root, env, "LowkeyUUPSLockoutProxy", uuid_vulnerable_impl, uuid_actor,
            )
            implementation_initializer = deploy(forge, root, env, "UUPSImplementationInitializationFixture")
            implementation_initializer_actor = deploy(forge, root, env, "ImplementationInitializationActor")
            reinitializer_secure_impl = deploy(forge, root, env, "UUPSReinitializerSecureImplementation")
            reinitializer_vulnerable_impl = deploy(forge, root, env, "UUPSReinitializerVulnerableImplementation")
            reinitializer_proxy = deploy(forge, root, env, "LowkeyUUPSProxy", reinitializer_vulnerable_impl)
            reinitializer_actor = deploy(forge, root, env, "ProxyUpgradeActor")
            initialization_order_impl = deploy(forge, root, env, "UUPSInitializationOrderImplementation")
            initialization_order_proxy = deploy(
                forge, root, env, "LowkeyInitializationOrderProxy", initialization_order_impl,
            )
            initialization_order_actor = deploy(forge, root, env, "ImplementationInitializationActor")
            fork_block = int(run([cast, "block-number", "--rpc-url", RPC], root, env).stdout.strip(), 0)

            env.update({
                "P0_OWNER": OWNER, "P0_UUPS_PROXY": uups_proxy,
                "P0_SECURE_IMPLEMENTATION": secure_impl, "P0_VULNERABLE_IMPLEMENTATION": vulnerable_impl,
                "P0_PROXY_ADMIN": admin, "P0_TRANSPARENT_PROXY": transparent_proxy, "P0_ACTOR": actor,
                "P0_UUPS_UUID_PROXY": uuid_proxy,
                "P0_UUPS_UUID_SECURE_IMPLEMENTATION": uuid_secure_impl,
                "P0_UUPS_UUID_VULNERABLE_IMPLEMENTATION": uuid_vulnerable_impl,
                "P0_UUPS_LOCKOUT_ACTOR": uuid_actor,
                "P0_IMPLEMENTATION_INITIALIZER_TARGET": implementation_initializer,
                "P0_IMPLEMENTATION_INITIALIZER_ACTOR": implementation_initializer_actor,
                "P0_UUPS_REINITIALIZER_PROXY": reinitializer_proxy,
                "P0_UUPS_REINITIALIZER_SECURE_IMPLEMENTATION": reinitializer_secure_impl,
                "P0_UUPS_REINITIALIZER_VULNERABLE_IMPLEMENTATION": reinitializer_vulnerable_impl,
                "P0_UUPS_REINITIALIZER_ACTOR": reinitializer_actor,
                "P0_INITIALIZATION_ORDER_IMPLEMENTATION": initialization_order_impl,
                "P0_INITIALIZATION_ORDER_PROXY": initialization_order_proxy,
                "P0_INITIALIZATION_ORDER_ACTOR": initialization_order_actor,
            })

            uups_manifest = make_manifest(
                target=uups_proxy, function_signature="upgradeTo(address)", actor=actor,
                proxy=uups_proxy, scenario_address=uups_proxy,
                scenario_slot=IMPLEMENTATION_SLOT, control_value=address_word(secure_impl),
                attack_value=address_word(vulnerable_impl), prefix="uups",
                test_name="test_paired_uups_upgrade", fork_block=fork_block, forge=forge,
            )
            (root / "uups-control.json").write_text(json.dumps(uups_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            initial_uups_slot = rpc_storage(cast, root, env, uups_proxy, IMPLEMENTATION_SLOT)
            if initial_uups_slot != address_word(vulnerable_impl):
                raise AssertionError("UUPS proxy did not begin with vulnerable implementation.")
            uups_case = run_controlled_break(
                lk, root, env, "SecureUUPSImplementation", uups_proxy, "upgradeTo", "uups-control.json",
                uups_proxy, cast, initial_uups_slot, evidence_root,
            )

            admin_manifest = make_manifest(
                target=admin, function_signature="upgradeAndCall(address,address,bytes)", actor=actor,
                proxy=transparent_proxy, scenario_address=admin,
                scenario_slot="0x0", control_value="0x" + ("0" * 63) + "1",
                attack_value="0x" + ("0" * 64), prefix="proxy-admin",
                test_name="test_paired_proxy_admin_upgrade", fork_block=fork_block, forge=forge,
            )
            (root / "proxy-admin-control.json").write_text(json.dumps(admin_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            initial_proxy_slot = rpc_storage(cast, root, env, transparent_proxy, IMPLEMENTATION_SLOT)
            initial_mode = rpc_storage(cast, root, env, admin, "0x0")
            if initial_proxy_slot != address_word(secure_impl) or initial_mode != "0x" + ("0" * 64):
                raise AssertionError("ProxyAdmin fixture did not start in the declared vulnerable baseline.")
            admin_case = run_controlled_break(
                lk, root, env, "PairedProxyAdmin", admin, "upgradeAndCall", "proxy-admin-control.json",
                transparent_proxy, cast, initial_proxy_slot, evidence_root,
            )

            # Independently exercise the Transparent selector split:
            # the immutable ProxyAdmin cannot call implementation getters or the
            # implementation's UUPS selector, while an ordinary caller is delegated.
            dispatch_dir = evidence_root / "transparent-dispatch"
            dispatch_dir.mkdir(parents=True, exist_ok=True)
            dispatch_result = subprocess.run(
                [
                    forge, "test", "--match-path", "test/ProxySequentialControls.t.sol",
                    "--match-test", "test_transparent_admin_non_admin_selector_routing",
                    "--fork-url", RPC, "--fork-block-number", str(fork_block), "-vv",
                ],
                cwd=root, env=env, text=True, capture_output=True,
                timeout=600, check=False,
            )
            (dispatch_dir / "forge-stdout.txt").write_text(dispatch_result.stdout or "", encoding="utf-8")
            (dispatch_dir / "forge-stderr.txt").write_text(dispatch_result.stderr or "", encoding="utf-8")
            if dispatch_result.returncode != 0 or "[PASS] test_transparent_admin_non_admin_selector_routing()" not in (dispatch_result.stdout or ""):
                raise AssertionError(
                    "Transparent admin/non-admin selector routing test did not execute and pass: "
                    + (dispatch_result.stdout or "")[-12000:]
                    + "\\n" + (dispatch_result.stderr or "")[-12000:]
                )

            hybrid_manifest = make_transparent_hybrid_manifest(
                forge=forge,
                fork_block=fork_block,
                proxy=transparent_proxy,
                actor=actor,
                secure_implementation=secure_impl,
                vulnerable_implementation=vulnerable_impl,
            )
            hybrid_manifest_name = "transparent-hybrid-control.json"
            (root / hybrid_manifest_name).write_text(
                json.dumps(hybrid_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            hybrid_initial_slot = rpc_storage(cast, root, env, transparent_proxy, IMPLEMENTATION_SLOT)
            if hybrid_initial_slot != address_word(secure_impl):
                raise AssertionError("Transparent proxy did not begin with the secure UUPS-compatible implementation.")
            hybrid_case = run_transparent_hybrid_campaign(
                lk, root, env, hybrid_manifest_name, evidence_root,
            )
            # Forge campaigns execute on a pinned fork; the source Anvil must retain
            # its original secure implementation after both paired scenarios.
            if rpc_storage(cast, root, env, transparent_proxy, IMPLEMENTATION_SLOT) != address_word(secure_impl):
                raise AssertionError("Transparent hybrid campaign mutated the source Anvil implementation slot.")

            uuid_manifest = make_uups_uuid_lockout_manifest(
                forge=forge,
                fork_block=fork_block,
                proxy=uuid_proxy,
                actor=uuid_actor,
                secure_implementation=uuid_secure_impl,
                vulnerable_implementation=uuid_vulnerable_impl,
            )
            uuid_manifest_name = "uups-uuid-lockout-control.json"
            (root / uuid_manifest_name).write_text(
                json.dumps(uuid_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            uuid_initial_slot = rpc_storage(cast, root, env, uuid_proxy, IMPLEMENTATION_SLOT)
            if uuid_initial_slot != address_word(uuid_vulnerable_impl):
                raise AssertionError("UUPS UUID lockout proxy did not begin with the declared vulnerable implementation.")
            uuid_case = run_uups_uuid_lockout_campaign(
                lk, root, env, uuid_manifest_name, evidence_root,
            )
            if rpc_storage(cast, root, env, uuid_proxy, IMPLEMENTATION_SLOT) != address_word(uuid_vulnerable_impl):
                raise AssertionError("UUPS UUID campaign mutated the source Anvil implementation slot.")

            initializer_manifest = make_implementation_initializer_manifest(
                forge=forge,
                fork_block=fork_block,
                implementation=implementation_initializer,
                actor=implementation_initializer_actor,
            )
            initializer_manifest_name = "implementation-initializer-control.json"
            (root / initializer_manifest_name).write_text(
                json.dumps(initializer_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            locked_initializer_slot = "0x" + ("0" * 62) + "ff"
            if rpc_storage(cast, root, env, implementation_initializer, "0x0") != locked_initializer_slot:
                raise AssertionError("Implementation initializer fixture constructor did not lock initialization.")
            initializer_case = run_proxy_paired_campaign(
                lk, root, env, initializer_manifest_name, evidence_root,
                campaign_name="implementation-initializer",
                campaign_title="Implementation initializer",
            )
            if rpc_storage(cast, root, env, implementation_initializer, "0x0") != locked_initializer_slot:
                raise AssertionError("Implementation initializer fork campaign mutated source Anvil lock state.")

            reinitializer_manifest = make_uups_reinitializer_replay_manifest(
                forge=forge,
                cast=cast,
                root=root,
                env=env,
                fork_block=fork_block,
                proxy=reinitializer_proxy,
                actor=reinitializer_actor,
                secure_implementation=reinitializer_secure_impl,
                vulnerable_implementation=reinitializer_vulnerable_impl,
            )
            reinitializer_manifest_name = "uups-reinitializer-replay-control.json"
            (root / reinitializer_manifest_name).write_text(
                json.dumps(reinitializer_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            if rpc_storage(cast, root, env, reinitializer_proxy, IMPLEMENTATION_SLOT) != address_word(reinitializer_vulnerable_impl):
                raise AssertionError("UUPS reinitializer proxy did not start with the vulnerable implementation.")
            reinitializer_case = run_proxy_paired_campaign(
                lk, root, env, reinitializer_manifest_name, evidence_root,
                campaign_name="uups-reinitializer-replay",
                campaign_title="UUPS reinitializer replay",
            )
            if rpc_storage(cast, root, env, reinitializer_proxy, IMPLEMENTATION_SLOT) != address_word(reinitializer_vulnerable_impl):
                raise AssertionError("UUPS reinitializer fork campaign mutated source Anvil implementation slot.")

            initialization_order_manifest = make_proxy_initialization_order_manifest(
                forge=forge,
                cast=cast,
                root=root,
                env=env,
                fork_block=fork_block,
                proxy=initialization_order_proxy,
                implementation=initialization_order_impl,
                actor=initialization_order_actor,
                intended_owner=OWNER,
            )
            initialization_order_manifest_name = "proxy-initialization-order-control.json"
            (root / initialization_order_manifest_name).write_text(
                json.dumps(initialization_order_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            if rpc_storage(cast, root, env, initialization_order_impl, "0x0") != (
                "0x" + ("00" * 11) + "ff" + ("00" * 20)
            ):
                raise AssertionError("Proxy initialization-order implementation is not constructor-locked.")
            initialization_order_case = run_proxy_paired_campaign(
                lk,
                root,
                env,
                initialization_order_manifest_name,
                evidence_root,
                campaign_name="proxy-initialization-order",
                campaign_title="Proxy initialization ordering",
            )
            if rpc_storage(cast, root, env, initialization_order_impl, "0x0") != (
                "0x" + ("00" * 11) + "ff" + ("00" * 20)
            ):
                raise AssertionError("Proxy initialization-order campaign mutated implementation lock state.")

            atomic_dir = evidence_root / "proxy-initialization-atomic"
            atomic_dir.mkdir(parents=True, exist_ok=True)
            atomic_result = subprocess.run(
                [
                    forge, "test", "--match-path", "test/ProxySequentialControls.t.sol",
                    "--match-test", "test_proxy_constructor_initialization_is_atomic_and_implementation_stays_locked",
                    "--fork-url", RPC, "--fork-block-number", str(fork_block), "-vv",
                ],
                cwd=root, env=env, text=True, capture_output=True,
                timeout=600, check=False,
            )
            (atomic_dir / "forge-stdout.txt").write_text(atomic_result.stdout or "", encoding="utf-8")
            (atomic_dir / "forge-stderr.txt").write_text(atomic_result.stderr or "", encoding="utf-8")
            atomic_test_name = "test_proxy_constructor_initialization_is_atomic_and_implementation_stays_locked"
            if atomic_result.returncode != 0 or f"[PASS] {atomic_test_name}()" not in (atomic_result.stdout or ""):
                raise AssertionError(
                    "Atomic proxy-constructor initialization test did not execute and pass: "
                    + (atomic_result.stdout or "")[-12000:]
                    + "\n" + (atomic_result.stderr or "")[-12000:]
                )
            atomic_initialization_case = {
                "status": "PASS",
                "test": atomic_test_name,
                "evidence_path": str(atomic_dir),
                "meaning": "Constructor-supplied initialization calldata executes through delegatecall in the proxy's deployment transaction; proxy storage is initialized while implementation storage remains locked.",
            }

            report = {
                "gate": "Lowkey independent P0 UUPS authorization, initialization ordering, implementation/proxy separation, reinitializer replay, ProxyAdmin and Transparent hybrid acceptance",
                "status": "PASS",
                "source_sha": expected_sha,
                "installed_git_sha": installed.get("git_sha"),
                "chain_id": chain_id,
                "fork_block": fork_block,
                "cases": [uups_case, admin_case],
                "transparent_dispatch": {
                    "status": "PASS",
                    "test": "test_transparent_admin_non_admin_selector_routing",
                    "evidence": (
                        "The immutable ProxyAdmin caller is rejected for owner() and upgradeTo(address), "
                        "while an ordinary caller reaches the delegated owner() getter."
                    ),
                    "evidence_path": str(dispatch_dir),
                },
                "transparent_uups_second_surface": hybrid_case,
                "uups_uuid_lockout": uuid_case,
                "implementation_initialization": initializer_case,
                "uups_reinitializer_replay": reinitializer_case,
                "proxy_initialization_order": initialization_order_case,
                "atomic_proxy_initialization": atomic_initialization_case,
                "classification_policy": (
                    "UUPS authorization, UUID/lockout, direct implementation initialization, proxy initialization ordering, atomic proxy initialization and UUPS reinitializer replay are fixture-only paired experiments; ProxyAdmin and Transparent hybrid results are also fixture-only. "
                    "The secure and vulnerable paths use equivalent fork snapshots, the same proxy, actor and "
                    "encoded upgrade calldata where paired. Transparent routing and a non-admin UUPS second "
                    "upgrade surface are demonstrated only for this fixture. Results remain SIMULATED_BREAK "
                    "with confirmation_eligible=false; this is not production exploit confirmation."
                ),
            }
            (evidence_root / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(report, indent=2, sort_keys=True))
            print("PASS: UUPS authorization, initialization ordering, atomic proxy initialization, UUID/lockout, implementation-initializer locking, reinitializer replay, ProxyAdmin, Transparent routing and hybrid paired controls verified.")
            run([lk, "target", "reset"], root, env)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
