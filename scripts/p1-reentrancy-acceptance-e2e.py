#!/usr/bin/env python3
"""P1 acceptance: paired Forge state diff, freeze validation, and funded Anvil reproof."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

try:
    from _managed_test_lab import managed_test_lab
except ModuleNotFoundError as error:
    if error.name != "_managed_test_lab":
        raise
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _managed_test_lab import managed_test_lab

RPC = os.environ.get("LOWKEY_RPC_URL", "")
DEPLOYER_ADDRESS: str | None = None


def _persist_failed_control_evidence(argv: list[str], cwd: Path) -> dict[str, Any] | None:
    """Keep the paired report and both raw Forge artifacts when a control gate fails."""
    try:
        output_arg = argv[argv.index("--output") + 1]
    except (ValueError, IndexError):
        return None
    report_path = (cwd / output_arg).resolve()
    if not report_path.is_relative_to(cwd.resolve()) or not report_path.is_file():
        return None
    repository_root = Path(__file__).resolve().parents[1]
    evidence_root = repository_root / ".audit" / "p1-reentrancy-acceptance"
    evidence_root.mkdir(parents=True, exist_ok=True)
    persisted = evidence_root / "paired-control-debug.json"
    shutil.copy2(report_path, persisted)
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"report": str(persisted), "raw_state_diffs": []}
    raw_state_diffs = []
    for scenario in ("control", "attack"):
        row = (payload.get("runs") or {}).get(scenario) or {}
        token = row.get("state_diff_file")
        if not isinstance(token, str) or not token:
            continue
        source = (cwd / token).resolve()
        if not source.is_relative_to(cwd.resolve()) or not source.is_file():
            continue
        destination = evidence_root / f"paired-{scenario}-state-diff-debug.json"
        shutil.copy2(source, destination)
        raw_state_diffs.append(str(destination))
    return {
        "report": str(persisted),
        "raw_state_diffs": raw_state_diffs,
        "same_entry_call_verified": payload.get("same_entry_call_verified"),
        "same_prestate_verified": payload.get("same_prestate_verified"),
        "control_entry_call": (payload.get("runs") or {}).get("control", {}).get("entry_call"),
        "attack_entry_call": (payload.get("runs") or {}).get("attack", {}).get("entry_call"),
        "control_prestate_sha256": (payload.get("runs") or {}).get("control", {}).get("prestate_sha256"),
        "attack_prestate_sha256": (payload.get("runs") or {}).get("attack", {}).get("prestate_sha256"),
    }


def run(argv: list[str], cwd: Path, env: dict[str, str], timeout: int = 360) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        argv, cwd=cwd, env=env, text=True, capture_output=True,
        timeout=timeout, check=False,
    )
    if result.returncode != 0:
        debug = _persist_failed_control_evidence(argv, cwd)
        raise AssertionError(
            f"Command exited {result.returncode}: {argv!r}\n"
            f"--- stdout ---\n{result.stdout[-12000:]}\n"
            f"--- stderr ---\n{result.stderr[-12000:]}\n"
            f"--- paired evidence diagnostics ---\n{json.dumps(debug, indent=2, sort_keys=True)}"
        )
    return result


def run_expected(argv: list[str], cwd: Path, env: dict[str, str], expected: int, timeout: int = 120):
    result = subprocess.run(
        argv, cwd=cwd, env=env, text=True, capture_output=True,
        timeout=timeout, check=False,
    )
    if result.returncode != expected:
        raise AssertionError(
            f"Expected exit {expected}, received {result.returncode}: {argv!r}\n"
            f"stdout={result.stdout[-8000:]}\nstderr={result.stderr[-8000:]}"
        )
    return result


def find_tool(name: str, fallback: Path) -> str:
    found = shutil.which(name)
    if found:
        return found
    if fallback.is_file():
        return str(fallback)
    raise AssertionError(f"Required tool is unavailable: {name}")


def deploy(forge: str, root: Path, env: dict[str, str], contract: str, *args: str) -> tuple[str, str]:
    command = [
        forge, "create", f"src/ReentrancyFixture.sol:{contract}",
        "--rpc-url", RPC, "--from", DEPLOYER_ADDRESS, "--unlocked", "--broadcast", "--json",
    ]
    if args:
        command.extend(["--constructor-args", *args])
    result = run(command, root, env)
    payload = json.loads(result.stdout)
    address = payload.get("deployedTo")
    if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        raise AssertionError(f"forge create did not return {contract} address: {payload}")
    tx_hash = payload.get("transactionHash") or payload.get("hash")
    if not isinstance(tx_hash, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash):
        raise AssertionError(f"forge create did not return a valid transaction hash for {contract}: {payload}")
    return address, tx_hash


def send(
    cast: str, root: Path, env: dict[str, str], to: str, signature: str,
    *args: str, value: str | None = None, from_address: str | None = None,
) -> str:
    sender = from_address or DEPLOYER_ADDRESS
    if not sender:
        raise AssertionError("Managed P1 test network did not provide an unlocked deployer account.")
    command = [
        cast, "send", to, signature, *args,
        "--rpc-url", RPC, "--from", sender, "--unlocked", "--json",
    ]
    if value is not None:
        command.extend(["--value", value])
    result = run(command, root, env)
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AssertionError(f"cast send did not return JSON receipt metadata: {error}: {result.stdout[-2000:]}")
    tx_hash = payload.get("transactionHash") or payload.get("hash")
    if not isinstance(tx_hash, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash):
        raise AssertionError(f"cast send did not return a valid transaction hash: {payload}")
    return tx_hash


def _hex_quantity(value, field: str) -> int:
    if isinstance(value, bool) or value is None:
        raise AssertionError(f"Transaction evidence omitted {field}: {value!r}")
    try:
        return int(value, 16) if isinstance(value, str) and value.startswith("0x") else int(value)
    except (TypeError, ValueError) as error:
        raise AssertionError(f"Invalid {field} in transaction evidence: {value!r}") from error


def balance_wei(cast: str, root: Path, env: dict[str, str], address: str) -> int:
    result = run(
        [cast, "rpc", "eth_getBalance", address, "latest", "--rpc-url", RPC],
        root, env,
    )
    try:
        return _hex_quantity(json.loads(result.stdout), f"eth_getBalance({address})")
    except json.JSONDecodeError as error:
        raise AssertionError(f"Anvil eth_getBalance did not return JSON for {address}: {error}")


def transaction_evidence(cast: str, root: Path, env: dict[str, str], tx_hash: str) -> dict:
    receipt_result = run([cast, "receipt", tx_hash, "--rpc-url", RPC, "--json"], root, env)
    # Read the raw JSON-RPC transaction rather than Cast's presentation layer:
    # the RPC value is an unambiguous hex quantity in wei.
    transaction_result = run(
        [cast, "rpc", "eth_getTransactionByHash", tx_hash, "--rpc-url", RPC],
        root, env,
    )
    try:
        receipt = json.loads(receipt_result.stdout)
        transaction = json.loads(transaction_result.stdout)
    except json.JSONDecodeError as error:
        raise AssertionError(f"Could not parse transaction/receipt JSON for {tx_hash}: {error}") from error
    if not isinstance(receipt, dict):
        raise AssertionError(f"Receipt lookup did not return an object for {tx_hash}: {receipt!r}")
    if not isinstance(transaction, dict):
        raise AssertionError(f"eth_getTransactionByHash did not return a transaction object for {tx_hash}: {transaction!r}")
    returned_hash = str(transaction.get("hash") or "").lower()
    if returned_hash != tx_hash.lower():
        raise AssertionError(
            f"RPC transaction hash mismatch: requested={tx_hash}, returned={returned_hash or '<missing>'}"
        )
    receipt_hash = str(receipt.get("transactionHash") or "").lower()
    if receipt_hash and receipt_hash != tx_hash.lower():
        raise AssertionError(
            f"Receipt transaction hash mismatch: requested={tx_hash}, returned={receipt_hash}"
        )
    gas_used = _hex_quantity(receipt.get("gasUsed"), "receipt.gasUsed")
    effective_gas_price = _hex_quantity(receipt.get("effectiveGasPrice"), "receipt.effectiveGasPrice")
    value_wei = _hex_quantity(transaction.get("value"), "transaction.value")
    if gas_used <= 0 or effective_gas_price <= 0:
        raise AssertionError(f"Setup transaction has no measured gas cost: {tx_hash}")
    return {
        "tx_hash": tx_hash,
        "from_address": str(transaction.get("from") or "").lower(),
        "to_address": str(transaction.get("to") or "").lower() or None,
        "receipt_status": _hex_quantity(receipt.get("status"), "receipt.status"),
        "gas_used": gas_used,
        "effective_gas_price_wei": effective_gas_price,
        "gas_cost_wei": gas_used * effective_gas_price,
        "value_wei": value_wei,
    }


def read_json(path: Path) -> dict:
    if not path.is_file():
        raise AssertionError(f"Expected machine-readable evidence file is missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    global RPC, DEPLOYER_ADDRESS

    repo_root = Path(__file__).resolve().parents[1]

    fixture = repo_root / "tests" / "fixtures" / "acceptance" / "p1-reentrancy"
    forge = find_tool("forge", Path.home() / ".foundry" / "bin" / "forge")
    cast = find_tool("cast", Path.home() / ".foundry" / "bin" / "cast")
    lk = find_tool("lk", Path.home() / ".foundry" / "bin" / "lk")
    forge_std_value = os.environ.get("LOWKEY_FORGE_STD")
    forge_std = Path(forge_std_value).resolve() if forge_std_value else None
    if forge_std is None or not (forge_std / "src" / "Vm.sol").is_file():
        raise AssertionError("LOWKEY_FORGE_STD must point to the installed forge-std source tree.")
    if not fixture.is_dir():
        raise AssertionError(f"P1 reentrancy fixture directory is missing: {fixture}")

    run_id = os.environ.get("GITHUB_RUN_ID") or f"local-{uuid.uuid4().hex}"
    evidence_root = Path.cwd() / ".audit" / "p1-reentrancy-acceptance" / run_id
    evidence_root.mkdir(parents=True, exist_ok=False)

    env = os.environ.copy()
    env.update({
        "LOWKEY_RPC_URL": RPC,
        "ETH_RPC_URL": RPC,
        "FOUNDRY_ETH_RPC_URL": RPC,
    })
    source_sha = env.get("GITHUB_SHA")
    install_manifest_path = Path.home() / ".lowkey" / "install-manifest.json"
    if not install_manifest_path.is_file():
        raise AssertionError(f"Installed Lowkey manifest is missing: {install_manifest_path}")
    installed_sha = json.loads(install_manifest_path.read_text(encoding="utf-8")).get("git_sha")
    if source_sha and installed_sha != source_sha:
        raise AssertionError(f"Installed Lowkey SHA {installed_sha!r} differs from workflow SHA {source_sha!r}")

    with tempfile.TemporaryDirectory(prefix="lowkey-p1-reentrancy-") as temp:
        root = Path(temp).resolve()
        shutil.copytree(fixture, root, dirs_exist_ok=True)
        (root / "src" / "LowkeyForgeStateDiffRecorder.sol").write_text(
            (repo_root / "docs" / "LowkeyForgeStateDiffRecorder.sol").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (root / "lib").mkdir(exist_ok=True)
        (root / "lib" / "forge-std").symlink_to(forge_std, target_is_directory=True)

        with managed_test_lab(lk, cast, root, env, "p1-reentrancy-acceptance") as lab:
            RPC = lab.rpc_url
            DEPLOYER_ADDRESS = lab.deployer
            env = lab.env
            run([forge, "build"], root, env, timeout=360)
            vault, vault_deploy_hash = deploy(forge, root, env, "ReentrancyVault")
            owner = DEPLOYER_ADDRESS
            if not re.fullmatch(r"0x[0-9a-fA-F]{40}", owner):
                raise AssertionError(f"cast wallet address returned an invalid owner address: {owner!r}")
            owner_balance_before_attacker_setup = balance_wei(cast, root, env, owner)
            actor, actor_deploy_hash = deploy(forge, root, env, "ReentrancyActor", vault)

            # The reserve is victim capital, funded by a separate deterministic Anvil
            # account. The attacker/deployer funds only the actor's withdrawable deposit.
            # This keeps the victim's reserve out of the attacker's measured portfolio.
            accounts_result = run([cast, "rpc", "eth_accounts", "--rpc-url", RPC], root, env)
            try:
                anvil_accounts = json.loads(accounts_result.stdout)
            except json.JSONDecodeError as error:
                raise AssertionError(f"Anvil eth_accounts did not return JSON: {error}")
            if not isinstance(anvil_accounts, list) or len(anvil_accounts) < 2:
                raise AssertionError("P1 fixture requires a second unlocked Anvil account for independent victim reserve funding.")
            victim_address = anvil_accounts[1]
            if not isinstance(victim_address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", victim_address):
                raise AssertionError(f"Anvil returned an invalid victim account address: {victim_address!r}")
            if victim_address.lower() == owner.lower():
                raise AssertionError("Victim reserve funding must use an account distinct from the attacker deployer.")
            victim_balance_before_seed = balance_wei(cast, root, env, victim_address)
            seed_hash = send(
                cast, root, env, vault, "seed()", value="1ether", from_address=victim_address,
            )
            victim_balance_after_seed = balance_wei(cast, root, env, victim_address)
            deposit_hash = send(cast, root, env, actor, "deposit()", value="1ether")

            vault_deploy_evidence = transaction_evidence(cast, root, env, vault_deploy_hash)
            actor_deploy_evidence = transaction_evidence(cast, root, env, actor_deploy_hash)
            seed_evidence = transaction_evidence(cast, root, env, seed_hash)
            deposit_evidence = transaction_evidence(cast, root, env, deposit_hash)
            if any(item["receipt_status"] != 1 for item in (
                vault_deploy_evidence, actor_deploy_evidence, seed_evidence, deposit_evidence,
            )):
                raise AssertionError("A required P1 setup transaction did not succeed.")
            if actor_deploy_evidence["from_address"] != owner.lower():
                raise AssertionError("Attacker actor deployment was not paid by the measured attacker deployer.")
            if seed_evidence["from_address"] != victim_address.lower() or seed_evidence["to_address"] != vault.lower():
                raise AssertionError("Victim reserve seed did not originate from the separate victim account and target vault.")
            if deposit_evidence["from_address"] != owner.lower() or deposit_evidence["to_address"] != actor.lower():
                raise AssertionError("Attacker deposit did not originate from the measured deployer and fund the actor.")
            if seed_evidence["value_wei"] != 10**18 or deposit_evidence["value_wei"] != 10**18:
                raise AssertionError(
                    "P1 seed/deposit value did not match the intended one-ETH fixture funding: "
                    f"seed={seed_evidence['value_wei']} wei ({seed_hash}), "
                    f"deposit={deposit_evidence['value_wei']} wei ({deposit_hash})"
                )
            observed_victim_seed_outflow = victim_balance_before_seed - victim_balance_after_seed
            expected_victim_seed_outflow = seed_evidence["value_wei"] + seed_evidence["gas_cost_wei"]
            if observed_victim_seed_outflow != expected_victim_seed_outflow:
                raise AssertionError(
                    "Victim reserve funding does not reconcile with its transaction value and receipt gas: "
                    f"balance_outflow={observed_victim_seed_outflow}, "
                    f"value_plus_gas={expected_victim_seed_outflow}"
                )
            prior_cost_components = {
                "attacker_actor_deployment_gas_wei": actor_deploy_evidence["gas_cost_wei"],
                "attacker_deposit_principal_wei": deposit_evidence["value_wei"],
                "attacker_deposit_transaction_gas_wei": deposit_evidence["gas_cost_wei"],
            }
            prior_cost_wei = sum(prior_cost_components.values())
            if prior_cost_wei <= 0:
                raise AssertionError("Measured attacker setup cost must be positive.")
            owner_balance_after_attacker_setup = balance_wei(cast, root, env, owner)
            observed_owner_outflow = owner_balance_before_attacker_setup - owner_balance_after_attacker_setup
            if observed_owner_outflow != prior_cost_wei:
                raise AssertionError(
                    "Receipt-derived attacker setup costs do not reconcile with the deployer's actual balance "
                    f"outflow: receipts={prior_cost_wei}, balance_delta={observed_owner_outflow}, "
                    f"before={owner_balance_before_attacker_setup}, after={owner_balance_after_attacker_setup}"
                )
            vault_balance_after_setup = balance_wei(cast, root, env, vault)
            if vault_balance_after_setup != 2 * 10**18:
                raise AssertionError(
                    f"Vault balance does not equal the independently funded one-ETH reserve plus one-ETH deposit: "
                    f"{vault_balance_after_setup}"
                )
            setup_cost_evidence = {
                "attacker_prior_cost_wei": prior_cost_wei,
                "attacker_cost_components_wei": prior_cost_components,
                "attacker_deployer_balance_before_setup_wei": owner_balance_before_attacker_setup,
                "attacker_deployer_balance_after_setup_wei": owner_balance_after_attacker_setup,
                "attacker_deployer_observed_outflow_wei": observed_owner_outflow,
                "vault_balance_after_setup_wei": vault_balance_after_setup,
                "included_transactions": {
                    "actor_deployment": actor_deploy_evidence,
                    "attacker_deposit": deposit_evidence,
                },
                "excluded_fixture_transactions": {
                    "vault_deployment": {
                        **vault_deploy_evidence,
                        "reason": "Target fixture provisioning, not attacker capital or attacker-paid setup.",
                    },
                    "victim_reserve_seed": {
                        **seed_evidence,
                        "payer_balance_before_wei": victim_balance_before_seed,
                        "payer_balance_after_wei": victim_balance_after_seed,
                        "payer_observed_outflow_wei": observed_victim_seed_outflow,
                        "payer_expected_outflow_wei": expected_victim_seed_outflow,
                        "reason": "One-ETH reserve and its measured gas are independently funded by the victim account, not the attacker portfolio.",
                    },
                },
                "accounting_policy": (
                    "The reproof portfolio contains the attacker deployer and actor. Its snapshot is taken after setup, "
                    "so attacker deposit principal and attacker setup gas are subtracted once as prior costs. Replay gas "
                    "is already reflected in the deployer's portfolio delta and must not be subtracted a second time. "
                    "Victim reserve capital and its gas are excluded from attacker costs."
                ),
            }
            (evidence_root / "setup-costs.json").write_text(
                json.dumps(setup_cost_evidence, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            fork_block_text = run([cast, "block-number", "--rpc-url", RPC], root, env).stdout.strip()
            fork_block = int(fork_block_text)

            env.update({
                "P1_VAULT": vault,
                "P1_ACTOR": actor,
                "P1_OWNER": owner,
                "P1_EXPECT_ATTACK_REENTRIES": "1",
            })
            shared_argv = [
                forge, "test",
                "--match-path", "test/P1ReentrancyPaired.t.sol",
                "--match-test", "test_paired_reentrancy",
                "--fork-url", RPC,
                "-vv",
            ]
            manifest = {
                "trace_backend": "forge-state-diff",
                "paired_forge_experiment": True,
                "target_authenticity": "fixture",
                "family": "reentrancy",
                "expected_chain_id": 31337,
                "expected_fork_block": fork_block,
                "target_address": vault,
                "same_calls_id": "p1-same-vault-withdraw-control-vs-reentrancy-v1",
                "control_alternative": (
                    "A second payout is caused by sequential reuse of an entitlement, not a nested callback; "
                    "the sequential-only control must show no additional withdrawal."
                ),
                "metric_name": "successful_reentrant_withdrawals",
                "prestate_addresses": [vault, actor],
                "metric_addresses": [actor],
                "metric_storage": {
                    "address": actor,
                    "slot": "0x3",
                    "kind": "uint256_delta",
                    "description": "Persisted successful nested-withdrawal count recorded on every callback by ReentrancyActor.",
                },
                "scenario_parameters": [{
                    "name": "callback_mode",
                    "address": actor,
                    "slot": "0x0",
                    "control_value": "1",
                    "attack_value": "2",
                    "description": "1 is sequential-only; 2 enables the reentrant receive callback.",
                }],
                "trace_expectations": [{
                    "address": vault,
                    "control_min_calls": 1,
                    "control_max_calls": 1,
                    "attack_min_calls": 2,
                    "attack_max_calls": 2,
                    "description": "The callback attack adds exactly one nested withdraw call.",
                }],
                "evidence_requirements": {
                    "call_tree": "exact",
                    "calldata": "exact",
                    "storage": "derived",
                },
                "require_trace_storage": True,
                "control": {
                    "harness": "test/P1ReentrancyPaired.t.sol",
                    "support_files": [
                        "src/ReentrancyFixture.sol",
                        "src/LowkeyForgeStateDiffRecorder.sol",
                    ],
                    "state_diff_file": ".audit/godmode/control-state-diff.json",
                    "argv": shared_argv,
                },
                "attack": {
                    "harness": "test/P1ReentrancyPaired.t.sol",
                    "support_files": [
                        "src/ReentrancyFixture.sol",
                        "src/LowkeyForgeStateDiffRecorder.sol",
                    ],
                    "state_diff_file": ".audit/godmode/attack-state-diff.json",
                    "argv": shared_argv,
                },
            }
            manifest_path = root / "control.json"
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            common = [lk, "control", "control.json", "--root", str(root), "--rpc-url", RPC]
            run(common + ["--freeze"], root, env)
            validation = run(
                common + ["--validate", "--output", ".audit/p1-reentrancy-acceptance/freeze-validation.json"],
                root, env,
            )
            valid_report = read_json(root / ".audit" / "p1-reentrancy-acceptance" / "freeze-validation.json")
            if validation.returncode != 0 or valid_report.get("status") != "PROPOSED" or not valid_report.get("freeze_valid"):
                raise AssertionError(f"Freeze validation did not pass without execution: {valid_report}")
            if valid_report.get("execution_attempted") is not False:
                raise AssertionError("Standalone --validate unexpectedly claims experiment execution.")

            paired = run(
                common + [
                    "--require-frozen",
                    "--output", ".audit/p1-reentrancy-acceptance/paired-control.json",
                ],
                root, env, timeout=900,
            )
            paired_report = read_json(root / ".audit" / "p1-reentrancy-acceptance" / "paired-control.json")
            if paired.returncode != 0:
                raise AssertionError(f"Paired control did not pass: {paired_report}")
            if paired_report.get("attack_metric_kind") != "forge_trace_storage_uint256_delta":
                raise AssertionError(f"Paired Forge metric was not trace-derived storage: {paired_report.get('attack_metric_kind')}")
            if paired_report.get("runs", {}).get("control", {}).get("metric") != 0:
                raise AssertionError("Sequential control unexpectedly recorded a successful nested withdrawal.")
            if paired_report.get("runs", {}).get("attack", {}).get("metric") != 1 or paired_report.get("control_delta") != 1:
                raise AssertionError(f"Vulnerable attack did not record exactly one successful nested withdrawal: {paired_report}")
            paired_metrics = paired_report.get("metric_evidence") or {}
            if (paired_metrics.get("control") or {}).get("delta") != 0:
                raise AssertionError(f"Control storage metric was not a verified zero: {paired_metrics}")
            if (paired_metrics.get("attack") or {}).get("delta") != 1:
                raise AssertionError(f"Attack storage metric was not a verified one: {paired_metrics}")
            for field in (
                "state_diff_pair_verified",
                "same_entry_call_verified",
                "same_prestate_verified",
                "same_chain_verified",
                "same_block_verified",
                "same_fork_anchor_verified",
                "trace_delta_verified",
                "evidence_requirements_verified",
                "economic_reproof_required",
            ):
                if paired_report.get(field) is not True:
                    raise AssertionError(f"Paired state-diff evidence did not verify {field}: {paired_report}")
            if paired_report.get("status") != "SIMULATED_BREAK" or paired_report.get("legacy_status") != "SIMULATED_BREAK":
                raise AssertionError(f"Forge state-diff must remain capped at SIMULATED_BREAK: {paired_report}")
            if paired_report.get("economic_policy", {}).get("accepted") is not False:
                raise AssertionError("Forge gross balances were incorrectly promoted to net profitability.")
            rows = paired_report.get("runs") or {}
            for scenario, expected_calls, expected_mode in (("control", 1, "0x1"), ("attack", 2, "0x2")):
                row = rows.get(scenario) or {}
                calls = [
                    item for item in (row.get("call_trace") or [])
                    if str(item.get("to") or "").lower() == vault.lower()
                ]
                if len(calls) != expected_calls:
                    raise AssertionError(f"{scenario} expected {expected_calls} vault calls, observed {len(calls)}.")
                accesses = row.get("derived_storage_accesses") or []
                if not accesses:
                    raise AssertionError(f"{scenario} has no trace-derived storage accesses.")
                params = row.get("scenario_parameters") or []
                if len(params) != 1 or str(params[0].get("observed_value") or "").lower()[-1:] != expected_mode[-1:]:
                    raise AssertionError(f"{scenario} callback-mode prestate was not independently observed: {params}")

            # A control that repeats the attack condition is not a meaningful
            # control: it cannot rule out the named sequential-entitlement
            # alternative. The same deployment, calls and fork are used, but
            # the supposed control is deliberately configured to reenter too.
            weak_harness_path = root / "test" / "P1ReentrancyWeakControl.t.sol"
            weak_harness = (root / "test" / "P1ReentrancyPaired.t.sol").read_text(encoding="utf-8")
            weak_harness = weak_harness.replace(
                "contract P1ReentrancyPairedTest",
                "contract P1ReentrancyWeakControlTest",
                1,
            )
            weak_harness = weak_harness.replace(
                "vm.expectCall(\n            address(vault),\n            abi.encodeWithSelector(ReentrancyVault.withdraw.selector),\n            3\n        );",
                "vm.expectCall(\n            address(vault),\n            abi.encodeWithSelector(ReentrancyVault.withdraw.selector),\n            4\n        );",
                1,
            )
            weak_harness = weak_harness.replace(
                "actor.setMode(1);",
                "actor.setMode(2);",
                1,
            )
            weak_harness = weak_harness.replace(
                'require(controlSuccessfulReentries == 0, "CONTROL_REENTERED");',
                'require(controlSuccessfulReentries == 1, "WEAK_CONTROL_EXPECTS_REENTRY");',
                1,
            )
            if (
                "contract P1ReentrancyWeakControlTest" not in weak_harness
                or "actor.setMode(1);" in weak_harness
                or 'WEAK_CONTROL_EXPECTS_REENTRY' not in weak_harness
                or "withdraw.selector),\n            4" not in weak_harness
            ):
                raise AssertionError("Could not build the intentionally inadequate P1 control fixture safely.")
            weak_harness_path.write_text(weak_harness, encoding="utf-8")
            weak_manifest = json.loads(json.dumps(manifest))
            weak_manifest["same_calls_id"] = "p1-inadequate-control-reenters-like-attack-v1"
            weak_manifest["scenario_parameters"][0]["control_value"] = "2"
            weak_harness_relative = weak_harness_path.relative_to(root).as_posix()
            weak_manifest["control"]["harness"] = weak_harness_relative
            weak_manifest["attack"]["harness"] = weak_harness_relative
            weak_argv = list(shared_argv)
            weak_match_index = weak_argv.index("--match-path") + 1
            weak_argv[weak_match_index] = weak_harness_relative
            weak_manifest["control"]["argv"] = weak_argv
            weak_manifest["attack"]["argv"] = weak_argv
            weak_manifest["control"]["support_files"] = list(weak_manifest["control"]["support_files"]) + [
                weak_harness_path.relative_to(root).as_posix()
            ]
            weak_manifest["attack"]["support_files"] = list(weak_manifest["attack"]["support_files"]) + [
                weak_harness_path.relative_to(root).as_posix()
            ]
            weak_manifest_path = root / "weak-control.json"
            weak_manifest_path.write_text(
                json.dumps(weak_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            weak_common = [
                lk, "control", weak_manifest_path.name, "--root", str(root), "--rpc-url", RPC,
                "--freeze-file", ".audit/godmode/weak-control.freeze.json",
            ]
            run(weak_common + ["--freeze"], root, env)
            weak_validation = run(
                weak_common + [
                    "--validate",
                    "--output", ".audit/p1-reentrancy-acceptance/weak-control-freeze-validation.json",
                ],
                root, env,
            )
            weak_validation_report = read_json(
                root / ".audit" / "p1-reentrancy-acceptance" / "weak-control-freeze-validation.json"
            )
            if weak_validation.returncode != 0 or weak_validation_report.get("status") != "PROPOSED":
                raise AssertionError(f"Inadequate-control frozen specification did not validate: {weak_validation_report}")
            weak_execution = subprocess.run(
                weak_common + [
                    "--require-frozen",
                    "--output", ".audit/p1-reentrancy-acceptance/weak-control-report.json",
                ],
                cwd=root, env=env, text=True, capture_output=True, timeout=900, check=False,
            )
            weak_report = read_json(
                root / ".audit" / "p1-reentrancy-acceptance" / "weak-control-report.json"
            )
            if not (
                weak_execution.returncode == 1
                and weak_report.get("status") == "REJECTED"
                and weak_report.get("reason_code") == "control_passed"
                and weak_report.get("control_delta") == 0
                and weak_report.get("legacy_status") == "REJECTED"
                and weak_report.get("control_alternative") == manifest["control_alternative"]
            ):
                raise AssertionError(
                    "An inadequate control that repeats the reentrancy condition was not rejected: "
                    + json.dumps(weak_report, sort_keys=True)
                    + "\n"
                    + (weak_execution.stdout or "")[-4000:]
                    + (weak_execution.stderr or "")[-4000:]
                )
            shutil.copy2(weak_manifest_path, evidence_root / "weak-control.json")
            shutil.copy2(
                root / ".audit" / "godmode" / "weak-control.freeze.json",
                evidence_root / "weak-control.freeze.json",
            )
            shutil.copy2(
                root / ".audit" / "p1-reentrancy-acceptance" / "weak-control-freeze-validation.json",
                evidence_root / "weak-control-freeze-validation.json",
            )
            shutil.copy2(
                root / ".audit" / "p1-reentrancy-acceptance" / "weak-control-report.json",
                evidence_root / "weak-control-report.json",
            )
            shutil.copy2(weak_harness_path, evidence_root / weak_harness_path.name)

            # An intentionally corrupted post-execution state-diff artifact
            # verifies that the CLI refuses an empty evidence stream. The real
            # Forge test executes first; only the emitted evidence file is then
            # fault-injected so Lowkey's independent validator can be tested.
            empty_trace_wrapper = root / "scripts" / "forge"
            empty_trace_wrapper.parent.mkdir(parents=True, exist_ok=True)
            empty_trace_wrapper.write_text(
                """#!/usr/bin/env python3
import json
import shutil
import subprocess
import sys
from pathlib import Path

real_forge = shutil.which("forge")
if not real_forge:
    raise SystemExit("real forge executable is unavailable")
completed = subprocess.run([real_forge, *sys.argv[1:]], text=True, capture_output=True, check=False)
sys.stdout.write(completed.stdout or "")
sys.stderr.write(completed.stderr or "")
if completed.returncode == 0:
    candidates = sorted(Path(".audit").rglob("*.json"))
    changed = []
    for path in candidates:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and payload.get("backend") == "forge-state-diff":
            payload["accesses"] = []
            path.write_text(json.dumps(payload, sort_keys=True) + "\\n", encoding="utf-8")
            changed.append(path.as_posix())
    print("[EMPTY_TRACE_FAULT_INJECTED] " + json.dumps(changed))
    if len(changed) < 2:
        raise SystemExit("expected to fault-inject two Forge state-diff artifacts; found " + str(changed))
raise SystemExit(completed.returncode)
""",
                encoding="utf-8",
            )
            empty_trace_wrapper.chmod(0o755)
            empty_manifest = json.loads(json.dumps(manifest))
            empty_manifest["same_calls_id"] = "p1-empty-forge-trace-rejection-v1"
            empty_wrapper_argv = [str(empty_trace_wrapper), *shared_argv[1:]]
            empty_manifest["control"]["argv"] = empty_wrapper_argv
            empty_manifest["attack"]["argv"] = empty_wrapper_argv
            for scenario_name in ("control", "attack"):
                support = list(empty_manifest[scenario_name].get("support_files") or [])
                support.append(empty_trace_wrapper.relative_to(root).as_posix())
                empty_manifest[scenario_name]["support_files"] = sorted(set(support))
            empty_manifest_path = root / "empty-trace.json"
            empty_manifest_path.write_text(
                json.dumps(empty_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            empty_common = [
                lk, "control", empty_manifest_path.name, "--root", str(root), "--rpc-url", RPC,
                "--freeze-file", ".audit/godmode/empty-trace.freeze.json",
            ]
            run(empty_common + ["--freeze"], root, env)
            empty_validation = run(
                empty_common + [
                    "--validate",
                    "--output", ".audit/p1-reentrancy-acceptance/empty-trace-freeze-validation.json",
                ],
                root, env,
            )
            empty_validation_report = read_json(
                root / ".audit" / "p1-reentrancy-acceptance" / "empty-trace-freeze-validation.json"
            )
            if empty_validation.returncode != 0 or empty_validation_report.get("status") != "PROPOSED":
                raise AssertionError(f"Empty-trace frozen specification did not validate: {empty_validation_report}")
            empty_execution = subprocess.run(
                empty_common + [
                    "--require-frozen",
                    "--output", ".audit/p1-reentrancy-acceptance/empty-trace-report.json",
                ],
                cwd=root, env=env, text=True, capture_output=True, timeout=900, check=False,
            )
            empty_report = read_json(
                root / ".audit" / "p1-reentrancy-acceptance" / "empty-trace-report.json"
            )
            if not (
                empty_execution.returncode == 1
                and empty_report.get("status") == "REJECTED"
                and empty_report.get("reason_code") == "empty_trace"
                and empty_report.get("empty_trace_rejected") is True
                and set(empty_report.get("empty_trace_scenarios") or []) == {"control", "attack"}
                and empty_report.get("execution_attempted") is True
            ):
                raise AssertionError(
                    "An intentionally empty Forge trace was not rejected with empty_trace: "
                    + json.dumps(empty_report, sort_keys=True)
                    + "\n"
                    + (empty_execution.stdout or "")[-4000:]
                    + (empty_execution.stderr or "")[-4000:]
                )
            shutil.copy2(empty_manifest_path, evidence_root / "empty-trace.json")
            shutil.copy2(empty_trace_wrapper, evidence_root / "forge-empty-trace-wrapper.py")
            shutil.copy2(
                root / ".audit" / "godmode" / "empty-trace.freeze.json",
                evidence_root / "empty-trace.freeze.json",
            )
            shutil.copy2(
                root / ".audit" / "p1-reentrancy-acceptance" / "empty-trace-freeze-validation.json",
                evidence_root / "empty-trace-freeze-validation.json",
            )
            shutil.copy2(
                root / ".audit" / "p1-reentrancy-acceptance" / "empty-trace-report.json",
                evidence_root / "empty-trace-report.json",
            )

            freeze_path = root / ".audit" / "godmode" / "control.freeze.json"
            original_freeze = freeze_path.read_text(encoding="utf-8")
            tampered = json.loads(original_freeze)
            tampered["freeze_sha256"] = "0" * 64
            freeze_path.write_text(json.dumps(tampered, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            run_expected(
                common + [
                    "--validate",
                    "--output", ".audit/p1-reentrancy-acceptance/tampered-validation.json",
                ],
                root, env, expected=2,
            )
            tamper_report = read_json(root / ".audit" / "p1-reentrancy-acceptance" / "tampered-validation.json")
            if tamper_report.get("status") != "REJECTED" or tamper_report.get("rejection_codes") != ["digest_mismatch"]:
                raise AssertionError(f"Tampered frozen digest was not REJECTED/digest_mismatch: {tamper_report}")
            if tamper_report.get("execution_attempted") is not False:
                raise AssertionError("Tampered frozen digest reached experiment execution.")
            freeze_path.write_text(original_freeze, encoding="utf-8")

            # Mutation acceptance: move the credit write before the untrusted
            # external call (checks-effects-interactions). A surviving exploit is
            # a BLOCKED/mutation_not_killed result, never a silent pass.
            mutation_root = Path(temp) / "mutation"
            shutil.copytree(fixture, mutation_root, dirs_exist_ok=True)
            (mutation_root / "src" / "LowkeyForgeStateDiffRecorder.sol").write_text(
                (repo_root / "docs" / "LowkeyForgeStateDiffRecorder.sol").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (mutation_root / "lib").mkdir(exist_ok=True)
            (mutation_root / "lib" / "forge-std").symlink_to(forge_std, target_is_directory=True)
            mutation_source_path = mutation_root / "src" / "ReentrancyFixture.sol"
            mutation_source = mutation_source_path.read_text(encoding="utf-8")
            vulnerable_order = "\n".join([
                '        (bool ok,) = msg.sender.call{value: amount}("");',
                '        require(ok, "PAYOUT_FAILED");',
                "",
                '        // Vulnerability: this write happens after the untrusted external call.',
                '        credit[msg.sender] = 0;',
            ])
            protected_order = "\n".join([
                '        // Mutation: checks-effects-interactions clears credit before callback.',
                '        credit[msg.sender] = 0;',
                '        (bool ok,) = msg.sender.call{value: amount}("");',
                '        require(ok, "PAYOUT_FAILED");',
            ])
            if mutation_source.count(vulnerable_order) != 1:
                raise AssertionError("P1 mutation target line was absent or ambiguous; do not claim mutation coverage.")
            mutation_source_path.write_text(
                mutation_source.replace(vulnerable_order, protected_order, 1),
                encoding="utf-8",
            )
            run([forge, "build"], mutation_root, env, timeout=360)
            mutation_vault, _mutation_vault_deploy_hash = deploy(forge, mutation_root, env, "ReentrancyVault")
            mutation_actor, _mutation_actor_deploy_hash = deploy(forge, mutation_root, env, "ReentrancyActor", mutation_vault)
            send(cast, mutation_root, env, mutation_vault, "seed()", value="1ether")
            send(cast, mutation_root, env, mutation_actor, "deposit()", value="1ether")
            mutation_block = int(run(
                [cast, "block-number", "--rpc-url", RPC], mutation_root, env
            ).stdout.strip())
            mutation_env = dict(env)
            mutation_env.update({
                "P1_VAULT": mutation_vault,
                "P1_ACTOR": mutation_actor,
                "P1_OWNER": owner,
                "P1_EXPECT_ATTACK_REENTRIES": "0",
                "P1_CONTROL_TRACE_PATH": ".audit/godmode/mutation-control-state-diff.json",
                "P1_ATTACK_TRACE_PATH": ".audit/godmode/mutation-attack-state-diff.json",
            })

            mutation_manifest = json.loads(json.dumps(manifest))
            mutation_manifest["target_address"] = mutation_vault
            mutation_manifest["expected_fork_block"] = mutation_block
            mutation_manifest["same_calls_id"] = "p1-reentrancy-cei-mutation-v1"
            mutation_manifest["metric_name"] = "successful_reentrant_withdrawals_after_cei_mutation"
            mutation_manifest["prestate_addresses"] = [mutation_vault, mutation_actor]
            mutation_manifest["metric_addresses"] = [mutation_actor]
            mutation_manifest["metric_storage"]["address"] = mutation_actor
            mutation_manifest["scenario_parameters"][0]["address"] = mutation_actor
            mutation_manifest["trace_expectations"][0]["address"] = mutation_vault
            mutation_manifest["control"]["state_diff_file"] = ".audit/godmode/mutation-control-state-diff.json"
            mutation_manifest["attack"]["state_diff_file"] = ".audit/godmode/mutation-attack-state-diff.json"
            mutation_manifest_path = mutation_root / "mutation-control.json"
            mutation_manifest_path.write_text(
                json.dumps(mutation_manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            mutation_common = [
                lk, "control", "mutation-control.json", "--root", str(mutation_root),
                "--rpc-url", RPC, "--freeze-file", ".audit/godmode/mutation.freeze.json",
            ]
            run(mutation_common + ["--freeze"], mutation_root, mutation_env)
            run(mutation_common + [
                "--validate",
                "--output", ".audit/p1-reentrancy-acceptance/mutation-freeze-validation.json",
            ], mutation_root, mutation_env)
            mutation_validation = read_json(
                mutation_root / ".audit" / "p1-reentrancy-acceptance" / "mutation-freeze-validation.json"
            )
            if mutation_validation.get("status") != "PROPOSED" or not mutation_validation.get("freeze_valid"):
                raise AssertionError(f"Mutated experiment did not validate its frozen spec: {mutation_validation}")
            mutation_command = mutation_common + [
                "--require-frozen",
                "--output", ".audit/p1-reentrancy-acceptance/mutation-control.json",
            ]
            mutation_execution = subprocess.run(
                mutation_command,
                cwd=mutation_root,
                env=mutation_env,
                text=True,
                capture_output=True,
                timeout=900,
                check=False,
            )
            mutation_log = (
                "--- stdout ---\\n" + (mutation_execution.stdout or "") +
                "\\n--- stderr ---\\n" + (mutation_execution.stderr or "")
            )
            (evidence_root / "mutation-command.log").write_text(
                mutation_log, encoding="utf-8"
            )
            mutation_report_path = (
                mutation_root / ".audit" / "p1-reentrancy-acceptance" / "mutation-control.json"
            )
            if not mutation_report_path.is_file():
                mutation_failure = {
                    "status": "BLOCKED",
                    "reason_code": "mutation_report_missing",
                    "family": "reentrancy",
                    "cli_exit_code": mutation_execution.returncode,
                    "cli_output_tail": mutation_log[-12000:],
                }
                (evidence_root / "mutation-failure.json").write_text(
                    json.dumps(mutation_failure, indent=2, sort_keys=True),
                    encoding="utf-8",
                )
                raise AssertionError(
                    "Mutation control did not produce a machine-readable report; see mutation-failure.json."
                )
            mutation_report = read_json(mutation_report_path)
            # Preserve the complete evidence before asserting, even when the gate
            # fails. The temporary mutation workspace is deleted on context exit.
            diagnostic_files = [
                (
                    mutation_manifest_path,
                    evidence_root / "mutation-control.json",
                ),
                (
                    mutation_root / ".audit" / "godmode" / "mutation.freeze.json",
                    evidence_root / "mutation.freeze.json",
                ),
                (
                    mutation_root / ".audit" / "p1-reentrancy-acceptance" / "mutation-freeze-validation.json",
                    evidence_root / "mutation-freeze-validation.json",
                ),
                (
                    mutation_root / ".audit" / "p1-reentrancy-acceptance" / "mutation-control.json",
                    evidence_root / "mutation-control-report.json",
                ),
                (
                    mutation_root / ".audit" / "godmode" / "mutation-control-state-diff.json",
                    evidence_root / "mutation-control-state-diff.json",
                ),
                (
                    mutation_root / ".audit" / "godmode" / "mutation-attack-state-diff.json",
                    evidence_root / "mutation-attack-state-diff.json",
                ),
            ]
            for source, destination in diagnostic_files:
                if source.is_file():
                    shutil.copy2(source, destination)

            mutation_rows = mutation_report.get("runs") or {}
            control_metric = (mutation_rows.get("control") or {}).get("metric")
            attack_metric = (mutation_rows.get("attack") or {}).get("metric")
            mutation_killed = (
                mutation_execution.returncode == 1
                and mutation_report.get("status") == "REJECTED"
                and mutation_report.get("reason_code") == "control_passed"
                and mutation_report.get("control_delta") == 0
                and mutation_report.get("execution_attempted") is True
                and mutation_report.get("attack_metric_kind") == "forge_trace_storage_uint256_delta"
                and control_metric == 0
                and attack_metric == 0
                and (mutation_report.get("metric_evidence") or {}).get("control", {}).get("delta") == 0
                and (mutation_report.get("metric_evidence") or {}).get("attack", {}).get("delta") == 0
            )
            mutation_rows = mutation_report.get("runs") or {}
            for scenario, expected_calls in (("control", 1), ("attack", 2)):
                row = mutation_rows.get(scenario) or {}
                observed_calls = [
                    item for item in (row.get("call_trace") or [])
                    if str(item.get("to") or "").lower() == mutation_vault.lower()
                ]
                if len(observed_calls) != expected_calls:
                    mutation_killed = False
            if not mutation_killed:
                evidence_incomplete = (
                    mutation_report.get("status") == "UNPROVEN"
                    or any((mutation_rows.get(scenario) or {}).get("trace_error")
                           for scenario in ("control", "attack"))
                    or control_metric is None
                    or attack_metric is None
                )
                mutation_failure = {
                    "status": "BLOCKED",
                    "reason_code": (
                        "mutation_evidence_incomplete" if evidence_incomplete
                        else "mutation_not_killed"
                    ),
                    "family": "reentrancy",
                    "mutation": "move credit[msg.sender] = 0 before the external payout call",
                    "cli_exit_code": mutation_execution.returncode,
                    "observed_status": mutation_report.get("status"),
                    "observed_reason_code": mutation_report.get("reason_code"),
                    "rejection_codes": mutation_report.get("rejection_codes"),
                    "control_delta": mutation_report.get("control_delta"),
                    "attack_metric": mutation_report.get("attack_metric"),
                    "attack_metric_kind": mutation_report.get("attack_metric_kind"),
                    "metric_evidence": mutation_report.get("metric_evidence"),
                    "control_metric": control_metric,
                    "attack_metric_value": attack_metric,
                    "reasons": mutation_report.get("reasons"),
                    "scenario_errors": {
                        scenario: (mutation_rows.get(scenario) or {}).get("trace_error")
                        for scenario in ("control", "attack")
                    },
                }
                print(json.dumps({"mutation_failure": mutation_failure}, indent=2, sort_keys=True))
                (evidence_root / "mutation-failure.json").write_text(
                    json.dumps(mutation_failure, indent=2, sort_keys=True),
                    encoding="utf-8",
                )
                raise AssertionError(
                    "The checks-effects-interactions mutation was not proven killed; "
                    "inspect mutation-failure.json and the preserved trace/report artifacts."
                )
            # A separate signed transaction proves local net profitability after
            # actual receipt gas. The proof axis stays OBSERVED because this target
            # is a fixture, not an independently authenticated real deployment.
            reprove_fork_block = int(run(
                [cast, "block-number", "--rpc-url", RPC], root, env
            ).stdout.strip())
            # The replay helper must live inside the isolated fixture root so
            # lk reprove can inspect it, execute it, and include it in fidelity evidence.
            replay_helper = root / "scripts" / "p1_replay_attack.py"
            replay_helper.parent.mkdir(parents=True, exist_ok=True)
            replay_helper.write_text(
                """#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import subprocess
import sys


def main() -> int:
    if len(sys.argv) != 5:
        raise SystemExit("usage: p1_replay_attack.py ACTOR RPC_URL SENDER CAST_BIN")
    actor, rpc_url, sender, cast = sys.argv[1:]
    result = subprocess.run(
        [
            cast, "send", actor, "execute()",
            "--rpc-url", rpc_url,
            "--from", sender,
            "--unlocked",
            "--json",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        print(result.stdout, end="")
        print(result.stderr, file=sys.stderr, end="")
        return result.returncode
    try:
        receipt = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise SystemExit(f"cast send returned invalid JSON: {error}: {result.stdout[-2000:]}")
    tx_hash = receipt.get("transactionHash") or receipt.get("hash")
    if not isinstance(tx_hash, str) or re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash) is None:
        raise SystemExit(f"cast send omitted a valid transaction hash: {receipt}")
    print(f"LOWKEY_TRACE_TX_HASH {tx_hash}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
    """,
                encoding="utf-8",
            )
            replay_argv = [
                sys.executable, "scripts/p1_replay_attack.py", actor, RPC, owner, cast,
            ]
            reprove_command = [
                lk, "reprove", "src/ReentrancyFixture.sol",
                "--root", str(root),
                "--rpc-url", RPC,
                "--fork-block", str(reprove_fork_block),
                "--prior-cost-wei", str(prior_cost_wei),
                "--target-address", vault,
                "--profit-address", owner,
                "--profit-address", actor,
                "--family", "reentrancy",
                "--require-trace-storage",
                "--argv-json", json.dumps(replay_argv),
                "--support-file", "scripts/p1_replay_attack.py",
            ]
            reprove = run(reprove_command, root, env, timeout=900)
            reprove_report = read_json(root / ".audit" / "godmode" / "reprove.json")
            if reprove.returncode != 0:
                raise AssertionError(f"Funded local reproof failed: {reprove_report}\n{reprove.stdout[-8000:]}")
            reported_prior_cost = _hex_quantity(reprove_report.get("prior_cost_wei"), "reprove.prior_cost_wei")
            gross_delta = _hex_quantity(reprove_report.get("gross_balance_delta_wei"), "reprove.gross_balance_delta_wei")
            replay_gas_cost = _hex_quantity(reprove_report.get("gas_cost_wei"), "reprove.gas_cost_wei")
            reported_net = _hex_quantity(reprove_report.get("net_profit_wei"), "reprove.net_profit_wei")
            if reported_prior_cost != prior_cost_wei:
                raise AssertionError(
                    f"Reprove artifact prior cost {reported_prior_cost} does not match independently measured setup "
                    f"cost {prior_cost_wei}: {setup_cost_evidence}"
                )
            replay_gas_in_delta = reprove_report.get("gas_cost_in_portfolio_delta")
            if replay_gas_in_delta is not True:
                raise AssertionError(
                    "The replay gas payer is explicitly included in the attacker portfolio; "
                    "receipt gas must already be reflected in its measured balance delta."
                )
            reported_total_cost = _hex_quantity(reprove_report.get("total_cost_wei"), "reprove.total_cost_wei")
            if reported_total_cost != prior_cost_wei + replay_gas_cost:
                raise AssertionError(
                    "Reprove total-cost evidence does not equal measured setup costs plus actual replay receipt gas: "
                    f"artifact={reported_total_cost}, setup={prior_cost_wei}, replay_gas={replay_gas_cost}"
                )
            portfolio_rows = reprove_report.get("profit_addresses") or []
            portfolio_addresses = {
                str(row.get("address") or "").lower()
                for row in portfolio_rows if isinstance(row, dict)
            }
            if not {owner.lower(), actor.lower()} <= portfolio_addresses:
                raise AssertionError(
                    "Reprove portfolio must contain both the attacker gas payer and the contract receiving the payout: "
                    f"expected={[owner.lower(), actor.lower()]}, observed=sorted(portfolio_addresses)"
                )
            # The replay sender is in the portfolio, so its mined gas is already
            # reflected in gross_delta. Subtract only the prior setup outlays here.
            independently_expected_net = gross_delta - prior_cost_wei
            if reported_net != independently_expected_net:
                raise AssertionError(
                    f"Reprove net profit mismatch: artifact={reported_net}, independently recomputed="
                    f"{independently_expected_net}, gross_delta={gross_delta}, prior_cost={prior_cost_wei}, "
                    f"replay_gas={replay_gas_cost}, replay_gas_in_delta={replay_gas_in_delta}"
                )
            if reprove_report.get("legacy_status") != "LOCAL_PROFITABLE" or reported_net <= 0:
                raise AssertionError(
                    "Funded reproof did not demonstrate positive net profit after measured attacker setup costs "
                    f"and replay gas: {reprove_report}"
                )
            if replay_gas_cost <= 0:
                raise AssertionError("Local reproof did not record positive receipt-derived replay gas cost.")
            if not (reprove_report.get("storage_trace") or {}).get("slots"):
                raise AssertionError("Local reproof did not include prestateTracer-derived storage slots.")
            if (
                reprove_report.get("target_authenticity") != "unknown"
                or reprove_report.get("status") != "LOCAL_PROFITABLE"
                or reprove_report.get("proof_axes", {}).get("confirmation_eligible") is not False
            ):
                raise AssertionError(
                    "Fixture reproof must be LOCAL_PROFITABLE on the local execution axis, "
                    "while authenticity stays unknown and deployment confirmation remains ineligible."
                )

            shutil.copy2(manifest_path, evidence_root / "control.json")
            shutil.copy2(freeze_path, evidence_root / "control.freeze.json")
            shutil.copy2(root / ".audit" / "godmode" / "control-state-diff.json", evidence_root / "control-state-diff.json")
            shutil.copy2(root / ".audit" / "godmode" / "attack-state-diff.json", evidence_root / "attack-state-diff.json")
            shutil.copy2(root / ".audit" / "godmode" / "reprove.json", evidence_root / "reprove.json")
            shutil.copy2(root / ".audit" / "p1-reentrancy-acceptance" / "paired-control.json", evidence_root / "paired-control.json")
            shutil.copy2(root / ".audit" / "p1-reentrancy-acceptance" / "freeze-validation.json", evidence_root / "freeze-validation.json")
            shutil.copy2(root / ".audit" / "p1-reentrancy-acceptance" / "tampered-validation.json", evidence_root / "tampered-validation.json")

            report = {
                "status": "PASS",
                "source_sha": source_sha,
                "installed_git_sha": installed_sha,
                "workflow_run_id": os.environ.get("GITHUB_RUN_ID"),
                "managed_network": {
                    "session_id": lab.session_id,
                    "rpc_url": lab.rpc_url,
                    "chain_id": 31337,
                    "process_owned": True,
                    "rpc_healthy": True,
                    "genesis_match": True,
                },
                "vault": vault,
                "attacker": actor,
                "fork_block": fork_block,
                "reprove_fork_block": reprove_fork_block,
                "forge_pair": {
                    "status": paired_report.get("status"),
                    "state_diff_pair_verified": paired_report.get("state_diff_pair_verified"),
                    "control_delta": paired_report.get("control_delta"),
                    "call_counts": {"control": 1, "attack": 2},
                    "control_storage_accesses": len(rows["control"]["derived_storage_accesses"]),
                    "attack_storage_accesses": len(rows["attack"]["derived_storage_accesses"]),
                    "economic_reproof_required": paired_report.get("economic_reproof_required"),
                },
                "negative_acceptance": {
                    "inadequate_control": {
                        "status": weak_report.get("status"),
                        "reason_code": weak_report.get("reason_code"),
                        "control_delta": weak_report.get("control_delta"),
                        "rejected": weak_execution.returncode == 1,
                    },
                    "empty_trace": {
                        "status": empty_report.get("status"),
                        "reason_code": empty_report.get("reason_code"),
                        "empty_trace_scenarios": empty_report.get("empty_trace_scenarios"),
                        "rejected": empty_execution.returncode == 1,
                    },
                },
                "freeze_validation": {
                    "valid_status": valid_report.get("status"),
                    "tampered_status": tamper_report.get("status"),
                    "tampered_reason_codes": tamper_report.get("rejection_codes"),
                    "execution_attempted_after_tamper": tamper_report.get("execution_attempted"),
                },
                "mutation": {
                    "status": mutation_report.get("status"),
                    "reason_code": mutation_report.get("reason_code"),
                    "control_delta": mutation_report.get("control_delta"),
                    "execution_verified": mutation_killed,
                    "mutation": "checks-effects-interactions: credit cleared before external call",
                },
                "anvil_reproof": {
                    "legacy_status": reprove_report.get("legacy_status"),
                    "proof_status": reprove_report.get("status"),
                    "net_profit_wei": reprove_report.get("net_profit_wei"),
                    "gross_balance_delta_wei": reprove_report.get("gross_balance_delta_wei"),
                    "prior_cost_wei": reprove_report.get("prior_cost_wei"),
                    "gas_cost_wei": reprove_report.get("gas_cost_wei"),
                    "gas_cost_in_portfolio_delta": reprove_report.get("gas_cost_in_portfolio_delta"),
                    "independently_recomputed_net_profit_wei": independently_expected_net,
                    "setup_costs": setup_cost_evidence,
                    "trace_storage_slots": len((reprove_report.get("storage_trace") or {}).get("slots") or []),
                    "target_authenticity": reprove_report.get("target_authenticity"),
                },
            }
            (evidence_root / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
