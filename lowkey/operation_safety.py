"""Shared operation-impact classification and high-impact confirmation policy.

The classifier is deliberately conservative: only a positively identified
loopback RPC is treated as local chain state. A private IP, chain ID 31337,
endpoint name, or missing network metadata is not enough to call a network local.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any, Callable

LEVELS = {
    1: "READ-ONLY",
    2: "LOCAL FILESYSTEM CHANGE",
    3: "LOCAL CHAIN STATE CHANGE",
    4: "EXTERNAL OR UNVERIFIED CHAIN STATE CHANGE",
}


def _host_from_rpc(rpc_url: Any) -> str | None:
    value = str(rpc_url or "").strip()
    if not value:
        return None
    parsed = urlsplit(value if "://" in value else "//" + value)
    return parsed.hostname.lower().rstrip(".") if parsed.hostname else None


def is_loopback_rpc(rpc_url: Any) -> bool:
    """Return true only for localhost or an IP address in the loopback range."""
    host = _host_from_rpc(rpc_url)
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


_RPC_STATE_CHANGE_METHODS = {
    "eth_sendtransaction", "eth_sendrawtransaction",
    "anvil_snapshot", "anvil_impersonateaccount", "anvil_stopimpersonatingaccount",
    "anvil_setbalance", "anvil_setcode", "anvil_setnonce", "anvil_setstorageat",
    "anvil_reset", "anvil_loadstate", "anvil_setautomine", "anvil_setintervalmining",
    "anvil_setnextblockbasefeepergas", "anvil_setblockgaslimit", "anvil_setcoinbase",
    "anvil_setprevrandao", "anvil_mine", "anvil_setblocktimestampinterval",
    "anvil_removetimestampinterval", "evm_snapshot", "evm_revert", "evm_increasetime", "evm_mine",
    "evm_setnextblocktimestamp", "evm_setnextblockbasefeepergas", "evm_setaccountbalance",
    "evm_setaccountcode", "evm_setaccountnonce", "evm_setaccountstorageat",
    "hardhat_impersonateaccount", "hardhat_stopimpersonatingaccount", "hardhat_setbalance",
    "hardhat_setcode", "hardhat_setnonce", "hardhat_setstorageat", "hardhat_reset",
    "hardhat_mine", "hardhat_setnextblockbasefeepergas", "hardhat_setcoinbase",
}
_RPC_LOCAL_NODE_MUTATIONS = {
    "anvil_snapshot", "anvil_impersonateaccount", "anvil_stopimpersonatingaccount", "anvil_setbalance",
    "anvil_setcode", "anvil_setnonce", "anvil_setstorageat", "anvil_reset",
    "anvil_loadstate", "anvil_setautomine", "anvil_setintervalmining",
    "anvil_setnextblockbasefeepergas", "anvil_setblockgaslimit", "anvil_setcoinbase",
    "anvil_setprevrandao", "anvil_mine", "anvil_setblocktimestampinterval",
    "anvil_removetimestampinterval", "evm_snapshot", "evm_revert", "evm_increasetime", "evm_mine",
    "evm_setnextblocktimestamp", "evm_setnextblockbasefeepergas", "evm_setaccountbalance",
    "evm_setaccountcode", "evm_setaccountnonce", "evm_setaccountstorageat",
    "hardhat_impersonateaccount", "hardhat_stopimpersonatingaccount", "hardhat_setbalance",
    "hardhat_setcode", "hardhat_setnonce", "hardhat_setstorageat", "hardhat_reset",
    "hardhat_mine", "hardhat_setnextblockbasefeepergas", "hardhat_setcoinbase",
}


_RPC_READ_ONLY_METHODS = {
    "web3_clientversion", "net_version", "eth_chainid", "eth_blocknumber",
    "eth_getbalance", "eth_getcode", "eth_getstorageat", "eth_gettransactioncount",
    "eth_getblockbyhash", "eth_getblockbynumber", "eth_gettransactionbyhash",
    "eth_gettransactionreceipt", "eth_getlogs", "eth_call", "eth_estimategas",
    "eth_gasprice", "eth_maxpriorityfeepergas", "eth_feehistory", "eth_getproof",
    "eth_syncing", "eth_mining", "eth_hashrate", "eth_accounts", "eth_coinbase",
    "eth_getunclebyblockhashandindex", "eth_getunclebyblocknumberandindex",
    "eth_getunclecountbyblockhash", "eth_getunclecountbyblocknumber", "anvil_dumpstate",
    "anvil_nodeinfo", "hardhat_metadata", "hardhat_getchainid", "hardhat_getautomine",
    "eth_protocolversion", "eth_compiling", "debug_tracecall", "debug_tracetransaction",
    "trace_call", "trace_transaction", "trace_block", "trace_filter",
    "txpool_status", "txpool_content", "txpool_inspect",
}


def is_read_only_rpc_method(method: str | None) -> bool:
    return str(method or "").strip().casefold() in _RPC_READ_ONLY_METHODS


def is_state_changing_rpc_method(method: str | None) -> bool:
    """Whether a JSON-RPC method can mutate chain state or node execution context."""
    return str(method or "").strip().casefold() in _RPC_STATE_CHANGE_METHODS


def is_managed_local_rpc_mutation_method(method: str | None) -> bool:
    """Whether a mutation is limited to a local Anvil/Hardhat execution node."""
    return str(method or "").strip().casefold() in _RPC_LOCAL_NODE_MUTATIONS


def rpc_method_impact(method: str | None) -> dict[str, Any]:
    """Describe the direct effects of a known state-changing RPC method."""
    normalized = str(method or "").strip().casefold()
    if normalized not in _RPC_STATE_CHANGE_METHODS:
        return {
            "execution_boundary": "UNKNOWN",
            "execution_mode": "UNKNOWN",
            "impact_categories": ["UNKNOWN_IMPACT"],
            "risk_attributes": ["UNKNOWN_IMPACT"],
            "classification": "UNKNOWN_OR_UNCLASSIFIED_RPC_METHOD",
        }
    if normalized in {"eth_sendtransaction", "eth_sendrawtransaction"}:
        return {
            "execution_boundary": "EXTERNAL_EVM",
            "execution_mode": "EXTERNAL_BROADCAST",
            "impact_categories": ["BLOCKCHAIN_STATE_MUTATION", "ASSET_MOVEMENT"],
            "risk_attributes": ["POTENTIALLY_IRREVERSIBLE", "VALUE_TRANSFERRING"],
            "classification": "TRANSACTION_BROADCAST",
        }
    return {
        "execution_boundary": "MANAGED_LOCAL_EVM",
        "execution_mode": "DESTRUCTIVE_ACTION" if normalized in {"anvil_reset", "hardhat_reset", "anvil_loadstate", "evm_revert"} else "ADMINISTRATIVE_ACTION",
        "impact_categories": ["BLOCKCHAIN_STATE_MUTATION", "CONFIGURATION_MUTATION", "PERMISSION_CHANGE"],
        "risk_attributes": ["PRIVILEGED", "POTENTIALLY_IRREVERSIBLE", "UNKNOWN_IMPACT"],
        "classification": "LOCAL_NODE_OR_CHAIN_STATE_MUTATION",
    }


def require_managed_local_evm(root: str | Path, rpc_url: str | None) -> tuple[bool, dict[str, Any], str | None]:
    """Prove a project-scoped Lowkey Anvil process and pinned RPC identity.

    Does not auto-select a session, start Anvil, infer trust from loopback, or
    persist raw endpoint credentials. The exact RPC must match the active or
    explicitly registered fixture session owned by this project.
    """
    value = str(rpc_url or "").strip().rstrip("/")
    if not value:
        return False, {}, "No RPC URL was supplied."
    try:
        if __package__:
            from .network_manager import NetworkManager
        else:
            from network_manager import NetworkManager
    except ImportError:
        return False, {}, "Lowkey network manager is unavailable."
    try:
        import shutil
        manager = NetworkManager(Path(root).expanduser().resolve(), shutil.which("anvil") or "anvil")
        registry = manager._read()
        active_id = str(registry.get("active_session_id") or "")
        fixture_id = str(registry.get("fixture_session_id") or "")
        accepted_ids = {item for item in (active_id, fixture_id) if item}
        candidate = None
        for record in manager.list():
            if str(record.get("id") or "") not in accepted_ids:
                continue
            if str(record.get("rpc") or "").rstrip("/").casefold() != value.casefold():
                continue
            checked = manager.status(str(record.get("name") or ""))
            if (
                isinstance(checked, dict)
                and checked.get("process_owned") is True
                and checked.get("status") == "running"
                and checked.get("rpc_healthy") is True
                and checked.get("identity_block_matches") is True
            ):
                candidate = checked
                break
        if candidate is None:
            return False, {
                "identity_verified": False,
                "managed_session_verified": False,
                "execution_boundary": "UNKNOWN",
                "rpc_host": _host_from_rpc(value),
            }, "The endpoint is not the active/fixture process-owned Lowkey Anvil session for this project, or its RPC identity check failed."
        chain_id = _safe_optional_int(candidate.get("chain_id"))
        identity_hash = str(candidate.get("identity_block_hash") or candidate.get("genesis_hash") or "").lower()
        identity = identify_network(
            value,
            chain_id=chain_id,
            genesis_hash=identity_hash,
            managed_session={
                "id": candidate.get("id"),
                "rpc": candidate.get("rpc"),
                "chain_id": chain_id,
                "genesis_hash": candidate.get("genesis_hash") or identity_hash,
                "identity_block_hash": candidate.get("identity_block_hash") or identity_hash,
                "identity_block_matches": candidate.get("identity_block_matches") is True,
                "rpc_healthy": candidate.get("rpc_healthy") is True,
                "process_owned": candidate.get("process_owned") is True,
            },
        )
        identity.update({
            "managed_session_id": candidate.get("id"),
            "managed_session_name": candidate.get("name"),
            "identity_block_hash": identity_hash,
            "identity_block_number": candidate.get("identity_block_number"),
            "process_pid": candidate.get("pid"),
            "process_start_ticks": candidate.get("process_start_ticks"),
            "process_executable": candidate.get("process_executable"),
            "project_id": candidate.get("project_id"),
            "identity_source": "LOWKEY_PROJECT_NETWORK_MANAGER",
        })
        if not identity.get("managed_session_verified"):
            return False, identity, "Lowkey's process/session metadata and live RPC identity did not reconcile."
        return True, identity, None
    except Exception as error:
        return False, {
            "identity_verified": False,
            "managed_session_verified": False,
            "execution_boundary": "UNKNOWN",
            "rpc_host": _host_from_rpc(value),
        }, f"Managed network identity could not be independently verified ({type(error).__name__}: {error})."


def classify_operation(
    operation: str,
    *,
    rpc_url: str | None = None,
    network: dict[str, Any] | None = None,
    execution_boundary: str | None = None,
    execution_mode: str | None = None,
    impact_categories: list[str] | tuple[str, ...] | None = None,
    risk_attributes: list[str] | tuple[str, ...] | None = None,
    irreversible: bool | None = None,
    value_wei: int | str | None = None,
    asset_movement: bool | None = None,
    changes_upgrade_authority: bool | None = None,
    changes_ownership_or_roles: bool | None = None,
    remote_service_mutation: bool | None = None,
) -> dict[str, Any]:
    """Classify independent operation dimensions, preserving legacy fields.

    An unverified RPC is never treated as a managed local EVM merely because it
    uses loopback, a private address, or a familiar chain ID. Callers must attach
    a verified managed-session identity to receive the local-EVM boundary.
    """
    kind = str(operation or "").strip().lower().replace("_", "-")
    network = network if isinstance(network, dict) else {}
    loopback = is_loopback_rpc(rpc_url)
    identity_verified = bool(network.get("identity_verified"))
    managed = bool(network.get("managed_session_verified"))

    known_read = {"read", "read-only", "proxy-inspection"}
    rpc_reads = {"rpc-read", "external-network-read"}
    contract_reads = {"contract-call", "eth-call", "call"}
    local_simulations = {"simulation", "local-simulation", "simulate-local"}
    external_simulations = {"external-simulation", "simulate-external"}
    filesystem_changes = {"filesystem", "filesystem-write", "local-file-write", "generated-test", "evidence-write"}
    config_changes = {"configuration-write", "network-config", "actor-config", "wallet-config"}
    local_chain_changes = {"local-chain-write", "local-deployment", "local-transaction"}
    external_writes = {"chain-write", "contract-send", "deployment", "broadcast", "transaction", "external-broadcast"}
    administrative = {"admin", "administrative", "privileged", "permission-change", "role-change", "upgrade"}
    destructive = {"destructive", "irreversible", "cleanup-destructive", "delete-remote"}

    boundary = execution_boundary
    mode = execution_mode
    impacts = list(dict.fromkeys(str(item).upper() for item in (impact_categories or [])))
    risks = list(dict.fromkeys(str(item).upper() for item in (risk_attributes or [])))
    if kind in known_read | rpc_reads | contract_reads:
        default_mode = "READ_ONLY"
        default_impacts = []
        default_risks = []
        legacy_level = 1
        operation_class = "EXTERNAL_NETWORK_READ" if kind in rpc_reads and rpc_url and not loopback else "READ_ONLY_OPERATION"
        reason = "This operation reads information or uses eth_call and does not submit a state-changing transaction."
    elif kind in local_simulations | external_simulations:
        default_mode = "SIMULATION"
        default_impacts = []
        default_risks = []
        legacy_level = 1
        operation_class = "EXTERNAL_NETWORK_SIMULATION" if (kind in external_simulations or (rpc_url and not loopback)) else "LOCAL_SIMULATION"
        reason = "This operation executes a simulation and does not submit a state-changing transaction."
    elif kind in filesystem_changes:
        default_mode = "LOCAL_STATE_CHANGE"
        default_impacts = ["FILESYSTEM_MUTATION"]
        default_risks = []
        legacy_level = 2
        operation_class = "LOCAL_FILESYSTEM_CHANGE"
        reason = "This operation writes or updates files on the local machine."
    elif kind in config_changes:
        default_mode = "ADMINISTRATIVE_ACTION"
        default_impacts = ["CONFIGURATION_MUTATION"]
        default_risks = ["PRIVILEGED"]
        legacy_level = 3
        operation_class = "CONFIGURATION_ADMINISTRATION"
        reason = "This operation changes Lowkey or project configuration."
    elif kind in local_chain_changes | external_writes:
        default_mode = "LOCAL_STATE_CHANGE" if managed else "EXTERNAL_BROADCAST"
        default_impacts = ["BLOCKCHAIN_STATE_MUTATION"]
        default_risks = []
        if managed:
            legacy_level = 3
            operation_class = "LOCAL_STATE_CHANGING_TRANSACTION"
            reason = "The RPC is bound to a process-owned, identity-verified Lowkey managed local EVM session."
        else:
            legacy_level = 4
            operation_class = "EXTERNAL_TRANSACTION_BROADCAST"
            reason = "The RPC is not bound to a process-owned, identity-verified Lowkey session; treat it as external or unknown."
    elif kind in administrative:
        default_mode = "ADMINISTRATIVE_ACTION"
        default_impacts = ["BLOCKCHAIN_STATE_MUTATION", "PERMISSION_CHANGE"]
        default_risks = ["PRIVILEGED", "CHANGES_AUTHORITY", "CHANGES_OWNERSHIP_OR_ROLES"]
        if kind == "upgrade":
            default_risks.append("CHANGES_UPGRADE_AUTHORITY")
        legacy_level = 3 if managed else 4
        operation_class = "ADMINISTRATIVE_OR_PRIVILEGED_OPERATION"
        reason = "This operation changes privileged configuration, permissions, or upgrade authority."
    elif kind in destructive:
        default_mode = "DESTRUCTIVE_ACTION"
        default_impacts = ["REMOTE_SERVICE_MUTATION"] if kind == "delete-remote" else ["FILESYSTEM_MUTATION"]
        default_risks = ["POTENTIALLY_IRREVERSIBLE"]
        legacy_level = 3 if managed else 4
        operation_class = "DESTRUCTIVE_OR_IRREVERSIBLE_OPERATION"
        reason = "This operation may irreversibly remove or invalidate data or state."
    else:
        default_mode = "UNKNOWN"
        default_impacts = ["UNKNOWN_IMPACT"]
        default_risks = ["UNKNOWN_IMPACT"]
        legacy_level = 4
        operation_class = "UNKNOWN_OR_UNCLASSIFIED_OPERATION"
        reason = "The operation kind/effects are not classified; assume the highest-impact boundary until reviewed."

    if not boundary:
        if kind in known_read:
            boundary = "LOCAL_PROCESS"
        elif kind in filesystem_changes | config_changes:
            boundary = "LOCAL_FILESYSTEM"
        elif kind in rpc_reads | contract_reads | local_simulations | external_simulations | local_chain_changes | external_writes | administrative:
            if managed:
                boundary = "MANAGED_LOCAL_EVM"
            elif rpc_url and not loopback:
                boundary = "EXTERNAL_EVM"
            elif rpc_url and loopback:
                boundary = "UNKNOWN"
            else:
                boundary = "UNKNOWN"
        elif kind in destructive:
            boundary = "EXTERNAL_SERVICE" if kind == "delete-remote" else "LOCAL_FILESYSTEM"
            if kind == "delete-remote" and "REMOTE_SERVICE_MUTATION" not in impacts:
                impacts.append("REMOTE_SERVICE_MUTATION")
        else:
            boundary = "UNKNOWN"
    if not mode:
        mode = default_mode
    if not impacts:
        impacts = default_impacts
    if not risks:
        risks = default_risks
    if irreversible is True and "POTENTIALLY_IRREVERSIBLE" not in risks:
        risks.append("POTENTIALLY_IRREVERSIBLE")
    if asset_movement is True and "ASSET_MOVEMENT" not in impacts:
        impacts.append("ASSET_MOVEMENT")
    if remote_service_mutation is True and "REMOTE_SERVICE_MUTATION" not in impacts:
        impacts.append("REMOTE_SERVICE_MUTATION")
    if changes_upgrade_authority is True:
        if "CHANGES_UPGRADE_AUTHORITY" not in risks:
            risks.append("CHANGES_UPGRADE_AUTHORITY")
        if "PERMISSION_CHANGE" not in impacts:
            impacts.append("PERMISSION_CHANGE")
    if changes_ownership_or_roles is True:
        if "CHANGES_OWNERSHIP_OR_ROLES" not in risks:
            risks.append("CHANGES_OWNERSHIP_OR_ROLES")
        if "PERMISSION_CHANGE" not in impacts:
            impacts.append("PERMISSION_CHANGE")
    if value_wei is not None:
        try:
            normalized_value = int(value_wei)
        except (TypeError, ValueError):
            normalized_value = None
        if normalized_value is None:
            if "UNKNOWN_IMPACT" not in risks:
                risks.append("UNKNOWN_IMPACT")
        elif normalized_value > 0:
            if "ASSET_MOVEMENT" not in impacts:
                impacts.append("ASSET_MOVEMENT")
            if "VALUE_TRANSFERRING" not in risks:
                risks.append("VALUE_TRANSFERRING")
    if irreversible is False:
        risks = [risk for risk in risks if risk != "POTENTIALLY_IRREVERSIBLE"]

    # High-impact operations remain gated even when a managed local network is
    # verified; the caller may render a less intrusive local confirmation.
    external_boundary = boundary in {"EXTERNAL_EVM", "EXTERNAL_SERVICE", "UNKNOWN"}
    broadcast_mode = mode in {"EXTERNAL_BROADCAST", "LOCAL_STATE_CHANGE", "ADMINISTRATIVE_ACTION", "DESTRUCTIVE_ACTION", "UNKNOWN"} or "BLOCKCHAIN_STATE_MUTATION" in impacts or "REMOTE_SERVICE_MUTATION" in impacts
    high_impact = bool(
        "UNKNOWN_IMPACT" in impacts
        or "UNKNOWN_IMPACT" in risks
        or (external_boundary and broadcast_mode)
        or mode in {"ADMINISTRATIVE_ACTION", "DESTRUCTIVE_ACTION"}
    )
    if external_boundary and broadcast_mode:
        legacy_level = 4
    return {
        "level": legacy_level,
        "label": LEVELS.get(legacy_level, LEVELS[4]),
        "operation_class": operation_class,
        "scope": boundary.lower().replace("_", "-"),
        "operation": kind,
        "execution_boundary": boundary,
        "execution_mode": mode,
        "impact_categories": impacts,
        "risk_attributes": risks,
        "irreversible": "POTENTIALLY_IRREVERSIBLE" in risks,
        "privileged": "PRIVILEGED" in risks,
        "value_transferring": "VALUE_TRANSFERRING" in risks,
        "changes_upgrade_authority": "CHANGES_UPGRADE_AUTHORITY" in risks,
        "changes_ownership_or_roles": "CHANGES_OWNERSHIP_OR_ROLES" in risks,
        "network_identity_verified": identity_verified,
        "managed_session_verified": managed,
        "rpc_host": _host_from_rpc(rpc_url),
        "rpc_is_loopback": loopback if rpc_url else False,
        "chain_id": network.get("chain_id"),
        "network_name": network.get("name"),
        "session_id": network.get("id"),
        "network_identity": network.get("identity_fingerprint"),
        "reason": reason,
        "requires_confirmation": high_impact,
        "requires_typed_external_confirmation": high_impact and external_boundary and broadcast_mode,
    }


def _normalized_rpc_identity(rpc_url: str | None) -> dict[str, Any]:
    value = str(rpc_url or "").strip()
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = (parsed.hostname or "").lower().rstrip(".")
        scheme = (parsed.scheme or "http").lower()
        port = parsed.port
        # Route identity includes userinfo and query parameters because providers
        # can route different credentials/projects to different networks. Only the
        # one-way digest is retained; raw credentials are never returned/logged.
        endpoint_material = {
            "scheme": scheme,
            "host": host,
            "port": port,
            "username": parsed.username,
            "password": parsed.password,
            "path": parsed.path or "",
            "query": parsed.query,
        }
        endpoint = json.dumps(endpoint_material, sort_keys=True, separators=(",", ":"))
    except ValueError:
        host, endpoint = "", ""
    return {
        "host": host or None,
        "endpoint_fingerprint": hashlib.sha256(endpoint.encode("utf-8")).hexdigest() if endpoint else None,
    }


def identify_network(
    rpc_url: str | None,
    *,
    chain_id: int | None,
    genesis_hash: str | None,
    managed_session: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a privacy-safe network identity; managed means process and block identity both match."""
    rpc = _normalized_rpc_identity(rpc_url)
    genesis = str(genesis_hash or "").lower()
    valid_genesis = bool(len(genesis) == 66 and genesis.startswith("0x") and all(ch in "0123456789abcdef" for ch in genesis[2:]))
    session = managed_session if isinstance(managed_session, dict) else {}
    matches_managed = bool(
        session
        and session.get("process_owned") is True
        and session.get("identity_block_matches") is True
        and session.get("rpc_healthy") is True
        and str(session.get("rpc") or "").rstrip("/").lower() == str(rpc_url or "").rstrip("/").lower()
        and _safe_optional_int(session.get("chain_id")) == _safe_optional_int(chain_id)
        and str(session.get("genesis_hash") or session.get("identity_block_hash") or "").lower() == genesis
        and valid_genesis
    )
    payload = {
        "chain_id": _safe_optional_int(chain_id),
        "genesis_hash": genesis if valid_genesis else None,
        "endpoint_fingerprint": rpc["endpoint_fingerprint"],
        "managed_session_id": str(session.get("id")) if matches_managed else None,
    }
    verified = bool(
        payload["chain_id"] is not None and payload["chain_id"] > 0
        and valid_genesis and payload["endpoint_fingerprint"]
    )
    payload["identity_fingerprint"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest() if verified else None
    payload.update({
        "rpc_host": rpc["host"],
        "identity_verified": verified,
        "managed_session_verified": matches_managed,
        "execution_boundary": "MANAGED_LOCAL_EVM" if matches_managed else (
            "EXTERNAL_EVM" if rpc["host"] and not is_loopback_rpc(rpc_url) else "UNKNOWN"
        ),
    })
    return payload


def _safe_optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def build_transaction_intent(
    *,
    network_identity: dict[str, Any],
    sender: str | None,
    destination: str | None,
    value_wei: int | str | None,
    calldata: str,
    function_signature: str | None = None,
    operation_type: str = "CONTRACT_SEND",
    execution_parameters: dict[str, Any] | None = None,
    additional_arguments: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Build a canonical, secret-free digest of the full transaction execution intent."""
    calldata_value = str(calldata or "0x").lower()
    if not (calldata_value.startswith("0x") and len(calldata_value[2:]) % 2 == 0 and all(ch in "0123456789abcdef" for ch in calldata_value[2:])):
        raise ValueError("calldata must be valid even-length hexadecimal data")
    sender_value = str(sender or "").lower()
    destination_value = str(destination or "").lower()
    if sender_value and not (sender_value.startswith("0x") and len(sender_value) == 42):
        raise ValueError("sender must be a 20-byte hex address or unknown")
    if destination_value and not (destination_value.startswith("0x") and len(destination_value) == 42):
        raise ValueError("destination must be a 20-byte hex address or unknown")
    try:
        parsed_value = int(value_wei) if value_wei is not None else 0
    except (TypeError, ValueError):
        raise ValueError("value_wei must be an integer quantity")
    if parsed_value < 0:
        raise ValueError("value_wei cannot be negative")
    network = dict(network_identity or {})
    if not network.get("identity_verified"):
        raise ValueError("network identity is not verified")
    canonical = {
        "network_identity": network.get("identity_fingerprint"),
        "chain_id": network.get("chain_id"),
        "genesis_hash": network.get("genesis_hash"),
        "managed_session_id": network.get("managed_session_id"),
        "rpc_endpoint_fingerprint": network.get("endpoint_fingerprint"),
        "sender": sender_value or None,
        "destination": destination_value or None,
        "value_wei": str(parsed_value),
        "calldata_sha256": hashlib.sha256(bytes.fromhex(calldata_value[2:])).hexdigest(),
        "function_signature": str(function_signature or "").strip() or None,
        "selector": calldata_value[:10] if len(calldata_value) >= 10 else None,
        "operation_type": str(operation_type or "UNKNOWN").upper(),
        "execution_parameters": dict(sorted((execution_parameters or {}).items())),
        "additional_arguments": list(additional_arguments or []),
    }
    digest = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    return {**canonical, "intent_sha256": digest}


def transaction_intent_matches(expected: dict[str, Any], actual: dict[str, Any]) -> bool:
    """Return true only when both canonical execution-intent digests match."""
    expected_hash = str((expected or {}).get("intent_sha256") or "")
    actual_hash = str((actual or {}).get("intent_sha256") or "")
    return bool(len(expected_hash) == 64 and expected_hash == actual_hash)


def render_operation_impact(impact: dict[str, Any]) -> str:
    level = int(impact.get("level") or 4)
    label = str(impact.get("label") or LEVELS.get(level, LEVELS[4]))
    context = []
    if impact.get("network_name"):
        context.append(str(impact["network_name"]))
    if impact.get("chain_id") is not None:
        context.append(f"chain {impact['chain_id']}")
    if impact.get("rpc_host"):
        context.append(str(impact["rpc_host"]))
    suffix = f" ({', '.join(context)})" if context else ""
    return (
        f"OPERATION IMPACT: LEVEL {level} — {label}{suffix}\n"
        f"  {impact.get('reason') or 'Review the operation boundary before continuing.'}"
    )


def external_confirmation_phrase(
    target: str | None,
    chain_id: Any = None,
    rpc_host: str | None = None,
    intent_sha256: str | None = None,
) -> str:
    chain = str(chain_id) if chain_id is not None else "UNKNOWN"
    host = str(rpc_host or "UNKNOWN-HOST").lower()
    address = str(target or "UNKNOWN")
    short = address[-6:].upper() if address != "UNKNOWN" else address
    digest = str(intent_sha256 or "")
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest.lower()):
        raise ValueError("a complete transaction-intent hash is required for external broadcast confirmation")
    return f"BROADCAST {chain} {host} {short} {digest[:12].upper()}"


def confirm_external_broadcast(
    impact: dict[str, Any],
    *,
    target: str | None,
    intent: dict[str, Any] | None = None,
    capture: bool = False,
    input_fn: Callable[[str], str] | None = None,
    output_fn: Callable[[str], Any] = print,
) -> bool:
    """Require a typed acknowledgement bound to the complete transaction intent."""
    if not impact.get("requires_typed_external_confirmation"):
        return True
    if capture:
        output_fn(
            "External broadcast blocked: captured/embedded operations cannot approve a high-impact transaction. "
            "Run the command interactively and complete the typed confirmation."
        )
        return False
    if not isinstance(intent, dict) or not intent.get("intent_sha256"):
        output_fn("External broadcast blocked: complete transaction intent could not be built. No transaction was submitted.")
        return False
    if not intent.get("network_identity") or not intent.get("sender") or not intent.get("destination"):
        output_fn("External broadcast blocked: network identity, sender, and destination must all be resolved. No transaction was submitted.")
        return False
    if impact.get("chain_id") is None or not impact.get("rpc_host"):
        output_fn(
            "External broadcast blocked: the RPC host or chain ID could not be verified. "
            "No transaction was submitted."
        )
        return False
    phrase = external_confirmation_phrase(
        target, impact.get("chain_id"), impact.get("rpc_host"), intent.get("intent_sha256")
    )
    output_fn("HIGH-IMPACT CONFIRMATION REQUIRED")
    output_fn("This transaction can change state outside a verified managed local lab.")
    output_fn("The acknowledgement is bound to network, sender, destination, value, calldata, and execution parameters.")
    output_fn(f"Function: {intent.get('function_signature') or 'raw/direct transfer'}")
    output_fn(f"Value: {intent.get('value_wei')} wei")
    output_fn(f"Calldata SHA-256: {intent.get('calldata_sha256')}")
    parameters = intent.get("execution_parameters")
    if isinstance(parameters, dict):
        visible_parameters = (
            ("gas_limit", "Gas limit"),
            ("gas_price", "Gas price / maximum fee per gas"),
            ("max_fee_per_gas", "Maximum fee per gas"),
            ("priority_gas_price", "Priority fee per gas"),
            ("max_priority_fee_per_gas", "Maximum priority fee per gas"),
            ("nonce", "Nonce"),
            ("chain", "Chain override"),
            ("blob_gas_price", "Blob gas price"),
            ("legacy", "Legacy transaction"),
        )
        for key, label in visible_parameters:
            if key in parameters and parameters[key] is not None:
                output_fn(f"{label}: {parameters[key]}")
    output_fn(f"Intent SHA-256: {intent.get('intent_sha256')}")
    output_fn(f"Type exactly: {phrase}")
    if input_fn is None:
        input_fn = input
    try:
        answer = input_fn("External broadcast confirmation: ").strip()
    except (EOFError, OSError):
        answer = ""
    if answer != phrase:
        output_fn("External broadcast cancelled. No transaction was submitted.")
        return False
    output_fn("External broadcast explicitly acknowledged for this exact transaction intent.")
    return True
