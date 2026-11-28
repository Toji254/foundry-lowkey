"""Evidence-aware protocol comprehension and workflow intelligence.

This module derives bounded investigation candidates from the source explorer model.
It deliberately does not infer transaction order, runtime success, or vulnerabilities
from static relationships.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from typing import Any


CALL_KINDS = {"CALLS", "LIBRARY_CALL", "EXTERNAL_CALL", "APPLIES_MODIFIER", "VIRTUAL_DISPATCH_CANDIDATE"}
TRAVERSABLE_CALL_KINDS = {"CALLS", "LIBRARY_CALL", "APPLIES_MODIFIER"}
STATE_READ_KINDS = {"READS", "READS_CONSTANT", "READS_IMMUTABLE", "TRANSIENT_READS"}
STATE_WRITE_KINDS = {"WRITES", "DELETES", "MUTATES", "TRANSIENT_WRITES", "TRANSIENT_DELETES", "INITIALIZES", "UNRESOLVED_MUTATION"}
STATE_KINDS = STATE_READ_KINDS | STATE_WRITE_KINDS | {"ALIASES_STORAGE", "UNRESOLVED_STORAGE"}
MAX_WORKFLOW_DEPTH = 14
MAX_WORKFLOW_FUNCTIONS = 180
MAX_PATH_CANDIDATES = 12
MAX_EVIDENCE_EDGES = 120


_ROLE_PROFILES = [
    {
        "id": "asset-custody",
        "label": "Asset custody and movement",
        "description": "Identifiers and linked operations suggest responsibility for receiving, holding, accounting for, or releasing assets.",
        "keywords": ("vault", "custody", "escrow", "deposit", "withdraw", "transfer", "token", "balance", "reserve"),
        "strong": ("vault", "custody", "escrow"),
    },
    {
        "id": "position-management",
        "label": "Position and order management",
        "description": "Identifiers suggest responsibility for creating, updating, closing, or managing user positions and orders.",
        "keywords": ("position", "order", "increase", "decrease", "open", "close", "execute", "updateposition"),
        "strong": ("positionmanager", "orderbook", "position"),
    },
    {
        "id": "pricing-oracle",
        "label": "Pricing and oracle inputs",
        "description": "Identifiers suggest that this component obtains, validates, or distributes price information.",
        "keywords": ("oracle", "price", "feed", "twap", "indexprice", "minprice", "maxprice", "aggregator"),
        "strong": ("oracle", "pricefeed", "priceoracle"),
    },
    {
        "id": "risk-liquidation",
        "label": "Risk and liquidation",
        "description": "Identifiers suggest responsibility for collateral checks, margin conditions, health calculations, or liquidation.",
        "keywords": ("liquidat", "collateral", "margin", "healthfactor", "risk", "maintenance", "solvency"),
        "strong": ("liquidat", "riskmanager"),
    },
    {
        "id": "credit-debt",
        "label": "Borrowing and debt",
        "description": "Identifiers suggest lending, borrowing, repayment, or debt accounting responsibilities.",
        "keywords": ("borrow", "repay", "debt", "loan", "lending", "interest", "credit"),
        "strong": ("lending", "borrow", "debt"),
    },
    {
        "id": "liquidity",
        "label": "Liquidity management",
        "description": "Identifiers suggest pool liquidity, share issuance, swaps, or liquidity accounting.",
        "keywords": ("liquidity", "pool", "swap", "mint", "burn", "lp", "reserves"),
        "strong": ("liquidity", "pool"),
    },
    {
        "id": "governance-access",
        "label": "Governance and privileged control",
        "description": "Identifiers suggest administrative, governance, authorization, pause, or upgrade responsibilities.",
        "keywords": ("owner", "admin", "governor", "governance", "role", "access", "permission", "pause", "upgrade", "config"),
        "strong": ("governor", "governance", "proxyadmin"),
    },
    {
        "id": "rewards",
        "label": "Rewards and incentives",
        "description": "Identifiers suggest staking, rewards, vesting, harvesting, or incentive distribution.",
        "keywords": ("reward", "claim", "stake", "harvest", "emission", "vesting", "distributor"),
        "strong": ("reward", "staking", "distributor"),
    },
    {
        "id": "cross-chain",
        "label": "Bridge and cross-chain messaging",
        "description": "Identifiers suggest bridge, messaging, relay, or cross-chain responsibilities.",
        "keywords": ("bridge", "messenger", "relay", "crosschain", "cross-chain", "l1", "l2", "message"),
        "strong": ("bridge", "messenger"),
    },
    {
        "id": "fees-accounting",
        "label": "Fees and protocol accounting",
        "description": "Identifiers suggest fee collection, funding, profit/loss, or protocol accounting responsibilities.",
        "keywords": ("fee", "funding", "accounting", "profit", "pnl", "reserve", "commission"),
        "strong": ("fee", "accounting", "funding"),
    },
]


def _stable_id(prefix: str, *parts: Any) -> str:
    payload = "|".join(str(part or "") for part in parts)
    return prefix + ":" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def _node_name(node: dict[str, Any] | None) -> str:
    if not node:
        return "Unknown item"
    return str(node.get("qualified_name") or node.get("label") or node.get("name") or node.get("id") or "Unknown item")


def _is_entrypoint(node: dict[str, Any]) -> bool:
    return bool(
        node.get("type") == "function"
        and (
            node.get("entrypoint") is True
            or node.get("visibility") in {"external", "public"}
            or node.get("special_function_kind") in {"fallback", "receive"}
        )
    )


def _is_excluded_source(node: dict[str, Any]) -> bool:
    path = str(node.get("file") or "").replace("\\", "/").casefold()
    parts = path.split("/")
    return bool(
        node.get("scope") == "support"
        or node.get("origin") == "third-party"
        or any(part in {"test", "tests", "script", "scripts", "mock", "mocks", "fixture", "fixtures"} for part in parts[:-1])
    )


def _edge_evidence(edge: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": edge.get("id"),
        "kind": edge.get("kind"),
        "resolution": edge.get("resolution"),
        "evidence": edge.get("evidence"),
        "file": edge.get("file") or "",
        "line": edge.get("line"),
        "detail": edge.get("detail") or "",
        "via": list(edge.get("via") or []),
    }


def _role_candidates(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_contract: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in nodes:
        owner = item.get("contract_id")
        if owner and item.get("id") != owner:
            by_contract[str(owner)].append(item)
    declarations = {
        str(item["id"]): item for item in nodes
        if item.get("type") == "declaration" and item.get("declaration_kind") != "interface"
    }
    candidates: dict[str, dict[str, Any]] = {}
    for contract_id, contract in declarations.items():
        owned = by_contract.get(contract_id, [])
        evidence_nodes = [contract] + [
            item for item in owned
            if item.get("type") in {"function", "modifier", "state"}
        ]
        identifier_text = " ".join(
            str(item.get(key) or "")
            for item in evidence_nodes
            for key in ("label", "name", "qualified_name", "type_text")
        ).casefold()
        matched = []
        for profile in _ROLE_PROFILES:
            hits = [word for word in profile["keywords"] if word.casefold() in identifier_text]
            strong = any(word.casefold() in str(contract.get("label") or "").casefold() for word in profile["strong"])
            if len(hits) >= 2 or strong:
                matched.append({
                    "id": profile["id"],
                    "label": profile["label"],
                    "description": profile["description"],
                    "match_count": len(hits),
                    "matched_terms": hits[:8],
                    "confidence": "INFERRED_FROM_IDENTIFIERS",
                    "contract_ids": [contract_id],
                    "evidence_node_ids": [item["id"] for item in evidence_nodes[:40]],
                })
        for role in matched:
            current = candidates.get(role["id"])
            if current is None:
                candidates[role["id"]] = role
            else:
                current["contract_ids"].append(contract_id)
                current["evidence_node_ids"].extend(role["evidence_node_ids"])
                current["matched_terms"] = sorted(set(current["matched_terms"]) | set(role["matched_terms"]))[:12]
                current["match_count"] += role["match_count"]
    for role in candidates.values():
        role["contract_ids"] = sorted(set(role["contract_ids"]))
        role["evidence_node_ids"] = list(dict.fromkeys(role["evidence_node_ids"]))[:80]
    return sorted(candidates.values(), key=lambda item: (-len(item["contract_ids"]), item["label"]))


def _authority_relationship_candidates(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Expose source modifier applications as cautious authorization candidates."""
    node_by_id = {str(item.get("id")): item for item in nodes if item.get("id")}
    modifier_ids = {
        node_id for node_id, node in node_by_id.items()
        if node.get("type") == "modifier" and not _is_excluded_source(node)
    }
    protected_function_ids = {
        node_id for node_id, node in node_by_id.items()
        if node.get("type") == "function" and not _is_excluded_source(node)
    }
    results = []
    for edge in edges:
        if edge.get("kind") != "APPLIES_MODIFIER":
            continue
        source_id, modifier_id = str(edge.get("source") or ""), str(edge.get("target") or "")
        if source_id not in protected_function_ids or modifier_id not in modifier_ids:
            continue
        modifier = node_by_id[modifier_id]
        name = str(modifier.get("name") or modifier.get("qualified_name") or modifier.get("label") or "")
        normalized = re.sub(r"[^a-z0-9]", "", name.casefold())
        if not re.search(r"^(only(owner|role|admin|guardian|authorized|governance)|auth|require(role|owner|admin)|restricted|when(paused|notpaused))", normalized):
            continue
        function = node_by_id[source_id]
        results.append({
            "id": _stable_id("authority-candidate", source_id, modifier_id, edge.get("id")),
            "kind": "AUTHORIZATION_MODIFIER_APPLICATION_CANDIDATE",
            "protected_function_id": source_id,
            "protected_function": _node_name(function),
            "modifier_id": modifier_id,
            "modifier_name": name,
            "contract_id": function.get("contract_id"),
            "file": edge.get("file") or modifier.get("file") or function.get("file") or "",
            "line": edge.get("line"),
            "edge_id": edge.get("id"),
            "evidence": edge.get("evidence") or "STATIC_SOURCE",
            "confidence": "SOURCE_MODIFIER_REFERENCE",
            "status": "AUTHORIZATION_CANDIDATE",
            "runtime_verified": False,
            "limitations": [
                "The source reference shows that the function applies a modifier; the modifier body and all authorization paths have not been proven here.",
                "The identifier is a heuristic label, not a verified authority or role mapping.",
            ],
        })
    results.sort(key=lambda item: (item["protected_function"].casefold(), item["modifier_name"].casefold(), item["id"]))
    return results[:500]


def _source_position(edge: dict[str, Any]) -> tuple[str, int | None, int | None]:
    details = edge.get("details") if isinstance(edge.get("details"), dict) else {}
    source = details.get("source") if isinstance(details.get("source"), dict) else {}
    try:
        line = int(source.get("line") if source.get("line") is not None else edge.get("line"))
    except (TypeError, ValueError):
        line = None
    try:
        column = int(source.get("column")) if source.get("column") is not None else None
    except (TypeError, ValueError):
        column = None
    return str(edge.get("file") or source.get("file") or ""), line, column


def _asset_flow_records(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize explicit source asset edges separately from token permission calls."""
    node_by_id = {str(item.get("id")): item for item in nodes if item.get("id")}
    writes_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if edge.get("kind") in STATE_WRITE_KINDS:
            writes_by_function[str(edge.get("source") or "")].append(edge)
    flows = []
    permissions = []
    approval_flow_sources = {
        str(edge.get("source") or "")
        for edge in edges
        if edge.get("kind") == "ASSET_FLOW" and edge.get("status") == "APPROVAL_ATTEMPT"
    }
    for edge in edges:
        kind = str(edge.get("kind") or "")
        if kind == "EXTERNAL_CALL":
            method = str(edge.get("method") or "").strip()
            if (
                method in {"approve", "increaseAllowance", "decreaseAllowance", "permit", "approveWithAuthorization"}
                and str(edge.get("source") or "") not in approval_flow_sources
            ):
                source = node_by_id.get(str(edge.get("source") or ""), {})
                permissions.append({
                    "id": _stable_id("token-permission-candidate", edge.get("id")),
                    "kind": "TOKEN_PERMISSION_ATTEMPT_CANDIDATE",
                    "function_id": edge.get("source"),
                    "function": _node_name(source),
                    "contract_id": source.get("contract_id"),
                    "token_target_id": edge.get("target"),
                    "method": method,
                    "resolution": edge.get("resolution") or "UNKNOWN",
                    "file": edge.get("file") or "",
                    "line": edge.get("line"),
                    "edge_id": edge.get("id"),
                    "evidence": edge.get("evidence") or "STATIC_SOURCE",
                    "confidence": "SOURCE_CALL_ATTEMPT",
                    "status": "PERMISSION_CALL_CANDIDATE_NOT_RUNTIME_VERIFIED",
                    "runtime_verified": False,
                    "limitations": [
                        "A source call to an allowance/permit method does not prove it succeeded or establish the resulting allowance.",
                        "The target token implementation and exact authorization semantics may remain unresolved.",
                    ],
                })
            continue
        if kind != "ASSET_FLOW":
            continue
        source = node_by_id.get(str(edge.get("source") or ""), {})
        status = str(edge.get("status") or "UNKNOWN")
        method = str(edge.get("method") or "").strip()
        source_operation = str(edge.get("operation_kind") or "")
        if status == "APPROVAL_ATTEMPT":
            permissions.append({
                "id": _stable_id("token-permission-attempt", edge.get("id")),
                "kind": "TOKEN_PERMISSION_ATTEMPT_CANDIDATE",
                "function_id": edge.get("source"),
                "function": _node_name(source),
                "contract_id": source.get("contract_id"),
                "token_handle_expression": edge.get("token") or edge.get("target_expression") or None,
                "token_target_id": edge.get("target"),
                "method": edge.get("method") or "approve",
                "operation_kind": source_operation or "TOKEN_APPROVAL",
                "token_standard": edge.get("token_standard") or edge.get("asset") or "UNKNOWN",
                "spender_expression": edge.get("spender") or None,
                "amount_expression": edge.get("amount") or None,
                "token_id_expression": edge.get("token_id") or None,
                "approved_expression": edge.get("approved") or None,
                "native_call_value": edge.get("native_value") or None,
                "resolution": edge.get("resolution") or "UNKNOWN",
                "file": edge.get("file") or "",
                "line": edge.get("line"),
                "edge_id": edge.get("id"),
                "evidence": edge.get("evidence") or "STATIC_SOURCE",
                "confidence": "SOURCE_ALLOWANCE_ATTEMPT",
                "status": "PERMISSION_CALL_CANDIDATE_NOT_RUNTIME_VERIFIED",
                "runtime_verified": False,
                "limitations": [
                    "This source operation attempts to set or change spending permission; it is not a token balance transfer.",
                    "It does not prove the token accepted the call or establish the resulting allowance.",
                    "The deployed token identity and authorization semantics may remain unresolved.",
                ],
            })
        target = node_by_id.get(str(edge.get("target") or ""), {})
        is_transfer_attempt = status in {"TRANSFER_ATTEMPT", "CREATION_VALUE_ATTEMPT", "SELF_VALUE_CALL_ATTEMPT", "FORK_SEMANTIC_DEPENDENT"}
        if status == "APPROVAL_ATTEMPT":
            operation_kind = {
                "TOKEN_APPROVAL": "TOKEN_APPROVAL_ATTEMPT",
                "NFT_APPROVAL": "NFT_APPROVAL_ATTEMPT",
                "NFT_OPERATOR_APPROVAL": "NFT_OPERATOR_APPROVAL_ATTEMPT",
            }.get(source_operation, "TOKEN_APPROVAL_ATTEMPT")
        elif status == "MINT_ATTEMPT":
            operation_kind = source_operation + "_ATTEMPT" if source_operation else "TOKEN_MINT_ATTEMPT"
        elif status == "BURN_ATTEMPT":
            operation_kind = source_operation + "_ATTEMPT" if source_operation else "TOKEN_BURN_ATTEMPT"
        elif status == "CAPABILITY":
            operation_kind = "PAYABLE_ENTRYPOINT_CAPABILITY"
        elif status == "VALUE_USAGE":
            operation_kind = "NATIVE_VALUE_USAGE"
        elif source_operation == "ERC721_TRANSFER":
            operation_kind = "ERC721_TRANSFER_ATTEMPT"
        elif source_operation == "ERC1155_TRANSFER":
            operation_kind = "ERC1155_TRANSFER_ATTEMPT"
        elif source_operation == "ERC1155_BATCH_TRANSFER":
            operation_kind = "ERC1155_BATCH_TRANSFER_ATTEMPT"
        elif method in {"transfer", "transferFrom", "safeTransfer", "safeTransferFrom"}:
            operation_kind = "TOKEN_TRANSFER_ATTEMPT"
        elif method in {"mint", "_mint", "safeMint"}:
            operation_kind = "TOKEN_MINT_CALL_ATTEMPT"
        elif method in {"burn", "_burn", "burnFrom"}:
            operation_kind = "TOKEN_BURN_CALL_ATTEMPT"
        elif status == "CREATION_VALUE_ATTEMPT":
            operation_kind = "NATIVE_VALUE_CONTRACT_CREATION_ATTEMPT"
        elif status == "SELF_VALUE_CALL_ATTEMPT":
            operation_kind = "NATIVE_VALUE_SELF_CALL_ATTEMPT"
        elif status == "FORK_SEMANTIC_DEPENDENT":
            operation_kind = "NATIVE_BALANCE_DESTRUCTION_ATTEMPT"
        else:
            operation_kind = "ASSET_FLOW_CANDIDATE"
        write_edges = writes_by_function.get(str(edge.get("source") or ""), [])
        accounting_edges = [
            item for item in write_edges
            if any(term in str(item.get("variable") or item.get("access_path") or item.get("target") or "").casefold()
                   for term in ("balance", "share", "supply", "debt", "collateral", "reserve", "fee", "total", "accounting", "claim", "reward", "credit"))
        ]
        file_name, line, column = _source_position(edge)
        flows.append({
            "id": _stable_id("asset-flow", edge.get("id")),
            "kind": operation_kind,
            "source_function_id": edge.get("source"),
            "source_function": _node_name(source),
            "source_contract_id": source.get("contract_id"),
            "target_asset_id": edge.get("target"),
            "asset_identity": edge.get("asset") or target.get("label") or "UNKNOWN",
            "asset_resolution": "SOURCE_HANDLE_OR_EXPRESSION" if edge.get("asset") else "UNKNOWN",
            "direction": edge.get("direction") or "UNRESOLVED",
            "amount_source": edge.get("amount") or None,
            "recipient_expression": edge.get("recipient") or None,
            "sender_expression": edge.get("sender") or None,
            "spender_expression": edge.get("spender") or None,
            "token_standard": edge.get("token_standard") or edge.get("asset") or None,
            "token_id_expression": edge.get("token_id") or None,
            "token_ids_expression": edge.get("token_ids") or None,
            "amounts_expression": edge.get("amounts") or None,
            "approved_expression": edge.get("approved") or None,
            "operation_kind": source_operation or None,
            "method": method or None,
            "source_status": status,
            "transfer_attempt": is_transfer_attempt,
            "mint_attempt": status == "MINT_ATTEMPT",
            "burn_attempt": status == "BURN_ATTEMPT",
            "allowance_attempt": status == "APPROVAL_ATTEMPT" and source_operation in {"", "TOKEN_APPROVAL"},
            "permission_attempt": status == "APPROVAL_ATTEMPT",
            "success_status": "NOT_ESTABLISHED",
            "file": file_name,
            "line": line,
            "column": column,
            "edge_id": edge.get("id"),
            "evidence": edge.get("evidence") or "STATIC_SOURCE",
            "confidence": "SOURCE_EXPRESSION_CANDIDATE",
            "runtime_verified": False,
            "related_accounting_write_edge_ids": [item.get("id") for item in accounting_edges if item.get("id")],
            "accounting_relationship_status": "COLOCATED_IN_FUNCTION_NOT_PROVEN_CAUSAL" if accounting_edges else "NO_MATCHED_ACCOUNTING_WRITE",
            "limitations": [
                "This source-level allowance operation changes spending permission, not token balances; success and the resulting allowance are not established statically."
                if status == "APPROVAL_ATTEMPT" else
                "This source-level mint attempt does not prove that the token accepted the call or that supply/balances changed."
                if status == "MINT_ATTEMPT" else
                "This source-level burn attempt does not prove that the token accepted the call or that supply/balances changed."
                if status == "BURN_ATTEMPT" else
                "Source-level calls and native-value expressions represent attempts/capabilities, not proof of successful transfer or balance delta.",
                "Amounts, senders, recipients and spenders are preserved as source expressions; no numeric value or deployed asset address is inferred.",
                "Related state writes are in the same function, but static co-location does not prove accounting correctness or causal linkage.",
            ],
        })
    flows.sort(key=lambda item: (item["file"], item["line"] or 0, item["kind"], item["id"]))
    permissions.sort(key=lambda item: (item["file"], item["line"] or 0, item["method"], item["id"]))
    return flows[:2000], permissions[:1000]


def _external_contract_call_candidates(
    nodes: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Link typed external calls to source-declared implementer candidates.

    This creates a source-level cross-contract relationship without pretending
    that an interface call proves which deployed address or implementation ran.
    Candidate implementations require an explicit inheritance declaration; a
    matching method name alone is deliberately insufficient.
    """
    node_by_id = {str(item.get("id")): item for item in nodes if item.get("id")}
    declarations = [
        item for item in nodes
        if item.get("type") == "declaration" and item.get("declaration_kind") != "interface"
        and not _is_excluded_source(item)
    ]
    functions_by_contract: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in nodes:
        if item.get("type") == "function" and item.get("contract_id") and not _is_excluded_source(item):
            functions_by_contract[str(item.get("contract_id"))].append(item)
    candidates = []
    for edge in edges:
        if edge.get("kind") != "EXTERNAL_CALL":
            continue
        target = node_by_id.get(str(edge.get("target") or ""), {})
        if target.get("type") != "function":
            continue
        interface_contract = node_by_id.get(str(target.get("contract_id") or ""), {})
        if str(interface_contract.get("declaration_kind") or "").casefold() != "interface":
            continue
        interface_name = str(interface_contract.get("name") or interface_contract.get("label") or "")
        method_name = str(target.get("name") or edge.get("method") or "")
        signature = str(target.get("signature") or "")
        if not signature:
            qualified = str(target.get("qualified_name") or target.get("label") or "")
            signature = qualified.split(".", 1)[-1] if "." in qualified else qualified
        implementers = []
        for declaration in declarations:
            bases = [str(item).split("(", 1)[0].strip() for item in (declaration.get("bases") or [])]
            if interface_name not in bases:
                continue
            functions = functions_by_contract.get(str(declaration.get("id")), [])
            method_candidates = [item for item in functions if str(item.get("name") or "") == method_name]
            if signature:
                exact = [
                    item for item in method_candidates
                    if str(item.get("signature") or "") == signature
                    or str(item.get("qualified_name") or "").split(".", 1)[-1] == signature
                ]
                if exact:
                    method_candidates = exact
            if not method_candidates:
                continue
            implementers.append({
                "contract_id": declaration.get("id"),
                "contract": _node_name(declaration),
                "function_ids": [item.get("id") for item in method_candidates],
                "function_signatures": [str(item.get("signature") or item.get("qualified_name") or _node_name(item)) for item in method_candidates],
                "file": declaration.get("file") or "",
                "line": declaration.get("line"),
                "confidence": "EXPLICIT_INTERFACE_INHERITANCE_AND_METHOD_MATCH",
                "status": "SOURCE_IMPLEMENTER_CANDIDATE_NOT_RUNTIME_RESOLVED",
            })
        source = node_by_id.get(str(edge.get("source") or ""), {})
        candidates.append({
            "id": _stable_id("cross-contract-call", edge.get("id")),
            "kind": "TYPED_EXTERNAL_CONTRACT_CALL_CANDIDATE",
            "source_function_id": edge.get("source"),
            "source_function": _node_name(source),
            "source_contract_id": source.get("contract_id"),
            "target_interface_id": interface_contract.get("id"),
            "target_interface": _node_name(interface_contract),
            "target_function_id": target.get("id"),
            "target_function": _node_name(target),
            "method": method_name,
            "signature": signature or None,
            "receiver_expression": edge.get("receiver"),
            "call_edge_id": edge.get("id"),
            "resolution": edge.get("resolution"),
            "implementation_resolution": "UNRESOLVED",
            "implementer_candidates": implementers[:40],
            "file": edge.get("file") or target.get("file") or "",
            "line": edge.get("line"),
            "evidence": edge.get("evidence") or "STATIC_SOURCE",
            "confidence": "SOURCE_TYPED_INTERFACE_REFERENCE",
            "status": "CROSS_CONTRACT_BOUNDARY_NOT_DEPLOYED_TARGET",
            "runtime_verified": False,
            "limitations": [
                "The source call resolves to a declared interface method; it does not establish the runtime address stored in the receiver expression.",
                "Implementer candidates are contracts that explicitly inherit the interface and expose a same-name/matching-signature method; no deployment/network identity join was made.",
                "Proxy, delegatecall, upgrade, dynamic dispatch and configuration may select another implementation at runtime.",
            ],
        })
    candidates.sort(key=lambda item: (item["file"], item["line"] or 0, item["id"]))
    return candidates[:3000]


def _branch_condition_records(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    node_by_id = {str(item.get("id")): item for item in nodes if item.get("id")}
    global_rows = []
    by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if edge.get("kind") != "BRANCH_CONDITION":
            continue
        source = node_by_id.get(str(edge.get("source") or ""), {})
        details = edge.get("details") if isinstance(edge.get("details"), dict) else {}
        row = {
            "id": _stable_id("branch-candidate", edge.get("id")),
            "kind": str(details.get("condition_kind") or "POSSIBLE_BRANCH_CONDITION"),
            "function_id": edge.get("source"),
            "function": _node_name(source),
            "contract_id": source.get("contract_id"),
            "expression": str(details.get("expression") or ""),
            "expression_sha256": details.get("expression_sha256"),
            "branch_outcomes": list(details.get("branch_outcomes") or []),
            "feasibility": "NOT_ESTABLISHED",
            "file": edge.get("file") or "",
            "line": edge.get("line"),
            "edge_id": edge.get("id"),
            "evidence": edge.get("evidence") or "LEXICAL_SOURCE",
            "confidence": "LEXICAL_CONDITION_EXTRACTED",
            "status": "POSSIBLE_BRANCH_NOT_SOLVED",
            "limitations": [
                "The expression was extracted from source; no symbolic execution, path feasibility or condition simplification was performed.",
                "External state and call outcomes may influence the branch and are not resolved here.",
            ],
        }
        global_rows.append(row)
        by_function[str(edge.get("source") or "")].append(row)
    global_rows.sort(key=lambda item: (item["file"], item["line"] or 0, item["id"]))
    return global_rows[:3000], by_function


def _callback_and_reentrancy_candidates(
    nodes: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    node_by_id = {str(item.get("id")): item for item in nodes if item.get("id")}
    functions_by_contract: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in nodes:
        if node.get("type") == "function" and node.get("contract_id"):
            functions_by_contract[str(node.get("contract_id"))].append(node)
    callback_names = {
        "tokensReceived": "ERC777_TOKENS_RECEIVED",
        "onERC721Received": "ERC721_RECEIVER",
        "onERC1155Received": "ERC1155_SINGLE_RECEIVER",
        "onERC1155BatchReceived": "ERC1155_BATCH_RECEIVER",
        "onFlashLoan": "ERC3156_FLASH_LOAN_CALLBACK",
        "executeOperation": "AAVE_FLASH_LOAN_CALLBACK_CANDIDATE",
        "uniswapV2Call": "UNISWAP_V2_CALLBACK_CANDIDATE",
        "pancakeCall": "PANCAKESWAP_CALLBACK_CANDIDATE",
        "receive": "NATIVE_RECEIVER",
        "fallback": "FALLBACK_RECEIVER",
    }
    callbacks = []
    reentrancy = []
    external_calls: dict[str, list[dict[str, Any]]] = defaultdict(list)
    writes: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        source_id = str(edge.get("source") or "")
        if edge.get("kind") == "EXTERNAL_CALL":
            external_calls[source_id].append(edge)
        elif edge.get("kind") in STATE_WRITE_KINDS:
            writes[source_id].append(edge)

    trigger_names = {
        "safeTransferFrom": {"ERC721_RECEIVER", "ERC1155_SINGLE_RECEIVER", "ERC1155_BATCH_RECEIVER"},
        "safeTransfer": {"ERC777_TOKENS_RECEIVED"},
        "transfer": {"ERC777_TOKENS_RECEIVED"},
        "transferFrom": {"ERC777_TOKENS_RECEIVED"},
        "flashLoan": {"ERC3156_FLASH_LOAN_CALLBACK", "AAVE_FLASH_LOAN_CALLBACK_CANDIDATE"},
        "flashLoanSimple": {"AAVE_FLASH_LOAN_CALLBACK_CANDIDATE"},
        "swap": {"UNISWAP_V2_CALLBACK_CANDIDATE", "PANCAKESWAP_CALLBACK_CANDIDATE"},
    }
    for function_id, call_edges in external_calls.items():
        source = node_by_id.get(function_id, {})
        contract_id = str(source.get("contract_id") or "")
        if not contract_id:
            continue
        local_callbacks = [
            item for item in functions_by_contract.get(contract_id, [])
            if item.get("name") in callback_names
        ]
        for edge in call_edges:
            method = str(edge.get("method") or "")
            callee = node_by_id.get(str(edge.get("target") or ""), {})
            if str(callee.get("mutability") or "").casefold() in {"view", "pure"}:
                continue
            expected_callback_types = trigger_names.get(method, set())
            matching = [
                item for item in local_callbacks
                if callback_names.get(str(item.get("name") or "")) in expected_callback_types
            ]
            # ERC20-compatible token methods may be backed by ERC777-like
            # tokens at runtime, but the interface type alone does not prove it.
            if not matching and method in {"transfer", "transferFrom", "safeTransfer"}:
                matching = [item for item in local_callbacks if item.get("name") == "tokensReceived"]
            if not matching:
                continue
            callbacks.append({
                "id": _stable_id("callback-path-candidate", edge.get("id"), *[item.get("id") for item in matching]),
                "kind": "POTENTIAL_EXTERNAL_CALLBACK_PATH",
                "trigger_function_id": function_id,
                "trigger_function": _node_name(source),
                "external_call_edge_id": edge.get("id"),
                "external_method": method or None,
                "callback_function_ids": [item.get("id") for item in matching],
                "callback_function_names": [str(item.get("name")) for item in matching],
                "contract_id": contract_id,
                "file": edge.get("file") or "",
                "line": edge.get("line"),
                "evidence": edge.get("evidence") or "STATIC_SOURCE",
                "confidence": "CALLBACK_NAME_AND_TRIGGER_PATTERN",
                "status": "CALLBACK_NOT_RUNTIME_OBSERVED",
                "runtime_verified": False,
                "limitations": [
                    "The project declares a callback-like entrypoint in the same contract and the function makes a compatible-looking external call; this does not prove the callee implements or invokes that callback.",
                    "ERC20-style method names do not establish ERC777 behavior or token standard conformance.",
                    "No callback was observed in a transaction trace and no reentrant exploit was established.",
                ],
            })

    for function_id, call_edges in external_calls.items():
        source = node_by_id.get(function_id, {})
        for call in call_edges:
            callee = node_by_id.get(str(call.get("target") or ""), {})
            if str(callee.get("mutability") or "").casefold() in {"view", "pure"}:
                continue
            call_file, call_line, call_column = _source_position(call)
            if call_line is None:
                continue
            for write in writes.get(function_id, []):
                write_file, write_line, write_column = _source_position(write)
                if write_file != call_file or write_line is None:
                    continue
                ordered = (call_line, call_column if call_column is not None else -1) < (
                    write_line, write_column if write_column is not None else 10**9
                )
                if not ordered:
                    continue
                reentrancy.append({
                    "id": _stable_id("reentrancy-review", call.get("id"), write.get("id")),
                    "kind": "EXTERNAL_CALL_BEFORE_STATE_WRITE_REVIEW_CANDIDATE",
                    "function_id": function_id,
                    "function": _node_name(source),
                    "external_call_edge_id": call.get("id"),
                    "external_method": call.get("method") or None,
                    "state_write_edge_id": write.get("id"),
                    "state_id": write.get("target"),
                    "state_label": str(write.get("variable") or write.get("access_path") or write.get("target") or ""),
                    "file": call_file,
                    "external_call_line": call_line,
                    "state_write_line": write_line,
                    "evidence": "LEXICAL_SOURCE_ORDER",
                    "confidence": "SOURCE_SITE_ORDER_ONLY",
                    "status": "REENTRANCY_HYPOTHESIS_NOT_VERIFIED",
                    "runtime_verified": False,
                    "limitations": [
                        "Source-site ordering shows the external interaction appears before this later state-write site in the same function.",
                        "No control-flow/path proof, callback invocation, state observation or exploitable reentrancy was established.",
                        "Review modifiers, checks-effects-interactions across helpers, and all failure/revert paths before drawing a security conclusion.",
                    ],
                })
    callbacks.sort(key=lambda item: (item["file"], item["line"] or 0, item["id"]))
    reentrancy.sort(key=lambda item: (item["file"], item["external_call_line"] or 0, item["id"]))
    return callbacks[:1000], reentrancy[:1000]


def _explicit_authority_candidates(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract source-backed authority checks/changes without resolving real holders."""
    node_by_id = {str(item.get("id")): item for item in nodes if item.get("id")}
    candidates: dict[str, dict[str, Any]] = {}
    auth_expression = re.compile(
        r"(msg\s*\.\s*sender\s*(?:==|!=)\s*[^&|)]*(?:owner|admin|guardian|governance|role|authority)"
        r"|(?:owner|admin|guardian|governance|role|authority)[^&|)]*\s*(?:==|!=)\s*msg\s*\.\s*sender"
        r"|(?:roles?|admins?|guardians?|operators?|authorized|authorised)\s*\[[^)]*msg\s*\.\s*sender"
        r"|msg\s*\.\s*sender\s*\]\s*(?:==|!=|&&|\|\|)"
        r"|hasRole|_checkRole|_checkOwner|_authorizeUpgrade|_require(?:Owner|Role|Admin|Authorized)|isAuthorized|isAuthorised|onlyOwner|requireAdmin|authorized|authorised)",
        re.I,
    )
    helper_name = re.compile(
        r"^(?:_?check(?:Role|Owner|Admin|Authority|Authorization|Access)|_?require(?:Owner|Role|Admin|Authority|Authorization|Access)|"
        r"_?authorize(?:Upgrade|Access|Role|Action)|_?isAuthorized|_?isAuthorised|hasRole|onlyOwner|onlyRole|onlyAdmin)$",
        re.I,
    )
    state_writes_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if edge.get("kind") in STATE_WRITE_KINDS:
            state_writes_by_function[str(edge.get("source") or "")].append(edge)

    def add(item: dict[str, Any]) -> None:
        candidates[str(item["id"])] = item

    for edge in edges:
        details = edge.get("details") if isinstance(edge.get("details"), dict) else {}
        if edge.get("kind") == "BRANCH_CONDITION":
            expression = str(details.get("expression") or "")
            if not auth_expression.search(expression):
                continue
            source = node_by_id.get(str(edge.get("source") or ""), {})
            add({
                "id": _stable_id("authorization-check-candidate", edge.get("id")),
                "kind": "EXPLICIT_AUTHORIZATION_CONDITION_CANDIDATE",
                "protected_function_id": edge.get("source"),
                "protected_function": _node_name(source),
                "contract_id": source.get("contract_id"),
                "expression": expression,
                "condition_kind": details.get("condition_kind"),
                "file": edge.get("file") or "",
                "line": edge.get("line"),
                "edge_id": edge.get("id"),
                "evidence": "LEXICAL_SOURCE",
                "confidence": "SOURCE_CONDITION_PATTERN",
                "status": "AUTHORIZATION_CHECK_CANDIDATE",
                "runtime_verified": False,
                "limitations": [
                    "The expression contains sender/role/authorization-like identifiers; boolean semantics and reachability are not evaluated.",
                    "A mapping lookup or helper name does not establish the actual role holder, role administration path, or absence of alternate entrypoints.",
                ],
            })
            continue

        if edge.get("kind") not in {"CALLS", "LIBRARY_CALL", "EXTERNAL_CALL"}:
            continue
        source = node_by_id.get(str(edge.get("source") or ""), {})
        target = node_by_id.get(str(edge.get("target") or ""), {})
        method = str(edge.get("method") or target.get("name") or "")
        if helper_name.fullmatch(method):
            add({
                "id": _stable_id("authorization-helper-candidate", edge.get("id")),
                "kind": "CUSTOM_AUTHORIZATION_HELPER_CALL_CANDIDATE",
                "protected_function_id": edge.get("source"),
                "protected_function": _node_name(source),
                "helper_function_id": edge.get("target"),
                "helper_function": _node_name(target),
                "contract_id": source.get("contract_id"),
                "call_kind": edge.get("kind"),
                "resolution": edge.get("resolution") or "UNKNOWN",
                "file": edge.get("file") or "",
                "line": edge.get("line"),
                "edge_id": edge.get("id"),
                "evidence": edge.get("evidence") or "STATIC_SOURCE",
                "confidence": "SOURCE_HELPER_NAME_AND_CALL_EDGE",
                "status": "AUTHORIZATION_HELPER_CANDIDATE",
                "runtime_verified": False,
                "limitations": [
                    "The source call reaches a helper with an authorization-like name; the helper body and all callers/alternate paths must be inspected.",
                    "A helper can be a no-op, conditional, or incorrectly implemented; this is not proof of access control.",
                ],
            })

        if edge.get("kind") == "EXTERNAL_CALL" and method in {
            "grantRole", "revokeRole", "renounceRole", "transferOwnership", "acceptOwnership",
            "renounceOwnership", "schedule", "scheduleBatch", "execute", "executeBatch", "cancel",
            "submitTransaction", "confirmTransaction", "executeTransaction", "isOwner", "getOwners",
            "getThreshold", "getTransactionCount", "isValidSignature",
        }:
            operation_class = (
                "MULTISIG_OPERATION_CANDIDATE" if method in {
                    "submitTransaction", "confirmTransaction", "executeTransaction", "isOwner",
                    "getOwners", "getThreshold", "getTransactionCount", "isValidSignature",
                } else "TIMELOCK_OPERATION_CANDIDATE" if method in {
                    "schedule", "scheduleBatch", "execute", "executeBatch", "cancel",
                } else "ROLE_OR_OWNERSHIP_OPERATION_CANDIDATE"
            )
            add({
                "id": _stable_id("authority-operation-candidate", edge.get("id")),
                "kind": operation_class,
                "function_id": edge.get("source"),
                "function": _node_name(source),
                "contract_id": source.get("contract_id"),
                "target_id": edge.get("target"),
                "target_function": _node_name(target),
                "method": method,
                "resolution": edge.get("resolution") or "UNKNOWN",
                "file": edge.get("file") or "",
                "line": edge.get("line"),
                "edge_id": edge.get("id"),
                "evidence": edge.get("evidence") or "STATIC_SOURCE",
                "confidence": "SOURCE_METHOD_REFERENCE",
                "status": "AUTHORITY_OPERATION_CANDIDATE",
                "runtime_verified": False,
                "limitations": [
                    "The source references a role, ownership, timelock or multisig-like method; target semantics and runtime authorization are not established.",
                    "This does not establish current role holders, multisig threshold/signers, timelock delay, pending operation state or successful execution.",
                ],
            })

    # A function implementing a role/ownership transition may not call an
    # external interface; preserve its writes and declaration as a candidate.
    transition_names = {
        "grantrole": "ROLE_GRANT_STATE_TRANSITION_CANDIDATE",
        "revokerole": "ROLE_REVOKE_STATE_TRANSITION_CANDIDATE",
        "renouncerole": "ROLE_RENOUNCE_STATE_TRANSITION_CANDIDATE",
        "transferownership": "OWNERSHIP_TRANSFER_STATE_TRANSITION_CANDIDATE",
        "acceptownership": "OWNERSHIP_ACCEPT_STATE_TRANSITION_CANDIDATE",
        "renounceownership": "OWNERSHIP_RENOUNCE_STATE_TRANSITION_CANDIDATE",
        "pause": "EMERGENCY_CONTROL_STATE_TRANSITION_CANDIDATE",
        "unpause": "EMERGENCY_CONTROL_STATE_TRANSITION_CANDIDATE",
        "_authorizeupgrade": "UPGRADE_AUTHORITY_HOOK_CANDIDATE",
    }
    for function_id, writes in state_writes_by_function.items():
        function = node_by_id.get(function_id, {})
        name = str(function.get("name") or "").casefold()
        kind = transition_names.get(name)
        if not kind:
            continue
        add({
            "id": _stable_id("authority-state-transition", function_id, *[item.get("id") for item in writes]),
            "kind": kind,
            "function_id": function_id,
            "function": _node_name(function),
            "contract_id": function.get("contract_id"),
            "state_write_edge_ids": [item.get("id") for item in writes if item.get("id")],
            "state_targets": [item.get("target") for item in writes if item.get("target")],
            "file": function.get("file") or "",
            "line": function.get("line"),
            "evidence": "STATIC_SOURCE_STATE_WRITE",
            "confidence": "FUNCTION_NAME_AND_STATE_WRITE",
            "status": "AUTHORITY_STATE_CHANGE_CANDIDATE",
            "runtime_verified": False,
            "limitations": [
                "The function name and indexed state writes suggest an authority or emergency transition; the storage semantics and authorization checks are not proven.",
                "No role membership, ownership value, or successful transition was observed at runtime.",
            ],
        })

    results = list(candidates.values())
    results.sort(key=lambda item: (str(item.get("file") or ""), item.get("line") or 0, item["id"]))
    return results[:2500]


def _invariant_review_candidates(
    state_dependencies: list[dict[str, Any]],
    branch_conditions_by_function: dict[str, list[dict[str, Any]]] | None = None,
    nodes_by_id: dict[str, dict[str, Any]] | None = None,
    edges_by_id: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Derive low-confidence review hypotheses from source-backed state dependencies."""
    invariant_terms = (
        "balance", "share", "supply", "debt", "collateral", "reserve", "fee", "nonce",
        "owner", "role", "paused", "initialized", "price", "accounting", "total",
        "claim", "reward", "credit", "liquidat", "withdraw", "deposit",
    )
    candidates = []
    for dependency in state_dependencies:
        state_label = str(dependency.get("state_label") or dependency.get("state_id") or "")
        normalized = state_label.casefold()
        matched = [term for term in invariant_terms if term in normalized]
        if not matched:
            continue
        writer_ids = list(dependency.get("writer_function_ids") or [])
        reader_ids = list(dependency.get("reader_function_ids") or [])
        evidence_edges = [
            (edges_by_id or {}).get(str(edge_id))
            for edge_id in (dependency.get("edge_ids") or [])
        ]
        evidence_edges = [item for item in evidence_edges if isinstance(item, dict)]
        writer_points = []
        check_points = []
        update_points = []
        for edge in evidence_edges:
            source_id = str(edge.get("source") or "")
            function = (nodes_by_id or {}).get(source_id, {})
            point = {
                "edge_id": edge.get("id"),
                "function_id": source_id,
                "function": _node_name(function),
                "file": edge.get("file") or function.get("file") or "",
                "line": edge.get("line"),
                "kind": edge.get("kind"),
                "evidence": edge.get("evidence") or "STATIC_SOURCE",
            }
            if edge.get("kind") in STATE_WRITE_KINDS:
                update_points.append(point)
                writer_points.append(point)
            elif edge.get("kind") in STATE_READ_KINDS:
                check_points.append(point)
        candidates.append({
            "id": _stable_id("invariant-review", dependency.get("id"), state_label),
            "kind": "STATE_INVARIANT_REVIEW_CANDIDATE",
            "state_id": dependency.get("state_id"),
            "state_label": state_label,
            "description": f"Review whether updates and reads of {state_label} preserve the protocol's intended consistency and accounting rules.",
            "writer_function_ids": writer_ids,
            "reader_function_ids": reader_ids,
            "establishment_points": writer_points[:MAX_EVIDENCE_EDGES],
            "check_points": check_points[:MAX_EVIDENCE_EDGES],
            "update_points": update_points[:MAX_EVIDENCE_EDGES],
            "supporting_tests": [],
            "supporting_test_status": "NOT_LINKED",
            "writer_entrypoint_ids": list(dependency.get("writer_entrypoint_ids") or []),
            "reader_entrypoint_ids": list(dependency.get("reader_entrypoint_ids") or []),
            "edge_ids": list(dependency.get("edge_ids") or []),
            "check_edge_ids": sorted({
                str(condition.get("edge_id"))
                for function_id in list(dependency.get("writer_function_ids") or []) + list(dependency.get("reader_function_ids") or [])
                for condition in (branch_conditions_by_function or {}).get(str(function_id), [])
                if condition.get("edge_id") and any(term in str(condition.get("expression") or "").casefold() for term in matched)
            }),
            "matched_terms": matched,
            "confidence": "LOW_HEURISTIC_STATE_IDENTIFIER",
            "status": "HYPOTHESIS_NOT_VERIFIED",
            "formal_verification": False,
            "limitations": [
                "This candidate is derived from a state identifier and shared read/write relationships; it is not a formally stated or proven invariant.",
                "The source graph does not establish execution ordering or all possible state transitions.",
            ],
        })
    candidates.sort(key=lambda item: (item["state_label"].casefold(), item["id"]))
    return candidates[:300]



def _call_paths(
    root_id: str,
    adjacency: dict[str, list[dict[str, Any]]],
    function_ids: set[str],
) -> tuple[list[dict[str, Any]], bool, list[list[str]]]:
    """Enumerate a small, deterministic sample of static call paths."""
    paths: list[dict[str, Any]] = []
    cycles: list[list[str]] = []
    truncated = False
    stack: list[tuple[str, list[str], list[str]]] = [(root_id, [root_id], [])]
    while stack:
        current, function_path, edge_path = stack.pop()
        outgoing = [
            edge for edge in adjacency.get(current, [])
            if edge.get("target") in function_ids
        ]
        fresh = [edge for edge in outgoing if edge.get("target") not in function_path]
        cyclic = [edge for edge in outgoing if edge.get("target") in function_path]
        for edge in cyclic:
            cycle = function_path[function_path.index(edge["target"]):] + [edge["target"]]
            if cycle not in cycles and len(cycles) < 12:
                cycles.append(cycle)
        if not fresh or len(function_path) >= 10:
            if len(paths) < MAX_PATH_CANDIDATES:
                paths.append({"function_ids": function_path, "edge_ids": edge_path, "terminal": not fresh})
            else:
                truncated = True
            continue
        if len(paths) >= MAX_PATH_CANDIDATES:
            truncated = True
            continue
        for edge in reversed(fresh):
            stack.append((
                str(edge["target"]),
                function_path + [str(edge["target"])],
                edge_path + [str(edge.get("id") or "")],
            ))
    return paths, truncated, cycles


def _source_area_label(group: dict[str, Any]) -> str:
    """Return a human-readable code-area name without exposing directory paths."""
    folder = str(group.get("folder") or "").replace("\\", "/").strip("/")
    parts = [part for part in folder.split("/") if part]
    if not parts:
        return "Project source"
    lowered = [part.casefold() for part in parts]

    if lowered[0] == "src":
        if len(parts) == 1:
            return "Core contracts"
        tail = "/".join(lowered[1:])
        known = {
            "interfaces": "Interfaces",
            "libraries": "Shared libraries",
            "mocks": "Mocks",
            "utils": "Utilities",
            "types": "Shared types",
        }
        return known.get(tail, "Application code · " + " · ".join(part.replace("_", " ").title() for part in parts[1:]))

    if lowered[0] in {"test", "tests"}:
        tail = lowered[1:] or ["general"]
        known = {
            "unit": "Unit tests", "fuzz": "Fuzz tests", "fork": "Fork tests",
            "mocks": "Test mocks", "helpers": "Test helpers",
        }
        label = known.get("/".join(tail))
        if label:
            return label
        return "Test support" if tail == ["general"] else "Test code · " + " · ".join(part.replace("_", " ").title() for part in parts[1:])

    if lowered[0] in {"script", "scripts"}:
        return "Deployment scripts" if len(parts) == 1 else "Project scripts"

    if lowered[0] in {"lib", "vendor", "vendors"}:
        dependency = parts[1] if len(parts) > 1 else "External dependency"
        vendor_names = [str(value).strip() for value in group.get("vendors") or [] if str(value).strip()]
        vendor = vendor_names[0] if len(vendor_names) == 1 else dependency.replace("-", " ").replace("_", " ").title()
        tail = parts[2:]
        while tail and tail[0].casefold() in {"src", "contracts"}:
            tail = tail[1:]
        if not tail:
            return vendor
        key = "/".join(part.casefold() for part in tail)
        known = {
            "interface": "Interfaces", "interfaces": "Interfaces",
            "access": "Access control", "proxy": "Proxy code",
            "proxy/beacon": "Beacon proxies", "proxy/erc1967": "ERC-1967 proxies",
            "proxy/utils": "Proxy utilities", "utils": "Utilities",
            "utils/math": "Math utilities", "utils/introspection": "Interface introspection",
            "token/erc20": "ERC-20 token code", "token/erc20/extensions": "ERC-20 extensions",
            "token/erc20/utils": "ERC-20 utilities",
        }
        detail = known.get(key) or " · ".join(part.replace("_", " ").title() for part in tail)
        return vendor + " · " + detail

    return "Project support code"


def build_protocol_intelligence(
    *,
    project_name: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    groups: list[dict[str, Any]],
    overview_edges: list[dict[str, Any]],
    inventory: dict[str, Any],
    summary: dict[str, Any],
    runtime_trace: dict[str, Any],
) -> dict[str, Any]:
    """Build the Protocol Brief, execution candidates and cross-entrypoint links."""
    node_by_id = {str(item.get("id")): item for item in nodes if item.get("id")}
    function_nodes = {
        node_id: item for node_id, item in node_by_id.items()
        if item.get("type") in {"function", "modifier"} and not _is_excluded_source(item)
    }
    function_ids = set(function_nodes)
    declarations = {
        node_id: item for node_id, item in node_by_id.items()
        if item.get("type") == "declaration"
    }
    branch_conditions, branch_conditions_by_function = _branch_condition_records(nodes, edges)
    cross_contract_calls = _external_contract_call_candidates(nodes, edges)
    cross_contract_by_edge = {str(item.get("call_edge_id")): item for item in cross_contract_calls}
    asset_flows, token_permission_candidates = _asset_flow_records(nodes, edges)
    callback_pathways, reentrancy_candidates = _callback_and_reentrancy_candidates(nodes, edges)
    explicit_authority_candidates = _explicit_authority_candidates(nodes, edges)
    runtime_observations = []
    for edge in edges:
        if edge.get("kind") not in {"RUNTIME_CALL_OBSERVED", "RUNTIME_DELEGATECALL_OBSERVED", "RUNTIME_CALLBACK_OBSERVED"}:
            continue
        runtime_observations.append({
            "id": _stable_id("runtime-observation", edge.get("id")),
            "kind": edge.get("kind"),
            "source_id": edge.get("source"),
            "target_id": edge.get("target"),
            "source_node_resolved": str(edge.get("source") or "") in node_by_id,
            "target_node_resolved": str(edge.get("target") or "") in node_by_id,
            "file": edge.get("file") or "",
            "line": edge.get("line"),
            "evidence": edge.get("evidence") or "RUNTIME_TRACE",
            "trace_reference": (edge.get("details") or {}).get("trace_reference") if isinstance(edge.get("details"), dict) else None,
            "transaction_hash": (edge.get("details") or {}).get("transaction_hash") if isinstance(edge.get("details"), dict) else None,
            "operation_kind": ((edge.get("details") or {}).get("runtime_operation") or edge.get("call_kind")) if isinstance(edge.get("details"), dict) else edge.get("call_kind"),
            "selector": (edge.get("details") or {}).get("selector") if isinstance(edge.get("details"), dict) else None,
            "depth": (edge.get("details") or {}).get("depth") if isinstance(edge.get("details"), dict) else None,
            "backend": (edge.get("details") or {}).get("backend") if isinstance(edge.get("details"), dict) else None,
            "reverted": (edge.get("details") or {}).get("reverted") if isinstance(edge.get("details"), dict) else None,
            "run_id": (edge.get("details") or {}).get("run_id") if isinstance(edge.get("details"), dict) else None,
            "artifact": (edge.get("details") or {}).get("artifact") if isinstance(edge.get("details"), dict) else None,
            "stream": (edge.get("details") or {}).get("stream") if isinstance(edge.get("details"), dict) else None,
            "sequence": (edge.get("details") or {}).get("seq") if isinstance(edge.get("details"), dict) else None,
            "status": "OBSERVED_RUNTIME_EDGE",
            "limitations": [
                "Only this recorded runtime observation is asserted; it does not generalize to unobserved executions.",
                "Static source edges are retained independently and are not overwritten by runtime observations.",
            ],
        })
    runtime_observations.sort(key=lambda item: (item["transaction_hash"] or "", item["line"] or 0, item["id"]))

    adjacency: dict[str, list[dict[str, Any]]] = defaultdict(list)
    boundary_edges: dict[str, list[dict[str, Any]]] = defaultdict(list)
    effect_edges_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    revert_edges_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    traversable_call_sources: set[str] = set()
    edge_by_id = {}
    for edge in edges:
        edge_id = str(edge.get("id") or "")
        if edge_id:
            edge_by_id[edge_id] = edge
        source_id, target_id = str(edge.get("source") or ""), str(edge.get("target") or "")
        if source_id in function_ids and edge.get("kind") in STATE_KINDS | {"ASSET_FLOW"}:
            effect_edges_by_function[source_id].append(edge)
        if source_id in function_ids and edge.get("kind") == "REVERTS":
            revert_edges_by_function[source_id].append(edge)
        if source_id not in function_ids or edge.get("kind") not in CALL_KINDS:
            continue
        kind = str(edge.get("kind") or "")
        resolution = str(edge.get("resolution") or "UNKNOWN")
        if kind == "EXTERNAL_CALL" or kind == "VIRTUAL_DISPATCH_CANDIDATE" or resolution in {"UNRESOLVED", "AMBIGUOUS"}:
            boundary_edges[source_id].append(edge)
            continue
        if kind in TRAVERSABLE_CALL_KINDS and target_id in function_ids and resolution in {"DIRECT", "INFERRED"}:
            adjacency[source_id].append(edge)
            traversable_call_sources.add(source_id)

    for rows in adjacency.values():
        rows.sort(key=lambda edge: (
            str(edge.get("file") or ""),
            int(edge.get("line") or 0) if str(edge.get("line") or "").isdigit() else 0,
            str(edge.get("id") or ""),
        ))
    for rows in boundary_edges.values():
        rows.sort(key=lambda edge: str(edge.get("id") or ""))

    entrypoints = []
    for item in function_nodes.values():
        if not _is_entrypoint(item):
            continue
        owner = node_by_id.get(str(item.get("contract_id") or ""))
        if owner and str(owner.get("declaration_kind") or "").casefold() == "interface":
            continue
        entrypoints.append(item)
    entrypoints.sort(key=lambda item: (
        str(item.get("contract") or "").casefold(),
        str(item.get("file") or ""),
        str(item.get("label") or "").casefold(),
        str(item.get("id") or ""),
    ))

    workflows: list[dict[str, Any]] = []
    entrypoint_workflow_ids: dict[str, str] = {}
    function_entrypoints: dict[str, set[str]] = defaultdict(set)
    max_roots = 1600
    roots_truncated = len(entrypoints) > max_roots
    for root in entrypoints[:max_roots]:
        root_id = str(root["id"])
        queue = deque([(root_id, 0, [root_id])])
        depth_by_function = {root_id: 0}
        via_by_function = {root_id: [root_id]}
        reached_edges: dict[str, dict[str, Any]] = {}
        branch_points = []
        bounded = False
        while queue:
            current, depth, chain = queue.popleft()
            outgoing = adjacency.get(current, [])
            if len(outgoing) > 1:
                branch_points.append({
                    "function_id": current,
                    "outgoing_relationship_count": len(outgoing),
                    "note": "Multiple statically resolved call relationships are present; this is not proof of mutually exclusive control-flow branches.",
                })
            for edge in outgoing:
                edge_id = str(edge.get("id") or "")
                if edge_id:
                    reached_edges[edge_id] = edge
                target = str(edge.get("target") or "")
                if target not in function_ids:
                    continue
                next_depth = depth + 1
                if next_depth > MAX_WORKFLOW_DEPTH:
                    bounded = True
                    continue
                if target not in depth_by_function:
                    if len(depth_by_function) >= MAX_WORKFLOW_FUNCTIONS:
                        bounded = True
                        continue
                    depth_by_function[target] = next_depth
                    via_by_function[target] = chain + [target]
                    queue.append((target, next_depth, chain + [target]))
        reached_ids = set(depth_by_function)
        for function_id in reached_ids:
            function_entrypoints[function_id].add(root_id)
        external = []
        for function_id in reached_ids:
            for edge in boundary_edges.get(function_id, []):
                external.append(edge)
        all_call_edges = list(reached_edges.values()) + external
        all_call_edges.sort(key=lambda edge: str(edge.get("id") or ""))
        effect_edges = [
            edge for function_id in sorted(reached_ids)
            for edge in effect_edges_by_function.get(function_id, [])
        ]
        # Source-index effect propagation may project a helper's effects onto
        # the entrypoint. Keep the original edge IDs and the via chain visible.
        effect_edges.sort(key=lambda edge: (str(edge.get("kind") or ""), str(edge.get("target") or ""), str(edge.get("id") or "")))
        read_edges = [edge for edge in effect_edges if edge.get("kind") in STATE_READ_KINDS]
        write_edges = [edge for edge in effect_edges if edge.get("kind") in STATE_WRITE_KINDS]
        asset_edges = [edge for edge in effect_edges if edge.get("kind") == "ASSET_FLOW"]
        paths, paths_truncated, cycles = _call_paths(root_id, adjacency, function_ids)
        step_rows = []
        for function_id, depth in sorted(depth_by_function.items(), key=lambda row: (row[1], _node_name(function_nodes.get(row[0])).casefold())):
            item = function_nodes[function_id]
            step_rows.append({
                "function_id": function_id,
                "label": _node_name(item),
                "contract_id": item.get("contract_id"),
                "file": item.get("file") or "",
                "line": item.get("line"),
                "depth": depth,
                "role": "ENTRYPOINT" if function_id == root_id else ("MODIFIER" if item.get("type") == "modifier" else "REACHABLE_FUNCTION"),
                "evidence": item.get("evidence") or "STATIC_SOURCE",
                "path_from_entrypoint": via_by_function.get(function_id, []),
            })
        workflow_id = _stable_id("workflow", root_id)
        entrypoint_workflow_ids[root_id] = workflow_id
        participating_contract_ids = sorted({
            str(function_nodes[function_id].get("contract_id"))
            for function_id in reached_ids
            if function_nodes.get(function_id, {}).get("contract_id")
        })
        participating_contracts = [
            {
                "contract_id": contract_id,
                "name": _node_name(declarations.get(contract_id, {})),
                "file": (declarations.get(contract_id, {}) or {}).get("file") or "",
                "evidence": (declarations.get(contract_id, {}) or {}).get("evidence") or "STATIC_SOURCE",
            }
            for contract_id in participating_contract_ids
        ]
        function_signatures = [
            {
                "function_id": function_id,
                "signature": str(function_nodes[function_id].get("signature") or function_nodes[function_id].get("qualified_name") or _node_name(function_nodes[function_id])),
                "qualified_signature": (
                    _node_name(declarations.get(str(function_nodes[function_id].get("contract_id") or ""), {})) + "." +
                    str(function_nodes[function_id].get("signature") or _node_name(function_nodes[function_id]))
                ),
                "contract_id": function_nodes[function_id].get("contract_id"),
                "contract": _node_name(declarations.get(str(function_nodes[function_id].get("contract_id") or ""), {})),
                "file": function_nodes[function_id].get("file") or "",
                "line": function_nodes[function_id].get("line"),
            }
            for function_id in sorted(reached_ids)
        ]
        workflow_conditions = [
            condition for function_id in sorted(reached_ids)
            for condition in branch_conditions_by_function.get(function_id, [])
        ][:MAX_EVIDENCE_EDGES]
        workflow_reverts = [
            {
                **_edge_evidence(edge),
                "source_function_id": edge.get("source"),
                "source_function": _node_name(function_nodes.get(str(edge.get("source") or ""), {})),
                "target_error_id": edge.get("target"),
                "failure_status": "SOURCE_REVERT_SITE_NOT_EXECUTION_OBSERVED",
            }
            for function_id in sorted(reached_ids)
            for edge in revert_edges_by_function.get(function_id, [])
        ][:MAX_EVIDENCE_EDGES]
        failure_points = [
            {
                "kind": "POSSIBLE_GUARD_REVERT",
                "function_id": condition.get("function_id"),
                "function": condition.get("function"),
                "expression": condition.get("expression"),
                "branch_outcomes": condition.get("branch_outcomes"),
                "file": condition.get("file"),
                "line": condition.get("line"),
                "edge_id": condition.get("edge_id"),
                "feasibility": "NOT_ESTABLISHED",
                "evidence": condition.get("evidence"),
            }
            for condition in workflow_conditions
            if condition.get("kind") in {"REQUIRE_GUARD", "ASSERT_GUARD"}
        ][:MAX_EVIDENCE_EDGES]
        failure_points.extend(workflow_reverts)
        exit_candidates = [
            {
                "function_id": function_id,
                "function": _node_name(function_nodes[function_id]),
                "file": function_nodes[function_id].get("file") or "",
                "line": function_nodes[function_id].get("line"),
                "status": "STATIC_REACHABILITY_TERMINAL_CANDIDATE_NOT_PROTOCOL_EXIT_PROOF",
            }
            for function_id in sorted(reached_ids)
            if function_id not in traversable_call_sources
        ][:MAX_EVIDENCE_EDGES]
        evidence_kinds = sorted({
            str(edge.get("evidence") or "STATIC_SOURCE")
            for edge in all_call_edges + effect_edges
        } | {str(root.get("evidence") or "STATIC_SOURCE")})
        workflows.append({
            "id": workflow_id,
            "title": "Execution candidate · " + _node_name(root),
            "kind": "INTRA_TRANSACTION_EXECUTION_CANDIDATE",
            "sequence_status": "STATIC_SOURCE_CANDIDATE",
            "transaction_boundary": "SINGLE_TRANSACTION_CANDIDATE",
            "root_function_id": root_id,
            "root_contract_id": root.get("contract_id"),
            "root_file": root.get("file") or "",
            "root_line": root.get("line"),
            "participating_contract_ids": participating_contract_ids,
            "participating_contracts": participating_contracts,
            "function_signatures": function_signatures,
            "entry_actor": {
                "kind": "EXTERNAL_CALLER",
                "identity": "UNRESOLVED_RUNTIME_CALLER",
                "evidence": "STATIC_ENTRYPOINT_VISIBILITY",
                "runtime_verified": False,
            },
            "step_ordering": "BREADTH_FIRST_REACHABILITY_ONLY_NOT_SEQUENTIAL_EXECUTION",
            "steps": step_rows,
            "paths": paths,
            "paths_truncated": paths_truncated,
            "cycles": cycles,
            "branch_points": branch_points[:40],
            "branch_conditions": workflow_conditions,
            "failure_points": failure_points,
            "exit_candidates": exit_candidates,
            "exit_status": "POSSIBLE_STATIC_TERMINAL_FUNCTIONS_NOT_EXECUTION_EXIT_PROOF",
            "asset_flows": [
                flow for flow in asset_flows if flow.get("source_function_id") in reached_ids
            ][:MAX_EVIDENCE_EDGES],
            "callback_pathways": [
                item for item in callback_pathways if item.get("trigger_function_id") in reached_ids
            ][:MAX_EVIDENCE_EDGES],
            "reentrancy_review_candidates": [
                item for item in reentrancy_candidates if item.get("function_id") in reached_ids
            ][:MAX_EVIDENCE_EDGES],
            "call_edge_ids": [str(edge.get("id")) for edge in all_call_edges if edge.get("id")][:MAX_EVIDENCE_EDGES],
            "state_reads": [_edge_evidence(edge) for edge in read_edges[:MAX_EVIDENCE_EDGES]],
            "state_writes": [_edge_evidence(edge) for edge in write_edges[:MAX_EVIDENCE_EDGES]],
            "asset_flow_candidates": [_edge_evidence(edge) for edge in asset_edges[:MAX_EVIDENCE_EDGES]],
            "external_interactions": [
                {
                    **_edge_evidence(edge),
                    "source_function_id": edge.get("source"),
                    "source_function": _node_name(function_nodes.get(str(edge.get("source") or ""), {})),
                    "target_function_id": edge.get("target"),
                    "target_function": _node_name(node_by_id.get(str(edge.get("target") or ""), {})),
                    "receiver_expression": edge.get("receiver"),
                    "cross_contract_candidate": cross_contract_by_edge.get(str(edge.get("id") or "")),
                    "runtime_target_resolution": "NOT_ESTABLISHED_FROM_SOURCE",
                }
                for edge in external[:MAX_EVIDENCE_EDGES]
            ],
            "external_assumptions": [
                {
                    "call_edge_id": edge.get("id"),
                    "source_function_id": edge.get("source"),
                    "method": edge.get("method"),
                    "receiver_expression": edge.get("receiver"),
                    "target_resolution": edge.get("resolution") or "UNKNOWN",
                    "file": edge.get("file") or "",
                    "line": edge.get("line"),
                    "assumption_status": "CALL_TARGET_AND_SEMANTICS_REQUIRE_DEPLOYMENT_IDENTITY",
                }
                for edge in external[:MAX_EVIDENCE_EDGES]
            ],
            "unresolved_relationship_count": sum(
                1 for edge in all_call_edges + effect_edges
                if edge.get("resolution") in {"UNRESOLVED", "AMBIGUOUS"}
            ),
            "truncated": bounded,
            "truncation_reason": "Call depth or per-workflow function budget reached." if bounded else "",
            "evidence": evidence_kinds,
            "limitations": [
                "This is a static execution candidate, not proof that the workflow executes successfully.",
                "External calls are shown as trust boundaries; Lowkey does not follow an interface declaration into an unverified deployed implementation.",
                "Branch points indicate multiple discovered call relationships, not recovered Solidity control-flow conditions.",
                "Separate user transactions and their ordering cannot be established from this static call graph.",
                "Static terminal functions are not proof of a final protocol state, return condition, or successful workflow exit.",
            ],
        })

    # Connect storage producers and consumers to the entrypoints that can reach
    # them. This creates dependency evidence, not a claim about transaction order.
    state_access: dict[str, Any] = defaultdict(lambda: {
        "writers": defaultdict(dict), "readers": defaultdict(dict),
    })
    for edge in edges:
        if edge.get("kind") not in STATE_KINDS:
            continue
        function_id = str(edge.get("source") or "")
        target_id = str(edge.get("target") or "")
        if function_id not in function_ids or not target_id:
            continue
        roots = set(function_entrypoints.get(function_id, set()))
        if function_id in entrypoint_workflow_ids:
            roots.add(function_id)
        if not roots:
            continue
        bucket = "readers" if edge.get("kind") in STATE_READ_KINDS else "writers" if edge.get("kind") in STATE_WRITE_KINDS else None
        if not bucket:
            continue
        for root_id in roots:
            state_access[target_id][bucket][root_id][str(edge.get("id") or _stable_id("edge", function_id, target_id))] = edge

    state_dependencies = []
    cross_workflow_leads = []
    journey_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    for state_id, access in sorted(state_access.items()):
        writer_roots = set(access["writers"])
        reader_roots = set(access["readers"])
        involved_roots = writer_roots | reader_roots
        if len(involved_roots) < 2 or not writer_roots:
            continue
        state_node = node_by_id.get(state_id)
        writer_edges = [
            edge for root_edges in access["writers"].values()
            for edge in root_edges.values()
        ]
        reader_edges = [
            edge for root_edges in access["readers"].values()
            for edge in root_edges.values()
        ]
        evidence_edges = list(dict.fromkeys(
            str(edge["id"])
            for edge in writer_edges + reader_edges
            if edge.get("id")
        ))[:MAX_EVIDENCE_EDGES]
        dependency_id = _stable_id("state-dependency", state_id, *sorted(involved_roots))
        dep = {
            "id": dependency_id,
            "kind": "STATE_MEDIATED_CROSS_ENTRYPOINT_DEPENDENCY",
            "state_id": state_id,
            "state_label": _node_name(state_node) if state_node else state_id,
            "state_resolution": "UNRESOLVED" if (state_node or {}).get("type") == "unresolved_state" else "SOURCE_DECLARATION",
            "writer_entrypoint_ids": sorted(writer_roots),
            "reader_entrypoint_ids": sorted(reader_roots),
            "workflow_ids": sorted(
                entrypoint_workflow_ids[root_id]
                for root_id in involved_roots if root_id in entrypoint_workflow_ids
            ),
            "writer_function_ids": sorted({str(edge.get("source")) for edge in writer_edges}),
            "reader_function_ids": sorted({str(edge.get("source")) for edge in reader_edges}),
            "edge_ids": evidence_edges,
            "sequence_status": "NOT_ESTABLISHED_FROM_STATIC_SOURCE",
            "transaction_boundary": "UNKNOWN",
            "explanation": "These entrypoints are connected because indexed functions write or read the same state item. This does not prove that users execute them in a particular order or in separate transactions.",
        }
        state_dependencies.append(dep)
        if len(involved_roots) >= 2 and (reader_roots or len(writer_roots) >= 2):
            cross_workflow_leads.append({
                "id": _stable_id("workflow-review", dependency_id),
                "kind": "CROSS_ENTRYPOINT_SHARED_STATE",
                "label": "Shared state crosses multiple entrypoints",
                "priority": "REVIEW",
                "state_id": state_id,
                "state_label": dep["state_label"],
                "workflow_ids": dep["workflow_ids"],
                "entrypoint_ids": sorted(involved_roots),
                "edge_ids": evidence_edges,
                "explanation": "Multiple entrypoints access the same indexed state item. Review whether all operations preserve the protocol's intended accounting and state invariants.",
                "review_question": "Can a permitted sequence of these operations leave a state that another operation interprets incorrectly?",
                "limitations": [
                    "Shared storage access is a dependency signal, not proof of an invariant violation.",
                    "Static analysis does not prove these entrypoints execute in separate transactions.",
                ],
            })
        for writer_root in sorted(writer_roots):
            for reader_root in sorted(reader_roots):
                if writer_root == reader_root:
                    continue
                key = (writer_root, reader_root)
                journey = journey_by_pair.get(key)
                if journey is None:
                    journey = {
                        "id": _stable_id("journey-candidate", writer_root, reader_root),
                        "title": "State-mediated interaction candidate",
                        "kind": "MULTI_TRANSACTION_JOURNEY_CANDIDATE",
                        "producer_entrypoint_id": writer_root,
                        "consumer_entrypoint_id": reader_root,
                        "shared_state_ids": [],
                        "dependency_ids": [],
                        "sequence_status": "ORDER_NOT_PROVEN",
                        "transaction_boundary": "UNKNOWN",
                        "explanation": "One entrypoint writes state that another entrypoint reads. This is a candidate interaction to investigate, not a proven multi-transaction user journey.",
                        "limitations": [
                            "Lowkey has not established that the operations occur in separate transactions.",
                            "The relationship does not establish user intent, authorization success, or execution order.",
                        ],
                    }
                    journey_by_pair[key] = journey
                journey["shared_state_ids"].append(state_id)
                journey["dependency_ids"].append(dependency_id)

    # Same-function line ordering is only reported when both source locations
    # are explicit and belong to the same file.
    direct_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if edge.get("source") in function_ids and not edge.get("via"):
            direct_by_function[str(edge["source"])].append(edge)
    for function_id, rows in direct_by_function.items():
        calls = [edge for edge in rows if edge.get("kind") == "EXTERNAL_CALL" and edge.get("resolution") not in {"UNRESOLVED", "AMBIGUOUS"}]
        writes = [edge for edge in rows if edge.get("kind") in STATE_WRITE_KINDS]
        for call in calls:
            call_line = call.get("line")
            for write in writes:
                write_line = write.get("line")
                if (
                    isinstance(call_line, int) and isinstance(write_line, int)
                    and call_line < write_line
                    and call.get("file") and call.get("file") == write.get("file")
                ):
                    cross_workflow_leads.append({
                        "id": _stable_id("workflow-review", "call-before-write", call.get("id"), write.get("id")),
                        "kind": "EXTERNAL_INTERACTION_BEFORE_LOCAL_STATE_WRITE",
                        "label": "External interaction precedes a local state write",
                        "priority": "REVIEW",
                        "function_id": function_id,
                        "workflow_ids": [entrypoint_workflow_ids[function_id]] if function_id in entrypoint_workflow_ids else [],
                        "entrypoint_ids": [function_id] if function_id in entrypoint_workflow_ids else [],
                        "edge_ids": [str(call.get("id")), str(write.get("id"))],
                        "explanation": "The indexed source locations place an external interaction before a later state-write site in the same function. Inspect all branches, effects in callees, callback behavior and applicable guards.",
                        "review_question": "Can the external target call back or observe state before this update, and do all reachable paths preserve the required invariant?",
                        "limitations": [
                            "Line ordering does not establish control-flow reachability, successful call behavior, or exploitability.",
                            "A later write is not automatically unsafe; review the complete function and its callees.",
                        ],
                    })
                    break

    for journey in journey_by_pair.values():
        journey["shared_state_ids"] = sorted(set(journey["shared_state_ids"]))
        journey["dependency_ids"] = sorted(set(journey["dependency_ids"]))
    cross_workflow_leads.sort(key=lambda item: (item.get("kind", ""), item.get("label", ""), item["id"]))

    roles = _role_candidates(nodes, edges)
    authority_relationships = _authority_relationship_candidates(nodes, edges)
    authority_relationships.extend(explicit_authority_candidates)
    authority_relationships.sort(key=lambda item: (str(item.get("file") or ""), int(item.get("line") or 0), item["id"]))
    authority_relationships = authority_relationships[:1500]
    invariant_candidates = _invariant_review_candidates(
        state_dependencies,
        branch_conditions_by_function,
        nodes_by_id=node_by_id,
        edges_by_id=edge_by_id,
    )
    authority_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for candidate in authority_relationships:
        function_id = candidate.get("protected_function_id") or candidate.get("function_id")
        if function_id:
            authority_by_function[str(function_id)].append(candidate)
    invariant_by_state = {str(item.get("state_id")): item for item in invariant_candidates if item.get("state_id")}
    dependency_by_state = {str(item.get("state_id")): item for item in state_dependencies if item.get("state_id")}
    for workflow in workflows:
        reached = {str(item.get("function_id")) for item in workflow.get("steps") or []}
        workflow["authority_checks"] = [
            item for function_id in sorted(reached)
            for item in authority_by_function.get(function_id, [])
        ][:MAX_EVIDENCE_EDGES]
        touched_state_ids = {
            str(edge.get("target")) for edge in edges
            if str(edge.get("source")) in reached and edge.get("kind") in STATE_KINDS
        }
        workflow["state_invariant_candidates"] = [
            invariant_by_state[state_id] for state_id in sorted(touched_state_ids)
            if state_id in invariant_by_state
        ][:MAX_EVIDENCE_EDGES]
        workflow["cross_contract_call_candidates"] = [
            item for item in cross_contract_calls if item.get("source_function_id") in reached
        ][:MAX_EVIDENCE_EDGES]
    source_areas = []
    for group in groups:
        if not group.get("declarations"):
            continue
        source_areas.append({
            "id": group.get("id"),
            "label": _source_area_label(group),
            "contract_count": len(group.get("declarations") or []),
            "function_count": int(group.get("functions") or 0),
            "storage_count": int(group.get("storage") or 0),
            "contract_ids": list(group.get("declarations") or [])[:120],
            "classification": "SOURCE_AREA_SUMMARY",
        })
    component_kinds = CALL_KINDS | {
        "INHERITS", "USES_LIBRARY", "EMITS", "REVERTS", "ASSET_FLOW",
        "RUNTIME_CALL_OBSERVED",
    }
    connections = []
    for edge in overview_edges:
        kind = str(edge.get("kind") or "")
        if kind not in component_kinds:
            continue
        source_id, target_id = str(edge.get("source") or ""), str(edge.get("target") or "")
        source_node, target_node = node_by_id.get(source_id), node_by_id.get(target_id)
        if not source_node or not target_node:
            continue
        source_label, target_label = _node_name(source_node), _node_name(target_node)
        if not source_label or not target_label:
            continue
        connections.append({
            "id": edge.get("id"),
            "source": source_id,
            "target": target_id,
            "source_label": source_label,
            "target_label": target_label,
            "source_type": source_node.get("type"),
            "target_type": target_node.get("type"),
            "kind": kind,
            "label": edge.get("label") or kind,
            "count": int(edge.get("count") or 0),
            "resolution": edge.get("resolution"),
            "examples": list(edge.get("examples") or [])[:5],
            "evidence": "STATIC_SOURCE_AGGREGATE",
        })
        if len(connections) >= 300:
            break
    assets = sorted({
        str(edge.get("asset") or "").upper()
        for edge in edges if edge.get("kind") == "ASSET_FLOW" and edge.get("asset")
    })
    external_edge_count = sum(1 for edge in edges if edge.get("kind") == "EXTERNAL_CALL")
    unresolved_edge_count = sum(1 for edge in edges if edge.get("resolution") in {"UNRESOLVED", "AMBIGUOUS"})
    role_labels = [role["label"] for role in roles[:5]]
    contracts_count = int(summary.get("declarations") or len(declarations))
    functions_count = int(summary.get("functions") or len(function_nodes))
    files_count = int(summary.get("files") or inventory.get("files_inspected") or 0)
    purpose = (
        "The indexed identifiers suggest these areas of responsibility: " + ", ".join(role_labels) + "."
        if role_labels else
        "The source index establishes the project's contract structure and discovered relationships, but available identifiers do not support a reliable higher-level description of the protocol's purpose."
    )
    protocol_summary = (
        f"{project_name} contains {contracts_count} indexed contract declarations, "
        f"{functions_count} functions, {len(state_dependencies)} state-mediated cross-entrypoint dependencies, "
        f"and {len(workflows)} public/external execution candidates across {files_count} indexed source files. "
        + purpose
    )
    brief = {
        "project_name": project_name,
        "summary": protocol_summary,
        "purpose": purpose,
        "purpose_status": "INFERRED_FROM_SOURCE_IDENTIFIERS" if roles else "INSUFFICIENT_SEMANTIC_EVIDENCE",
        "roles": roles,
        "source_areas": source_areas,
        "component_connections": connections,
        "assets": assets,
        "metrics": {
            "contracts": contracts_count,
            "functions": functions_count,
            "entrypoints": len(entrypoints),
            "execution_candidates": len(workflows),
            "state_dependencies": len(state_dependencies),
            "authority_candidates": len(authority_relationships),
            "invariant_candidates": len(invariant_candidates),
            "asset_flow_candidates": len(asset_flows),
            "token_permission_candidates": len(token_permission_candidates),
            "branch_conditions": len(branch_conditions),
            "callback_pathways": len(callback_pathways),
            "reentrancy_review_candidates": len(reentrancy_candidates),
            "runtime_observations": len(runtime_observations),
            "cross_workflow_review_leads": len(cross_workflow_leads),
            "external_calls": external_edge_count,
            "unresolved_relationships": unresolved_edge_count,
        },
        "coverage": {
            "complete": bool(inventory.get("complete", False)),
            "files_inspected": int(inventory.get("files_inspected") or 0),
            "files_discovered": int(inventory.get("files_discovered") or 0),
            "uninspected": list(inventory.get("uninspected") or [])[:100],
            "excluded_directories": list(inventory.get("excluded_directories") or [])[:100],
            "compiler_ast": dict(summary.get("ast") or {}),
            "runtime_streams": int(runtime_trace.get("streams") or 0),
            "runtime_observations": int(runtime_trace.get("observations") or 0),
            "runtime_source_join": runtime_trace.get("source_join") or "UNAVAILABLE",
        },
        "limitations": [
            "Protocol roles are inferred from indexed identifiers and relationships; they are not developer-authored documentation.",
            "Static source describes possible behavior, not proof of deployed runtime behavior.",
            "README content is not required for this source-derived brief and is not treated as verified source behavior.",
            "External calls remain trust boundaries unless a separately verified implementation join exists.",
        ],
    }
    return {
        "schema_version": 1,
        "protocol_brief": brief,
        "workflows": workflows,
        "cross_contract_call_candidates": cross_contract_calls,
        "state_dependencies": state_dependencies,
        "authority_relationships": authority_relationships,
        "invariant_candidates": invariant_candidates,
        "asset_flows": asset_flows,
        "token_permission_candidates": token_permission_candidates,
        "branch_conditions": branch_conditions,
        "callback_pathways": callback_pathways,
        "reentrancy_review_candidates": reentrancy_candidates,
        "runtime_observations": runtime_observations,
        "candidate_multi_transaction_journeys": sorted(
            journey_by_pair.values(),
            key=lambda item: (
                _node_name(node_by_id.get(item["producer_entrypoint_id"])).casefold(),
                _node_name(node_by_id.get(item["consumer_entrypoint_id"])).casefold(),
            ),
        ),
        "workflow_review_leads": cross_workflow_leads,
        "evidence_contract": {
            "static_source_relationships": "SOURCE_OR_LEXICAL_CANDIDATES_NOT_RUNTIME_PROOF",
            "asset_flow_semantics": "SOURCE_LEVEL_ATTEMPTS_AND_CAPABILITIES",
            "branch_semantics": "EXPRESSION_EXTRACTED_PATH_FEASIBILITY_NOT_SOLVED",
            "callback_semantics": "POSSIBLE_CALLBACK_TARGET_NOT_OBSERVED",
            "reentrancy_semantics": "SOURCE_SITE_ORDER_REVIEW_LEAD_NOT_VULNERABILITY_VERDICT",
            "runtime_observations": "ONLY_EXPLICIT_RUNTIME_TRACE_EDGES_ARE_OBSERVED",
            "cross_contract_calls": "DECLARED_INTERFACE_AND_SOURCE_IMPLEMENTER_CANDIDATES_NOT_RUNTIME_TARGETS",
            "workflow_step_order": "BREADTH_FIRST_REACHABILITY_NOT_TEMPORAL_EXECUTION_ORDER",
            "formal_verification": False,
        },
        "coverage": {
            "entrypoints_discovered": len(entrypoints),
            "entrypoint_workflows_emitted": len(workflows),
            "entrypoints_truncated": max(0, len(entrypoints) - max_roots),
            "per_workflow_function_budget": MAX_WORKFLOW_FUNCTIONS,
            "max_call_depth": MAX_WORKFLOW_DEPTH,
            "paths_per_workflow": MAX_PATH_CANDIDATES,
            "sequence_claims": "STATIC_CANDIDATES_ONLY",
            "truncated_workflows": sum(1 for workflow in workflows if workflow["truncated"] or workflow["paths_truncated"]),
            "runtime_source_join": runtime_trace.get("source_join") or "UNAVAILABLE",
        },
    }
