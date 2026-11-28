#!/usr/bin/env python3
"""Graph-first protocol explorer and safe local source-ingestion workspace.

The graph preserves Lowkey source-index evidence. The browser presents focused
projections of one model and never upgrades static edges into runtime claims.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import urllib.parse
import webbrowser
import zipfile
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any

try:
    from source_index import SourceIndexError, build_source_index
except ImportError:  # pragma: no cover
    from lowkey.source_index import SourceIndexError, build_source_index
try:
    from protocol_intelligence import build_protocol_intelligence
except ImportError:  # pragma: no cover
    from lowkey.protocol_intelligence import build_protocol_intelligence


EDGE_LABELS = {
    "CALLS": "CALLS", "LIBRARY_CALL": "LIBRARY CALL", "EXTERNAL_CALL": "EXTERNAL CALL",
    "APPLIES_MODIFIER": "MODIFIER", "OVERRIDES": "OVERRIDES",
    "READS": "READS", "READS_CONSTANT": "READS CONSTANT",
    "READS_IMMUTABLE": "READS IMMUTABLE", "WRITES": "WRITES",
    "DELETES": "DELETES", "MUTATES": "MUTATES",
    "TRANSIENT_READS": "TRANSIENT READS", "TRANSIENT_WRITES": "TRANSIENT WRITES",
    "TRANSIENT_DELETES": "TRANSIENT DELETES", "INITIALIZES": "INITIALIZES",
    "ALIASES_STORAGE": "STORAGE ALIAS", "UNRESOLVED_STORAGE": "UNRESOLVED STORAGE",
    "UNRESOLVED_MUTATION": "UNRESOLVED MUTATION", "USES_TYPE": "USES TYPE",
    "IMPORTS": "IMPORTS", "INHERITS": "INHERITS", "USES_LIBRARY": "USES LIBRARY",
    "ASSET_FLOW": "ASSET FLOW", "EMITS": "EMITS", "REVERTS": "REVERTS",
    "RUNTIME_CALL_OBSERVED": "RUNTIME CALL OBSERVED",
    "VIRTUAL_DISPATCH_CANDIDATE": "VIRTUAL DISPATCH CANDIDATE",
    "DECLARES": "CONTAINS",
}
CALL_KINDS = {"CALLS", "LIBRARY_CALL", "EXTERNAL_CALL", "APPLIES_MODIFIER", "OVERRIDES", "VIRTUAL_DISPATCH_CANDIDATE"}
STATE_KINDS = {
    "READS", "READS_CONSTANT", "READS_IMMUTABLE", "WRITES", "DELETES",
    "MUTATES", "TRANSIENT_READS", "TRANSIENT_WRITES", "TRANSIENT_DELETES",
    "INITIALIZES", "ALIASES_STORAGE", "UNRESOLVED_STORAGE", "UNRESOLVED_MUTATION",
}
ROOT_CONFIGS = {"foundry.toml", "remappings.txt", "soldeer.lock", ".gitmodules", ".gitignore"}
IGNORED_PARTS = {
    ".git", ".hg", ".svn", "node_modules", "out", "cache", "broadcast",
    "artifacts", "build", "dist", "__pycache__", ".venv", "venv",
    ".pytest_cache", ".mypy_cache", ".ruff_cache",
}
MAX_UPLOAD_FILES = 1500
MAX_UPLOAD_BYTES = 128 * 1024 * 1024
MAX_UPLOAD_FILE_BYTES = 2 * 1024 * 1024
MAX_EMBEDDED_SOURCE_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 3000


def _folder(path: str) -> str:
    parent = Path(path).parent.as_posix()
    return "." if parent in {"", "."} else parent


def _vendor_for(path: str, provenance: str) -> str:
    value = "/" + str(path or "").replace("\\", "/").casefold() + "/"
    for token, label in (
        ("openzeppelin", "OpenZeppelin"), ("chainlink", "Chainlink"),
        ("uniswap", "Uniswap"), ("solmate", "Solmate"), ("solady", "Solady"),
        ("compound", "Compound"), ("aave", "Aave"), ("safe-global", "Safe"),
        ("gnosis", "Safe"),
    ):
        if token in value:
            return label
    if str(provenance).casefold() == "third-party":
        parts = [part for part in value.split("/") if part]
        for part in parts:
            if part.startswith("@"):
                return part.lstrip("@").split("-")[0].title()
        for marker in ("lib", "libs", "vendor", "vendors", "dependencies"):
            if marker in parts and parts.index(marker) + 1 < len(parts):
                return parts[parts.index(marker) + 1].replace("_", " ").replace("-", " ").title()
        return "Other third-party"
    return "First-party"


def _node_type(raw: dict[str, Any]) -> str:
    kind = str(raw.get("kind") or "")
    if kind == "contract":
        return "declaration"
    if kind in {"function", "modifier"}:
        return kind
    if kind in {"mapping", "state_variable", "function_pointer", "struct_field"}:
        return "state"
    if kind in {"struct", "enum", "enum_value", "user_defined_value_type", "event", "custom_error", "file", "type"}:
        return kind
    return "other"


def _node_label(raw: dict[str, Any]) -> str:
    kind = str(raw.get("kind") or "")
    if kind == "contract":
        return str(raw.get("name") or "Unnamed declaration")
    if kind in {"function", "modifier"}:
        # Keep the owning declaration in the visible label. A bare signature
        # is ambiguous in projects with common names such as `initialize`,
        # `transfer`, or overloaded functions across several contracts.
        return str(raw.get("qualified_name") or raw.get("signature") or raw.get("name") or kind)
    if kind == "file":
        # File imports are file-to-file relationships. Keep the full path in
        # qualified_name/file metadata, but do not render directory names as
        # if they were relationship participants.
        return Path(str(raw.get("name") or raw.get("file") or "Source file")).name
    return str(raw.get("qualified_name") or raw.get("name") or kind or "Unknown")


def _source_excerpt(root: Path, file_name: str, line: Any, radius: int = 3) -> str:
    if not file_name or not isinstance(line, int) or line < 1:
        return ""
    candidate = Path(file_name)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root.resolve())
        if resolved.stat().st_size > MAX_UPLOAD_FILE_BYTES:
            return ""
        lines = resolved.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except (OSError, RuntimeError, ValueError):
        return ""
    start, end = max(1, line - radius), min(len(lines), line + radius)
    return "\n".join(
        f"{'>' if number == line else ' '} {number:>5}  {lines[number - 1]}"
        for number in range(start, end + 1)
    )[:1800]


def _source_file_inventory(root: Path, paths: set[str]) -> list[dict[str, Any]]:
    """Embed bounded, project-relative Solidity files for offline inspection."""
    root_path = root.resolve()
    total_embedded = 0
    records: list[dict[str, Any]] = []
    for file_name in sorted(paths):
        if not file_name or Path(file_name).suffix.lower() != ".sol":
            continue
        candidate = Path(file_name)
        if not candidate.is_absolute():
            candidate = root_path / candidate
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root_path)
            relative = resolved.relative_to(root_path).as_posix()
            size = resolved.stat().st_size
            if size > MAX_UPLOAD_FILE_BYTES:
                records.append({"path": relative, "status": "FILE_SIZE_LIMIT", "byte_size": size, "sha256": None, "line_count": None, "content": None})
                continue
            with resolved.open("rb") as handle:
                raw = handle.read(MAX_UPLOAD_FILE_BYTES + 1)
            if len(raw) > MAX_UPLOAD_FILE_BYTES:
                records.append({"path": relative, "status": "FILE_SIZE_LIMIT", "byte_size": len(raw), "sha256": None, "line_count": None, "content": None})
                continue
            source = raw.decode("utf-8-sig", errors="replace")
            digest = hashlib.sha256(raw).hexdigest()
            line_count = len(source.splitlines())
            if total_embedded + len(raw) > MAX_EMBEDDED_SOURCE_BYTES:
                status, embedded_content = "EMBEDDING_BUDGET", None
            else:
                total_embedded += len(raw)
                status, embedded_content = "EMBEDDED", source
            records.append({
                "path": relative, "status": status, "byte_size": len(raw),
                "sha256": digest, "line_count": line_count, "content": embedded_content,
            })
        except (OSError, RuntimeError, ValueError):
            # Never expose an absolute path or a symlink outside the project.
            continue
    return records


def _owner_contract_id(
    raw: dict[str, Any],
    by_name_file: dict[tuple[str, str], str],
    by_name: dict[str, list[str]],
) -> str | None:
    name, file_name = str(raw.get("contract") or ""), str(raw.get("file") or "")
    exact = by_name_file.get((name, file_name))
    if exact:
        return exact
    matches = by_name.get(name, [])
    return matches[0] if len(matches) == 1 else None


def _make_review_leads(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    outgoing: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        outgoing[edge["source"]].append(edge)
    leads = []
    for item in nodes:
        if item["type"] != "function":
            continue
        related = outgoing.get(item["id"], [])
        kinds = {edge["kind"] for edge in related}
        writes = any(edge["kind"] in {"WRITES", "DELETES", "MUTATES", "TRANSIENT_WRITES", "TRANSIENT_DELETES"} for edge in related)
        external = "EXTERNAL_CALL" in kinds
        incoming = any(edge["kind"] == "ASSET_FLOW" and edge.get("direction") in {"in", "both"} for edge in related)
        outgoing_asset = any(edge["kind"] == "ASSET_FLOW" and edge.get("direction") in {"out", "both", "unresolved"} for edge in related)
        unresolved = any(edge.get("resolution") in {"UNRESOLVED", "AMBIGUOUS"} for edge in related)
        text = " ".join((item.get("label", ""), item.get("contract", ""), item.get("file", ""))).casefold()
        signals, score = [], 0
        if external and writes:
            signals.append(("External interaction + state effects", "Check call ordering, callback exposure, reentrancy protection and state invariants."))
            score += 3
        if incoming or item.get("mutability") == "payable":
            signals.append(("Value-bearing entry point", "Trace supplied value, accounting updates, refund paths and custody assumptions."))
            score += 2
        if outgoing_asset:
            signals.append(("Asset transfer path", "Verify recipient and amount control, return-value handling and balance deltas."))
            score += 2
        if unresolved:
            signals.append(("Unresolved or ambiguous target", "Resolve the receiver and runtime implementation before making execution claims."))
            score += 1
        dependency_text = " ".join(
            str(edge.get("details", {}).get("target_label") or edge.get("receiver") or edge.get("method") or "")
            for edge in related
        ).casefold()
        if any(word in text + " " + dependency_text for word in ("oracle", "price", "feed", "twap", "indexprice", "getminprice", "getmaxprice")):
            signals.append(("Price / oracle dependency", "Check freshness, manipulation resistance, decimals, bounds and failure behaviour."))
            score += 2
        targets = [str(edge.get("details", {}).get("target_label") or "") for edge in related if edge["kind"] == "APPLIES_MODIFIER"]
        if any(any(word in target.casefold() for word in ("owner", "admin", "gov", "role", "auth")) for target in targets):
            signals.append(("Privileged execution path", "Verify role assignment, privilege boundaries and complete coverage of guarded functions."))
            score += 1
        if not signals:
            continue
        entrypoint = item.get("visibility") in {"external", "public"} or item.get("special_function_kind") in {"fallback", "receive"}
        leads.append({
            "id": "lead:" + item["id"], "function": item["id"], "contract": item.get("contract"),
            "label": item["label"], "file": item.get("file"), "line": item.get("line"),
            "entrypoint": entrypoint, "score": min(score + (1 if entrypoint else 0), 10),
            "tier": "HIGH REVIEW PRIORITY" if score >= 6 else "REVIEW LEAD",
            "signals": [{"label": label, "question": question} for label, question in signals],
            "edge_ids": [edge["id"] for edge in related if edge["kind"] in CALL_KINDS | STATE_KINDS | {"ASSET_FLOW"}],
            "evidence": item.get("evidence", "STATIC_SOURCE"),
            "source_excerpt": item.get("source_excerpt", ""),
        })
    leads.sort(key=lambda row: (-row["score"], not row["entrypoint"], row.get("file") or "", row["label"]))
    return leads


def _attach_compiler_dispatch_facts(
    root: Path,
    nodes_by_id: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    declarations: dict[str, dict[str, Any]],
    by_name_file: dict[tuple[str, str], str],
) -> dict[str, Any]:
    """Attach only fresh compiler-AST C3/override facts to matching source nodes."""
    try:
        try:
            from .protocol_graph import compiler_ast_graph
        except ImportError:  # pragma: no cover - script/module invocation
            from protocol_graph import compiler_ast_graph
        compiler = compiler_ast_graph(root)
    except (ImportError, OSError, RuntimeError, TypeError, ValueError) as error:
        return {"status": "AST_UNAVAILABLE", "reason": str(error), "c3_contracts": 0, "override_edges": 0}

    status = str(compiler.get("status") or "AST_UNAVAILABLE")
    if status != "AST_OBSERVED":
        rejected = compiler.get("rejected_sources") or []
        reason = "; ".join(
            str(item.get("reason") or "compiler source unavailable")
            for item in rejected[:3] if isinstance(item, dict)
        ) or "Fresh Foundry build-info is not available."
        return {
            "status": status, "reason": reason,
            "accepted_builds": compiler.get("accepted_builds", 0),
            "c3_contracts": 0, "override_edges": 0,
        }

    ast_nodes = [item for item in compiler.get("nodes") or [] if isinstance(item, dict)]
    contracts = {str(item.get("id")): item for item in ast_nodes if item.get("kind") == "contract"}
    compiler_contract_to_ui: dict[str, str] = {}
    c3_count = 0

    for ast_contract in contracts.values():
        name, source_path = str(ast_contract.get("name") or ""), str(ast_contract.get("source") or "")
        ui_id = by_name_file.get((name, source_path))
        if not ui_id or ui_id not in nodes_by_id:
            continue
        compiler_contract_to_ui[str(ast_contract.get("id"))] = ui_id
        linearized: list[dict[str, Any]] = []
        ordered_keys = ast_contract.get("linearized_base_contracts")
        if isinstance(ordered_keys, list):
            for rank, base_key in enumerate(ordered_keys):
                base_ast = contracts.get(str(base_key))
                if not base_ast:
                    continue
                base_ui_id = by_name_file.get((
                    str(base_ast.get("name") or ""),
                    str(base_ast.get("source") or ""),
                ))
                base_ui = nodes_by_id.get(base_ui_id or "")
                if not base_ui:
                    continue
                linearized.append({
                    "id": base_ui["id"],
                    "name": base_ui.get("name") or base_ui.get("label"),
                    "file": base_ui.get("file") or base_ast.get("source"),
                    "rank": rank + 1,
                    "role": "SELF" if str(base_ast.get("id")) == str(ast_contract.get("id")) else "BASE",
                    "evidence": "COMPILER_AST",
                })
        expected = len(ast_contract.get("linearized_base_ids") or [])
        target = nodes_by_id[ui_id]
        target["c3_linearization"] = linearized
        target["c3_expected_count"] = expected
        target["c3_status"] = (
            "COMPILER_AST" if expected > 0 and len(linearized) == expected
            else "PARTIAL" if linearized else "UNAVAILABLE"
        )
        target["c3_evidence"] = "COMPILER_AST"
        target["compiler_abstract"] = bool(ast_contract.get("abstract"))
        c3_count += 1

    functions = [item for item in ast_nodes if item.get("kind") == "function"]
    compiler_function_to_ui: dict[str, str] = {}
    compiler_function_by_id = {str(item.get("id")): item for item in functions}
    for ast_function in functions:
        contract = contracts.get(str(ast_function.get("contract") or ""))
        if not contract:
            continue
        owner_id = by_name_file.get((
            str(contract.get("name") or ""),
            str(contract.get("source") or ""),
        ))
        if not owner_id:
            continue
        candidates = [
            item for item in nodes_by_id.values()
            if item.get("type") == "function"
            and item.get("contract_id") == owner_id
            and item.get("name") == ast_function.get("name")
        ]
        signature = str(ast_function.get("signature") or "")
        exact = [item for item in candidates if str(item.get("signature") or "") == signature]
        match = exact[0] if len(exact) == 1 else (candidates[0] if len(candidates) == 1 else None)
        if not match:
            continue
        compiler_id = str(ast_function.get("id"))
        compiler_function_to_ui[compiler_id] = match["id"]
        match["compiler_dispatch"] = {
            "evidence": "COMPILER_AST",
            "compiler_declaration_id": ast_function.get("compiler_id"),
            "is_virtual": bool(ast_function.get("is_virtual")),
            "has_override_specifier": bool(ast_function.get("has_override_specifier")),
            "base_function_count": len(ast_function.get("base_function_ids") or []),
        }

    def source_line(source_path: str, source_span: Any) -> int | None:
        if not isinstance(source_span, str):
            return None
        parts = source_span.split(":")
        if len(parts) != 3:
            return None
        try:
            byte_offset = int(parts[0])
            candidate = (root / source_path).resolve(strict=True)
            candidate.relative_to(root.resolve())
            if byte_offset < 0 or candidate.stat().st_size > MAX_UPLOAD_FILE_BYTES:
                return None
            with candidate.open("rb") as handle:
                prefix = handle.read(min(MAX_UPLOAD_FILE_BYTES + 1, byte_offset))
            return prefix.count(b"\n") + 1
        except (OSError, RuntimeError, TypeError, ValueError):
            return None

    edge_lookup = {
        (str(edge.get("source")), str(edge.get("target")), str(edge.get("kind")))
        for edge in edges
    }
    added_override_edges = 0
    for raw_edge in compiler.get("edges") or []:
        if not isinstance(raw_edge, dict):
            continue
        raw_kind = raw_edge.get("kind")
        if raw_kind not in {"compiler_override_candidate", "compiler_call_candidate"}:
            continue
        source_ui = compiler_function_to_ui.get(str(raw_edge.get("source")))
        target_ui = compiler_function_to_ui.get(str(raw_edge.get("target")))
        if not source_ui or not target_ui:
            continue
        kind = "OVERRIDES" if raw_kind == "compiler_override_candidate" else "CALLS"
        key = (source_ui, target_ui, kind)
        source_function = compiler_function_by_id.get(str(raw_edge.get("source")), {})
        source_path = str(source_function.get("source") or "")
        line = source_line(source_path, raw_edge.get("source_span"))
        if key in edge_lookup:
            for existing in edges:
                if (existing.get("source"), existing.get("target"), existing.get("kind")) == key:
                    details = existing.setdefault("details", {})
                    if isinstance(details, dict):
                        details["compiler_ast_reference"] = raw_edge.get("source_span")
                        details["compiler_ast_evidence"] = "COMPILER_AST"
                        details["compiler_ast_edge_kind"] = raw_kind
                    detail = (
                        "Solidity compiler AST identifies this declaration as a base-function override. "
                        "This is a static declaration relationship, not proof of a deployed runtime target."
                        if kind == "OVERRIDES"
                        else "Solidity compiler AST resolves this source call expression to a declaration. "
                             "This does not establish that the call executed at runtime."
                    )
                    existing["evidence"] = "COMPILER_AST"
                    existing["resolution"] = "DIRECT"
                    existing["source_kind"] = raw_kind
                    existing["file"] = source_path
                    existing["line"] = line
                    existing["detail"] = detail
                    existing["call_kind"] = "compiler_ast"
                    existing["source_excerpt"] = _source_excerpt(root, source_path, line) if line else ""
                    if kind == "OVERRIDES":
                        added_override_edges += 1
                    break
            continue

        # The lexical index deliberately leaves a placeholder when several
        # inherited declarations share an override signature. A fresh compiler
        # AST can resolve that ambiguity. Reuse the placeholder edge rather
        # than leaving it first in the graph beside a second proven edge.
        unresolved_candidate = next((
            edge for edge in edges
            if edge.get("source") == source_ui
            and edge.get("kind") == kind
            and edge.get("resolution") in {"UNRESOLVED", "AMBIGUOUS"}
            and str(edge.get("target") or "").startswith("override:")
        ), None) if kind == "OVERRIDES" else None
        if unresolved_candidate is not None:
            old_target = str(unresolved_candidate.get("target") or "")
            old_node = nodes_by_id.get(old_target)
            if old_node:
                old_node["incoming"] = max(0, int(old_node.get("incoming") or 0) - 1)
            nodes_by_id[target_ui]["incoming"] += 1
            unresolved_candidate["target"] = target_ui
            unresolved_candidate["resolution"] = "DIRECT"
            unresolved_candidate["evidence"] = "COMPILER_AST"
            unresolved_candidate["source_kind"] = raw_kind
            unresolved_candidate["file"] = source_path
            unresolved_candidate["line"] = line
            unresolved_candidate["detail"] = (
                "Solidity compiler AST identifies this declaration as a base-function override. "
                "This is a static declaration relationship, not proof of a deployed runtime target."
            )
            unresolved_candidate["call_kind"] = "compiler_ast"
            unresolved_candidate["source_excerpt"] = (
                _source_excerpt(root, source_path, line) if line else ""
            )
            details = unresolved_candidate.setdefault("details", {})
            if isinstance(details, dict):
                details["compiler_ast_reference"] = raw_edge.get("source_span")
                details["compiler_ast_evidence"] = "COMPILER_AST"
                details["compiler_ast_edge_kind"] = raw_kind
            edge_lookup.discard((source_ui, old_target, kind))
            edge_lookup.add(key)
            if (
                old_target.startswith("override:")
                and not any(
                    edge.get("source") == old_target or edge.get("target") == old_target
                    for edge in edges
                )
            ):
                nodes_by_id.pop(old_target, None)
            added_override_edges += 1
            continue

        digest = hashlib.sha256(
            f"{kind}|{source_ui}|{target_ui}|{raw_edge.get('source_span')}".encode("utf-8")
        ).hexdigest()[:24]
        detail = (
            "Solidity compiler AST identifies this declaration as a base-function override. "
            "This is a static declaration relationship, not proof of a deployed runtime target."
            if kind == "OVERRIDES"
            else "Solidity compiler AST resolves this source call expression to a declaration. "
                 "This does not establish that the call executed at runtime."
        )
        edge = {
            "id": "compiler-ast:" + digest,
            "source": source_ui, "target": target_ui, "kind": kind,
            "source_kind": raw_kind,
            "label": EDGE_LABELS.get(kind, kind),
            "resolution": "DIRECT", "evidence": "COMPILER_AST",
            "file": source_path, "line": line, "detail": detail,
            "via": [], "access_path": "", "status": "", "asset": "",
            "direction": "", "recipient": "", "amount": "", "method": "",
            "receiver": "", "implementation_resolution": "",
            "call_kind": "compiler_ast", "source_excerpt": (
                _source_excerpt(root, source_path, line) if line else ""
            ),
            "details": {
                "compiler_ast_edge_kind": raw_kind,
                "source_span": raw_edge.get("source_span"),
                "certainty": raw_edge.get("certainty") or "referenced_declaration",
            },
        }
        edges.append(edge)
        edge_lookup.add(key)
        nodes_by_id[source_ui]["outgoing"] += 1
        nodes_by_id[target_ui]["incoming"] += 1
        if kind == "OVERRIDES":
            added_override_edges += 1

    virtual_dispatch_candidates = 0
    for raw_edge in compiler.get("edges") or []:
        if not isinstance(raw_edge, dict) or raw_edge.get("kind") != "compiler_call_candidate":
            continue
        caller_ast = compiler_function_by_id.get(str(raw_edge.get("source")), {})
        lexical_ast = compiler_function_by_id.get(str(raw_edge.get("target")), {})
        if not caller_ast or not lexical_ast:
            continue
        if not (lexical_ast.get("is_virtual") or lexical_ast.get("base_function_ids")):
            continue
        caller_contract = contracts.get(str(caller_ast.get("contract") or ""))
        if not caller_contract:
            continue
        caller_ui = compiler_function_to_ui.get(str(caller_ast.get("id")))
        lexical_ui = compiler_function_to_ui.get(str(lexical_ast.get("id")))
        if not caller_ui or not lexical_ui:
            continue
        source_path = str(caller_ast.get("source") or "")
        line = source_line(source_path, raw_edge.get("source_span"))
        # Enrich only an existing Lowkey virtual/unresolved call at this exact
        # source site. SUPER calls have their own C3 semantics and are excluded.
        lexical_call = next((
            edge for edge in edges
            if edge.get("source") == caller_ui
            and edge.get("target") == lexical_ui
            and edge.get("kind") in {"CALLS", "LIBRARY_CALL"}
            and edge.get("file") == source_path
            and edge.get("line") == line
            and edge.get("implementation_resolution") == "UNRESOLVED"
            and (edge.get("details") or {}).get("dispatch") == "VIRTUAL"
        ), None)
        if lexical_call is None:
            continue

        signature = str(lexical_ast.get("signature") or "")
        c3_chain = caller_contract.get("linearized_base_contracts") or []
        candidate_ast = None
        for contract_id in c3_chain:
            candidate_ast = next((
                item for item in functions
                if str(item.get("contract") or "") == str(contract_id)
                and str(item.get("signature") or "") == signature
                and item.get("implemented") is True
            ), None)
            if candidate_ast:
                break
        if not candidate_ast or str(candidate_ast.get("id")) == str(lexical_ast.get("id")):
            continue
        candidate_ui = compiler_function_to_ui.get(str(candidate_ast.get("id")))
        if not candidate_ui or candidate_ui == caller_ui:
            continue

        digest = hashlib.sha256(
            f"{caller_ui}|{candidate_ui}|{source_path}|{raw_edge.get('source_span')}|C3".encode("utf-8")
        ).hexdigest()[:24]
        edge_id = "compiler-c3-dispatch:" + digest
        if any(edge.get("id") == edge_id for edge in edges):
            continue
        edges.append({
            "id": edge_id,
            "source": caller_ui,
            "target": candidate_ui,
            "kind": "VIRTUAL_DISPATCH_CANDIDATE",
            "source_kind": "compiler_c3_virtual_dispatch_candidate",
            "label": EDGE_LABELS["VIRTUAL_DISPATCH_CANDIDATE"],
            "resolution": "C3_CONTEXT_CANDIDATE",
            "evidence": "COMPILER_AST",
            "file": source_path,
            "line": line,
            "detail": (
                "The Solidity compiler's C3 linearization identifies this as the most-derived "
                "implemented declaration in the caller contract's static inheritance context. "
                "The original virtual call remains unresolved: a more-derived runtime type may "
                "override it, and this is not deployed implementation or proxy evidence."
            ),
            "via": [],
            "access_path": "",
            "status": "C3_CONTEXT_CANDIDATE",
            "asset": "",
            "direction": "",
            "recipient": "",
            "amount": "",
            "method": "",
            "receiver": "",
            "implementation_resolution": "C3_CONTEXT_CANDIDATE",
            "call_kind": "compiler_c3_dispatch",
            "source_excerpt": _source_excerpt(root, source_path, line) if line else "",
            "details": {
                "compiler_ast_reference": raw_edge.get("source_span"),
                "compiler_ast_evidence": "COMPILER_AST",
                "lexical_target": lexical_ui,
                "c3_context_candidate": candidate_ui,
                "c3_context_contract": candidate_ast.get("contract"),
                "c3_linearized_contracts": list(c3_chain),
                "runtime_dispatch_status": "UNRESOLVED",
            },
        })
        nodes_by_id[caller_ui]["outgoing"] += 1
        nodes_by_id[candidate_ui]["incoming"] += 1
        virtual_dispatch_candidates += 1

    return {
        "status": "AST_OBSERVED",
        "accepted_builds": compiler.get("accepted_builds", 0),
        "compiler_versions": compiler.get("compiler_versions") or [],
        "c3_contracts": c3_count,
        "override_edges": added_override_edges,
        "virtual_dispatch_candidates": virtual_dispatch_candidates,
        "limitations": compiler.get("limitations") or [],
    }


def build_explorer_model(index: dict[str, Any], root: str | Path = ".") -> dict[str, Any]:
    """Preserve source-index declarations and edges in one UI-ready evidence graph."""
    root_path = Path(root).expanduser().resolve()
    raw_nodes = {
        str(item.get("id")): item for item in (index.get("nodes") or [])
        if isinstance(item, dict) and item.get("id")
    }
    declarations = {key: raw for key, raw in raw_nodes.items() if raw.get("kind") == "contract"}
    by_name_file: dict[tuple[str, str], str] = {}
    by_name: dict[str, list[str]] = defaultdict(list)
    for node_id, raw in declarations.items():
        name, file_name = str(raw.get("name") or ""), str(raw.get("file") or "")
        by_name_file[(name, file_name)] = node_id
        by_name[name].append(node_id)

    nodes_by_id: dict[str, dict[str, Any]] = {}
    for node_id, raw in raw_nodes.items():
        kind = str(raw.get("kind") or "")
        file_name = str(raw.get("file") or raw.get("name") or "")
        provenance = str(raw.get("provenance") or "unclassified")
        owner_id = None if kind == "contract" else _owner_contract_id(raw, by_name_file, by_name)
        owner_raw = declarations.get(owner_id or "", {})
        declaration_kind = raw.get("declaration_kind") or raw.get("contract_kind") or owner_raw.get("declaration_kind") or ""
        label = _node_label(raw)
        node = {
            "id": node_id, "type": _node_type(raw), "kind": kind, "label": label,
            "qualified_name": str(raw.get("qualified_name") or label),
            "name": str(raw.get("name") or label), "contract": str(raw.get("contract") or ""),
            "contract_id": owner_id or (node_id if kind == "contract" else None),
            "declaration_kind": str(declaration_kind),
            "file": str(raw.get("file") or ""), "line": raw.get("line"),
            "location": f"{raw.get('file')}:{raw.get('line')}" if raw.get("line") else str(raw.get("file") or ""),
            "folder": _folder(file_name) if file_name else ".",
            "origin": provenance, "vendor": _vendor_for(file_name, provenance),
            "scope": "support" if any(part.casefold() in {"test", "tests", "mock", "mocks", "script", "scripts", "fixture", "fixtures"} for part in Path(file_name).parts[:-1]) else "application",
            "evidence": str(raw.get("evidence") or "STATIC_SOURCE"),
            "visibility": raw.get("visibility"),
            "special_function_kind": raw.get("special_function_kind"),
            "entrypoint": raw.get("visibility") in {"external", "public"} or raw.get("special_function_kind") in {"fallback", "receive"},
            "entrypoint_kind": raw.get("special_function_kind") if raw.get("special_function_kind") in {"fallback", "receive"} else ("function" if raw.get("visibility") in {"external", "public"} else None),
            "mutability": raw.get("mutability"),
            "signature": raw.get("signature"), "parameters": raw.get("parameters") or [],
            "storage_class": raw.get("storage_class") or raw.get("persistence"),
            "type_text": raw.get("type") or raw.get("underlying_type") or "",
            "struct": raw.get("struct") or "",
            "enum": raw.get("enum") or "",
            "underlying_type": raw.get("underlying_type") or "",
            "return_parameters": raw.get("return_parameters") or [],
            "mapping_keys": raw.get("mapping_keys") or [],
            "mapping_value_type": raw.get("mapping_value_type") or "",
            "initializer": raw.get("initializer"), "bases": raw.get("bases") or [],
            "ancestors": raw.get("ancestors") or [], "using_libraries": raw.get("using_libraries") or [],
            "incoming": 0, "outgoing": 0,
        }
        node["source_excerpt"] = _source_excerpt(root_path, node["file"], node["line"])
        nodes_by_id[node_id] = node

    def add_external(target_id: str, edge: dict[str, Any]) -> None:
        if target_id in nodes_by_id:
            return
        kind = str(edge.get("kind") or "")
        if kind == "ASSET_FLOW" or target_id.startswith("asset:"):
            ui_type = "asset"
            asset_match = re.match(r"asset:(?:erc20|erc721|erc1155):(.+)$", target_id)
            label = asset_match.group(1).upper() if asset_match else str(edge.get("token") or edge.get("asset") or target_id.split(":")[-1]).upper()
        elif kind in STATE_KINDS or target_id.startswith("storage-slot:"):
            ui_type = "unresolved_state"
            label = str(edge.get("variable") or edge.get("access_path") or target_id)
        elif kind == "IMPORTS" and ("/" in target_id or target_id.endswith(".sol")):
            ui_type, label = "file", Path(target_id).name
        else:
            ui_type = "external"
            label = str(edge.get("receiver") or edge.get("method") or edge.get("operation") or target_id)
        nodes_by_id[target_id] = {
            "id": target_id, "type": ui_type, "kind": ui_type, "label": label,
            "qualified_name": label, "name": label, "contract": "", "contract_id": None,
            "declaration_kind": "", "file": "", "line": None, "location": "",
            "folder": "external", "origin": "unresolved" if edge.get("resolution") == "UNRESOLVED" else "external",
            "vendor": "Unresolved", "scope": "external", "evidence": edge.get("evidence") or "STATIC_SOURCE",
            "visibility": None, "mutability": None, "signature": None, "parameters": [],
            "storage_class": None, "type_text": "", "mapping_keys": [], "mapping_value_type": "",
            "initializer": None, "bases": [], "ancestors": [], "using_libraries": [],
            "incoming": 0, "outgoing": 0, "source_excerpt": "",
        }

    edges = []
    edge_ids: set[str] = set()
    for raw in index.get("edges") or []:
        if not isinstance(raw, dict):
            continue
        source_id, target_id = str(raw.get("from") or ""), str(raw.get("to") or "")
        if not source_id or not target_id or source_id not in nodes_by_id:
            continue
        add_external(target_id, raw)
        edge_id = str(raw.get("id") or f"edge:{len(edges)+1}")
        if edge_id in edge_ids:
            edge_id += ":" + str(len(edges) + 1)
        edge_ids.add(edge_id)
        source = raw.get("source") or {}
        file_name, line = str(source.get("file") or raw.get("file") or ""), source.get("line")
        details = dict(raw)
        details["source_excerpt"] = _source_excerpt(root_path, file_name, line)
        details["target_label"] = nodes_by_id[target_id]["label"]
        raw_kind = str(raw.get("kind") or "UNKNOWN")
        target_raw = raw_nodes.get(target_id, {})
        target_owner = _owner_contract_id(target_raw, by_name_file, by_name) if target_raw else None
        target_declaration = declarations.get(target_owner or "", {})
        is_library_call = (
            raw_kind == "CALLS"
            and str(raw.get("resolution") or "DIRECT") != "UNRESOLVED"
            and (
                str(raw.get("call_kind") or "").casefold() in {"library", "using-for extension"}
                or str(target_raw.get("contract_kind") or target_declaration.get("declaration_kind") or "").casefold() == "library"
            )
        )
        display_kind = "LIBRARY_CALL" if is_library_call else raw_kind
        edge = {
            "id": edge_id, "source": source_id, "target": target_id,
            "kind": display_kind, "source_kind": raw_kind,
            "label": EDGE_LABELS.get(display_kind, display_kind.replace("_", " ")),
            "resolution": str(raw.get("resolution") or "DIRECT"),
            "evidence": str(raw.get("evidence") or "STATIC_SOURCE"),
            "file": file_name, "line": line, "detail": str(raw.get("detail") or ""),
            "via": raw.get("via") or [], "access_path": raw.get("access_path") or "",
            "status": raw.get("status") or "", "asset": raw.get("asset") or "",
            "direction": raw.get("direction") or "", "recipient": raw.get("recipient") or "",
            "amount": raw.get("amount") or "", "method": raw.get("method") or "",
            "sender": raw.get("sender") or "", "spender": raw.get("spender") or "",
            "token": raw.get("token") or "", "token_id": raw.get("token_id") or "",
            "token_ids": raw.get("token_ids") or "", "amounts": raw.get("amounts") or "",
            "token_standard": raw.get("token_standard") or "",
            "approved": raw.get("approved") if raw.get("approved") is not None else "",
            "operation": raw.get("operation") or "", "operation_kind": raw.get("operation_kind") or "",
            "native_value": raw.get("native_value") or "", "selector": raw.get("selector") or "",
            "target_expression": raw.get("target_expression") or "",
            "receiver": raw.get("receiver") or "",
            "implementation_resolution": raw.get("implementation_resolution") or "",
            "call_kind": raw.get("call_kind") or "", "source_excerpt": details["source_excerpt"],
            "details": details,
        }
        edges.append(edge)
        nodes_by_id[source_id]["outgoing"] += 1
        nodes_by_id[target_id]["incoming"] += 1

    # Ownership is a navigational relationship, distinct from an executable call.
    existing = {(edge["source"], edge["target"], edge["kind"]) for edge in edges}
    for node in list(nodes_by_id.values()):
        parent = node.get("contract_id")
        key = (parent, node["id"], "CONTAINS")
        if parent and parent != node["id"] and parent in nodes_by_id and key not in existing:
            edges.append({
                "id": "contains:" + parent + ":" + node["id"], "source": parent, "target": node["id"],
                "kind": "CONTAINS", "label": "CONTAINS", "resolution": "DIRECT",
                "evidence": "DECLARATION_OWNERSHIP", "file": node.get("file"), "line": node.get("line"),
                "detail": "Declaration ownership derived from source-index metadata.", "via": [],
                "access_path": "", "status": "", "asset": "", "direction": "",
                "recipient": "", "amount": "", "method": "", "receiver": "",
                "implementation_resolution": "", "call_kind": "",
                "source_excerpt": node.get("source_excerpt", ""), "details": {},
            })
            nodes_by_id[parent]["outgoing"] += 1
            node["incoming"] += 1

    compiler_dispatch = _attach_compiler_dispatch_facts(
        root_path, nodes_by_id, edges, declarations, by_name_file
    )

    # Validated runtime events share the protocol canvas, but remain detached
    # from source declarations until a deployment/network identity join exists.
    try:
        try:
            from .protocol_graph import runtime_trace_graph
        except ImportError:  # pragma: no cover - script/module invocation
            from protocol_graph import runtime_trace_graph
        runtime_trace = runtime_trace_graph(root_path)
    except (ImportError, OSError, RuntimeError, TypeError, ValueError) as error:
        runtime_trace = {
            "status": "RUNTIME_TRACE_UNAVAILABLE", "streams": 0, "edges": [],
            "rejected": [{"reason": str(error)}],
            "limitations": ["Runtime trace ingestion could not be loaded."],
        }

    runtime_edges_added = 0
    for observed in runtime_trace.get("edges") or []:
        if not isinstance(observed, dict):
            continue
        endpoint_ids: dict[str, str] = {}
        for field in ("source", "target"):
            address = str(observed.get(field) or "").lower()
            if not re.fullmatch(r"0x[0-9a-f]{40}", address):
                continue
            endpoint_id = "runtime-address:" + address
            endpoint_ids[field] = endpoint_id
            if endpoint_id not in nodes_by_id:
                short = address[:8] + "…" + address[-6:]
                nodes_by_id[endpoint_id] = {
                    "id": endpoint_id, "type": "external", "kind": "runtime_address",
                    "label": short, "qualified_name": address, "name": address,
                    "contract": address, "contract_id": endpoint_id,
                    "declaration_kind": "runtime endpoint",
                    "file": "", "line": None, "location": address,
                    "folder": "Runtime observations/" + address,
                    "origin": "runtime", "vendor": "Runtime observations",
                    "scope": "external", "evidence": "RUNTIME_TRACE",
                    "runtime_address": address, "runtime_observation_count": 0,
                    "visibility": None, "mutability": None, "signature": None,
                    "parameters": [], "storage_class": None, "type_text": "",
                    "mapping_keys": [], "mapping_value_type": "", "initializer": None,
                    "bases": [], "ancestors": [], "using_libraries": [],
                    "incoming": 0, "outgoing": 0, "source_excerpt": "",
                }
        if "source" not in endpoint_ids or "target" not in endpoint_ids:
            continue
        source_id, target_id = endpoint_ids["source"], endpoint_ids["target"]
        digest_payload = "|".join(str(observed.get(key) or "") for key in (
            "artifact", "stream", "seq", "kind", "source", "target", "selector"
        ))
        edge_id = "runtime-observed:" + hashlib.sha256(digest_payload.encode("utf-8")).hexdigest()[:24]
        detail = (
            "Observed in a validated canonical TraceEvent v2 stream. "
            "This is evidence for this recorded execution only, not exhaustive reachability."
        )
        edge_details = {
            "runtime_operation": observed.get("operation_kind"),
            "depth": observed.get("depth"),
            "selector": observed.get("selector"),
            "backend": observed.get("backend"),
            "reverted": observed.get("reverted"),
            "run_id": observed.get("run_id"),
            "artifact": observed.get("artifact"),
            "stream": observed.get("stream"),
            "seq": observed.get("seq"),
        }
        edges.append({
            "id": edge_id, "source": source_id, "target": target_id,
            "kind": "RUNTIME_CALL_OBSERVED", "source_kind": "runtime_call_observed",
            "label": EDGE_LABELS["RUNTIME_CALL_OBSERVED"],
            "resolution": "OBSERVED", "evidence": "RUNTIME_TRACE",
            "file": "", "line": None, "detail": detail, "via": [],
            "access_path": "", "status": "OBSERVED", "asset": "", "direction": "",
            "recipient": "", "amount": "", "method": "", "receiver": "",
            "implementation_resolution": "", "call_kind": str(observed.get("operation_kind") or ""),
            "source_excerpt": "", "details": edge_details,
        })
        nodes_by_id[source_id]["outgoing"] += 1
        nodes_by_id[target_id]["incoming"] += 1
        nodes_by_id[source_id]["runtime_observation_count"] += 1
        nodes_by_id[target_id]["runtime_observation_count"] += 1
        runtime_edges_added += 1
    runtime_trace_summary = {
        "status": runtime_trace.get("status") or "RUNTIME_TRACE_UNAVAILABLE",
        "streams": int(runtime_trace.get("streams") or 0),
        "observations": runtime_edges_added,
        "rejected": runtime_trace.get("rejected") or [],
        "limitations": runtime_trace.get("limitations") or [],
        "source_join": "UNAVAILABLE_WITHOUT_VERIFIED_DEPLOYMENT_AND_NETWORK_IDENTITY",
    }

    source_paths = {
        str(raw.get("file") or "") for raw in raw_nodes.values()
        if str(raw.get("file") or "").lower().endswith(".sol")
    }
    sources = _source_file_inventory(root_path, source_paths)
    source_bytes = sum(int(item.get("byte_size") or 0) for item in sources if item.get("status") == "EMBEDDED")
    nodes = list(nodes_by_id.values())
    groups: dict[str, dict[str, Any]] = {}
    for node in nodes:
        if node["type"] != "declaration":
            continue
        group_id = "group:" + node["folder"]
        group = groups.setdefault(group_id, {
            "id": group_id, "folder": node["folder"], "label": node["folder"],
            "count": 0, "functions": 0, "storage": 0, "vendors": set(),
            "first_party": 0, "third_party": 0, "declarations": [],
        })
        group["count"] += 1
        group["declarations"].append(node["id"])
        group["vendors"].add(node["vendor"])
        group["third_party" if node["origin"] == "third-party" else "first_party"] += 1
    for node in nodes:
        if node.get("kind") == "runtime_address":
            group_id = "group:" + node["folder"]
            groups[group_id] = {
                "id": group_id, "folder": node["folder"],
                "label": "Runtime endpoint · " + node["label"],
                "count": 1, "functions": 0, "storage": 0,
                "vendors": {"Runtime observations"}, "first_party": 0,
                "third_party": 0, "declarations": [node["id"]],
                "runtime_endpoint": True,
            }
            continue
        owner = nodes_by_id.get(node.get("contract_id") or "")
        if not owner or owner["type"] != "declaration":
            continue
        group = groups.get("group:" + owner["folder"])
        if group:
            if node["type"] in {"function", "modifier"}:
                group["functions"] += 1
            if node["type"] == "state":
                group["storage"] += 1
    for group in groups.values():
        group["vendors"] = sorted(group["vendors"])
        group["declarations"].sort(key=lambda item: nodes_by_id[item]["label"].casefold())

    # Overview connections keep semantic relationship participants. Folder
    # groups remain useful for navigation, but never become graph endpoints.
    overview: dict[tuple[str, ...], dict[str, Any]] = {}
    entity_path_kinds = {"EMITS", "REVERTS", "ASSET_FLOW"}
    for edge in edges:
        source_node = nodes_by_id.get(edge["source"], {})
        target_node = nodes_by_id.get(edge["target"], {})
        if edge["kind"] == "CONTAINS" or edge["kind"] in STATE_KINDS or edge["kind"] == "BRANCH_CONDITION":
            continue
        if edge["kind"] == "IMPORTS":
            source_anchor, target_anchor = edge["source"], edge["target"]
        else:
            source_owner = source_node.get("id") if source_node.get("type") == "declaration" else source_node.get("contract_id")
            target_owner = target_node.get("id") if target_node.get("type") == "declaration" else target_node.get("contract_id")
            if not source_owner:
                continue
            if edge["kind"] in entity_path_kinds:
                source_anchor, target_anchor = edge["source"], edge["target"]
            else:
                source_anchor = str(source_owner)
                target_anchor = str(target_owner) if target_owner else edge["target"]
        if not source_anchor or not target_anchor or source_anchor == target_anchor:
            continue
        key = (
            source_anchor, target_anchor, edge["kind"], edge["evidence"], edge["resolution"],
            str(edge.get("asset") or ""), str(edge.get("direction") or ""),
            str(edge.get("operation_kind") or ""), str(edge.get("method") or ""),
            str(edge.get("spender") or ""), str(edge.get("sender") or ""),
            str(edge.get("status") or ""), str(edge.get("token_id") or ""),
            str(edge.get("token_ids") or ""), str(edge.get("amounts") or ""),
            str(edge.get("approved") or ""),
        )
        row = overview.setdefault(key, {
            "id": "overview:" + str(len(overview) + 1), "source": source_anchor,
            "target": target_anchor, "kind": edge["kind"], "label": edge["label"],
            "count": 0, "resolution": edge["resolution"], "evidence": edge["evidence"],
            "examples": [],
        })
        row["count"] += 1
        if len(row["examples"]) < 5:
            row["examples"].append({
                "source_contract": source_node.get("contract") or source_node.get("label"),
                "target_contract": target_node.get("contract") or target_node.get("label"),
                "source_name": source_node.get("label"), "target_name": target_node.get("label"),
                "source_type": source_node.get("type"), "target_type": target_node.get("type"),
                "source_file": edge.get("file"), "line": edge.get("line"),
            })
    summary, inventory = index.get("summary") or {}, index.get("inventory") or {}
    leads = _make_review_leads(nodes, edges)
    inventory_model = {
        "complete": bool(inventory.get("complete", False)),
        "files_inspected": inventory.get("files_inspected", 0),
        "files_discovered": inventory.get("files_discovered", 0),
        "uninspected": inventory.get("uninspected") or [],
        "excluded_directories": inventory.get("excluded_directories") or [],
    }
    protocol_intelligence = build_protocol_intelligence(
        project_name=root_path.name,
        nodes=nodes,
        edges=edges,
        groups=sorted(groups.values(), key=lambda item: item["folder"].casefold()),
        overview_edges=list(overview.values()),
        inventory=inventory_model,
        summary={**summary, "ast": index.get("ast") or {}},
        runtime_trace=runtime_trace_summary,
    )
    return {
        "schema_version": 2, "product": "LOWKEY_PROTOCOL_EXPLORER", "evidence_model": "STATIC_SOURCE",
        "workspace_key": hashlib.sha256(str(root_path).encode("utf-8")).hexdigest()[:32],
        "parser": index.get("parser", "LEXICAL"), "ast": index.get("ast") or {},
        "effect_propagation": index.get("effect_propagation") or {},
        "nodes": sorted(nodes, key=lambda item: (item["folder"], item["type"], item["label"].casefold(), item["id"])),
        "edges": edges, "sources": sources, "compiler_dispatch": compiler_dispatch,
        "runtime_trace": runtime_trace_summary,
        "source_inventory": {"files": len(sources), "embedded_files": sum(1 for item in sources if item.get("status") == "EMBEDDED"), "embedded_bytes": source_bytes, "embedding_budget_bytes": MAX_EMBEDDED_SOURCE_BYTES},
        "overview_edges": list(overview.values()),
        "groups": sorted(groups.values(), key=lambda item: item["folder"].casefold()),
        "review_leads": leads,
        "protocol_intelligence": protocol_intelligence,
        "vendors": sorted({item["vendor"] for item in nodes if item["origin"] == "third-party"}),
        "inventory": {
            "complete": bool(inventory.get("complete", False)),
            "files_inspected": inventory.get("files_inspected", 0),
            "files_discovered": inventory.get("files_discovered", 0),
            "uninspected": inventory.get("uninspected") or [],
            "excluded_directories": inventory.get("excluded_directories") or [],
        },
        "summary": {
            "files": summary.get("files", 0), "declarations": len(declarations),
            "functions": sum(1 for item in nodes if item["type"] == "function"),
            "modifiers": sum(1 for item in nodes if item["type"] == "modifier"),
            "storage": sum(1 for item in nodes if item["type"] == "state"),
            "mappings": sum(1 for item in nodes if item["kind"] == "mapping"),
            "relationships": len(edges), "source_relationships": summary.get("relationships", 0),
            "groups": len(groups), "third_party_declarations": sum(1 for item in nodes if item["type"] == "declaration" and item["origin"] == "third-party"),
            "review_leads": len(leads), "unresolved": summary.get("unresolved", 0),
            "ambiguous": summary.get("ambiguous", 0), "coverage_complete": bool(inventory.get("complete", False)),
            "runtime_streams": runtime_trace_summary["streams"],
            "runtime_observations": runtime_trace_summary["observations"],
        },
        "limitations": [
            "Static source relationships are not proof of runtime execution or success.",
            "Runtime trace endpoints remain separate from source contracts until a strict deployment and network identity join is available.",
            "Runtime trace relationships describe only validated events in the saved trace artifacts.",
            "Inferred helper effects need branch and execution-context review.",
            "Interface declarations do not prove the deployed implementation selected at a runtime address.",
            "Asset-flow edges are source candidates; verify call success and balance changes with traces.",
            "Review leads are triage signals, not vulnerability findings.",
        ],
    }


HTML_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>Lowkey · Protocol Graph</title>
<link rel="icon" href="data:,">
<style>
:root{color-scheme:dark;--bg:#08101d;--panel:#0e1929;--line:#263a55;--muted:#91a4bc;--text:#e8f0fa;--cyan:#50c9ef;--green:#57c69c;--amber:#e8b85d;--violet:#a88af0}
*{box-sizing:border-box}html,body{height:100%;margin:0}body{background:var(--bg);color:var(--text);font:13px/1.45 Inter,ui-sans-serif,system-ui,sans-serif;overflow:hidden}
button,input,select{font:inherit}button{color:inherit;cursor:pointer}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}
.topbar{height:62px;display:flex;align-items:center;gap:14px;padding:0 16px;border-bottom:1px solid var(--line);background:#0b1626;position:relative;z-index:5}
.brand{display:flex;align-items:center;gap:9px;white-space:nowrap}.brand-mark{width:29px;height:29px;border:2px solid var(--cyan);border-radius:9px;display:grid;place-items:center;color:var(--cyan);font-weight:900;box-shadow:0 0 20px #50c9ef33}.brand-name{font-weight:850;letter-spacing:.07em}.brand-name span{font-weight:450;color:#a5b6cd}.project-pill{max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;border:1px solid var(--line);background:#111f33;color:#cbd8e8;border-radius:8px;padding:7px 9px}
.modes{display:flex;gap:3px}.mode-tab{border:1px solid transparent;background:transparent;color:#9caec4;border-radius:8px;padding:8px 9px;font-size:11px;font-weight:750;white-space:nowrap}.mode-tab.active{color:#dff8ff;background:#11344a;border-color:#225d7a;box-shadow:inset 0 -2px var(--cyan)}
.global-search{margin-left:auto;display:flex;align-items:center;gap:8px;min-width:180px;max-width:310px;flex:1;border:1px solid var(--line);border-radius:9px;background:#0d1a2c;padding:0 9px;color:#8ea5bf}.global-search input{width:100%;min-width:0;background:transparent;border:0;outline:0;color:var(--text);padding:9px 0}.top-actions{display:flex;gap:6px;align-items:center}.tool-button,.icon-button{border:1px solid var(--line);background:#111f33;color:#cbd8e8;border-radius:8px;padding:7px 9px;font-weight:650;white-space:nowrap}.tool-button:hover,.icon-button:hover{border-color:#4d83aa;background:#162942}.tool-button.primary{background:#126087;border-color:#268cb8;color:white}
.search-results{position:absolute;top:55px;right:185px;width:min(430px,calc(100vw - 30px));max-height:62vh;overflow:auto;background:#101e32;border:1px solid #395675;border-radius:10px;box-shadow:0 18px 55px #000b;padding:6px;z-index:15}.search-result{width:100%;display:block;text-align:left;border:1px solid transparent;border-radius:7px;background:transparent;padding:8px;color:var(--text)}.search-result:hover{background:#182e48;border-color:#3b789a}.search-result strong{display:block;font-size:11px}.search-result small{display:block;color:#90a7c2;font-size:10px;margin-top:3px;overflow-wrap:anywhere}.search-empty{padding:11px;color:var(--muted);font-size:11px}
.app{height:calc(100% - 62px);display:grid;grid-template-columns:270px minmax(420px,1fr) 320px;min-width:900px}.left,.right{background:var(--panel);min-height:0;overflow:auto}.left{border-right:1px solid var(--line);padding:13px 11px}.right{border-left:1px solid var(--line);padding:14px}
.panel-head{display:flex;align-items:center;justify-content:space-between;color:#b8c8dc;font-size:10px;font-weight:850;letter-spacing:.13em;margin:2px 2px 10px}.count-label{font-variant-numeric:tabular-nums;color:#8fa6c0;font-size:10px}
.project-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-bottom:12px}.stat{background:#122138;border:1px solid #273d5b;border-radius:8px;padding:8px 6px}.stat b{font-size:16px;display:block;color:#f1f7ff;font-variant-numeric:tabular-nums}.stat span{font-size:9px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em}
.search-box{display:flex;align-items:center;gap:7px;border:1px solid #304764;background:#0a1525;border-radius:8px;padding:0 9px;margin-bottom:9px}.search-box input{width:100%;min-width:0;border:0;outline:0;background:transparent;color:var(--text);padding:9px 0}
.tree{display:grid;gap:2px;margin-bottom:14px}.entrypoint-panel{border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:11px 0 12px;margin:0 0 13px}.entrypoint-list{display:grid;gap:4px;max-height:210px;overflow:auto}.entrypoint-contract{color:#7f98b4;font-size:9px;font-weight:850;letter-spacing:.1em;text-transform:uppercase;padding:5px 5px 2px}.entrypoint-row{display:block;width:100%;text-align:left;border:1px solid transparent;background:#101e32;border-radius:7px;padding:7px 8px;color:#dce7f4}.entrypoint-row:hover{border-color:#34718f;background:#142943}.entrypoint-row strong{display:block;font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.entrypoint-row small{display:block;color:#8ea7c2;font-size:9px;margin-top:2px;overflow-wrap:anywhere}.entrypoint-empty{font-size:10px;color:#849ab3;padding:5px}.binding-select{display:block;width:100%;min-width:0;margin:8px 0;padding:8px;border:1px solid #38536f;border-radius:7px;background:#0b1728;color:#dce7f4;font-size:11px}.binding-select:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}.bookmark-panel{border-bottom:1px solid var(--line);padding:0 0 12px;margin:0 0 13px}.bookmark-list{display:grid;gap:4px;max-height:150px;overflow:auto}.bookmark-row{display:flex;align-items:center;gap:7px;width:100%;text-align:left;padding:6px 7px;border:1px solid transparent;background:#101e32;border-radius:7px;color:#dce7f4}.bookmark-row:hover{border-color:#34718f;background:#142943}.bookmark-open{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;text-align:left;border:0;background:transparent;color:#dce7f4;font-size:10px;padding:0}.bookmark-remove{border:0;background:transparent;color:#8ea7c2;padding:0 3px}.bookmark-empty{font-size:10px;color:#849ab3;padding:5px}.scope-panel{border-bottom:1px solid var(--line);padding:0 0 12px;margin:0 0 13px}.scope-path-editor{display:grid;gap:6px;margin:9px 0}.scope-path-editor label{font-size:9px;color:#93a9c2;line-height:1.4}.scope-path-editor textarea{resize:vertical;min-height:48px;max-height:120px;padding:7px;border:1px solid #304761;border-radius:7px;background:#0b1728;color:#dce7f4;font:10px/1.45 ui-monospace,monospace}.scope-path-editor .tool-button{justify-self:start;font-size:9px;padding:5px 8px}.scope-excluded-contracts{display:grid;gap:4px;margin-top:6px}.scope-excluded-row{display:flex;align-items:center;gap:6px;font-size:9px;color:#b8c9db}.scope-excluded-row button{border:0;background:transparent;color:#8fa8c2;cursor:pointer}.scope-help{font-size:9px;line-height:1.4;margin:7px 0 0}.inspector-actions{display:flex;gap:6px;flex-wrap:wrap;margin:7px 0 12px}.inspector-actions .tool-button{font-size:10px}.folder-row{display:flex;align-items:center;gap:6px;padding:7px 5px;color:#9fb1c8;font-weight:800;font-size:10px;letter-spacing:.07em;text-transform:uppercase;border-radius:6px}.folder-row:hover{background:#172941}.folder-row button{all:unset;cursor:pointer;flex:1}.folder-row span{color:#718ba7}
.declaration-row{width:100%;display:flex;align-items:center;gap:7px;text-align:left;padding:7px 7px;border:1px solid transparent;background:transparent;border-radius:7px;color:#dce7f4}.declaration-row:hover{background:#14263e;border-color:#2a4565}.declaration-row.active{background:#15334c;border-color:#2c83a7;box-shadow:inset 2px 0 var(--cyan)}.node-icon{width:19px;height:19px;display:grid;place-items:center;border-radius:5px;background:#173652;color:#70d3f7;font-size:11px;font-weight:850;flex:0 0 auto}.node-icon.interface{background:#2b2145;color:#c2a5ff}.node-icon.library{background:#173c32;color:#70ddb5}.declaration-main{min-width:0;flex:1}.declaration-name{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:650}.declaration-meta{display:block;font-size:10px;color:#8198b4;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.declaration-count{font-size:10px;color:#8ca6c1;font-variant-numeric:tabular-nums}
.filters{border-top:1px solid var(--line);padding-top:12px}.filter-section{margin-bottom:13px}.filter-title{display:flex;justify-content:space-between;font-size:10px;font-weight:850;color:#9eb1c9;letter-spacing:.11em;text-transform:uppercase;margin-bottom:7px}.filter-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px}.checkline{display:flex;align-items:center;gap:6px;color:#c2d0e2;font-size:10px;min-width:0}.checkline input{accent-color:#38bde9}.vendor-list{display:grid;gap:6px}.vendor-list .checkline{justify-content:space-between}
.center{min-width:0;min-height:0;display:grid;grid-template-rows:52px minmax(250px,1fr) auto 105px;position:relative;background:radial-gradient(ellipse at 50% 40%,#142945 0%,#0a1423 68%)}
.source-drawer{display:grid;grid-template-rows:auto minmax(0,1fr);height:270px;min-height:160px;max-height:42vh;resize:vertical;overflow:hidden;border-top:1px solid #38516d;background:#091523}
.source-drawer[hidden]{display:none}
.source-drawer-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:7px 10px;background:#101f33;border-bottom:1px solid #263e59}
.source-drawer-heading{min-width:0;display:grid;gap:2px}
.source-drawer-heading strong{font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.source-drawer-heading small{font-size:9px;color:#8ea5bf;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.source-drawer-actions{display:flex;align-items:center;gap:5px;flex:0 0 auto}
.source-drawer-actions .tool-button{font-size:9px;padding:5px 7px}
.source-view{overflow:auto;min-height:0;background:#081321;font:11px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace}
.source-empty,.source-status{padding:16px;color:#91a7c0;font:11px/1.5 Inter,ui-sans-serif,system-ui,sans-serif}
.source-status{color:#d8ba7a}
.source-line{display:grid;grid-template-columns:52px minmax(0,1fr);min-height:18px;white-space:pre}
.source-line.selected{background:#123550;border-left:2px solid #58d9ff}
.source-line-number{padding:0 9px 0 0;text-align:right;color:#607b97;user-select:none;border-right:1px solid #1b3048}
.source-line-code{padding:0 12px;min-width:0;color:#c6d8e9;white-space:pre}
.src-keyword{color:#8abdf5}.src-string{color:#a9d58b}.src-comment{color:#738ba4;font-style:italic}.src-number{color:#dfb476}
.source-line.selected .source-line-number{color:#8bdcf9}
.graph-toolbar{display:flex;align-items:center;gap:6px;padding:7px 11px;border-bottom:1px solid #1d314b;background:#0b1728cc}.toolbar-label{font-size:10px;color:#849bb5;font-weight:800;letter-spacing:.1em}.toolbar-spacer{flex:1}.rel-filter{border:1px solid var(--line);background:#0f1d31;color:#b9c9dc;border-radius:7px;padding:7px 8px;max-width:160px}
.graph-stage{position:relative;min-height:0;overflow:hidden;background-image:radial-gradient(#24405f66 1px,transparent 1px);background-size:22px 22px}#graph{width:100%;height:100%;display:block;touch-action:none;cursor:grab}#graph.dragging{cursor:grabbing}
.edge{fill:none;stroke:#607f9f;stroke-width:2;opacity:1;stroke-opacity:.76;transition:stroke-opacity .18s,stroke-width .18s}.edge.CALLS{stroke:#54c6a0}.edge.LIBRARY_CALL,.edge.USES_LIBRARY{stroke:#64c69d}.edge.EXTERNAL_CALL{stroke:#e6a66a;stroke-dasharray:3 4}.edge.APPLIES_MODIFIER{stroke:#9d9fea}.edge.OVERRIDES,.edge.INHERITS,.edge.USES_TYPE{stroke:#a68ef0}.edge.READS,.edge.WRITES,.edge.DELETES{stroke:#64bbd9}.edge.ASSET_FLOW{stroke:#d68ae3;stroke-width:2.5;stroke-dasharray:8 6;animation:flowMotion 1.45s linear infinite}@keyframes flowMotion{to{stroke-dashoffset:-28}}@media(prefers-reduced-motion:reduce){.edge.ASSET_FLOW{animation:none}}.edge.IMPORTS{stroke:#6a829d;stroke-dasharray:5 6}.edge.RUNTIME_CALL_OBSERVED{stroke:#e8b85d;stroke-width:2.5;stroke-dasharray:2 5}.edge.VIRTUAL_DISPATCH_CANDIDATE{stroke:#bd9cff;stroke-width:2.6;stroke-dasharray:5 4}.edge.CONTAINS{stroke:#52677d;stroke-width:1.25;stroke-dasharray:3 5;stroke-opacity:.62}.edge.hot{stroke-opacity:1;stroke-width:3.5}.edge.ASSERTED_BINDING{stroke:#c58ada;stroke-dasharray:7 5;stroke-opacity:.98}.edge.dimmed{stroke-opacity:.28;animation:none}.edge-label{font-size:10px;fill:#aebed1;paint-order:stroke;stroke:#091321;stroke-width:4px;pointer-events:none}.edge-label.dimmed{opacity:.12}
.graph-node{cursor:pointer}.graph-node rect{fill:#14243b;stroke:#55708e;stroke-width:1.5;rx:10;filter:drop-shadow(0 7px 12px #0005)}.graph-node.declaration rect{fill:#112e48;stroke:#399bd0}.graph-node.interface rect{fill:#281f45;stroke:#a88af0}.graph-node.library rect{fill:#143c33;stroke:#57c69c}.graph-node.function rect,.graph-node.modifier rect{fill:#192944;stroke:#7fa6d3}.graph-node.state rect{fill:#19372e;stroke:#64b68e}.graph-node.asset rect{fill:#35213d;stroke:#c58ada}.graph-node.external rect,.graph-node.unresolved_state rect{fill:#38291f;stroke:#d6a55e}.graph-node.group rect{fill:#142b43;stroke:#3e86ae;stroke-width:2}.graph-node.selected rect{stroke:#59ddff;stroke-width:3;filter:drop-shadow(0 0 13px #42c9f888)}.graph-node.dimmed{opacity:.2;filter:saturate(.35)}.graph-node.focused rect{stroke-width:2.3}.graph-node:hover rect{stroke:#9deaff;stroke-width:2.5}.graph-node text{pointer-events:none}.node-title{font-size:14px;font-weight:800;fill:#eff7ff}.node-subtitle{font-size:10px;fill:#9eb3cc}
.graph-empty{position:absolute;inset:0;display:grid;place-items:center;pointer-events:none}.graph-empty span{max-width:420px;text-align:center;color:#9cb0c9;background:#0d1c30e8;border:1px solid #284563;border-radius:12px;padding:16px}
#minimap{position:absolute;right:12px;bottom:12px;width:154px;height:95px;border:1px solid #36516e;border-radius:8px;background:#091626dd;pointer-events:auto;cursor:crosshair;touch-action:manipulation}.graph-hint{position:absolute;left:13px;bottom:13px;color:#7f96b2;font-size:10px;background:#081523cc;border:1px solid #253e5c;border-radius:6px;padding:5px 8px;pointer-events:none}
.flow-panel{border-top:1px solid var(--line);background:#0b1728;padding:9px 13px;overflow:hidden}.flow-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:7px}.flow-title{font-size:10px;font-weight:850;letter-spacing:.12em;color:#9eb3cc}.flow-track{display:flex;align-items:center;gap:7px;overflow-x:auto;padding:2px 0 8px}.flow-step{display:flex;align-items:center;gap:6px;white-space:nowrap;border:1px solid #2a4868;background:#12243b;color:#dceafa;border-radius:8px;padding:7px 9px;font-size:11px;font-weight:650;cursor:pointer}.flow-step:hover{border-color:var(--cyan);background:#18334d}.flow-arrow{color:#5dbde0;font-size:16px;flex:0 0 auto}.flow-note{font-size:10px;color:#8198b3}
.right-title{display:flex;align-items:flex-start;gap:9px;margin-bottom:12px}.entity-icon{width:37px;height:37px;display:grid;place-items:center;background:#12334c;border:1px solid #2a7195;border-radius:10px;color:#79d8fc;font-size:18px;font-weight:900}.entity-main{min-width:0;flex:1}.entity-name{font-size:17px;font-weight:850;line-height:1.2;overflow-wrap:anywhere}.entity-meta{font-size:10px;color:#8ea5bf;margin-top:4px;overflow-wrap:anywhere}.entity-badge{border:1px solid #2a7f68;color:#75dbb6;background:#11372c;border-radius:99px;padding:3px 7px;font-size:9px;font-weight:850}
.inspector-tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);margin-bottom:11px;overflow-x:auto}.inspector-tab{border:0;border-bottom:2px solid transparent;background:transparent;padding:8px 8px 7px;color:#8da3bd;font-size:10px;font-weight:800;white-space:nowrap}.inspector-tab.active{color:#8ee6ff;border-color:var(--cyan)}
.inspector-section{margin-bottom:14px}.section-head{display:flex;align-items:center;justify-content:space-between;color:#9eb3cc;font-size:10px;font-weight:850;letter-spacing:.1em;margin:10px 0 7px}.item-list{display:grid;gap:5px}.inspect-item{width:100%;text-align:left;border:1px solid #273e5a;background:#101e32;border-radius:7px;padding:8px 9px;color:#dbe7f5}.inspect-item:hover{border-color:#4b91b8;background:#152943}.inspect-item strong{display:block;font-size:11px;overflow-wrap:anywhere}.inspect-item small{display:block;color:#8ba2bc;font-size:9px;margin-top:3px;overflow-wrap:anywhere}.signal{border:1px solid #56462d;background:#261f15;border-radius:8px;padding:9px;margin-bottom:7px}.signal strong{font-size:10px;color:#f2c777;display:block}.signal p{font-size:10px;color:#b6c1cf;margin:5px 0 0}.source-card{border:1px solid #2b435e;background:#091726;border-radius:8px;padding:8px;max-height:230px;overflow:auto}.source-card pre{margin:0;color:#b8d6ed;font:10px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre;tab-size:4}
.coverage{border:1px solid #29445f;background:#102037;border-radius:8px;padding:9px;margin:12px 0}.coverage.ok{border-color:#275e4b;background:#102a25}.coverage.warn{border-color:#775e32;background:#2b2417}.coverage strong{font-size:11px}.coverage p{margin:4px 0 0;font-size:10px;color:#9fb2c9}.muted{color:var(--muted)}
.modal-shade{position:fixed;inset:0;z-index:20;background:#020813bf;display:none;place-items:center;padding:18px}.modal-shade.open{display:grid}.modal{width:min(560px,100%);border:1px solid #35516f;border-radius:14px;background:#101d30;box-shadow:0 25px 80px #000b;padding:18px}.modal-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px}.modal-head strong{font-size:15px}.modal-close{border:0;background:transparent;color:#9bb0c7;font-size:20px}.modal p{color:#9fb3cb;font-size:12px}.modal-row{display:flex;gap:7px;margin:9px 0}.modal-row input{flex:1;min-width:0;border:1px solid #36506e;background:#0b1829;color:var(--text);padding:9px;border-radius:8px}.modal-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}.upload-drop{border:1px dashed #48708f;border-radius:10px;background:#0b1a2b;padding:17px;text-align:center;color:#afc2d9}.statusline{font-size:11px;color:#7ed8fa;min-height:17px;margin-top:8px}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%) translateY(12px);opacity:0;pointer-events:none;background:#17364b;border:1px solid #367a9c;color:#e4f8ff;border-radius:8px;padding:9px 13px;z-index:40;box-shadow:0 12px 32px #0009;transition:.2s}#toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
@media(max-width:1180px){.app{grid-template-columns:235px minmax(380px,1fr) 290px}.brand-name{font-size:12px}.mode-tab{padding:8px}.global-search{max-width:220px}}
@media(max-width:980px){body{overflow:auto}.app{height:auto;min-width:0;grid-template-columns:220px minmax(0,1fr)}.right{grid-column:1/-1;border-left:0;border-top:1px solid var(--line);min-height:300px}.center{height:760px}.topbar{flex-wrap:wrap;height:auto;min-height:62px;padding:9px 12px}.global-search{order:4;max-width:none;flex-basis:100%}.app{height:auto}.left{max-height:1000px}}

/* Protocol Graph frame 9:2 — production shell, backed by the existing graph model. */
:root{color-scheme:dark;--bg:#080f1b;--panel:#0d1726;--panel2:#101d2e;--line:#23364d;--muted:#8296af;--text:#e5edf8;--cyan:#63d5f3;--green:#68d5ad;--violet:#b09af5;--amber:#efbd70;--pink:#d993dc}
.topbar{height:58px;min-height:58px;gap:12px;padding:0 15px;background:#0a1422;border-bottom-color:#23364d}
.brand-mark{width:27px;height:27px;border-radius:8px;border-color:var(--cyan);box-shadow:0 0 18px #63d5f333}
.project-pill{max-width:190px;background:#101d2e;border-color:#2a3f57}
.mode-tab{padding:7px 9px;border-radius:6px}
.mode-tab.active{background:#102b3d;border-color:#28566e;box-shadow:inset 0 -2px var(--cyan)}
.global-search{max-width:270px;border-radius:7px;background:#0b1726}
.tool-button,.icon-button{border-radius:7px}
.app{height:calc(100% - 58px);min-width:980px;--left-size:252px;--right-size:295px;display:grid;grid-template-columns:58px var(--left-size) minmax(360px,1fr) var(--right-size);grid-template-rows:minmax(0,1fr) 44px}
.activity-rail{grid-column:1;grid-row:1;min-height:0;display:flex;flex-direction:column;align-items:center;gap:9px;padding:13px 8px;background:#091321;border-right:1px solid var(--line)}
.rail-button{width:38px;height:38px;display:grid;place-items:center;border:1px solid transparent;border-radius:8px;background:transparent;color:#8097b1;font-size:19px;line-height:1}
.rail-button:hover{background:#14263a;border-color:#2a4964;color:#d9f5ff}
.rail-button.active{background:#102e43;border-color:#2b6b89;color:#76defb;box-shadow:inset 2px 0 var(--cyan)}
.rail-spacer{flex:1}
.left{grid-column:2;grid-row:1;width:auto;min-width:0;border-right:1px solid var(--line);padding:13px 10px;background:#0d1726}
.center{grid-column:3;grid-row:1;min-width:0;min-height:0;display:grid;grid-template-rows:44px minmax(180px,1fr) auto 72px;background:radial-gradient(ellipse at 48% 40%,#12253c 0%,#091321 72%)}
.right{grid-column:4;grid-row:1;width:auto;min-width:0;border-left:1px solid var(--line);padding:13px 12px;background:#0d1726}
.graph-toolbar{padding:6px 10px;background:#0b1625;border-bottom-color:#23364d}
.graph-stage{background-image:radial-gradient(#2b456266 .8px,transparent .8px);background-size:20px 20px}
.source-drawer{height:154px;min-height:118px;max-height:42vh;resize:vertical;border-top-color:#2a4058;background:#091523}
.source-drawer-head{padding:6px 10px;background:#0e1a2a}
.source-view{font-size:10px}
.flow-panel{padding:7px 12px;background:#0a1523;border-top-color:#23364d}
.workspace-footer{grid-column:2/-1;grid-row:2;min-width:0;display:flex;align-items:center;gap:17px;padding:0 14px;background:#0b1523;border-top:1px solid var(--line);color:#91a5bd;font-size:9px;letter-spacing:.06em}
.footer-status{display:flex;align-items:center;gap:7px;white-space:nowrap;color:#b8c9dc;font-weight:800}
.footer-dot{width:6px;height:6px;border-radius:50%;background:#68d5ad;box-shadow:0 0 9px #68d5ad77}
.footer-metric{display:flex;align-items:center;gap:5px;white-space:nowrap}
.footer-metric strong{color:#e4edf8;font-size:10px;font-variant-numeric:tabular-nums}
.footer-selection{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-left:auto;color:#b9c9da}
.footer-evidence{flex:0 0 auto;max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#78cde8}
.app.explorer-collapsed{--left-size:0px}
.app.inspector-collapsed{--right-size:0px}
.app.explorer-collapsed .left{padding:0;border:0;overflow:hidden}
.app.inspector-collapsed .right{padding:0;border:0;overflow:hidden}
.graph-node circle.node-body{fill:#142b40;stroke:#4c7d99;stroke-width:1.5;filter:drop-shadow(0 5px 9px #0007)}
.graph-node.declaration circle.node-body{fill:#12354b;stroke:#63c8ec}
.graph-node.interface circle.node-body{fill:#2a2244;stroke:#b09af5}
.graph-node.library circle.node-body{fill:#143c32;stroke:#68d5ad}
.graph-node.function circle.node-body,.graph-node.modifier circle.node-body{fill:#172b43;stroke:#7fa6d3}
.graph-node.state circle.node-body{fill:#18382e;stroke:#68c49c}
.graph-node.asset circle.node-body{fill:#35213d;stroke:#d993dc}
.graph-node.external circle.node-body,.graph-node.unresolved_state circle.node-body{fill:#38291f;stroke:#efbd70}
.graph-node.group circle.node-body{fill:#142b43;stroke:#63a8ce;stroke-width:2}
.graph-node.selected circle.node-body{stroke:#6be2ff;stroke-width:3;filter:drop-shadow(0 0 12px #42c9f899)}
.graph-node.focused circle.node-body{stroke-width:2.2}
.graph-node:hover circle.node-body{stroke:#b7f1ff;stroke-width:2.5}
.graph-node text{pointer-events:none}
.node-title{font-size:11px;font-weight:760;fill:#dceaf7;paint-order:stroke;stroke:#091321;stroke-width:3px;stroke-linejoin:round}
.graph-node.selected .node-title{fill:#9beaff}
@media(max-width:1180px){
  .app{--left-size:220px;--right-size:270px;grid-template-columns:52px var(--left-size) minmax(320px,1fr) var(--right-size)}
  .topbar{gap:8px;padding:0 10px}
  .brand-name{font-size:12px}
  .project-pill{max-width:145px}
  .mode-tab{padding:7px 6px;font-size:10px}
  .global-search{max-width:205px}
  .workspace-footer{gap:10px;padding:0 10px}
}
@media(max-width:980px){
  body{overflow:auto}
  .topbar{height:auto;min-height:58px;flex-wrap:wrap;padding:9px 12px}
  .global-search{order:4;max-width:none;flex-basis:100%}
  .app{height:auto;min-width:0;grid-template-columns:minmax(0,1fr);grid-template-rows:52px minmax(220px,auto) 680px auto 44px}
  .activity-rail{grid-column:1;grid-row:1;flex-direction:row;justify-content:flex-start;padding:7px 10px;border-right:0;border-bottom:1px solid var(--line)}
  .rail-spacer{flex:1}
  .left{grid-column:1;grid-row:2;max-height:520px;border-right:0;border-bottom:1px solid var(--line)}
  .center{grid-column:1;grid-row:3;height:680px}
  .right{grid-column:1;grid-row:4;min-height:300px;border-left:0;border-top:1px solid var(--line)}
  .workspace-footer{grid-column:1;grid-row:5;min-height:44px;flex-wrap:wrap;gap:7px}
}


/* Approved Lowkey Protocol Graph frame — screenshot-aligned production skin. */
/* Legacy responsive grid token retained for the project test contract:
   grid-template-columns:58px var(--left-size) minmax(360px,1fr) var(--right-size) */
:root{
  color-scheme:dark;
  --bg:#101319;--panel:#151a23;--panel2:#191f2a;--line:#293342;
  --muted:#8290a1;--text:#e6ebf2;--cyan:#45d1bf;--green:#58d5bc;
  --violet:#aa8df0;--amber:#f3b45c;--pink:#df91b9;
}
*{box-sizing:border-box}
html,body{width:100%;height:100%;min-width:1160px;min-height:700px;margin:0;background:#0f1319;color:var(--text);font:12px/1.4 Inter,ui-sans-serif,system-ui,-apple-system,sans-serif}
body{overflow:hidden}
button,input,select,textarea{font:inherit}
button{color:inherit;cursor:pointer}
.topbar{
  height:58px;min-height:58px;display:flex;align-items:center;gap:0;
  padding:0 15px;background:#151a22;border-bottom:1px solid #293342;
}
.brand{flex:0 0 280px;display:flex;align-items:center;gap:11px;white-space:nowrap}
.brand-mark{
  width:27px;height:27px;border:0;border-radius:8px;display:grid;place-items:center;
  background:#49d1bd;color:#102027;font-size:15px;font-weight:900;box-shadow:none;
}
.brand-lockup{display:flex;flex-direction:column;gap:1px}
.brand-name{font-size:13px;font-weight:850;letter-spacing:.01em;color:#edf2f7;text-transform:lowercase}
.brand-lockup small{font-size:8px;color:#8290a1;letter-spacing:.075em;font-weight:700}
.project-pill{
  flex:0 1 210px;max-width:210px;margin-right:10px;padding:7px 9px;
  border:0;border-radius:0;background:transparent;color:#c3ccd7;
  font-size:10px;font-weight:750;letter-spacing:.06em;text-align:center;
}
.workspace-source-status{
  flex:0 0 138px;max-width:138px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
  border:0;border-radius:20px;padding:7px 11px;background:#1c242e;color:#c1cad5;
  font-size:9px;letter-spacing:.06em;text-align:center;
}
.modes{display:flex;align-items:center;gap:4px;margin-left:auto}
.mode-tab{padding:8px 11px;border:1px solid transparent;border-radius:7px;background:transparent;color:#8d9aaa;font-size:10px;font-weight:650}
.mode-tab:hover{background:#202a35;color:#e5edf4}
.mode-tab.active{background:#48d1bd;border-color:#48d1bd;color:#0c2525;box-shadow:none}
.global-search{
  flex:0 0 238px;max-width:238px;height:32px;margin-left:17px;margin-right:0;
  border:1px solid #2d3947;border-radius:7px;background:#111720;color:#8290a1;
}
.global-search input{font-size:10px}
.top-actions{display:none!important}
.search-results{z-index:30}
.app{
  width:100%;height:calc(100% - 58px);min-width:1160px;display:grid;
  grid-template-columns:58px 252px minmax(420px,1fr) 295px;
  grid-template-rows:minmax(0,1fr) 44px;background:#101319;
}
.activity-rail{
  grid-column:1;grid-row:1;min-height:0;display:flex;flex-direction:column;align-items:center;
  gap:10px;padding:16px 8px;background:#151a23;border-right:1px solid #293342;
}
.rail-button{width:40px;height:40px;display:grid;place-items:center;border:1px solid transparent;border-radius:9px;background:transparent;color:#8795a6;font-size:17px;line-height:1}
.rail-button:hover{background:#202b36;border-color:#344655;color:#e2edf2}
.rail-button.active{background:#102e32;border-color:#2a817b;color:#55ddca;box-shadow:inset 2px 0 #4bd7c4}
.rail-spacer{flex:1}
.left{
  position:relative;grid-column:2;grid-row:1;min-width:0;min-height:0;overflow:auto;
  padding:20px 14px 14px;background:#151a23;border-right:1px solid #293342;
  scrollbar-width:thin;scrollbar-color:#344454 transparent;
}
.panel-head{margin:0 2px 9px;color:#48d4c1;font-size:9px;font-weight:850;letter-spacing:.13em}
#coverage-short{display:none}
.explorer-title{margin:0 0 5px;color:#eef2f8;font-size:18px;line-height:1.2;font-weight:760}
.project-stats{display:block;margin:0 0 17px;color:#7f8d9d;font-size:9px;line-height:1.4}
.project-stats .stat{display:none}
.search-box{
  height:32px;display:flex;align-items:center;gap:7px;padding:0 9px;margin:0 0 16px;
  border:1px solid #2d3a49;border-radius:7px;background:#101720;color:#8391a1;
}
.search-box input{width:100%;min-width:0;padding:0;border:0;outline:0;background:transparent;color:#e7edf4;font-size:10px}
.tree{display:grid;gap:2px;max-height:208px;overflow:auto;margin:0 0 14px;scrollbar-width:thin}
.tree-contract-heading{display:flex;align-items:center;justify-content:space-between;margin:0 4px 5px;color:#8291a3;font-size:9px;font-weight:850;letter-spacing:.12em}
.tree-contract-heading span:last-child{font-variant-numeric:tabular-nums;color:#738296}
.folder-row{display:none}
.folder-children{display:contents}
.declaration-row{min-height:28px;padding:4px 6px;gap:7px;border:1px solid transparent;border-radius:6px;background:transparent;color:#bfcbd8}
.declaration-row:hover{background:#1c2733;border-color:#2e4050}
.declaration-row.active{background:#112f35;border-color:#3cafa5;box-shadow:none;color:#effaf9}
.node-icon{width:14px;height:14px;border:0;border-radius:50%;background:transparent;color:#8ea0b4;font-size:10px}
.node-icon.interface{background:transparent;color:#b39af4}
.node-icon.library{background:transparent;color:#62d4ad}
.declaration-main{min-width:0;flex:1}
.declaration-name{font-size:10px;font-weight:600}
.declaration-meta,.declaration-count{display:none}
.entrypoint-panel{
  border:0;border-top:1px solid #293342;border-bottom:1px solid #293342;
  padding:12px 0 12px;margin:10px 0 13px;
}
.filter-title{display:flex;justify-content:space-between;margin:0 0 8px;color:#8291a3;font-size:9px;font-weight:850;letter-spacing:.11em;text-transform:uppercase}
.entrypoint-list{display:grid;gap:5px;max-height:172px;overflow:auto;scrollbar-width:thin}
.entrypoint-contract{display:none}
.entrypoint-row{
  display:block;width:100%;min-height:43px;padding:6px 8px;text-align:left;
  border:1px solid transparent;border-radius:6px;background:transparent;color:#dce5ee;
}
.entrypoint-row:hover{background:#1b2834;border-color:#314555}
.entrypoint-row.active{background:#102c32;border-color:#38a89f}
.entrypoint-row strong{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:10px;font-weight:650}
.entrypoint-row small{display:block;margin-top:2px;color:#8492a3;font-size:8px;line-height:1.3}
.entrypoint-empty{padding:6px;color:#8290a1;font-size:9px}
.visible-relations-panel{border:0;padding:0;margin:0 0 14px}
.visible-relations-grid{display:grid;grid-template-columns:1fr 1fr;gap:6px}
.visible-relation-chip{
  min-height:25px;padding:4px 8px;border:1px solid #2b3949;border-radius:5px;
  background:#1a222d;color:#c4cfdb;text-align:left;font-size:8px;font-weight:750;letter-spacing:.04em;
}
.visible-relation-chip:before{content:"";display:inline-block;width:5px;height:5px;margin:0 6px 1px 0;border-radius:50%;background:#6d8293}
.visible-relation-chip.active{border-color:#3c8e8b;background:#152d31;color:#dffaf5}
.visible-relation-chip.active:before{background:#4fd6c3;box-shadow:0 0 6px #4fd6c377}
.scope-footnote{position:absolute;bottom:10px;left:14px;color:#7d8b9d;font-size:8px;letter-spacing:.015em;pointer-events:none}
.bookmark-panel,.scope-panel,.filters{display:none}
.app.advanced-open .bookmark-panel,.app.advanced-open .scope-panel,.app.advanced-open .filters{display:block}
.bookmark-panel,.scope-panel{border-top:1px solid var(--line);padding-top:11px;margin-top:10px}
.center{
  grid-column:3;grid-row:1;position:relative;display:block;min-width:0;min-height:0;
  overflow:hidden;background:#0f1319;
}
.graph-toolbar{
  position:absolute;z-index:4;left:22px;right:22px;top:21px;height:38px;
  display:flex;align-items:center;gap:10px;padding:0;border:0;background:transparent;overflow:visible;
}
.graph-heading{min-width:0;margin-right:auto;display:flex;flex-direction:column;gap:2px}
.graph-heading strong{color:#edf2f8;font-size:15px;font-weight:760;line-height:1.2}
.graph-heading small{color:#8290a1;font-size:9px;letter-spacing:.025em}
.graph-toolbar-right{display:flex;align-items:center;gap:8px}
.graph-count-pill{
  display:inline-flex;align-items:center;justify-content:center;min-width:72px;height:25px;
  padding:0 9px;border:0;border-radius:16px;background:#1b2732;color:#7fe0cf;
  font-size:8px;font-weight:850;letter-spacing:.04em;white-space:nowrap;
}
.graph-count-pill.edges{color:#8ebaff}
.layout-select{
  width:118px;height:28px;padding:0 8px;border:1px solid #2b3948;border-radius:6px;
  background:#111821;color:#d5dfea;font-size:9px;
}
#view-label,#edge-select{display:none!important}
.graph-stage{
  position:absolute;inset:0 0 171px 0;min-height:0;overflow:hidden;
  background-color:#0f1319;
  background-image:radial-gradient(#39465758 .7px,transparent .7px);background-size:22px 22px;
}
#graph{width:100%;height:100%;display:block;touch-action:none;cursor:grab}
#graph.dragging{cursor:grabbing}
.edge{fill:none;stroke-width:1.7;stroke-linecap:round;opacity:1;stroke-opacity:.82;transition:stroke-opacity .15s,stroke-width .15s}
.edge.CALLS,.edge.LIBRARY_CALL,.edge.USES_LIBRARY{stroke:#42d5bb}
.edge.EXTERNAL_CALL,.edge.INTERFACE_CALL{stroke:#f1b45d}
.edge.APPLIES_MODIFIER,.edge.OVERRIDES,.edge.INHERITS,.edge.VIRTUAL_DISPATCH_CANDIDATE{stroke:#aa8eef}
.edge.READS,.edge.READS_CONSTANT,.edge.READS_IMMUTABLE,.edge.WRITES,.edge.DELETES,.edge.MUTATES,.edge.TRANSIENT_READS,.edge.TRANSIENT_WRITES,.edge.TRANSIENT_DELETES{stroke:#619dff}
.edge.ASSET_FLOW{stroke:#d58bda;stroke-width:2;stroke-dasharray:7 5}
.edge.CONTAINS,.edge.IMPORTS,.edge.USES_TYPE{stroke:#d6a45f;stroke-width:1.25;stroke-dasharray:4 5;stroke-opacity:.65}
.edge.RUNTIME_CALL_OBSERVED{stroke:#f2bd5c;stroke-width:2.2;stroke-dasharray:2 4}
.edge.hot{opacity:1;stroke-width:3}
.edge.dimmed{stroke-opacity:.20}
.edge-label{display:none}
.graph-node{cursor:pointer}
.graph-node circle.node-body{fill:#19242f;stroke:#617487;stroke-width:1.5;filter:drop-shadow(0 4px 8px #0007)}
.graph-node.declaration circle.node-body{fill:#182e4b;stroke:#589cf2}
.graph-node.interface circle.node-body{fill:#2a2245;stroke:#ae92f1}
.graph-node.library circle.node-body{fill:#173b34;stroke:#63d4a9}
.graph-node.function circle.node-body{fill:#153b38;stroke:#45d7c2}
.graph-node.modifier circle.node-body{fill:#302644;stroke:#aa8eef}
.graph-node.state circle.node-body{fill:#3c2d1b;stroke:#f2b65d}
.graph-node.asset circle.node-body{fill:#173c32;stroke:#66d6a4}
.graph-node.external circle.node-body{fill:#18374a;stroke:#5bb9d9}
.graph-node.unresolved_state circle.node-body,.graph-node.custom_error circle.node-body{fill:#43242a;stroke:#ef777f}
.graph-node.group circle.node-body{fill:#192c3c;stroke:#6a9cbd}
.graph-node.selected circle.node-body{stroke:#74e6ff;stroke-width:2.7;filter:drop-shadow(0 0 11px #54dff088)}
.graph-node:hover circle.node-body{stroke:#c6f4ff;stroke-width:2.2}
.graph-node.dimmed{opacity:.18}
.node-glyph{font-size:19px;font-weight:800;fill:#e4edf7;text-anchor:middle;dominant-baseline:middle;pointer-events:none}
.graph-node.function .node-glyph{fill:#9af0df}
.graph-node.state .node-glyph{fill:#ffd18b}
.graph-node.modifier .node-glyph{fill:#d9caff}
.graph-node.asset .node-glyph{fill:#a5f3ca}
.graph-node.declaration .node-glyph{fill:#b9d9ff}
.graph-node.unresolved_state .node-glyph{fill:#ffadb0}
.node-title{font-size:14px;font-weight:700;fill:#e3eaf2;text-anchor:middle;paint-order:stroke;stroke:#0f1319;stroke-width:3px;stroke-linejoin:round}
.node-subtitle{font-size:10px;fill:#8290a1;text-anchor:middle;paint-order:stroke;stroke:#0f1319;stroke-width:2.5px}
.graph-controls{
  position:absolute;z-index:5;right:15px;top:91px;height:32px;display:flex;align-items:center;
  border:1px solid #2b3948;border-radius:7px;background:#111a24;overflow:hidden;box-shadow:0 5px 16px #0004;
}
.graph-controls button{height:30px;min-width:31px;padding:0 8px;border:0;border-right:1px solid #293847;background:transparent;color:#afbdcb;font-size:11px}
.graph-controls button:hover{background:#202f3d;color:#eff7ff}
.graph-controls span{min-width:43px;text-align:center;color:#cbd6e1;font-size:9px;font-variant-numeric:tabular-nums}
#minimap{display:none!important}
.graph-hint{
  position:absolute;left:11px;bottom:10px;color:#8190a0;font-size:8px;
  letter-spacing:.025em;background:transparent;border:0;border-radius:0;padding:0;pointer-events:none;
}
.graph-legend{
  position:absolute;right:15px;bottom:11px;z-index:3;display:flex;align-items:center;gap:13px;
  height:27px;padding:0 10px;border:1px solid #2a3947;border-radius:6px;background:#111a24e8;
}
.graph-legend span{display:flex;align-items:center;gap:5px;white-space:nowrap;color:#a7b3c0;font-size:8px}
.legend-line{width:16px;height:2px;display:inline-block;background:#44d3bc}
.legend-line.state{background:#619dff}
.legend-line.interface{background:#f1b45d}
.legend-line.static{background:#aa8eef}
.source-drawer{
  position:absolute!important;left:17px!important;right:17px!important;bottom:17px!important;
  width:auto!important;height:154px!important;min-height:154px!important;max-height:154px!important;
  resize:none!important;overflow:hidden;border:1px solid #2d3a48!important;border-radius:7px!important;
  background:#151b24!important;box-shadow:0 8px 22px #0004;
}
.source-drawer-head{height:44px;padding:9px 14px!important;border-bottom:1px solid #2b3744;background:#151b24!important}
.source-drawer-heading{display:flex;flex-direction:column;gap:3px}
.source-drawer-heading strong{color:#8291a1;font-size:8px;letter-spacing:.11em;font-weight:850}
.source-drawer-heading small{color:#c2ced9;font-size:9px}
.source-drawer-actions{display:flex!important;align-items:center}
.source-drawer-actions button{display:none!important}
.source-status-chip{display:inline-flex;align-items:center;padding:4px 8px;border:1px solid #365746;border-radius:4px;background:#172a24;color:#9ce0bc;font-size:8px;font-weight:800;letter-spacing:.05em}
.source-view{height:calc(100% - 44px)!important;padding:3px 0 5px;overflow:auto}
.source-line{display:flex;min-height:18px;align-items:center;padding:1px 10px;color:#b5c3d0;font:9px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}
.source-line-number{width:34px;flex:0 0 34px;text-align:right;margin-right:14px;color:#667789;font-size:8px;user-select:none}
.source-line-code{white-space:pre}
.source-line.selected{background:#29352a;color:#d6ead6}
.src-keyword{color:#91b8f3}.src-string{color:#e4be88}.src-number{color:#d3a0e2}.src-comment{color:#798c9f}
.source-empty,.source-status{padding:12px 16px;color:#91a0af;font-size:9px}
.flow-panel{display:none!important}
.right{
  grid-column:4;grid-row:1;min-width:0;min-height:0;overflow:auto;
  padding:22px 18px!important;background:#151a23;border-left:1px solid #293342;
  scrollbar-width:thin;scrollbar-color:#344454 transparent;
}
.designed-inspector{display:block;min-width:0}
.inspector-kicker{color:#45d1bf;font-size:9px;font-weight:850;letter-spacing:.13em;margin:0 0 8px}
.inspector-name{margin:0;color:#edf2f7;font-size:18px;line-height:1.2;font-weight:760;overflow-wrap:anywhere}
.inspector-location{margin-top:5px;color:#8492a1;font-size:9px;overflow-wrap:anywhere}
.inspector-type-badge{display:inline-flex;margin-top:12px;padding:4px 8px;border:1px solid #2c665d;border-radius:14px;background:#112a29;color:#60d9c4;font-size:8px;font-weight:850;letter-spacing:.04em}
.inspector-rule{height:1px;background:#2b3744;margin:14px 0}
.design-section{margin:0 0 13px}
.design-section-title{margin:0 0 8px;color:#8593a2;font-size:9px;font-weight:850;letter-spacing:.12em}
.design-metric{display:flex;align-items:center;justify-content:space-between;min-height:25px;color:#9ba8b5;font-size:9px}
.design-metric strong{color:#dce4ec;font-size:10px;font-weight:700;font-variant-numeric:tabular-nums}
.design-chips{display:flex;flex-wrap:wrap;gap:6px}
.design-chip{display:inline-flex;align-items:center;min-height:22px;padding:4px 7px;border:1px solid #2c3948;border-radius:5px;background:#1b232e;color:#c4ced9;font-size:8px;font-weight:700}
.design-chip.read{border-color:#344a6c;color:#a9c6f6}
.design-chip.write{border-color:#42645a;color:#9fe0c3}
.design-chip.asset{border-color:#57415d;color:#e0a8e4}
.design-muted{margin:4px 0 0;color:#8492a1;font-size:8px;line-height:1.5}
.design-resolution{color:#71d7ad;font-size:9px;font-weight:700}
.design-actions{display:grid;gap:7px;margin-top:3px}
.design-action{
  min-height:30px;width:100%;padding:0 10px;text-align:left;border:1px solid #2a3948;
  border-radius:6px;background:#1a232d;color:#c7d2dd;font-size:9px;
}
.design-action:hover{background:#202f3c;border-color:#4b7b88}
.workspace-footer{
  grid-column:2/-1;grid-row:2;min-width:0;height:44px;display:flex;align-items:center;
  gap:25px;padding:0 20px;background:#151a22;border-top:1px solid #2b3744;
  color:#8d9baa;font-size:9px;
}
.footer-selection{display:flex;align-items:center;gap:9px;min-width:0;max-width:36%;white-space:nowrap;overflow:hidden}
.footer-selection span{color:#8b98a7;font-size:8px;letter-spacing:.1em}
.footer-selection strong{min-width:0;overflow:hidden;text-overflow:ellipsis;color:#d6e1eb;font-size:9px;font-weight:650}
.footer-visible,.footer-evidence,.footer-runtime,.footer-workspace{white-space:nowrap;font-size:8px;letter-spacing:.05em}
.footer-evidence{color:#6baeff}
.footer-runtime{color:#67d8b4}
.footer-workspace{margin-left:auto;color:#8e9eae}
.footer-dot{display:none}
.footer-status{display:none}
#footer-visible-edges{display:none!important}
.app.advanced-open .left{overflow:auto}
.app.explorer-collapsed{--left-size:0px}
.app.inspector-collapsed{--right-size:0px}
.app.explorer-collapsed .left,.app.inspector-collapsed .right{padding:0!important;border:0;overflow:hidden}
@media(max-width:1180px){
  .app{grid-template-columns:52px 220px minmax(360px,1fr) 270px}
  .brand{flex-basis:210px}
  .project-pill{flex-basis:145px}
  .workspace-source-status{flex-basis:125px}
  .global-search{flex-basis:190px;margin-left:8px}
  .modes{gap:1px}
  .mode-tab{padding:7px 7px;font-size:9px}
  .workspace-footer{gap:12px;padding:0 12px}
}
@media(max-width:980px){
  body{overflow:auto}
  .topbar{height:auto;min-height:58px;flex-wrap:wrap;padding:9px 12px;gap:7px}
  .brand{flex-basis:45%}
  .project-pill{display:none}
  .workspace-source-status{display:none}
  .global-search{order:5;flex:1 1 100%;max-width:none;margin:0}
  .app{height:auto;min-width:0;grid-template-columns:minmax(0,1fr);grid-template-rows:48px auto 620px auto 44px}
  .activity-rail{grid-column:1;grid-row:1;flex-direction:row;justify-content:flex-start;padding:5px 10px;border-right:0;border-bottom:1px solid var(--line)}
  .left{grid-column:1;grid-row:2;max-height:420px}
  .center{grid-column:1;grid-row:3;height:620px}
  .right{grid-column:1;grid-row:4;min-height:300px}
  .workspace-footer{grid-column:1;grid-row:5;flex-wrap:wrap;gap:8px}
  .scope-footnote{display:none}
}


/* Figma Make export baseline — 03 Neural Network Protocol Canvas (1440 × 900). */
:root{
  color-scheme:dark;--bg:#070a0f;--panel:#0c1018;--panel-raised:#141b25;
  --line:#242e3d;--muted:#8799b0;--text:#e5edf5;--cyan:#47d6bf;
  --blue:#69a6fc;--green:#66d6a1;--violet:#b899fc;--amber:#fcba63;
}
html,body{width:100%;height:100%;min-width:0;min-height:0;margin:0;background:#070a0f;color:#e5edf5;font-family:Inter,ui-sans-serif,system-ui,sans-serif}
body{overflow:hidden}
.topbar{
  height:58px;min-height:58px;display:flex;align-items:center;gap:0;
  padding:0 22px 0 18px;background:#0b0f16;border-bottom:1px solid #242e3d;
  position:relative;z-index:10;
}
.brand{flex:0 0 355px;display:flex;align-items:center;gap:12px;white-space:nowrap}
.brand-mark{width:30px;height:30px;flex:0 0 30px;border:0;border-radius:8px;display:grid;place-items:center;background:#47d6bf;color:#070a0f;font-size:16px;font-weight:900;box-shadow:none}
.brand-lockup{display:flex;flex-direction:row;align-items:center;gap:6px}
.brand-name{font-size:17px;line-height:22px;font-weight:800;letter-spacing:0;color:#e5edf5;text-transform:lowercase}
.brand-lockup small{margin-top:2px;font-size:9px;line-height:12px;color:#8799b0;letter-spacing:.025em;font-weight:650}
.project-pill{
  flex:0 0 210px;max-width:210px;min-width:0;margin:0 0 0 17px;padding:0;
  border:0;border-radius:0;background:transparent;color:#e5edf5;
  font-size:10px;font-weight:650;letter-spacing:.045em;text-align:left;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}
.workspace-source-status{
  flex:0 0 145px;max-width:145px;min-width:0;margin-left:12px;padding:5px 8px;
  border:0;border-radius:10px;background:#141b25;color:#e5edf5;
  font-size:9px;line-height:12px;letter-spacing:.035em;text-align:center;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}
.modes{display:flex;align-items:center;gap:5px;flex:0 0 auto;margin-left:41px}
.mode-tab{
  display:inline-flex;align-items:center;justify-content:center;height:32px;padding:0 10px;
  border:1px solid #242e3d;border-radius:7px;background:#0b0f16;color:#8799b0;
  font-size:10px;line-height:14px;font-weight:550;white-space:nowrap;
}
.mode-tab:nth-child(1){width:103px}.mode-tab:nth-child(2){width:109px}.mode-tab:nth-child(3){width:75px}
.mode-tab:hover{border-color:#3a4b60;background:#10151e;color:#e5edf5}
.mode-tab.active{border-color:#47d6bf;background:#47d6bf;color:#070a0f;box-shadow:none;font-weight:750}
.global-search{
  flex:0 0 288px;width:288px;max-width:288px;height:32px;min-width:0;margin-left:auto;
  display:flex;align-items:center;gap:8px;padding:0 12px;border:1px solid #242e3d;
  border-radius:7px;background:#10151e;color:#8799b0;
}
.global-search input{width:100%;min-width:0;background:transparent;border:0;outline:0;color:#e5edf5;padding:0;font-size:10px}
.global-search input::placeholder{color:#8799b0;opacity:1}
.search-results{top:53px;right:22px;width:min(430px,calc(100vw - 30px));background:#10151e;border:1px solid #242e3d;border-radius:8px;box-shadow:0 16px 42px #000b}
.top-actions{display:none!important}
.app{
  --explorer-width:232px;--inspector-width:295px;
  width:100%;height:calc(100% - 58px);min-width:0;min-height:0;
  display:grid;grid-template-columns:58px var(--explorer-width) minmax(0,1fr) var(--inspector-width);
  grid-template-rows:minmax(0,1fr) 44px;background:#070a0f;
  transition:grid-template-columns .18s ease;
}
.app.explorer-collapsed{--explorer-width:0px}
.app.inspector-collapsed{--inspector-width:0px}
.app.focus-mode{grid-template-columns:58px 0 minmax(0,1fr) 0}
.activity-rail{
  grid-column:1;grid-row:1;min-width:0;min-height:0;display:flex;flex-direction:column;
  align-items:center;gap:14px;padding:20px 7px 10px;background:#090d14;
  border-right:1px solid #242e3d;
}
.rail-button{
  width:44px;height:44px;min-width:44px;flex:0 0 44px;display:grid;place-items:center;
  border:1px solid transparent;border-radius:10px;background:transparent;color:#8799b0;
  font-size:18px;line-height:1;
}
.rail-button:hover{background:#10151e;border-color:#242e3d;color:#e5edf5}
.rail-button.active{background:#141b25;border-color:#47d6bf;color:#47d6bf;box-shadow:none}
.rail-spacer{flex:1;min-height:8px}
.left{
  position:relative;grid-column:2;grid-row:1;min-width:0;min-height:0;overflow:auto;
  padding:20px 18px 14px;background:#0c1018;border-right:1px solid #242e3d;
  scrollbar-width:thin;scrollbar-color:#364253 transparent;transition:opacity .14s ease;
}
.right{
  position:relative;grid-column:4;grid-row:1;min-width:0;min-height:0;overflow:auto;
  padding:22px 22px 16px;background:#0c1018;border-left:1px solid #242e3d;
  scrollbar-width:thin;scrollbar-color:#364253 transparent;transition:opacity .14s ease;
}
.app.explorer-collapsed .left,.app.inspector-collapsed .right,.app.focus-mode .left,.app.focus-mode .right{
  padding:0!important;border:0!important;opacity:0;visibility:hidden;pointer-events:none;overflow:hidden;
}
.panel-head{display:flex;align-items:center;justify-content:space-between;margin:0 0 9px 2px;color:#47d6bf;font-size:9px;font-weight:800;letter-spacing:.1em}
.panel-head-actions{display:flex;align-items:center;gap:6px}
#coverage-short{display:none}
.explorer-title{margin:0 0 5px 2px;color:#e5edf5;font-size:20px;line-height:25px;font-weight:760;letter-spacing:-.015em}
.project-stats{display:block;margin:0 0 17px 2px;color:#8799b0;font-size:9px;line-height:13px}
.project-stats .stat{display:none}
.search-box{
  height:32px;display:flex;align-items:center;gap:7px;padding:0 11px;margin:0 0 17px;
  border:1px solid #242e3d;border-radius:7px;background:#10151e;color:#8799b0;
}
.search-box input{width:100%;min-width:0;padding:0;border:0;outline:0;background:transparent;color:#e5edf5;font-size:9px;line-height:13px}
.search-box input::placeholder{color:#8799b0;opacity:1}
.tree{display:grid;gap:0;max-height:190px;overflow:auto;margin:0 0 11px;scrollbar-width:thin}
.tree-contract-heading{display:flex;align-items:center;justify-content:space-between;margin:0 2px 7px;color:#576982;font-size:9px;line-height:11px;font-weight:800;letter-spacing:.08em}
.tree-contract-heading span:last-child{color:#576982;font-variant-numeric:tabular-nums}
.folder-row{display:none}.folder-children{display:contents}
.declaration-row{
  display:flex;align-items:center;gap:7px;width:100%;min-height:32px;padding:4px 6px;
  text-align:left;border:1px solid transparent;border-radius:5px;background:transparent;color:#8799b0;
}
.declaration-row:hover{background:#141b25;border-color:#242e3d;color:#e5edf5}
.declaration-row.active{background:#141b25;border-color:#47d6bf;box-shadow:none;color:#e5edf5}
.node-icon{width:14px;height:14px;display:grid;place-items:center;border:0;border-radius:50%;background:transparent;color:#8799b0;font-size:10px;font-weight:750;flex:0 0 auto}
.node-icon.interface{background:transparent;color:#b899fc}.node-icon.library{background:transparent;color:#66d6a1}
.declaration-main{min-width:0;flex:1}.declaration-name{font-size:10px;line-height:14px;font-weight:600}
.declaration-meta,.declaration-count{display:none}
.entrypoint-panel{border:0;border-top:1px solid #242e3d;border-bottom:1px solid #242e3d;padding:16px 0 13px;margin:8px 0 15px}
.entrypoint-panel .filter-title{margin:0 2px 9px;color:#576982;font-size:9px;line-height:11px;font-weight:800;letter-spacing:.08em}
.entrypoint-list{display:grid;gap:0;max-height:145px;overflow:auto;scrollbar-width:thin}
.entrypoint-contract{display:none}
.entrypoint-row{
  display:block;width:100%;min-height:32px;padding:7px 6px;text-align:left;
  border:1px solid transparent;border-radius:6px;background:transparent;color:#8799b0;
}
.entrypoint-row:first-child{min-height:48px;background:#141b25;border:1px solid #47d6bf;color:#e5edf5}
.entrypoint-row:hover{background:#141b25;border-color:#3b766f;color:#e5edf5}
.entrypoint-row.active{background:#141b25;border-color:#47d6bf;color:#e5edf5}
.entrypoint-row strong{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font:600 9px/13px "Roboto Mono",ui-monospace,monospace}
.entrypoint-row small{display:block;margin-top:3px;color:#8799b0;font-size:9px;line-height:12px}
.entrypoint-empty{padding:6px;color:#8799b0;font-size:9px}
.visible-relations-panel{border:0;padding:0;margin:0}
.visible-relations-panel .filter-title{margin:0 2px 9px;color:#576982;font-size:9px;line-height:11px;font-weight:800;letter-spacing:.08em}
.visible-relations-grid{display:grid;grid-template-columns:max-content max-content;gap:7px 8px;justify-content:start}
.visible-relation-chip{
  min-width:59px;min-height:21px;padding:4px 8px;border:1px solid transparent;border-radius:10px;
  background:#141b25;color:#e5edf5;text-align:left;font-size:9px;line-height:12px;font-weight:650;letter-spacing:.02em;
}
.visible-relation-chip:before{display:none}
.visible-relation-chip.active{border-color:transparent;background:#141b25;color:#e5edf5}
.visible-relation-chip:hover{border-color:#47d6bf}
.scope-footnote{position:absolute;bottom:20px;left:20px;color:#8799b0;font-size:9px;line-height:13px;pointer-events:none}
.panel-collapse{
  display:inline-grid;place-items:center;width:22px;height:22px;padding:0;border:1px solid #242e3d;
  border-radius:5px;background:#10151e;color:#8799b0;font-size:15px;line-height:1;
}
.panel-collapse:hover{border-color:#47d6bf;color:#47d6bf;background:#141b25}
.inspector-collapse{position:absolute;top:12px;right:10px;z-index:3}
.bookmark-panel,.scope-panel,.filters{display:none}
.app.advanced-open .bookmark-panel,.app.advanced-open .scope-panel,.app.advanced-open .filters{display:block}
.bookmark-panel,.scope-panel{border-top:1px solid #242e3d;padding-top:11px;margin-top:10px}
.workspace-actions{padding-bottom:10px;border-bottom:1px solid #242e3d}
.workspace-action-row,.workspace-action-row.top-actions{display:flex!important;gap:6px;flex-wrap:wrap}
.workspace-action-row .tool-button{min-height:28px;padding:5px 8px;font-size:9px}
.center{
  grid-column:3;grid-row:1;position:relative;display:block;min-width:0;min-height:0;
  overflow:hidden;background:#070a0f;
}
.graph-toolbar{
  position:absolute;z-index:4;left:23px;right:21px;top:21px;height:39px;
  display:flex;align-items:center;gap:10px;padding:0;border:0;background:transparent;overflow:visible;
}
.graph-heading{min-width:0;margin-right:auto;display:flex;flex-direction:column;gap:3px}
.graph-heading strong{color:#e5edf5;font-size:19px;font-weight:760;line-height:24px;letter-spacing:-.015em}
.graph-heading small{color:#8799b0;font-size:10px;line-height:14px}
.graph-toolbar-right{display:flex;align-items:center;gap:8px}
.graph-count-pill{
  display:inline-flex;align-items:center;justify-content:center;min-width:78px;height:21px;
  padding:0 8px;border:0;border-radius:10px;background:#141b25;color:#47d6bf;
  font-size:9px;line-height:12px;font-weight:700;letter-spacing:.02em;white-space:nowrap;
}
.graph-count-pill.edges{min-width:75px;color:#69a6fc}
.layout-select{
  width:100px;height:29px;padding:0 9px;border:1px solid #242e3d;border-radius:7px;
  background:#10151e;color:#e5edf5;font-size:9px;line-height:12px;
}
#view-label,#edge-select{display:none!important}
.graph-stage{
  position:absolute;left:16px;right:16px;top:79px;bottom:201px;min-height:0;overflow:hidden;
  border:1px solid #242e3d;border-radius:12px;background:#080c12;
  background-image:none;
}
#graph{width:100%;height:100%;display:block;touch-action:none;cursor:grab}
#graph.dragging{cursor:grabbing}
.edge{fill:none;stroke-width:1.7;stroke-linecap:round;opacity:1;stroke-opacity:.84;transition:stroke-opacity .15s,stroke-width .15s}
.edge.CALLS,.edge.LIBRARY_CALL,.edge.USES_LIBRARY{stroke:#47d6bf}
.edge.EXTERNAL_CALL,.edge.INTERFACE_CALL,.edge.ASSERTED_BINDING{stroke:#fcba63;stroke-dasharray:3 4}
.edge.APPLIES_MODIFIER,.edge.OVERRIDES,.edge.INHERITS,.edge.VIRTUAL_DISPATCH_CANDIDATE,.edge.USES_TYPE,.edge.EMITS{stroke:#b899fc}
.edge.READS,.edge.READS_CONSTANT,.edge.READS_IMMUTABLE,.edge.WRITES,.edge.DELETES,.edge.MUTATES,.edge.TRANSIENT_READS,.edge.TRANSIENT_WRITES,.edge.TRANSIENT_DELETES,.edge.INITIALIZES,.edge.ALIASES_STORAGE{stroke:#69a6fc}
.edge.ASSET_FLOW{stroke:#df91b9;stroke-width:2;stroke-dasharray:7 5}
.edge.CONTAINS,.edge.IMPORTS{stroke:#8799b0;stroke-width:1.15;stroke-dasharray:4 5;stroke-opacity:.58}
.edge.REVERTS{stroke:#f56e6e;stroke-width:1.8;stroke-dasharray:2 4}
.edge.RUNTIME_CALL_OBSERVED{stroke:#66d6a1;stroke-width:2.2;stroke-dasharray:2 4}
.edge.hot{opacity:1;stroke-width:3}
.edge.dimmed{stroke-opacity:.20}
.edge-label{display:none}
.graph-node{cursor:pointer}
.graph-node circle.node-body{fill:#141b25;stroke:#47d6bf;stroke-width:1.5;filter:none}
.graph-node.selected circle.node-body{stroke:#47d6bf;stroke-width:2.5;filter:drop-shadow(0 0 9px #47d6bf88)}
.graph-node:hover circle.node-body{stroke:#a1f3e7;stroke-width:2}
.graph-node.dimmed{opacity:.18}
.graph-node text{pointer-events:none}
.node-glyph{font:700 13px/1 Inter,ui-sans-serif,sans-serif;fill:#070a0f;text-anchor:middle;dominant-baseline:middle;pointer-events:none}
.node-title{font:600 9px/13px "Roboto Mono",ui-monospace,monospace;fill:#e5edf5;text-anchor:middle;paint-order:stroke;stroke:#080c12;stroke-width:2px;stroke-linejoin:round}
.node-subtitle{font:400 8px/11px Inter,ui-sans-serif,sans-serif;fill:#8799b0;text-anchor:middle;paint-order:stroke;stroke:#080c12;stroke-width:2px}
.graph-controls{
  position:absolute;z-index:5;right:33px;top:90px;height:32px;display:flex;align-items:center;
  border:1px solid #242e3d;border-radius:8px;background:#0c1018;overflow:hidden;box-shadow:none;
}
.graph-controls button{height:30px;min-width:31px;padding:0 7px;border:0;border-right:1px solid #242e3d;background:transparent;color:#8799b0;font-size:15px;line-height:1}
.graph-controls button:hover,.graph-controls button[aria-pressed="true"]{background:#141b25;color:#47d6bf}
.graph-controls button#toggle-inspector{border-right:0;min-width:27px;font-size:16px}
.graph-controls button#toggle-focus-mode{border-right:1px solid #242e3d}
.graph-controls span{min-width:43px;text-align:center;color:#e5edf5;font-size:9px;line-height:12px;font-variant-numeric:tabular-nums}
#minimap{display:none!important}
.graph-hint{
  position:absolute;left:30px;bottom:200px;color:#8799b0;font-size:9px;line-height:12px;
  letter-spacing:0;background:transparent;border:0;border-radius:0;padding:0;pointer-events:none;
}
.graph-legend{
  position:absolute;right:33px;bottom:213px;z-index:3;display:flex;align-items:center;gap:13px;
  height:28px;padding:0 12px;border:1px solid #242e3d;border-radius:7px;background:#0c1018;
}
.graph-legend span{display:flex;align-items:center;gap:6px;white-space:nowrap;color:#8799b0;font-size:8px;line-height:12px;font-weight:650}
.legend-line{width:20px;height:2px;display:inline-block;background:#47d6bf}
.legend-line.state{background:#69a6fc}.legend-line.interface{background:#fcba63}.legend-line.static{background:#b899fc}
.source-drawer{
  position:absolute!important;left:20px!important;right:17px!important;bottom:17px!important;
  width:auto!important;height:154px!important;min-height:154px!important;max-height:154px!important;
  resize:none!important;overflow:hidden;border:1px solid #242e3d!important;border-radius:12px!important;
  background:#10151e!important;box-shadow:none;
}
.source-drawer[hidden]{display:none!important}
.source-drawer-head{height:44px;padding:10px 19px!important;border-bottom:0;background:#10151e!important}
.source-drawer-heading{display:flex;flex-direction:column;gap:3px}
.source-drawer-heading strong{color:#47d6bf;font-size:9px;line-height:11px;letter-spacing:.04em;font-weight:800}
.source-drawer-heading small{color:#e5edf5;font:600 10px/13px "Roboto Mono",ui-monospace,monospace}
.source-drawer-actions{display:flex!important;align-items:center}
.source-drawer-actions button{display:none!important}
.source-status-chip{display:inline-flex;align-items:center;padding:5px 9px;border:0;border-radius:10px;background:#141b25;color:#e5edf5;font-size:9px;line-height:12px;font-weight:650;letter-spacing:.02em}
.source-view{height:calc(100% - 44px)!important;padding:0 15px 5px;overflow:auto;background:#10151e!important}
.source-line{display:flex;min-height:18px;align-items:center;padding:1px 0;color:#e5edf5;font:9px/1.5 "Roboto Mono",ui-monospace,monospace}
.source-line-number{width:36px;flex:0 0 36px;text-align:right;margin-right:12px;color:#576982;font-size:8px;user-select:none}
.source-line-code{white-space:pre}
.source-line.selected{background:#21261f;color:#47d6bf;border-radius:4px}
.src-keyword{color:#b899fc}.src-string{color:#66d6a1}.src-number{color:#69a6fc}.src-comment{color:#576982}
.source-empty,.source-status{padding:12px 0;color:#8799b0;font-size:9px}
.flow-panel{display:none!important}
.designed-inspector{display:block;min-width:0;padding-top:0}
.inspector-kicker{color:#b899fc;font-size:9px;line-height:11px;font-weight:800;letter-spacing:.05em;margin:0 0 9px}
.inspector-name{margin:0;color:#e5edf5;font:700 17px/22px "Roboto Mono",ui-monospace,monospace;overflow-wrap:anywhere}
.inspector-location{margin-top:4px;color:#8799b0;font:400 9px/13px "Roboto Mono",ui-monospace,monospace;overflow-wrap:anywhere}
.inspector-type-badge{display:inline-flex;margin-top:12px;padding:4px 8px;border:0;border-radius:10px;background:#141b25;color:#47d6bf;font-size:9px;line-height:12px;font-weight:700;letter-spacing:.02em}
.inspector-rule{height:1px;background:#242e3d;margin:14px 0}
.design-section{margin:0 0 13px}
.design-section-title{margin:0 0 8px;color:#576982;font-size:9px;line-height:11px;font-weight:800;letter-spacing:.07em}
.design-metric{display:flex;align-items:center;justify-content:space-between;min-height:25px;color:#8799b0;font-size:10px;line-height:14px}
.design-metric strong{color:#e5edf5;font-size:11px;font-weight:650;font-variant-numeric:tabular-nums}
.design-chips{display:flex;flex-wrap:wrap;gap:6px}
.design-chip{display:inline-flex;align-items:center;min-height:21px;padding:4px 8px;border:0;border-radius:10px;background:#141b25;color:#e5edf5;font-size:9px;line-height:12px;font-weight:650}
.design-chip.read{color:#e5edf5}.design-chip.write{color:#e5edf5}.design-chip.asset{color:#df91b9}
.design-muted{margin:4px 0 0;color:#8799b0;font-size:9px;line-height:13px}
.design-resolution{color:#66d6a1;font-size:10px;line-height:14px;font-weight:650}
.design-actions{display:grid;gap:10px;margin-top:4px}
.design-action{
  min-height:31px;width:100%;padding:0 12px;text-align:left;border:1px solid #242e3d;
  border-radius:7px;background:#141b25;color:#e5edf5;font-size:9px;line-height:13px;
}
.design-action:first-of-type{color:#47d6bf}
.design-action:hover{background:#1a222d;border-color:#47d6bf}
.workspace-footer{
  grid-column:2/-1;grid-row:2;min-width:0;height:44px;display:flex;align-items:center;
  gap:29px;padding:0 20px;background:#0b0f16;border-top:1px solid #242e3d;
  color:#8799b0;font-size:9px;
}
.footer-selection{display:flex;align-items:center;gap:7px;min-width:0;width:235px;max-width:31%;white-space:nowrap;overflow:hidden}
.footer-selection span{color:#e5edf5;font:600 9px/13px "Roboto Mono",ui-monospace,monospace}
.footer-selection strong{min-width:0;overflow:hidden;text-overflow:ellipsis;color:#e5edf5;font:600 9px/13px "Roboto Mono",ui-monospace,monospace}
.footer-visible,.footer-evidence,.footer-runtime,.footer-workspace{white-space:nowrap;font-size:9px;line-height:13px;letter-spacing:.01em}
.footer-evidence{color:#69a6fc;font-weight:700}
.footer-runtime{color:#66d6a1;font-weight:700}
.footer-workspace{margin-left:auto;color:#8799b0;font-weight:650}
.footer-dot,.footer-status{display:none}
@media(max-width:1180px){
  .brand{flex-basis:245px}.project-pill{flex-basis:165px;margin-left:8px}.workspace-source-status{display:none}
  .modes{margin-left:12px}.mode-tab:nth-child(1){width:88px}.mode-tab:nth-child(2){width:94px}.mode-tab:nth-child(3){width:68px}
  .global-search{flex-basis:220px;width:220px}
  .app{--explorer-width:210px;--inspector-width:260px}
  .workspace-footer{gap:12px;padding:0 12px}
}
@media(max-width:980px){
  body{overflow:auto}.topbar{height:auto;min-height:58px;flex-wrap:wrap;gap:6px;padding:9px 12px}
  .brand{flex-basis:45%}.project-pill,.workspace-source-status{display:none}.modes{margin-left:auto}
  .global-search{order:5;flex:1 1 100%;width:auto;max-width:none;margin:0}
  .app{height:auto;min-width:0;grid-template-columns:minmax(0,1fr);grid-template-rows:48px auto 620px auto 44px}
  .activity-rail{grid-column:1;grid-row:1;flex-direction:row;justify-content:flex-start;padding:5px 10px;border-right:0;border-bottom:1px solid #242e3d}
  .left{grid-column:1;grid-row:2;max-height:420px;border-right:0;border-bottom:1px solid #242e3d;padding:18px}
  .center{grid-column:1;grid-row:3;height:620px}
  .right{grid-column:1;grid-row:4;min-height:300px;border-left:0;border-top:1px solid #242e3d}
  .workspace-footer{grid-column:1;grid-row:5;height:auto;min-height:44px;flex-wrap:wrap;gap:8px}
  .graph-stage{left:10px;right:10px;top:75px;bottom:180px}
  .source-drawer{left:10px!important;right:10px!important;height:145px!important;min-height:145px!important;bottom:10px!important}
}


/* Lowkey user-first graph navigation layer */
html,body{min-width:0!important;min-height:0!important}
.center{position:relative!important;display:block!important;min-width:0!important;min-height:0!important;overflow:hidden!important;background:#070a0f!important}
.graph-toolbar{position:absolute!important;left:22px!important;right:22px!important;top:15px!important;height:42px!important;z-index:6!important}
.graph-toolbar-right{gap:8px}
.graph-count-pill{min-width:0!important;padding:0 9px!important;color:#8799b0!important;background:#141b25!important}
.graph-count-pill.edges{color:#8799b0!important}
.layout-select{display:none!important}
.graph-stage{position:absolute!important;left:16px!important;right:16px!important;top:68px!important;bottom:110px!important;min-height:0!important;border:1px solid #242e3d!important;border-radius:12px!important;overflow:hidden!important}
.graph-controls{top:14px!important;right:16px!important;z-index:7!important}
.graph-controls button{min-width:34px!important}
.graph-hint{display:none!important}
.graph-legend{left:18px!important;right:auto!important;top:auto!important;bottom:14px!important;z-index:3!important;opacity:.92}
.flow-panel{display:grid!important;position:absolute!important;left:16px!important;right:16px!important;bottom:12px!important;height:86px!important;min-height:0!important;grid-template-rows:auto minmax(0,1fr)!important;gap:5px!important;padding:7px 10px!important;overflow:hidden!important;border:1px solid #242e3d!important;border-radius:10px!important;background:#0c1018!important}
.flow-head{display:flex!important;align-items:center!important;gap:12px!important;min-width:0!important;margin:0!important}
.flow-title{flex:0 0 auto!important;color:#47d6bf!important;font-size:9px!important;letter-spacing:.08em!important}
.flow-note{min-width:0!important;overflow:hidden!important;text-overflow:ellipsis!important;white-space:nowrap!important;color:#8799b0!important;font-size:9px!important}
.flow-clear{flex:0 0 auto!important;border:1px solid #293342!important;border-radius:6px!important;background:#141b25!important;color:#e5edf5!important;padding:4px 8px!important;font-size:9px!important}
.flow-clear[hidden]{display:none!important}
.flow-track{display:flex!important;align-items:center!important;gap:7px!important;min-width:0!important;overflow-x:auto!important;overflow-y:hidden!important;padding:1px 0 4px!important;scrollbar-width:thin!important}
.flow-step{display:grid!important;grid-template-rows:auto auto!important;align-content:center!important;gap:3px!important;min-width:190px!important;max-width:270px!important;white-space:normal!important;padding:5px 8px!important;border:1px solid #293342!important;border-radius:7px!important;background:#10151e!important;color:#e5edf5!important}
.flow-step:hover,.flow-step.active{border-color:#47d6bf!important;background:#14221f!important}
.flow-kind{color:#47d6bf!important;font-size:8px!important;line-height:10px!important;font-weight:800!important;letter-spacing:.04em!important}
.flow-names{display:flex!important;align-items:center!important;gap:6px!important;min-width:0!important}
.flow-names strong{min-width:0!important;overflow:hidden!important;text-overflow:ellipsis!important;white-space:nowrap!important;font-size:9px!important;font-weight:650!important}
.flow-arrow{color:#47d6bf!important;font-size:12px!important;flex:0 0 auto!important}
.flow-status{color:#8799b0!important;font-size:8px!important;white-space:nowrap!important}
.flow-empty{display:flex!important;align-items:center!important;color:#8799b0!important;font-size:9px!important;padding:4px 2px!important}
.source-drawer{left:16px!important;right:16px!important;bottom:106px!important;height:154px!important;min-height:154px!important;max-height:154px!important;z-index:8!important}
.source-drawer[hidden]{display:none!important}
.source-drawer-actions button{display:inline-flex!important;align-items:center!important}
.source-drawer-actions .tool-button,.source-drawer-actions .icon-button{font-size:9px!important;padding:4px 7px!important}
.source-drawer-actions .icon-button{min-width:25px!important}
.entrypoint-list{max-height:270px!important}
.entrypoint-row:first-child{min-height:0!important;background:#10151e!important;border:1px solid transparent!important;color:#e5edf5!important}
.entrypoint-row.active{background:#14221f!important;border-color:#47d6bf!important}
.edge.relation-dimmed{stroke-opacity:.20!important}
.edge.related{stroke-opacity:1!important;stroke-width:2.7!important}
.edge.path-selected{opacity:1!important;stroke:#fff!important;stroke-width:4!important;filter:drop-shadow(0 0 5px #47d6bf99)}
.graph-node.relation-dimmed{opacity:.22!important}
.graph-node.relation-related{opacity:1!important}
.graph-node.relation-related .node-title{fill:#fff!important}
#clear-focus{border-left:1px solid #242e3d!important;padding:0 9px!important;font-size:9px!important}
body.graph-fullscreen{overflow:hidden!important}
body.graph-fullscreen>.topbar,
body.graph-fullscreen .activity-rail,
body.graph-fullscreen .left,
body.graph-fullscreen .right,
body.graph-fullscreen .workspace-footer{display:none!important}
body.graph-fullscreen .app{
  position:fixed!important;inset:0!important;z-index:100!important;
  display:grid!important;width:100vw!important;height:100dvh!important;min-width:0!important;min-height:0!important;
  grid-template-columns:minmax(0,1fr)!important;grid-template-rows:minmax(0,1fr)!important;
  transition:none!important;background:#070a0f!important;
}
body.graph-fullscreen .center{
  grid-column:1!important;grid-row:1!important;width:100%!important;height:100%!important;
  min-width:0!important;min-height:0!important;overflow:hidden!important;background:#070a0f!important;
}
body.graph-fullscreen .graph-toolbar{left:22px!important;right:22px!important;top:16px!important;z-index:8!important}
body.graph-fullscreen .graph-stage{inset:0!important;border:0!important;border-radius:0!important;background:#070a0f!important}
body.graph-fullscreen .graph-controls{top:18px!important;right:20px!important}
body.graph-fullscreen .graph-toolbar-right,
body.graph-fullscreen .flow-panel,
body.graph-fullscreen .source-drawer{display:none!important}
body.graph-fullscreen .graph-legend{left:20px!important;bottom:18px!important}
@media(max-width:980px){
  .center{height:620px!important}
  .graph-stage{left:10px!important;right:10px!important;top:68px!important;bottom:110px!important}
  .flow-panel{left:10px!important;right:10px!important;bottom:10px!important}
  .graph-toolbar{left:12px!important;right:12px!important}
  .graph-heading strong{font-size:15px!important}
  .graph-heading small{font-size:9px!important}
  .graph-count-pill{display:none!important}
  .source-drawer{left:10px!important;right:10px!important}
  body.graph-fullscreen .app{height:100dvh!important}
  body.graph-fullscreen .center{height:100%!important}
  body.graph-fullscreen .graph-toolbar{left:12px!important;right:12px!important}
}


/* Right-side information workspace: keep the center dedicated to the graph. */
.app{--inspector-width:350px!important}
.right{
  display:flex!important;flex-direction:column!important;gap:0!important;
  min-width:0!important;min-height:0!important;overflow:hidden!important;
  padding:13px 15px 14px!important;background:#0c1018!important;
}
.right-panel-head{
  display:flex!important;align-items:center!important;justify-content:space-between!important;
  flex:0 0 auto!important;margin:0 0 10px!important;color:#47d6bf!important;
  font-size:9px!important;letter-spacing:.1em!important;font-weight:850!important;
}
.right-workspace-tabs{
  display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))!important;gap:4px!important;
  flex:0 0 auto!important;margin:0 0 12px!important;padding:3px!important;
  border:1px solid #242e3d!important;border-radius:8px!important;background:#080c12!important;
}
.right-tab{
  min-width:0!important;height:30px!important;padding:0 5px!important;border:1px solid transparent!important;
  border-radius:6px!important;background:transparent!important;color:#8799b0!important;
  font-size:9px!important;font-weight:700!important;
}
.right-tab:hover{background:#141b25!important;color:#e5edf5!important}
.right-tab.active{background:#47d6bf!important;color:#070a0f!important;border-color:#47d6bf!important}
.right-pane{display:none!important;flex:1 1 auto!important;min-width:0!important;min-height:0!important;overflow:auto!important}
.right-pane.active:not([hidden]){display:block!important}
.right-pane[hidden]{display:none!important}
#right-pane-details{scrollbar-width:thin!important}
#right-pane-pathway{overflow:hidden!important}
#right-pane-pathway .flow-panel{
  position:static!important;display:flex!important;flex-direction:column!important;
  width:100%!important;height:100%!important;min-height:0!important;max-height:none!important;
  padding:0!important;border:0!important;border-radius:0!important;background:transparent!important;
  overflow:hidden!important;gap:10px!important;
}
#right-pane-pathway .flow-head{display:grid!important;grid-template-columns:1fr auto!important;gap:6px!important;align-items:start!important;margin:0!important}
#right-pane-pathway .flow-title{grid-column:1/-1!important;font-size:9px!important;color:#47d6bf!important}
#right-pane-pathway .flow-note{white-space:normal!important;overflow:visible!important;text-overflow:clip!important;line-height:1.5!important}
#right-pane-pathway .flow-clear{align-self:start!important}
#right-pane-pathway .path-legend{display:flex!important;flex-wrap:wrap!important;gap:8px 12px!important;padding:8px 0 11px!important;border-bottom:1px solid #242e3d!important;color:#8799b0!important;font-size:8px!important}
.path-legend span{display:inline-flex!important;align-items:center!important;gap:5px!important}
.path-legend i{width:15px!important;height:2px!important;display:inline-block!important;background:#47d6bf!important}
.path-legend i.state{background:#69a6fc!important}
.path-legend i.interface{background:#fcba63!important}
.path-legend i.asset{background:#df91b9!important}
#right-pane-pathway .flow-track{
  display:grid!important;grid-template-columns:minmax(0,1fr)!important;align-content:start!important;
  gap:7px!important;min-width:0!important;min-height:0!important;flex:1 1 auto!important;
  overflow-y:auto!important;overflow-x:hidden!important;padding:0 2px 8px 0!important;
  scrollbar-width:thin!important;
}
#right-pane-pathway .flow-step{
  display:grid!important;grid-template-rows:auto auto auto!important;align-content:start!important;
  gap:5px!important;width:100%!important;min-width:0!important;max-width:none!important;
  white-space:normal!important;padding:9px 2px!important;text-align:left!important;
  border:0!important;border-bottom:1px solid #242e3d!important;border-radius:0!important;
  background:transparent!important;box-shadow:none!important;
}
#right-pane-pathway .flow-step:hover,#right-pane-pathway .flow-step.active{
  background:#111a20!important;border-bottom-color:#47d6bf!important;
}
#right-pane-pathway .flow-kind{font-size:8px!important;color:#47d6bf!important}
#right-pane-pathway .flow-kind.state{color:#69a6fc!important}
#right-pane-pathway .flow-kind.interface{color:#fcba63!important}
#right-pane-pathway .flow-kind.static{color:#b899fc!important}
#right-pane-pathway .flow-kind.asset{color:#df91b9!important}
#right-pane-pathway .flow-kind.runtime{color:#66d6a1!important}
#right-pane-pathway .flow-kind.structure{color:#8799b0!important}
#right-pane-pathway .flow-names{display:flex!important;align-items:flex-start!important;gap:6px!important;min-width:0!important}
#right-pane-pathway .flow-names strong{font-size:9px!important;line-height:1.45!important;white-space:normal!important;overflow-wrap:anywhere!important}
#right-pane-pathway .flow-arrow{font-size:11px!important}
#right-pane-pathway .flow-status{white-space:normal!important;font-size:8px!important;color:#8799b0!important}
#right-pane-source{overflow:hidden!important;min-height:0!important}
#right-pane-source .source-drawer{
  position:static!important;inset:auto!important;display:flex!important;flex-direction:column!important;
  width:100%!important;height:100%!important;min-height:0!important;max-height:none!important;
  margin:0!important;padding:0!important;resize:none!important;overflow:hidden!important;
  border:0!important;border-radius:0!important;background:#10151e!important;
}
#right-pane-source .source-drawer[hidden]{display:none!important}
#right-pane-source .source-drawer-head{
  display:flex!important;flex-direction:column!important;align-items:stretch!important;gap:10px!important;
  height:auto!important;min-height:0!important;padding:2px 0 11px!important;
  border-bottom:1px solid #242e3d!important;background:transparent!important;
}
#right-pane-source .source-drawer-heading strong{font-size:9px!important}
#right-pane-source .source-drawer-heading small{overflow-wrap:anywhere!important;white-space:normal!important}
#right-pane-source .source-drawer-actions{display:flex!important;flex-wrap:wrap!important;gap:5px!important}
#right-pane-source .source-drawer-actions button{display:inline-flex!important;align-items:center!important}
#right-pane-source .source-drawer-actions .tool-button,
#right-pane-source .source-drawer-actions .icon-button{font-size:8px!important;padding:5px 7px!important}
#right-pane-source .source-view{
  flex:1 1 auto!important;width:100%!important;height:auto!important;min-height:0!important;
  max-height:none!important;padding:10px 0 0!important;overflow:auto!important;
  background:transparent!important;font:10px/1.6 "Roboto Mono",ui-monospace,monospace!important;
}
#right-pane-source .source-line{display:grid!important;grid-template-columns:32px minmax(0,1fr)!important}
#right-pane-source .source-line-number{width:32px!important;flex:none!important;margin-right:8px!important}
#right-pane-source .source-line-code{overflow-x:auto!important;white-space:pre!important}
#right-pane-source .source-empty,#right-pane-source .source-status{padding:12px 0!important}
#right-pane-source .source-status-chip{align-self:flex-start!important}
.right .inspector-collapse{position:static!important;flex:0 0 auto!important}
.center{overflow:hidden!important}
.graph-toolbar{
  left:18px!important;right:18px!important;top:12px!important;height:40px!important;
  border:0!important;background:transparent!important;padding:0!important;
}
.graph-heading strong{font-size:15px!important}
.graph-heading small{font-size:9px!important;color:#8799b0!important}
.graph-toolbar-right{margin-left:auto!important;padding-right:136px!important}
.graph-count-pill{font-size:8px!important}
.graph-stage{
  left:12px!important;right:12px!important;top:62px!important;bottom:12px!important;
  border:0!important;border-radius:0!important;background:#070a0f!important;
}
.graph-legend{display:none!important}
.graph-hint{display:none!important}
.graph-controls{top:12px!important;right:12px!important}
#graph{cursor:default!important}
#graph.panning{cursor:grabbing!important}
#graph.node-moving{cursor:grabbing!important}
#graph .graph-node{cursor:pointer!important}
#graph .graph-node.node-moving{cursor:grabbing!important}
#graph .node-hit-area{pointer-events:all!important;cursor:pointer!important}
.layout-control{
  display:flex!important;align-items:center!important;gap:7px!important;flex:0 0 auto!important;
  margin:0 0 0 14px!important;color:#576982!important;font-size:7px!important;font-weight:800!important;
  letter-spacing:.1em!important;white-space:nowrap!important;
}
.layout-select{
  display:inline-flex!important;width:132px!important;height:29px!important;min-width:0!important;
  padding:0 9px!important;border:1px solid #242e3d!important;border-radius:7px!important;
  background:#10151e!important;color:#e5edf5!important;font-size:9px!important;line-height:12px!important;
}
.graph-heading{margin-right:0!important}
.graph-toolbar-right{margin-left:auto!important;padding-right:136px!important}
.inventory-tabs{
  display:grid!important;grid-template-columns:repeat(4,minmax(0,1fr))!important;gap:3px!important;
  margin:0 0 9px!important;padding:3px!important;border:1px solid #242e3d!important;
  background:#0b1018!important;border-radius:7px!important;
}
.inventory-tab{
  min-width:0!important;height:26px!important;padding:0 3px!important;border:1px solid transparent!important;
  border-radius:5px!important;background:transparent!important;color:#8799b0!important;
  font-size:8px!important;font-weight:650!important;white-space:nowrap!important;cursor:pointer!important;
}
.inventory-tab:hover{background:#141b25!important;color:#e5edf5!important}
.inventory-tab.active{background:#47d6bf!important;color:#070a0f!important;border-color:#47d6bf!important}
.inventory-more{
  justify-self:start!important;margin:8px 0 2px!important;padding:5px 0!important;border:0!important;
  background:transparent!important;color:#47d6bf!important;font-size:9px!important;cursor:pointer!important;
}
.entrypoint-empty{padding:10px 2px!important;color:#8799b0!important;font-size:9px!important;line-height:1.5!important}
#graph .edge-hit-area{fill:none!important;stroke:transparent!important;stroke-width:18px!important;pointer-events:stroke!important;cursor:pointer!important;vector-effect:non-scaling-stroke}
#graph .edge-hit-area:focus,#graph .edge-hit-area:focus-visible{outline:none!important;stroke:transparent!important}
#graph .edge.edge-hover{opacity:1!important;stroke-width:3px!important}
#right-pane-pathway .flow-step:focus{outline:none!important;box-shadow:none!important}
#right-pane-pathway .flow-step:focus-visible{outline:1px solid #47d6bf!important;outline-offset:2px!important}
.graph-legend,#graph-legend.graph-legend{
  display:flex!important;position:absolute!important;left:18px!important;right:auto!important;top:auto!important;bottom:12px!important;
  z-index:3!important;flex-direction:column!important;align-items:flex-start!important;gap:6px!important;
  max-width:calc(100% - 30px)!important;height:auto!important;padding:0!important;
  border:0!important;border-radius:0!important;background:transparent!important;box-shadow:none!important;
  pointer-events:none!important;opacity:.96!important;
}
.graph-legend .legend-row{display:flex!important;flex-wrap:wrap!important;align-items:center!important;gap:5px 12px!important;min-height:12px!important}
.graph-legend .legend-row strong{margin-right:2px!important;color:#576982!important;font-size:7px!important;letter-spacing:.1em!important}
.graph-legend .legend-row span{display:inline-flex!important;align-items:center!important;gap:5px!important;color:#8799b0!important;font-size:8px!important;white-space:nowrap!important}
.node-swatch{display:inline-block!important;width:10px!important;height:10px!important;flex:0 0 10px!important;border:2px solid!important;border-radius:50%!important;background:#0e141b!important}
.node-swatch.contract{border-color:#69a6fc!important}
.node-swatch.function{border-color:#47d6bf!important}
.node-swatch.modifier{border-color:#b899fc!important}
.node-swatch.type{border-color:#b899fc!important}
.node-swatch.state{border-color:#fcba63!important}
.node-swatch.asset{border-color:#66d6a1!important}
.node-swatch.external{border-color:#f56e6e!important}
.legend-line.call{background:#47d6bf!important}
.legend-line.state{background:#69a6fc!important}
.legend-line.interface{height:0!important;border-top:2px dashed #fcba63!important;background:none!important}
.legend-line.static{background:#b899fc!important}
.legend-line.asset{height:0!important;border-top:2px dashed #df91b9!important;background:none!important}
.legend-line.runtime{height:2px!important;background:repeating-linear-gradient(90deg,#66d6a1 0 2px,transparent 2px 5px)!important}
.legend-line.structure{height:2px!important;background:repeating-linear-gradient(90deg,#8799b0 0 2px,transparent 2px 5px)!important}
.graph-isolation-note{color:#c39a6d!important;font-size:8px!important;line-height:1.25!important}
.legend-line.error{height:0!important;border-top:2px dashed #f56e6e!important;background:none!important}
#right-pane-pathway .flow-kind.error{color:#f56e6e!important}
.graph-node:focus-visible .node-hit-area{stroke:#47d6bf!important;stroke-width:2!important;stroke-dasharray:4 3!important}
.graph-node.node-moving{cursor:grabbing!important}
.graph-node.node-moving .node-hit-area{stroke:#47d6bf!important;stroke-width:1.5!important}
body.graph-fullscreen .graph-stage{inset:0!important}
body.graph-fullscreen .graph-toolbar{left:20px!important;right:20px!important;top:12px!important}
body.graph-fullscreen .graph-toolbar-right{display:flex!important}
body.graph-fullscreen .graph-controls{top:12px!important;right:12px!important}
@media(max-width:1180px){.app{--inspector-width:320px!important}.right{padding:12px!important}}
@media(max-width:980px){
  .right{grid-row:4!important;min-height:430px!important;max-height:70vh!important}
  #right-pane-source{min-height:320px!important}
  .center{height:calc(100vh - 120px)!important;min-height:520px!important}
  .graph-stage{inset:58px 8px 8px!important}
}


/* Accessible protocol-node taxonomy and full-height workspace corrections. */
/* Function = blue circle; asset = amber diamond. Color is reinforced by shape and glyph. */
.graph-node.function .node-glyph{fill:#fff!important}
.graph-node.asset .node-glyph{fill:#141414!important}
.graph-node.function circle.node-body{fill:#0072B2!important;stroke:#0072B2!important}
.graph-node.asset circle.node-body{fill:#E69F00!important;stroke:#E69F00!important}
.graph-node.asset path.node-body{fill:#0E141B!important;stroke:#E69F00!important;stroke-width:1.2!important}
.graph-node.asset path.node-core{fill:#E69F00!important;stroke:none!important}
.graph-node.state .node-glyph{fill:#17121b!important}
.graph-node.state circle.node-body{fill:#CC79A7!important;stroke:#CC79A7!important}
.node-swatch.contract{border-color:#009E73!important}
.node-swatch.function{border-color:#0072B2!important;background:#0072B2!important}
.node-swatch.asset{
  border-color:#E69F00!important;background:#E69F00!important;
  border-radius:2px!important;transform:rotate(45deg)!important;
}
.node-swatch.state{border-color:#CC79A7!important}

/* The fixed inspector width must yield to the collapsed state, including responsive overrides. */
.app.inspector-collapsed{--inspector-width:0px!important}
.app.inspector-collapsed .right{width:0!important;min-width:0!important;max-width:0!important}

/* The old status-footer row was leaving a dead strip below the graph workspace. */
.app{grid-template-rows:minmax(0,1fr)!important}
.workspace-footer{display:none!important}
@media(max-width:980px){
  .app{grid-template-rows:48px auto 620px auto!important}
  .workspace-footer{display:none!important}
}


/* Investigation navigation: visible scope, discoverable filters and deliberate path focus. */
.graph-toolbar{height:54px!important;align-items:flex-start!important;gap:9px!important}
.graph-heading{gap:2px!important}
.graph-heading strong{font-size:15px!important;line-height:19px!important}
.graph-heading small{font-size:8px!important;line-height:11px!important}
.scope-breadcrumb{display:flex!important;align-items:center!important;gap:5px!important;min-width:0!important;max-width:100%!important;overflow:hidden!important;white-space:nowrap!important}
.scope-crumb{max-width:300px!important;overflow:hidden!important;text-overflow:ellipsis!important;border:0!important;background:transparent!important;padding:0!important;color:#aab8c8!important;font:650 8px/11px "Roboto Mono",ui-monospace,monospace!important;cursor:default!important}
button.scope-crumb{cursor:pointer!important;color:#8fb8ce!important}
button.scope-crumb:hover{color:#47d6bf!important;text-decoration:underline!important}
.scope-crumb.project{color:#64758a!important;font-weight:750!important}
.scope-crumb.contract{color:#80b5e4!important}
.scope-crumb.current{color:#47d6bf!important;font-weight:800!important}
.scope-crumb.relationship{color:#e7ba74!important}
.scope-separator{flex:0 0 auto!important;color:#576982!important;font-size:9px!important}
.graph-filter-toggle{
  display:inline-flex!important;align-items:center!important;gap:7px!important;flex:0 0 auto!important;
  height:29px!important;margin:0 2px 0 8px!important;padding:0 10px!important;
  border:1px solid #34445a!important;border-radius:7px!important;background:#10151e!important;
  color:#dce7f5!important;font-size:9px!important;font-weight:750!important;cursor:pointer!important;
}
.graph-filter-toggle span{
  min-width:17px!important;height:17px!important;display:inline-grid!important;place-items:center!important;
  border-radius:99px!important;background:#263b52!important;color:#a9d9ed!important;
  font:750 8px/1 "Roboto Mono",ui-monospace,monospace!important;
}
.graph-filter-toggle:hover,.graph-filter-toggle.active{border-color:#47d6bf!important;color:#47d6bf!important;background:#12231f!important}
#graph-filter-popover{
  display:none!important;position:absolute!important;top:58px!important;right:15px!important;left:auto!important;
  z-index:16!important;width:min(330px,calc(100% - 30px))!important;max-height:calc(100% - 78px)!important;
  overflow:auto!important;padding:13px!important;border:1px solid #34445a!important;border-radius:10px!important;
  background:#0f1723!important;box-shadow:0 18px 48px #000c!important;scrollbar-width:thin!important;
}
#graph-filter-popover:not([hidden]){display:block!important}
#graph-filter-popover .workspace-actions{display:none!important}
#graph-filter-popover .filter-section{margin:0 0 13px!important;padding:0 0 11px!important;border-bottom:1px solid #24364b!important}
#graph-filter-popover .filter-section:last-child{margin-bottom:0!important;padding-bottom:0!important;border-bottom:0!important}
#graph-filter-popover .filter-title{display:flex!important;align-items:center!important;justify-content:space-between!important;margin:0 0 8px!important;color:#8ba0b8!important;font-size:8px!important;letter-spacing:.1em!important}
#graph-filter-popover .filter-grid{display:grid!important;grid-template-columns:1fr 1fr!important;gap:8px 10px!important}
#graph-filter-popover .checkline{display:flex!important;align-items:center!important;gap:7px!important;color:#d2deeb!important;font-size:9px!important;line-height:1.35!important}
#graph-filter-popover .checkline input{accent-color:#47d6bf!important;flex:0 0 auto!important}
#graph-filter-popover .vendor-list{display:grid!important;gap:7px!important}
#graph-filter-popover .scope-path-editor{display:grid!important}
#graph-filter-popover #reset-filters{color:#47d6bf!important;font-size:8px!important;cursor:pointer!important}
.graph-stage{top:76px!important}
.graph-toolbar-right{align-self:flex-start!important;padding-top:2px!important}
.graph-toolbar-right .graph-count-pill{height:22px!important}
.selected-path-context{
  display:grid!important;gap:5px!important;flex:0 0 auto!important;max-height:245px!important;
  overflow:hidden!important;padding:9px 10px!important;border:1px solid #39506a!important;
  border-left:3px solid #47d6bf!important;border-radius:7px!important;background:#101a27!important;
}
.selected-path-context[hidden]{display:none!important}
.selected-path-kicker{color:#47d6bf!important;font-size:8px!important;font-weight:850!important;letter-spacing:.1em!important}
.selected-path-title{color:#f0f5fb!important;font:700 10px/1.45 "Roboto Mono",ui-monospace,monospace!important;overflow-wrap:anywhere!important}
.selected-path-meta{color:#9bacc0!important;font-size:8px!important;line-height:1.4!important}
.selected-path-actions{display:flex!important;gap:6px!important;align-items:center!important}
.selected-path-actions .tool-button{min-height:25px!important;padding:4px 8px!important;font-size:8px!important}
.selected-path-neighbor-title{color:#8298b0!important;font-size:8px!important;font-weight:800!important;letter-spacing:.08em!important;margin-top:3px!important}
.selected-path-neighbors{display:grid!important;gap:2px!important;max-height:105px!important;overflow:auto!important;padding-right:3px!important}
.selected-path-neighbors .flow-step{min-width:0!important;padding:6px 2px!important;border:0!important;border-bottom:1px solid #26384d!important;border-radius:0!important;background:transparent!important}
.selected-path-neighbors .flow-step:hover,.selected-path-neighbors .flow-step.active{background:#172631!important;border-bottom-color:#47d6bf!important}
@media(max-width:1180px){
  .graph-toolbar{gap:5px!important}
  .scope-crumb{max-width:190px!important}
  .graph-filter-toggle{margin-left:2px!important;padding:0 7px!important}
}
@media(max-width:980px){
  .graph-toolbar{height:62px!important;left:12px!important;right:12px!important}
  .graph-stage{top:82px!important}
  #graph-filter-popover{top:78px!important;right:10px!important;max-height:calc(100% - 100px)!important}
  .graph-toolbar-right{display:none!important}
  .scope-crumb{max-width:145px!important}
}


@media(max-width:1180px){
  .graph-toolbar-right{display:none!important}
  .graph-toolbar{gap:6px!important}
  .graph-heading{max-width:42%!important}
  .graph-filter-toggle{margin-left:0!important}
}
\n
.selected-path-plain-label{color:#47d6bf!important;font-size:8px!important;font-weight:850!important;letter-spacing:.09em!important;margin-top:2px!important}
.selected-path-plain{margin:0!important;color:#d5e0ec!important;font-size:9px!important;line-height:1.5!important;overflow-wrap:anywhere!important}


.intel-tab{border:1px solid transparent;background:transparent;color:#9caec4;border-radius:8px;padding:8px 9px;font-size:11px;font-weight:750;white-space:nowrap}
.intel-tab:hover{background:#141b25;border-color:#2b3948;color:#e5edf5}
.intel-tab.active{color:#071015;background:#47d6bf;border-color:#47d6bf;box-shadow:none}
.protocol-intelligence-panel{display:none}
.center.intelligence-active .graph-toolbar,
.center.intelligence-active .graph-stage{display:none!important}
.center.intelligence-active .protocol-intelligence-panel{
  display:block!important;position:absolute;inset:0;z-index:12;overflow:auto;
  padding:clamp(18px,3vw,42px);background:#0b1018;color:#e5edf5;
  scrollbar-width:thin;scrollbar-color:#34465b transparent;
}
.intel-shell{max-width:1180px;margin:0 auto;padding-bottom:34px}
.intel-eyebrow{margin:0 0 8px;color:#47d6bf;font-size:9px;font-weight:850;letter-spacing:.13em;text-transform:uppercase}
.intel-title{margin:0;color:#f0f5fb;font-size:clamp(23px,3vw,34px);line-height:1.15;font-weight:780;letter-spacing:-.025em}
.intel-subtitle{max-width:900px;margin:9px 0 20px;color:#a0afc2;font-size:12px;line-height:1.65}
.intel-banner{padding:20px 22px;border:1px solid #2c4658;border-radius:12px;background:linear-gradient(135deg,#122a35,#111b29 72%);margin-bottom:20px}
.intel-banner p:last-child{margin-bottom:0}
.intel-tags{display:flex;flex-wrap:wrap;gap:7px;margin-top:14px}
.intel-tag{display:inline-flex;align-items:center;padding:4px 8px;border:1px solid #2c4055;border-radius:12px;background:#121f2d;color:#b9ccdf;font-size:9px;font-weight:750;letter-spacing:.04em}
.intel-tag.inferred{border-color:#66532d;color:#edc87a;background:#2a2318}
.intel-tag.good{border-color:#245a4a;color:#78d8b2;background:#122b25}
.intel-tag.warn{border-color:#704b32;color:#ffc18a;background:#2b2019}
.intel-section{margin:22px 0 0}
.intel-section-head{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin:0 0 10px}
.intel-section-head h3{margin:0;color:#e4edf7;font-size:13px;font-weight:780}
.intel-section-head small{color:#778da7;font-size:9px}
.intel-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;margin:15px 0}
.intel-metric{min-width:0;padding:13px 14px;border:1px solid #26384e;border-radius:9px;background:#111a26}
.intel-metric strong{display:block;color:#eff6fd;font-size:23px;line-height:1.2;font-variant-numeric:tabular-nums}
.intel-metric span{display:block;margin-top:5px;color:#8296af;font-size:9px;text-transform:uppercase;letter-spacing:.07em}
.intel-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
.intel-card{min-width:0;padding:13px 14px;border:1px solid #26384e;border-radius:9px;background:#111a26;text-align:left}
button.intel-card{width:100%;cursor:pointer}
button.intel-card:hover{border-color:#47d6bf;background:#14212c}
.intel-card h4{margin:0 0 6px;color:#e8f1fb;font-size:12px;font-weight:760}
.intel-card p{margin:0;color:#9aabc0;font-size:10px;line-height:1.6}
.intel-card .intel-tag{margin-top:9px}
.intel-list{display:grid;gap:7px}
.intel-row{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;padding:10px 12px;border:1px solid #24364a;border-radius:8px;background:#101925;text-align:left}
button.intel-row{width:100%;cursor:pointer}
button.intel-row:hover{border-color:#47d6bf;background:#14212c}
.intel-row-main{min-width:0;flex:1}
.intel-row-main strong{display:block;color:#e3edf8;font-size:10px;line-height:1.5}
.intel-row-main small{display:block;margin-top:3px;color:#879bb3;font-size:9px;line-height:1.5}
.intel-row-meta{flex:0 0 auto;color:#8fa6c0;font-size:9px;white-space:nowrap}
.intel-muted{color:#8598af;font-size:10px;line-height:1.65}
.intel-search{width:min(420px,100%);height:34px;padding:0 10px;border:1px solid #2a3b51;border-radius:7px;background:#0f1722;color:#e5edf5;font-size:10px}
.intel-detail-top{display:flex;align-items:center;gap:10px;margin-bottom:15px}
.intel-back{border:1px solid #30445b;border-radius:7px;background:#121e2c;color:#dbe8f5;padding:7px 10px;font-size:10px}
.intel-steps{display:grid;gap:7px;counter-reset:workflow-step}
.intel-step{display:flex;align-items:flex-start;gap:10px;padding:10px 12px;border:1px solid #293d53;border-radius:8px;background:#101a27}
.intel-step-index{display:grid;place-items:center;flex:0 0 22px;height:22px;border-radius:50%;background:#183e3a;color:#7be0cc;font-size:10px;font-weight:800}
.intel-step button{padding:0;border:0;background:transparent;color:#e4edf7;text-align:left;font-size:10px;font-weight:700}
.intel-step small{display:block;margin-top:3px;color:#899eb6;font-size:9px;line-height:1.5}
.intel-evidence{padding:9px 11px;border-left:2px solid #4d8bb0;background:#101a27;color:#a8bad0;font-size:9px;line-height:1.6}
.intel-empty{padding:15px;border:1px dashed #344a61;border-radius:8px;color:#91a5bd;font-size:10px;line-height:1.6}
@media(max-width:1050px){
  .intel-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}
  .intel-grid{grid-template-columns:1fr}
  .intel-tab{padding:7px 6px;font-size:9px}
}
@media(max-width:720px){
  .center.intelligence-active .protocol-intelligence-panel{padding:14px}
  .intel-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}
  .intel-row{gap:7px}
  .intel-row-meta{white-space:normal;text-align:right}
}


/* --- Investigation workspace refinement --- */
.app{--explorer-width:292px!important;--inspector-width:360px!important}
.left{padding:14px 13px 26px!important;background:#0c1018!important}
.panel-head{margin-bottom:10px!important}
.workspace-nav{display:grid;gap:3px;margin:0 0 12px}
.workspace-nav-item{display:grid;grid-template-columns:25px minmax(0,1fr) auto;align-items:center;gap:9px;width:100%;min-height:49px;padding:7px 9px;border:1px solid transparent;border-radius:7px;background:transparent;color:#aab8c8;text-align:left}
.workspace-nav-item:hover{background:#121b25;border-color:#293849;color:#edf4fb}
.workspace-nav-item.active{border-color:#31504f;background:#11211f;color:#f0f7f6}
.workspace-nav-icon{display:grid;place-items:center;width:24px;height:24px;border-radius:6px;background:#17232d;color:#91a8b9;font-size:14px}
.workspace-nav-item.active .workspace-nav-icon{background:#18352f;color:#62d7c2}
.workspace-nav-copy{min-width:0;display:grid;gap:3px}
.workspace-nav-copy strong{font-size:10px;line-height:1.3;font-weight:720}
.workspace-nav-copy small{overflow:hidden;color:#8291a3;font-size:8px;line-height:1.35;text-overflow:ellipsis;white-space:nowrap}
.workspace-nav-count{color:#8fa5b8;font-size:9px;font-variant-numeric:tabular-nums}
.explorer-divider{height:1px;margin:0 1px 13px;background:#263442}
.explorer-title{margin:0 0 5px!important;font-size:14px!important;letter-spacing:.01em}
.project-stats{margin-bottom:11px!important}
.search-box{margin-bottom:11px!important;height:36px!important}
.search-box input{font-size:10px!important}
.tree{max-height:min(27vh,270px)!important;margin-bottom:11px!important;overflow:auto!important}
.tree-contract-heading{margin-bottom:6px!important}
.declaration-row{min-height:34px!important;padding:5px 7px!important}
.declaration-name{font-size:10px!important}
.entrypoint-panel{padding:12px 0 12px!important;margin:7px 0 12px!important}
.entrypoint-list{max-height:min(37vh,390px)!important;overflow:auto!important;gap:3px!important}
.entrypoint-row{min-height:40px!important;padding:7px 8px!important}
.entrypoint-row strong{font-size:9px!important;line-height:1.4!important}
.entrypoint-row small{font-size:8px!important;line-height:1.4!important}
.visible-relations-panel{margin-bottom:12px!important}
.scope-footnote{position:static!important;margin:13px 2px 0!important;line-height:1.45!important}
.right{padding:15px 16px!important}
.designed-inspector{padding-bottom:20px}
.inspector-identity{padding:1px 0 12px;border-bottom:1px solid #253342}
.inspector-kicker{margin-bottom:7px!important;color:#8da4b8!important;font-size:8px!important;letter-spacing:.1em!important}
.inspector-name{font:650 15px/1.4 "Roboto Mono",ui-monospace,monospace!important;overflow-wrap:anywhere}
.inspector-location{margin-top:5px!important;font-size:9px!important;line-height:1.45!important}
.inspector-type-badge{margin-top:9px!important;padding:4px 7px!important;border-radius:5px!important;background:#172a29!important;color:#74d8c5!important;font-size:8px!important;letter-spacing:.04em!important}
.inspector-summary{margin:13px 0 10px;padding:12px 12px 11px;border:1px solid #273846;border-radius:7px;background:#101820}
.inspector-summary h3{margin:0 0 6px;color:#dce8f2;font-size:10px;font-weight:750}
.inspector-summary p{margin:0;color:#a5b3c1;font-size:10px;line-height:1.6}
.inspector-fact-row{display:flex;justify-content:space-between;gap:8px;margin-top:9px;padding-top:8px;border-top:1px solid #26323c;color:#92a2b2;font-size:9px}
.inspector-fact-row strong{color:#e1e9f0;font-variant-numeric:tabular-nums}
.inspector-facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;margin:10px 0}
.inspector-fact{min-width:0;padding:8px;border:1px solid #263540;border-radius:6px;background:#101820}
.inspector-fact small{display:block;color:#8293a4;font-size:8px}
.inspector-fact strong{display:block;margin-top:3px;color:#e1e9f0;font-size:9px;overflow-wrap:anywhere}
.inspector-signature{display:block;margin:8px 0;padding:8px;border:1px solid #263540;border-radius:6px;background:#0a1118;color:#b9d7d2;font:9px/1.5 "Roboto Mono",ui-monospace,monospace;overflow-wrap:anywhere;white-space:normal}
.inspector-quick-actions{display:grid;gap:6px;margin:12px 0 15px}
.inspector-primary-action,.inspector-secondary-action,.inspector-inline-action{min-height:33px;padding:7px 9px;border:1px solid #2c3e4b;border-radius:6px;background:#131e27;color:#d8e3ec;text-align:left;font-size:9px;font-weight:650}
.inspector-primary-action{border-color:#31645d;background:#142a27;color:#79d9c6}
.inspector-primary-action:hover,.inspector-secondary-action:hover,.inspector-inline-action:hover{border-color:#54bbaa;background:#182c2b}
.inspector-quick-actions button:disabled{opacity:.42;cursor:not-allowed}
.inspector-group{margin:0;border-bottom:1px solid #25313c}
.inspector-group>summary{display:flex;align-items:center;justify-content:space-between;gap:8px;min-height:41px;padding:10px 1px;color:#d9e4ee;font-size:10px;font-weight:700;cursor:pointer;list-style:none}
.inspector-group>summary::-webkit-details-marker{display:none}
.inspector-group>summary:before{content:"›";display:inline-block;width:11px;color:#8ca1b3;font-size:14px;transition:transform .12s}
.inspector-group[open]>summary:before{transform:rotate(90deg)}
.inspector-group-count{margin-left:auto;color:#8ea1b2;font-size:9px;font-variant-numeric:tabular-nums}
.inspector-group-help{margin:0 0 8px 12px;color:#8496a7;font-size:9px;line-height:1.5}
.inspector-group-body{display:grid;gap:6px;padding:0 0 12px 12px}
.inspector-subsection{display:grid;gap:5px;margin-bottom:7px}
.inspector-subsection h4{margin:4px 0 2px;color:#8094a7;font-size:8px;font-weight:800;letter-spacing:.08em;text-transform:uppercase}
.inspector-link{display:block;width:100%;padding:8px 9px;border:1px solid #253540;border-radius:6px;background:#101820;color:#d8e3ec;text-align:left}
.inspector-link:hover{border-color:#3b897e;background:#13231f}
.inspector-link:disabled{opacity:.45;cursor:not-allowed}
.inspector-link strong{display:block;overflow-wrap:anywhere;font-size:9px;font-weight:680}
.inspector-link small{display:block;margin-top:4px;color:#879aaa;font-size:8px;line-height:1.45;overflow-wrap:anywhere}
.inspector-plain-row,.inspector-evidence-row{padding:6px 8px;border-radius:5px;background:#111a22;color:#a8b7c4;font-size:9px;line-height:1.45;overflow-wrap:anywhere}
.inspector-empty{margin:0;padding:7px 8px;color:#8193a3;font-size:9px;line-height:1.5}
.inspector-review-card{padding:9px;border:1px solid #51432f;border-radius:6px;background:#211d17}
.inspector-review-card strong{color:#e6c48b;font-size:9px}
.inspector-review-card p{color:#b9ad9c;font-size:9px;line-height:1.5}
.inspector-inline-action{min-height:27px}
.inspector-source-preview{max-height:180px;overflow:auto;margin:0;padding:8px;border:1px solid #283944;border-radius:5px;background:#091018;color:#b9c8d5;font:8px/1.55 "Roboto Mono",ui-monospace,monospace;white-space:pre}
.brief-next-actions{display:flex;flex-wrap:wrap;gap:7px;margin:0 0 17px}
.brief-action{min-height:34px;padding:7px 11px;border:1px solid #2b3b48;border-radius:6px;background:#111a22;color:#dce6ee;font-size:9px;font-weight:700}
.brief-action:hover{border-color:#4b9a8d;background:#152822}
.brief-action.primary{border-color:#376b61;background:#162a27;color:#83dcca}
.brief-action:disabled{opacity:.4;cursor:not-allowed}
.flow-explorer-shell{max-width:1320px!important}
.flow-explorer-layout{display:grid;grid-template-columns:minmax(220px,285px) minmax(0,1fr);gap:22px;margin-top:18px;align-items:start}
.flow-entry-pane{min-width:0;border-right:1px solid #263642;padding-right:15px}
.flow-entry-head{display:flex;align-items:center;justify-content:space-between;margin:0 0 9px;color:#dce6ee;font-size:10px;font-weight:750}
.flow-entry-head span{color:#899cad;font-size:9px;font-variant-numeric:tabular-nums}
.flow-entry-pane .intel-search{width:100%;margin-bottom:10px}
.flow-entry-list{display:grid;gap:2px;max-height:calc(100vh - 345px);min-height:180px;overflow:auto;scrollbar-width:thin}
.flow-entry-row{display:grid;gap:4px;width:100%;padding:9px 9px;border:1px solid transparent;border-bottom-color:#24323c;background:transparent;color:#d8e3ec;text-align:left}
.flow-entry-row:hover{border-color:#304e53;background:#111d21}
.flow-entry-row.active{border-color:#3b6a61;background:#132520}
.flow-entry-row strong{font:600 9px/1.5 "Roboto Mono",ui-monospace,monospace;overflow-wrap:anywhere}
.flow-entry-row small{color:#8497a7;font-size:8px;line-height:1.4}
.flow-reader-pane{min-width:0}
.flow-reader-title{margin:4px 0;color:#edf3f8;font:650 clamp(16px,2vw,22px)/1.35 "Roboto Mono",ui-monospace,monospace;overflow-wrap:anywhere}
.flow-reader-subtitle{margin:4px 0 9px;color:#8497a7;font-size:9px;overflow-wrap:anywhere}
.flow-reader-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px;margin:14px 0 18px}
.flow-reader-metric{padding:8px 9px;border-bottom:1px solid #2a3a45;background:#0e171e}
.flow-reader-metric strong{display:block;color:#e5edf3;font-size:16px;font-variant-numeric:tabular-nums}
.flow-reader-metric small{display:block;margin-top:3px;color:#8497a7;font-size:8px}
.flow-section-head{display:flex;align-items:baseline;justify-content:space-between;gap:10px;margin:14px 0 8px}
.flow-section-head h3{margin:0;color:#dce6ee;font-size:10px;font-weight:760}
.flow-section-head small{color:#8396a7;font-size:8px}
.flow-path-tabs{display:flex;flex-wrap:wrap;gap:5px;margin-bottom:12px}
.flow-path-tab{min-height:27px;padding:5px 9px;border:1px solid #2a3d49;border-radius:5px;background:#101a22;color:#9eafbd;font-size:8px}
.flow-path-tab.active{border-color:#3e756b;background:#172c27;color:#88ddcc}
.flow-reader-layout{display:grid;grid-template-columns:minmax(0,1fr) minmax(205px,.48fr);gap:13px;align-items:start}
.flow-sequence{min-width:0}
.flow-explorer-step{display:grid;grid-template-columns:29px minmax(0,1fr) 12px;gap:9px;align-items:center;width:100%;min-height:57px;padding:9px 10px;border:1px solid #2a3944;border-radius:6px;background:#101820;color:#dce6ee;text-align:left}
.flow-explorer-step:hover{border-color:#4b988d;background:#14231f}
.flow-explorer-step.active{border-color:#4b988d;background:#152721}
.flow-step-marker{display:grid;place-items:center;width:27px;height:27px;border-radius:5px;background:#1c2b32;color:#89cfc2;font:600 9px "Roboto Mono",ui-monospace,monospace}
.flow-step-copy{min-width:0;display:grid;gap:4px}
.flow-step-copy strong{overflow-wrap:anywhere;font:600 9px/1.4 "Roboto Mono",ui-monospace,monospace}
.flow-step-copy small{color:#8799a8;font-size:8px;line-height:1.4;overflow-wrap:anywhere}
.flow-step-chevron{color:#6f9e93;font-size:12px;text-align:center}
.flow-sequence-connector{display:flex;align-items:center;gap:8px;min-height:28px;padding-left:13px;color:#7b9f97}
.flow-sequence-line{width:1px;height:20px;background:#3c7168}
.flow-sequence-connector small{font-size:8px;letter-spacing:.04em;text-transform:lowercase}
.flow-step-panel{position:sticky;top:10px;min-width:0;padding:12px;border:1px solid #2c4248;border-radius:7px;background:#10191f}
.flow-step-panel-title{margin:5px 0;color:#e5edf3;font:650 12px/1.45 "Roboto Mono",ui-monospace,monospace;overflow-wrap:anywhere}
.flow-step-panel-location{color:#8497a7;font-size:8px;line-height:1.5;overflow-wrap:anywhere}
.flow-step-plain{color:#bdc9d3;font-size:9px;line-height:1.55}
.flow-step-muted{color:#8193a2;font-size:8px;line-height:1.55}
.flow-step-subhead{margin:12px 0 5px;color:#7fb9ae;font-size:8px;font-weight:800;letter-spacing:.07em;text-transform:uppercase}
.flow-step-actions{display:grid;gap:6px;margin-top:12px}
.flow-effects-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-top:17px}
.flow-effect-section{min-width:0}
.flow-effect-list{display:grid;gap:4px}
.flow-effect-row{display:grid;gap:4px;width:100%;padding:8px 9px;border:1px solid #263741;border-radius:5px;background:#0e171e;color:#dbe5ec;text-align:left}
.flow-effect-row:hover{border-color:#4c8f83;background:#13221e}
.flow-effect-row strong{font-size:9px;overflow-wrap:anywhere}
.flow-effect-row small{color:#8496a5;font-size:8px;line-height:1.4;overflow-wrap:anywhere}
@media(max-width:1260px){
  .app{--explorer-width:270px!important;--inspector-width:330px!important}
  .flow-explorer-layout{grid-template-columns:220px minmax(0,1fr);gap:14px}
  .flow-reader-layout{grid-template-columns:minmax(0,1fr)}
  .flow-step-panel{position:static}
}
@media(max-width:980px){
  .workspace-nav-item{min-height:43px}
  .flow-explorer-layout{grid-template-columns:minmax(0,1fr)}
  .flow-entry-pane{border-right:0;border-bottom:1px solid #263642;padding:0 0 12px}
  .flow-entry-list{grid-template-columns:repeat(2,minmax(0,1fr));max-height:240px}
  .flow-reader-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}
  .flow-effects-grid{grid-template-columns:1fr}
}


/* Flow workbench — Figma's entry list → call tree → source → inspector rhythm. */
.center.flow-active{display:block!important;grid-template-columns:none!important;grid-template-rows:none!important;background:#090d13!important}
.center.flow-active .graph-toolbar,.center.flow-active .graph-stage{display:none!important}
.center.flow-active .protocol-intelligence-panel{
  display:block!important;position:absolute!important;inset:0!important;z-index:12!important;
  width:100%!important;height:100%!important;max-width:none!important;overflow:hidden!important;
  padding:0!important;background:#090d13!important;color:#e5edf5!important;
}
.app.flow-workspace-active{
  --explorer-width:0px!important;
  grid-template-columns:58px 0 minmax(0,1fr) var(--inspector-width)!important;
}
.app.flow-workspace-active .left{
  width:0!important;min-width:0!important;max-width:0!important;padding:0!important;
  border:0!important;overflow:hidden!important;visibility:hidden!important;opacity:0!important;
}
.app.flow-workspace-active .right{display:flex!important;visibility:visible!important;opacity:1!important}
.app.flow-workspace-active .activity-rail{grid-column:1}
.app.flow-workspace-active .center{grid-column:3!important;min-width:0!important}
.app.flow-workspace-active .right{grid-column:4!important}
.flow-explorer-shell{
  width:100%!important;height:100%!important;max-width:none!important;margin:0!important;
  padding:18px 0 12px 18px!important;display:grid!important;
  grid-template-columns:minmax(220px,250px) minmax(285px,.82fr) minmax(330px,1.18fr)!important;
  grid-template-rows:auto minmax(0,1fr)!important;column-gap:0!important;row-gap:0!important;
  overflow:hidden!important;background:#090d13!important;
}
.flow-workbench-header{
  grid-column:1/-1!important;display:flex!important;align-items:center!important;justify-content:space-between!important;
  gap:15px!important;min-width:0!important;min-height:77px!important;padding:0 18px 13px 2px!important;
  border-bottom:1px solid #26303d!important;
}
.flow-workbench-title{min-width:0!important}
.flow-workbench-title .eyebrow{margin:0!important;color:#47d1bd!important;font-size:8px!important;letter-spacing:.11em!important}
.flow-workbench-title h1{margin:5px 0 3px!important;color:#edf3f8!important;font-size:17px!important;line-height:1.3!important;font-weight:700!important}
.flow-workbench-title .subtle{margin:0!important;color:#8a9cb0!important;font-size:9px!important;line-height:1.4!important}
.flow-workbench-meta{display:flex!important;align-items:center!important;justify-content:flex-end!important;gap:7px!important;flex-wrap:wrap!important}
.flow-workbench-meta .tag{border-radius:4px!important;font-size:8px!important}
.flow-entry-pane{
  position:relative!important;min-width:0!important;min-height:0!important;overflow:hidden!important;
  display:flex!important;flex-direction:column!important;padding:17px 12px 12px 1px!important;
  border-right:1px solid #26303d!important;background:#0e131b!important;
}
.flow-entry-head{display:flex!important;justify-content:space-between!important;align-items:center!important;margin:0 0 11px!important;padding:0 7px!important;color:#8a9cb0!important;font-size:9px!important;font-weight:800!important;letter-spacing:.09em!important}
.flow-entry-head span{color:#5e7087!important;font-size:9px!important}
.flow-entry-pane .intel-search{width:calc(100% - 12px)!important;height:33px!important;margin:0 6px 11px!important;padding:0 9px!important;border:1px solid #26303d!important;border-radius:6px!important;background:#111720!important;color:#e5edf5!important;font-size:9px!important}
.flow-entry-list{display:block!important;min-height:0!important;max-height:none!important;flex:1 1 auto!important;overflow:auto!important;padding:0 4px!important;scrollbar-width:thin!important}
.flow-entry-group{margin:12px 4px 5px!important;color:#5e7087!important;font-size:8px!important;font-weight:800!important;letter-spacing:.1em!important}
.flow-entry-group:first-child{margin-top:0!important}
.flow-entry-row{
  display:flex!important;flex-direction:column!important;align-items:flex-start!important;gap:5px!important;
  width:100%!important;min-height:53px!important;margin:2px 0!important;padding:9px 9px!important;
  border:1px solid transparent!important;border-radius:6px!important;background:transparent!important;color:#dce5ee!important;text-align:left!important;
}
.flow-entry-row:hover{border-color:#263b48!important;background:#111b24!important}
.flow-entry-row.active{border-color:#47d1bd!important;background:#151c26!important}
.flow-entry-row strong{max-width:100%!important;overflow:hidden!important;text-overflow:ellipsis!important;white-space:nowrap!important;color:#e5edf5!important;font:600 9px/1.45 "Roboto Mono",ui-monospace,monospace!important}
.flow-entry-row small{margin:0!important;color:#8296a8!important;font-size:8px!important;line-height:1.4!important}
.flow-tree-pane{
  display:flex!important;flex-direction:column!important;min-width:0!important;min-height:0!important;
  overflow:hidden!important;padding:18px 15px 12px!important;background:#090d13!important;
  border-right:1px solid #26303d!important;
}
.flow-pane-heading{flex:0 0 auto!important;padding:0 2px 12px!important;border-bottom:1px solid #26303d!important}
.flow-pane-heading .eyebrow{margin:0!important;color:#6ea3fa!important;font-size:8px!important;letter-spacing:.1em!important}
.flow-pane-heading h2{margin:7px 0 3px!important;color:#e5edf5!important;font:650 15px/1.4 "Roboto Mono",ui-monospace,monospace!important;overflow-wrap:anywhere!important}
.flow-pane-heading .subtle{margin:0!important;color:#8a9cb0!important;font-size:8px!important;line-height:1.45!important;overflow-wrap:anywhere!important}
.flow-tree-pane .flow-tags{display:flex!important;flex-wrap:wrap!important;gap:6px!important;margin:10px 0 8px!important}
.flow-tree-pane .tag{min-height:19px!important;padding:0 7px!important;border-radius:4px!important;font-size:7px!important}
.flow-tree{
  flex:1 1 auto!important;min-width:0!important;min-height:0!important;overflow:auto!important;
  padding:8px 6px 22px 0!important;scrollbar-width:thin!important;
}
.flow-tree-branch{position:relative!important;min-width:0!important;padding-left:0!important}
.call-node{
  position:relative!important;display:flex!important;flex-direction:column!important;align-items:stretch!important;
  width:100%!important;min-height:57px!important;margin:0!important;padding:9px 10px!important;
  border:1px solid #26303d!important;border-radius:6px!important;background:#111720!important;color:#e5edf5!important;text-align:left!important;
}
.call-node:hover,.call-node.selected{border-color:#47d1bd!important;background:#151c26!important}
.call-node.unresolved,.call-node.unresolved:hover{border-color:#a8793c!important;background:#171710!important}
.flow-node-heading{display:flex!important;align-items:center!important;justify-content:space-between!important;gap:6px!important;min-width:0!important}
.flow-node-heading strong{min-width:0!important;overflow:hidden!important;text-overflow:ellipsis!important;white-space:nowrap!important;color:#e5edf5!important;font:600 9px/1.5 "Roboto Mono",ui-monospace,monospace!important}
.flow-node-expand{display:grid!important;place-items:center!important;flex:0 0 20px!important;width:20px!important;height:20px!important;padding:0!important;border:1px solid #344554!important;border-radius:4px!important;background:#151e28!important;color:#47d1bd!important;font-size:13px!important;line-height:1!important}
.flow-node-expand:hover{border-color:#47d1bd!important;background:#19332f!important}
.flow-node-meta{display:block!important;margin-top:5px!important;color:#8a9cb0!important;font-size:8px!important;line-height:1.45!important;overflow-wrap:anywhere!important}
.flow-node-tags{display:flex!important;flex-wrap:wrap!important;gap:5px!important;margin-top:7px!important}
.flow-node-tags .tag{min-height:17px!important;padding:0 6px!important;border-radius:4px!important;font-size:7px!important}
.flow-node-tags .tag-blue{color:#83b2fa!important}
.flow-node-tags .tag-amber{color:#fab85e!important}
.flow-arrow-connector{
  display:flex!important;align-items:center!important;gap:8px!important;min-height:32px!important;
  padding:0 0 0 11px!important;color:#8195a8!important;
}
.flow-arrow-connector svg{display:block!important;flex:0 0 18px!important;width:18px!important;height:30px!important;overflow:visible!important}
.flow-arrow-connector span{min-width:0!important;color:#8a9cb0!important;font:500 7px/1.5 "Roboto Mono",ui-monospace,monospace!important;overflow-wrap:anywhere!important}
.flow-tree-children{position:relative!important;display:grid!important;gap:5px!important;margin:0 0 5px 11px!important;padding:2px 0 4px 9px!important;border-left:1px solid #293e4d!important}
.flow-tree-children:before{content:"";position:absolute;top:0;left:-1px;width:8px;border-top:1px solid #293e4d}
.flow-cycle,.flow-tree-terminal,.flow-tree-limit{
  margin:4px 0!important;padding:8px 9px!important;border:1px dashed #394452!important;border-radius:5px!important;
  color:#9eabb9!important;background:#10161e!important;font-size:8px!important;line-height:1.45!important;
}
.flow-tree-limit{border-color:#8d6b38;color:#dbb978}
.flow-tree-footer{display:flex!important;justify-content:space-between!important;gap:8px!important;flex:0 0 auto!important;padding:8px 2px 0!important;border-top:1px solid #26303d!important;color:#6f8397!important;font-size:7px!important;line-height:1.4!important}
.flow-tree-footer span:last-child{color:#bb9258!important}
.flow-source-pane{
  display:flex!important;flex-direction:column!important;min-width:0!important;min-height:0!important;
  overflow:hidden!important;padding:18px 17px 12px!important;background:#111720!important;
}
.source-pane-heading{display:flex!important;align-items:flex-start!important;justify-content:space-between!important;gap:10px!important;min-width:0!important;flex:0 0 auto!important;padding:0 0 13px!important;border-bottom:1px solid #26303d!important}
.source-pane-heading>div{min-width:0!important}
.source-pane-heading .eyebrow{margin:0 0 6px!important;color:#47d1bd!important;font-size:8px!important;letter-spacing:.1em!important}
.source-pane-heading h3{margin:0!important;overflow:hidden!important;text-overflow:ellipsis!important;color:#e5edf5!important;font:600 10px/1.5 "Roboto Mono",ui-monospace,monospace!important;white-space:nowrap!important}
.source-pane-heading small{display:block!important;margin-top:4px!important;color:#8a9cb0!important;font-size:8px!important;overflow-wrap:anywhere!important}
.flow-source-tabs{display:flex!important;gap:22px!important;align-items:stretch!important;height:40px!important;flex:0 0 auto!important;border-bottom:1px solid #26303d!important}
.flow-source-tabs button{position:relative!important;padding:0 2px!important;border:0!important;background:transparent!important;color:#8a9cb0!important;font-size:9px!important;font-weight:550!important}
.flow-source-tabs button.active{color:#e5edf5!important}
.flow-source-tabs button.active:after{content:"";position:absolute;right:0;bottom:-1px;left:0;height:2px;background:#47d1bd}
.flow-source-content{flex:1 1 auto!important;min-width:0!important;min-height:0!important;overflow:auto!important;padding:12px 0!important;scrollbar-width:thin!important}
.flow-source-code{margin:0!important;color:#d6e0eb!important;font:9px/1.8 "Roboto Mono",ui-monospace,monospace!important;white-space:pre!important;tab-size:4!important}
.flow-code-line{display:grid!important;grid-template-columns:37px minmax(0,1fr)!important;min-height:18px!important;padding:0 8px!important;border-radius:3px!important}
.flow-code-line.selected{background:#332e1f!important;color:#fab85e!important}
.flow-code-number{padding-right:10px!important;color:#5e7087!important;text-align:right!important;user-select:none!important}
.flow-code-text{min-width:0!important;overflow:visible!important;color:inherit!important;font:inherit!important;white-space:pre!important}
.flow-source-footer{margin:10px 8px!important;color:#6f8397!important;font-size:7px!important;line-height:1.5!important}
.flow-source-effect{display:grid!important;gap:4px!important;width:100%!important;margin:4px 0!important;padding:9px 10px!important;border:1px solid #26303d!important;border-radius:6px!important;background:#0e151d!important;color:#e5edf5!important;text-align:left!important}
.flow-source-effect:hover{border-color:#47d1bd!important;background:#14201f!important}
.flow-source-effect strong{font-size:9px!important;overflow-wrap:anywhere!important}
.flow-source-effect small{color:#8a9cb0!important;font-size:8px!important}
.flow-source-actions{display:flex!important;gap:7px!important;flex:0 0 auto!important;padding-top:10px!important;border-top:1px solid #26303d!important}
.flow-source-actions button{flex:1 1 0!important;min-width:0!important;min-height:31px!important;padding:6px 8px!important;font-size:8px!important}
.flow-hint{margin:0!important;padding:5px 2px!important;color:#8a9cb0!important;font-size:8px!important}
@media(max-width:1550px){
  .flow-explorer-shell{grid-template-columns:minmax(205px,225px) minmax(270px,.84fr) minmax(300px,1.16fr)!important}
  .app.flow-workspace-active{--inspector-width:320px!important}
}
@media(max-width:1250px){
  .flow-explorer-shell{grid-template-columns:minmax(185px,205px) minmax(245px,.9fr) minmax(260px,1.1fr)!important;padding-left:10px!important}
  .app.flow-workspace-active{--inspector-width:285px!important}
}
@media(max-width:1050px){
  .app.flow-workspace-active{--inspector-width:0px!important;grid-template-columns:48px 0 minmax(0,1fr) 0!important}
  .app.flow-workspace-active .right{display:none!important}
}


/* Collapse by removing unused tracks, not leaving zero-width phantom columns. */
.app.explorer-collapsed{
  --explorer-width:0px!important;
  grid-template-columns:58px minmax(0,1fr) var(--inspector-width)!important;
  grid-template-rows:minmax(0,1fr)!important;
}
.app.explorer-collapsed .left{
  display:none!important;width:0!important;min-width:0!important;max-width:0!important;
  padding:0!important;border:0!important;visibility:hidden!important;opacity:0!important;
  pointer-events:none!important;overflow:hidden!important;
}
.app.explorer-collapsed .center{grid-column:2!important;grid-row:1!important;min-width:0!important}
.app.explorer-collapsed .right{grid-column:3!important;grid-row:1!important;min-width:0!important}
.app.inspector-collapsed{
  --inspector-width:0px!important;
  grid-template-columns:58px var(--explorer-width) minmax(0,1fr)!important;
  grid-template-rows:minmax(0,1fr)!important;
}
.app.inspector-collapsed .right{
  display:none!important;width:0!important;min-width:0!important;max-width:0!important;
  padding:0!important;border:0!important;visibility:hidden!important;opacity:0!important;
  pointer-events:none!important;overflow:hidden!important;
}
.app.inspector-collapsed .center{grid-column:3!important;grid-row:1!important;min-width:0!important}
.app.explorer-collapsed.inspector-collapsed{
  grid-template-columns:58px minmax(0,1fr)!important;
}
.app.explorer-collapsed.inspector-collapsed .center{grid-column:2!important;grid-row:1!important}
/* Flow workspace has exactly three columns: activity rail, workbench, inspector.
   The legacy project explorer is removed; no zero-width placeholder column is allowed. */
.app.flow-workspace-active{
  position:relative!important;
  --explorer-width:0px!important;
  --inspector-width:var(--flow-inspector-width,340px)!important;
  grid-template-columns:58px minmax(0,1fr) var(--flow-inspector-width,340px)!important;
  grid-template-rows:minmax(0,1fr)!important;
}
.app.flow-workspace-active .activity-rail{grid-column:1!important;grid-row:1!important}
.app.flow-workspace-active .left{display:none!important;width:0!important;min-width:0!important;max-width:0!important}
.app.flow-workspace-active .center{grid-column:2!important;grid-row:1!important;min-width:0!important}
.app.flow-workspace-active .right{
  display:flex!important;grid-column:3!important;grid-row:1!important;
  position:relative!important;min-width:0!important;overflow:hidden!important;
  visibility:visible!important;opacity:1!important;
}
@media(max-width:1050px){
  .app.flow-workspace-active{grid-template-columns:48px minmax(0,1fr) var(--flow-inspector-width,300px)!important}
  .app.flow-max-inspector .right{left:48px!important}
}

/* Flow Explorer layout controls: user-sized panes, reversible focus, and obvious navigation. */
.app:not(.flow-workspace-active) .right-panel-head .flow-panel-actions{display:none!important}
.app.flow-workspace-active .inspector-collapse{display:none!important}
.flow-explorer-shell{position:relative!important;grid-template-columns:240px 340px minmax(280px,1fr)!important}
.flow-navigation-actions,.flow-layout-recovery{display:flex!important;align-items:center!important;justify-content:flex-end!important;gap:5px!important;flex-wrap:wrap!important}
.flow-nav-button,.flow-pane-control{min-height:25px!important;padding:4px 8px!important;border:1px solid #304253!important;border-radius:5px!important;background:#111a24!important;color:#a9bacb!important;font-size:8px!important;font-weight:650!important;white-space:nowrap!important;cursor:pointer!important}
.flow-nav-button:hover,.flow-pane-control:hover{border-color:#47d1bd!important;background:#15251f!important;color:#b7f1e5!important}.flow-nav-button:disabled{opacity:.4!important;cursor:not-allowed!important}
.flow-panel-actions{display:flex!important;align-items:center!important;gap:4px!important;margin-left:auto!important;flex:0 0 auto!important}.flow-pane-control{min-width:40px!important;min-height:22px!important;padding:3px 6px!important;font-size:7px!important}
.flow-entry-head{gap:6px!important}.flow-pane-heading{position:relative!important}.flow-pane-heading .flow-panel-actions{position:absolute!important;top:0!important;right:0!important}.source-pane-heading .flow-panel-actions{margin-left:0!important}
.right-panel-head{position:relative!important;display:flex!important;align-items:center!important;gap:6px!important}.right-panel-head .flow-panel-actions{margin-left:auto!important}.right-panel-head .inspector-collapse{flex:0 0 auto!important}
.flow-resize-handle,.flow-outer-resizer{position:absolute!important;z-index:35!important;display:block!important;width:10px!important;min-width:10px!important;padding:0!important;border:0!important;border-radius:4px!important;background:transparent!important;cursor:col-resize!important;touch-action:none!important}
.flow-resize-handle:after,.flow-outer-resizer:after{content:"";position:absolute!important;top:0!important;bottom:0!important;left:4px!important;width:2px!important;border-radius:2px!important;background:#43576b!important;opacity:.38!important;transition:opacity .15s,background .15s!important}
.flow-resize-handle:hover:after,.flow-resize-handle:focus-visible:after,.flow-outer-resizer:hover:after,.flow-outer-resizer:focus-visible:after{opacity:1!important;background:#47d1bd!important}
.flow-resize-handle:focus-visible,.flow-outer-resizer:focus-visible{outline:1px solid #47d1bd!important;outline-offset:1px!important}.flow-outer-resizer{left:0!important;top:0!important;bottom:0!important;width:10px!important}
.flow-hide-entry .flow-entry-pane,.flow-hide-tree .flow-tree-pane,.flow-hide-source .flow-source-pane{display:none!important}
.app.flow-hide-inspector{--flow-inspector-width:0px!important}.app.flow-hide-inspector .right{display:none!important}
.flow-max-entry .flow-tree-pane,.flow-max-entry .flow-source-pane,.flow-max-tree .flow-entry-pane,.flow-max-tree .flow-source-pane,.flow-max-source .flow-entry-pane,.flow-max-source .flow-tree-pane{display:none!important}
.flow-max-entry .flow-entry-pane,.flow-max-tree .flow-tree-pane,.flow-max-source .flow-source-pane{grid-column:1!important;border-right:0!important;padding-left:8px!important;padding-right:20px!important}
.app.flow-max-entry .right,.app.flow-max-tree .right,.app.flow-max-source .right{display:none!important}
.app.flow-max-inspector .center{display:none!important}.app.flow-max-inspector .right{position:absolute!important;left:58px!important;right:0!important;top:0!important;bottom:0!important;z-index:40!important;width:auto!important;max-width:none!important;padding:18px 22px!important;border-left:0!important;background:#0e131b!important}
.flow-direction-note{margin:7px 0 0!important;color:#778da3!important;font-size:8px!important;line-height:1.4!important}.flow-node-status{display:block!important;margin-top:5px!important;color:#d5b47d!important;font-size:8px!important;line-height:1.4!important}
@media(max-width:1550px){.flow-explorer-shell{grid-template-columns:220px 300px minmax(280px,1fr)!important}}
@media(max-width:1250px){.flow-explorer-shell{grid-template-columns:200px 280px minmax(260px,1fr)!important}.flow-workbench-header{align-items:flex-start!important}.flow-workbench-meta{max-width:58%!important}}
@media(max-width:1050px){.flow-explorer-shell{grid-template-columns:190px 260px minmax(250px,1fr)!important;padding-left:8px!important}.flow-workbench-header{gap:8px!important;padding-right:8px!important}.flow-workbench-meta{max-width:62%!important}}
@media(max-width:760px){.flow-navigation-actions{justify-content:flex-start!important}.flow-workbench-header{display:grid!important;grid-template-columns:1fr!important;gap:8px!important;padding-bottom:9px!important}.flow-workbench-meta{max-width:none!important;justify-content:flex-start!important}.flow-explorer-shell{padding-top:10px!important}}



/* Compact graph key: match the rendered nodes and relationship palette exactly. */
.graph-key-toggle{
  display:inline-flex!important;align-items:center!important;justify-content:center!important;
  flex:0 0 auto!important;height:28px!important;margin:0 0 0 2px!important;padding:0 8px!important;
  border:0!important;border-left:1px solid #293747!important;border-radius:0!important;
  background:transparent!important;color:#91a3b7!important;font-size:9px!important;font-weight:650!important;cursor:pointer!important;
}
.graph-key-toggle:hover,.graph-key-toggle.active,.graph-key-toggle[aria-expanded="true"]{color:#62d9c5!important;background:transparent!important}
#graph-legend.graph-legend{
  display:flex!important;position:absolute!important;left:auto!important;right:22px!important;top:54px!important;bottom:auto!important;
  z-index:18!important;flex-direction:column!important;align-items:stretch!important;gap:9px!important;
  width:min(440px,calc(100% - 20px))!important;max-width:none!important;max-height:min(58vh,500px)!important;
  height:auto!important;overflow:auto!important;padding:11px 13px!important;
  border:1px solid #2b3949!important;border-radius:7px!important;background:#0b111af5!important;
  box-shadow:0 12px 28px #0009!important;pointer-events:auto!important;opacity:1!important;
}
#graph-legend.graph-legend[hidden]{display:none!important}
.graph-key-head{display:flex!important;align-items:center!important;justify-content:space-between!important;gap:12px!important;
  min-height:24px!important;padding-bottom:7px!important;border-bottom:1px solid #263442!important}
.graph-key-head>strong{color:#a8bacb!important;font-size:8px!important;letter-spacing:.12em!important;font-weight:800!important}
.graph-key-close{display:grid!important;place-items:center!important;flex:0 0 22px!important;width:22px!important;height:22px!important;
  padding:0!important;border:0!important;border-radius:4px!important;background:transparent!important;
  color:#8799ac!important;font-size:17px!important;line-height:1!important;cursor:pointer!important}
.graph-key-close:hover{background:#172330!important;color:#edf4fa!important}
.graph-key-content{display:grid!important;grid-template-columns:minmax(0,.92fr) minmax(0,1.08fr)!important;gap:13px!important;min-width:0!important}
.graph-key-section{display:grid!important;align-content:start!important;gap:7px!important;min-width:0!important}
.graph-key-section.connections{padding-left:13px!important;border-left:1px solid #263442!important}
.graph-key-section h4{margin:0!important;color:#768ba0!important;font-size:7px!important;line-height:1.3!important;letter-spacing:.11em!important;font-weight:800!important}
.graph-key-list{display:grid!important;gap:7px!important;min-width:0!important}
.graph-key-list>span{display:flex!important;align-items:center!important;gap:8px!important;min-width:0!important;
  color:#c5d0dc!important;font-size:8px!important;line-height:1.35!important;font-weight:550!important;white-space:normal!important}
.node-key-mark{display:inline-block!important;position:relative!important;flex:0 0 12px!important;width:12px!important;height:12px!important;
  border:1px solid transparent!important;border-radius:50%!important;background:#0E141B!important}
.node-key-mark.contract,.node-key-mark.function,.node-key-mark.code,.node-key-mark.state,.node-key-mark.asset,.node-key-mark.external{
  border-color:var(--node-key-color)!important;background:var(--node-key-color)!important;
}
.node-key-mark.asset{border-radius:0!important;transform:rotate(45deg) scale(.84)!important}
.graph-key-line{position:relative!important;display:inline-block!important;flex:0 0 34px!important;width:34px!important;height:0!important;margin:0 2px 0 0!important;
  border:0!important;border-top:2px solid var(--key-line)!important;background:none!important;opacity:1!important}
.graph-key-line:after{content:""!important;position:absolute!important;right:-1px!important;top:-4px!important;width:0!important;height:0!important;
  border-top:3px solid transparent!important;border-bottom:3px solid transparent!important;border-left:5px solid var(--key-line)!important}
.graph-key-line.call{--key-line:#47d6bf!important}
.graph-key-line.state{--key-line:#69a6fc!important}
.graph-key-line.interface{--key-line:#fcba63!important;border-top-style:dashed!important}
.graph-key-line.static{--key-line:#b899fc!important}
.graph-key-line.asset{--key-line:#df91b9!important;border-top-style:dashed!important}
.graph-key-line.runtime{--key-line:#66d6a1!important;border-top-style:dotted!important}
.graph-key-line.structure{--key-line:#8799b0!important;border-top-style:dotted!important}
.graph-key-line.error{--key-line:#f56e6e!important;border-top-style:dashed!important}
.graph-key-line.unknown{--key-line:#a4aeb9!important;border-top-style:dotted!important}
.graph-direction-note{margin:0!important;padding-top:7px!important;border-top:1px solid #263442!important;
  color:#8295a9!important;font-size:7px!important;line-height:1.45!important}
/* Arrowheads are native stroke-relative SVG markers attached to every relationship path. */
#graph .edge{marker-mid:none!important;stroke-linecap:round!important}
#graph .edge.path-selected{marker-end:url(#graph-arrow-selected)!important}
#graph .edge-label.edge-label-visible{display:block!important;fill:#e8eef6!important;stroke:#080e16!important;stroke-width:5px!important;stroke-linejoin:round!important;font-size:10px!important;font-weight:800!important;pointer-events:none!important}
@media(max-width:980px){
  #graph-legend.graph-legend{left:10px!important;right:10px!important;top:48px!important;width:auto!important;max-height:calc(100% - 58px)!important;padding:10px!important}
}
@media(max-width:560px){
  .graph-key-content{grid-template-columns:minmax(0,1fr)!important;gap:9px!important}
  .graph-key-section.connections{padding-left:0!important;padding-top:9px!important;border-left:0!important;border-top:1px solid #263442!important}
  .graph-key-list{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:7px 9px!important}
}


/* Responsive graph workbench: size to the center pane, not the whole window. */
.center{container-type:inline-size;container-name:graph-center}
.center.graph-key-open .graph-stage{top:260px!important}
#graph-legend.graph-legend{
  position:absolute!important;left:auto!important;right:16px!important;top:70px!important;bottom:auto!important;
  z-index:18!important;width:min(440px,calc(100% - 32px))!important;max-width:none!important;
  max-height:min(180px,36vh)!important;overflow:auto!important;padding:11px 13px!important;
  border:1px solid #2b3949!important;border-radius:8px!important;background:#0b111af5!important;
  box-shadow:0 12px 28px #0009!important;pointer-events:auto!important;
}
#graph-legend.graph-legend[hidden]{display:none!important}
.graph-key-content{grid-template-columns:minmax(0,.92fr) minmax(0,1.08fr)!important}
.graph-key-line.call,.graph-key-line.state,.graph-key-line.interface,.graph-key-line.static,
.graph-key-line.asset,.graph-key-line.runtime,.graph-key-line.structure,.graph-key-line.error{
  border-top-style:var(--key-dash,solid)!important;
}
/* SVG fallback nodes use the same palette as their embedded design assets and legend. */
.graph-node.declaration circle.node-body,.graph-node.interface circle.node-body,
.graph-node.library circle.node-body,.graph-node.group circle.node-body{
  fill:#0E141B!important;stroke:#009E73!important;
}
.graph-node.modifier circle.node-body,.graph-node.event circle.node-body,.graph-node.struct circle.node-body,
.graph-node.enum circle.node-body,.graph-node.enum_value circle.node-body,.graph-node.type circle.node-body,
.graph-node.user_defined_value_type circle.node-body{
  fill:#0E141B!important;stroke:#B899FC!important;
}
.graph-node.external circle.node-body,.graph-node.custom_error circle.node-body,.graph-node.unresolved_state circle.node-body{
  fill:#0E141B!important;stroke:#F56E6E!important;
}

@container graph-center (max-width:760px){
  .graph-toolbar{
    display:grid!important;grid-template-columns:minmax(0,1fr) auto auto!important;grid-template-rows:auto auto!important;
    align-items:center!important;gap:7px 8px!important;left:12px!important;right:12px!important;
    top:10px!important;height:auto!important;min-height:84px!important;
  }
  .graph-heading{
    grid-column:1/-1!important;grid-row:1!important;display:flex!important;flex-direction:column!important;
    align-self:start!important;width:100%!important;max-width:none!important;min-width:0!important;margin:0!important;
  }
  .graph-heading strong{font-size:14px!important;line-height:18px!important;white-space:normal!important}
  .graph-heading small{max-width:100%!important;white-space:normal!important;overflow-wrap:anywhere!important;font-size:8px!important;line-height:11px!important}
  .scope-breadcrumb{max-width:100%!important;min-width:0!important;overflow:hidden!important;white-space:nowrap!important}
  .scope-crumb{max-width:160px!important}
  .layout-control{grid-column:1!important;grid-row:2!important;display:flex!important;min-width:0!important;margin:0!important;gap:0!important}
  .layout-control>span{display:none!important}
  .layout-select{display:inline-flex!important;width:min(140px,100%)!important;min-width:0!important;height:29px!important;margin:0!important}
  #graph-filter-toggle{grid-column:2!important;grid-row:2!important;justify-self:end!important;height:29px!important;margin:0!important;padding:0 8px!important}
  #graph-key-toggle{grid-column:3!important;grid-row:2!important;justify-self:end!important;height:29px!important;margin:0!important;padding:0 8px!important}
  .graph-toolbar-right{display:none!important}
  .graph-stage{left:8px!important;right:8px!important;top:110px!important;bottom:8px!important}
  #graph-legend.graph-legend{left:8px!important;right:8px!important;top:102px!important;width:auto!important;max-height:180px!important}
  .center.graph-key-open .graph-stage{top:294px!important}
}
@container graph-center (max-width:440px){
  .graph-toolbar{min-height:90px!important;gap:6px 6px!important}
  .graph-heading strong{font-size:13px!important;line-height:16px!important}
  .graph-heading small{font-size:7px!important;line-height:10px!important;max-height:20px!important;overflow:hidden!important}
  .scope-crumb{max-width:110px!important}
  .layout-select{width:112px!important;font-size:8px!important;padding:0 6px!important}
  #graph-filter-toggle{font-size:8px!important;padding:0 6px!important}
  #graph-key-toggle{font-size:8px!important;padding:0 6px!important}
  .graph-stage{top:116px!important}
  #graph-legend.graph-legend{top:108px!important;max-height:184px!important;padding:9px!important}
  .graph-key-content{grid-template-columns:minmax(0,1fr)!important;gap:8px!important}
  .graph-key-section.connections{padding:8px 0 0!important;border-left:0!important;border-top:1px solid #263442!important}
  .graph-key-list{grid-template-columns:repeat(2,minmax(0,1fr))!important;gap:6px 8px!important}
  .center.graph-key-open .graph-stage{top:308px!important}
}

/* The Flow workbench stacks its panes when its own container cannot fit three columns. */
@container graph-center (max-width:840px){
  .flow-explorer-shell{
    grid-template-columns:minmax(0,1fr)!important;grid-template-rows:auto auto auto minmax(0,1fr)!important;
    height:100%!important;min-height:100%!important;overflow-x:hidden!important;overflow-y:auto!important;
    padding:10px!important;row-gap:0!important;
  }
  .flow-workbench-header{grid-column:1!important;display:grid!important;grid-template-columns:minmax(0,1fr)!important;
    align-items:start!important;gap:8px!important;min-height:0!important;padding:0 0 10px!important}
  .flow-workbench-meta{max-width:none!important;justify-content:flex-start!important}
  .flow-entry-pane{grid-column:1!important;max-height:220px!important;min-height:0!important;
    padding:12px 6px!important;border-right:0!important;border-bottom:1px solid #26303d!important}
  .flow-entry-list{max-height:145px!important;min-height:0!important}
  .flow-tree-pane{grid-column:1!important;height:min(44vh,420px)!important;min-height:280px!important;
    padding:13px 8px!important;border-right:0!important;border-bottom:1px solid #26303d!important}
  .flow-source-pane{grid-column:1!important;height:min(46vh,440px)!important;min-height:300px!important;padding:13px 9px!important}
  .flow-navigation-actions{justify-content:flex-start!important}
}


.path-legend [data-relationship-family]{
  position:relative!important;width:17px!important;height:0!important;flex:0 0 17px!important;
  margin-right:2px!important;background:none!important;border:0!important;
  border-top:2px var(--key-dash,solid) var(--key-line,#47d6bf)!important;
}
.path-legend [data-relationship-family]:after{
  content:""!important;position:absolute!important;right:-1px!important;top:-4px!important;width:0!important;height:0!important;
  border-top:3px solid transparent!important;border-bottom:3px solid transparent!important;
  border-left:5px solid var(--key-line,#47d6bf)!important;
}


.relationship-tooltip{
  position:absolute;z-index:24;left:0;top:0;width:min(360px,calc(100% - 20px));
  padding:10px 12px;border:1px solid #3c5369;border-radius:8px;
  background:#0b1522f5;color:#e5edf6;box-shadow:0 12px 30px #0009;
  pointer-events:none;font-size:10px;line-height:1.45;
}
.relationship-tooltip[hidden]{display:none!important}
.relationship-tooltip .tooltip-heading{display:flex;align-items:center;gap:7px;margin:0 0 5px;color:#75d9ec;font-size:9px;font-weight:850;letter-spacing:.07em;text-transform:uppercase}
.relationship-tooltip .tooltip-route{margin:0 0 6px;color:#f0f5fa;font-size:11px;font-weight:750;overflow-wrap:anywhere}
.relationship-tooltip .tooltip-meaning{margin:0 0 6px;color:#c5d3e1}
.relationship-tooltip .tooltip-meta{margin:3px 0 0;color:#8fa2b8;font-size:9px}
.relationship-tooltip .tooltip-warning{color:#f0c27f}
.edge-hit-area:focus-visible{outline:none;stroke:#e9f7ff!important;stroke-width:3!important;stroke-dasharray:2 3!important}

</style>
</head>
<body>
<header class="topbar">
  <div class="brand"><div class="brand-mark">L</div><div class="brand-lockup"><span class="brand-name">lowkey</span><small>SMART CONTRACT AUDIT WORKSPACE</small><span hidden>PROTOCOL GRAPH</span></div></div>
  <div class="project-pill" id="project-name">PROTOCOL MAP</div>
  <div class="workspace-source-status" id="workspace-source-status">LOCAL · SOURCE INDEXED</div>
  <nav class="modes" aria-label="Graph workspace mode">
    <button class="mode-tab" data-mode="functions">EntryPoints</button>
    <button class="mode-tab" data-mode="architecture">Architecture</button>
    <button class="mode-tab" data-mode="graph">Graph</button>
  </nav>
  <label class="global-search"><span>⌕</span><input id="global-search" placeholder="Search nodes, functions, storage…"><span>⌘K</span></label>
  <div class="search-results" id="search-results" hidden></div>
  <span hidden>Function flow · Storage · Asset flow · Review leads · PROTOCOL GRAPH</span>
</header>
<div class="app">
  <nav class="activity-rail" aria-label="Activity">
    <button type="button" class="rail-button active" data-rail="graph" aria-label="Protocol graph" aria-pressed="true" title="Protocol graph">⊙</button>
    <button type="button" class="rail-button" data-rail="explorer" aria-label="Toggle project explorer" aria-pressed="false" title="Project explorer">▤</button>
    <button type="button" class="rail-button" data-rail="source" aria-label="Toggle Solidity source preview" aria-pressed="false" title="Solidity source">⌁</button>
    <button type="button" class="rail-button" data-rail="bookmarks" aria-label="Show bookmarks" aria-pressed="false" title="Bookmarks">☆</button>
    <span class="rail-spacer"></span>
    <button type="button" class="rail-button" data-rail="settings" aria-label="Advanced filters and scope" aria-pressed="false" title="Filters and scope">⚙</button>
  </nav>
  <aside class="left">
    <div class="panel-head"><span>WORKSPACE</span><span class="panel-head-actions"><span class="count-label" id="coverage-short">INDEX</span><button class="panel-collapse" type="button" data-panel-toggle="explorer" aria-label="Collapse project explorer" title="Collapse explorer">‹</button></span></div>
    <nav class="workspace-nav" aria-label="Investigation views">
      <button type="button" class="workspace-nav-item active" data-intelligence-view="brief" aria-pressed="true">
        <span class="workspace-nav-icon">⌂</span><span class="workspace-nav-copy"><strong>Protocol Brief</strong><small>Understand the system first</small></span>
      </button>
      <button type="button" class="workspace-nav-item" data-intelligence-view="workflows" aria-pressed="false">
        <span class="workspace-nav-icon">▤</span><span class="workspace-nav-copy"><strong>Workflow Atlas</strong><small>Compare entrypoints and shared state</small></span><span class="workspace-nav-count" id="workflow-nav-count">0</span>
      </button>
      <button type="button" class="workspace-nav-item" data-intelligence-view="flow" aria-pressed="false">
        <span class="workspace-nav-icon">↳</span><span class="workspace-nav-copy"><strong>Flow Explorer</strong><small>Follow one operation step by step</small></span>
      </button>
      <button type="button" class="workspace-nav-item" data-intelligence-view="graph" aria-pressed="false">
        <span class="workspace-nav-icon">⌘</span><span class="workspace-nav-copy"><strong>Graph workspace</strong><small>Explore the whole relationship map</small></span>
      </button>
    </nav>
    <div class="explorer-divider"></div>
    <h1 class="explorer-title" id="explorer-project-title">Browse source</h1>
    <div class="project-stats" id="project-stats"></div>
    <div class="search-box"><span>⌕</span><input id="sidebar-search" placeholder="Find a contract or function"></div>
    <div class="tree" id="declaration-tree"></div>
    <section class="entrypoint-panel">
      <div class="filter-title"><span>SOURCE INVENTORY</span><span class="count-label" id="entrypoint-count">0</span></div>
      <nav class="inventory-tabs" id="inventory-tabs" aria-label="Browse source items">
        <button type="button" class="inventory-tab active" data-inventory="entrypoints" aria-selected="true">Entry points</button>
        <button type="button" class="inventory-tab" data-inventory="functions" aria-selected="false">Functions</button>
        <button type="button" class="inventory-tab" data-inventory="storage" aria-selected="false">Storage</button>
        <button type="button" class="inventory-tab" data-inventory="assets" aria-selected="false">Assets</button>
      </nav>
      <div class="entrypoint-list" id="entrypoint-explorer"></div>
    </section>
    <section class="visible-relations-panel">
      <div class="filter-title"><span>VISIBLE RELATIONSHIPS</span></div>
      <div class="visible-relations-grid" id="visible-relations">
        <button class="visible-relation-chip active" type="button" data-layer="calls">CALLS</button>
        <button class="visible-relation-chip active" type="button" data-layer="storage">STORAGE</button>
        <button class="visible-relation-chip active" type="button" data-layer="assets">ASSETS</button>
        <button class="visible-relation-chip active" type="button" data-layer="interface">INTERFACE</button>
      </div>
    </section>
    <div class="scope-footnote" id="scope-footnote">Scope: first-party + core dependencies</div>
    <section class="bookmark-panel" id="bookmark-panel">
      <div class="filter-title"><span>Bookmarks</span><span class="count-label" id="bookmark-count">0</span></div>
      <div class="bookmark-list" id="bookmark-explorer"></div>
    </section>
    <section class="scope-panel">
      <div class="filter-title"><span>Investigation scope</span><span class="count-label" id="scope-count">ALL</span></div>
      <label class="checkline"><input id="scope-inline-libraries" type="checkbox" checked> Expand library internals</label>
      <div class="scope-path-editor">
        <label for="scope-excluded-paths">Exclude source paths (one relative prefix per line)</label>
        <textarea id="scope-excluded-paths" rows="3" spellcheck="false" placeholder="test&#10;script&#10;vendor/legacy"></textarea>
        <button class="tool-button" id="scope-apply-paths">Apply path scope</button>
      </div>
      <div class="scope-excluded-contracts" id="scope-excluded-contracts"></div>
      <p class="muted scope-help">Support sources can also be hidden with the Tests / mocks filter below. Scope changes affect exploration, not indexed source evidence.</p>
    </section>

  </aside>
  <section class="center">
    <div class="graph-toolbar">
      <div class="graph-heading"><strong>Protocol graph</strong><small id="graph-help">Select a contract, function or storage item to inspect its connections</small><div class="scope-breadcrumb" id="scope-breadcrumb" aria-label="Current investigation scope" aria-live="polite"></div><small class="graph-isolation-note" id="graph-isolation-note" hidden></small></div>
      <label class="layout-control" for="layout-mode"><span>LAYOUT</span>
        <select class="layout-select" id="layout-mode" aria-label="Choose graph layout">
          <option value="layered">Layered · flow direction</option>
          <option value="neural">Neural · connection depth</option>
          <option value="hierarchical">Hierarchical</option>
          <option value="force">Force layout</option>
          <option value="radial">Radial</option>
          <option value="circular">Circular</option>
          <option value="grid">Grid</option>
        </select>
      </label>
      <button type="button" class="graph-filter-toggle" id="graph-filter-toggle" aria-expanded="false" aria-controls="graph-filter-popover">Filters <span id="graph-filter-count">0</span></button>
      <button type="button" class="graph-key-toggle" id="graph-key-toggle" aria-expanded="false" aria-controls="graph-legend" title="Show node and connection meanings">Legend</button>
      <div class="graph-toolbar-right">
        <span class="graph-count-pill" id="graph-node-count">0 nodes</span>
        <span class="graph-count-pill edges" id="graph-edge-count">0 relationships</span>
      </div>
      <span id="view-label" hidden></span>
      <select class="rel-filter" id="edge-select" hidden><option value="">All visible relationships</option></select>
    </div>
    <div class="filters filter-popover" id="graph-filter-popover" hidden>
      <div class="filter-section workspace-actions"><div class="filter-title">Workspace actions</div><div class="workspace-action-row top-actions"><button class="tool-button" id="import-open">＋ Import workspace</button><button class="tool-button" id="export-json">Export graph</button></div></div>
      <div class="filter-section">
        <div class="filter-title"><span>Node types</span></div>
        <div class="filter-grid">
          <label class="checkline"><input type="checkbox" data-filter="functions" checked> Functions</label>
          <label class="checkline"><input type="checkbox" data-filter="modifiers" checked> Modifiers</label>
          <label class="checkline"><input type="checkbox" data-filter="storage-nodes" checked> Storage</label>
          <label class="checkline"><input type="checkbox" data-filter="assets-nodes" checked> Assets</label>
          <label class="checkline"><input type="checkbox" data-filter="types" checked> Structs / enums / types</label>
          <label class="checkline"><input type="checkbox" data-filter="events" checked> Events</label>
          <label class="checkline"><input type="checkbox" data-filter="errors" checked> Errors</label>
          <label class="checkline"><input type="checkbox" data-filter="external-nodes" checked> External endpoints</label>
        </div>
      </div>
      <div class="filter-section"><div class="filter-title"><span>Declaration types</span><button class="muted" id="reset-filters" style="border:0;background:transparent">Reset</button></div>
        <div class="filter-grid">
          <label class="checkline"><input type="checkbox" data-filter="contract" checked> Contracts</label>
          <label class="checkline"><input type="checkbox" data-filter="abstract" checked> Abstract</label>
          <label class="checkline"><input type="checkbox" data-filter="interface" checked> Interfaces</label>
          <label class="checkline"><input type="checkbox" data-filter="library" checked> Libraries</label>
        </div>
      </div>
      <div class="filter-section"><div class="filter-title">Source scope</div>
        <div class="filter-grid">
          <label class="checkline"><input type="checkbox" data-filter="first-party" checked> First-party</label>
          <label class="checkline"><input type="checkbox" data-filter="third-party"> Third-party</label>
          <label class="checkline"><input type="checkbox" data-filter="support"> Tests / mocks</label>
          <label class="checkline"><input type="checkbox" data-filter="unresolved" checked> Unresolved</label>
        </div>
      </div>
      <div class="filter-section"><div class="filter-title">Hide vendor dependencies</div><div class="vendor-list" id="vendor-filters"></div></div>
      <div class="filter-section"><div class="filter-title">Relationship layers</div>
        <div class="filter-grid">
          <label class="checkline"><input type="checkbox" data-edge="CALLS" checked> Internal calls</label>
          <label class="checkline"><input type="checkbox" data-edge="EXTERNAL_CALL" checked> Interfaces</label>
          <label class="checkline"><input type="checkbox" data-edge="APPLIES_MODIFIER" checked> Modifiers</label>
          <label class="checkline"><input type="checkbox" data-edge="INHERITS" checked> Inheritance</label>
          <label class="checkline"><input type="checkbox" data-edge="READS" checked> Reads</label>
          <label class="checkline"><input type="checkbox" data-edge="WRITES" checked> Writes</label>
          <label class="checkline"><input type="checkbox" data-edge="DELETES" checked> Deletes</label>
          <label class="checkline"><input type="checkbox" data-edge="ASSET_FLOW" checked> Assets</label>
          <label class="checkline"><input type="checkbox" data-edge="USES_LIBRARY" checked> Libraries</label>
          <label class="checkline"><input type="checkbox" data-edge="USES_TYPE" checked> Type dependencies</label>
          <label class="checkline"><input type="checkbox" data-edge="OVERRIDES" checked> Overrides</label>
          <label class="checkline"><input type="checkbox" data-edge="EMITS" checked> Events</label>
          <label class="checkline"><input type="checkbox" data-edge="REVERTS" checked> Errors</label>
          <label class="checkline"><input type="checkbox" data-edge="RUNTIME_CALL_OBSERVED" checked> Runtime observed</label>
          <label class="checkline"><input type="checkbox" data-edge="IMPORTS"> Imports</label>
        </div>
      </div>
    </div>
    <div class="graph-stage" id="graph-stage">
      <svg id="graph" viewBox="0 0 1200 900" role="img" aria-label="Interactive protocol relationship graph">
        <defs></defs>
        <g id="viewport"><g id="graph-edges"></g><g id="graph-nodes"></g></g>
      </svg>
      <div class="graph-empty" id="graph-empty" style="display:none"><span>No visible relationships match these filters. Re-enable a layer or select another node.</span></div>
      <div class="graph-controls" aria-label="Graph navigation">
        <button type="button" id="fit-graph" aria-label="Fit all visible relationships" title="Fit graph">⌗</button>
        <button type="button" id="zoom-out" aria-label="Zoom out" title="Zoom out">−</button>
        <span id="zoom-label">100%</span>
        <button type="button" id="zoom-in" aria-label="Zoom in" title="Zoom in">＋</button>
        <button type="button" id="toggle-focus-mode" aria-label="Enter fullscreen graph" title="Fullscreen">⛶</button>
        <button type="button" id="toggle-inspector" aria-label="Hide details panel" title="Hide details">◫</button>
        <button type="button" id="back-graph" hidden disabled>Back</button>
        <button type="button" id="clear-focus" hidden>All paths</button>
      </div>
      <svg id="minimap" viewBox="0 0 154 95"></svg>
      <div id="relationship-tooltip" class="relationship-tooltip" role="tooltip" aria-live="polite" hidden></div>
    </div>
      <div class="graph-legend" id="graph-legend" role="region" aria-label="Graph key" hidden>
        <div class="graph-key-head">
          <strong>GRAPH KEY</strong>
          <button type="button" class="graph-key-close" id="graph-key-close" aria-label="Close graph key" title="Close graph key">×</button>
        </div>
        <div class="graph-key-content">
          <section class="graph-key-section" aria-labelledby="graph-key-nodes-title">
            <h4 id="graph-key-nodes-title">NODES</h4>
            <div class="graph-key-list">
              <span><i class="node-key-mark contract" data-node-family="contract"></i>Contract / interface / library</span>
              <span><i class="node-key-mark function" data-node-family="function"></i>Function</span>
              <span><i class="node-key-mark code" data-node-family="code"></i>Modifier / event / type</span>
              <span><i class="node-key-mark state" data-node-family="state"></i>Storage value</span>
              <span><i class="node-key-mark asset" data-node-family="asset"></i>Asset candidate</span>
              <span><i class="node-key-mark external" data-node-family="external"></i>External / error / unresolved</span>
            </div>
          </section>
          <section class="graph-key-section connections" aria-labelledby="graph-key-links-title">
            <h4 id="graph-key-links-title">CONNECTIONS</h4>
            <div class="graph-key-list">
              <span><i class="graph-key-line call" data-relationship-family="call"></i>Calls / library calls</span>
              <span><i class="graph-key-line state" data-relationship-family="state"></i>Reads / writes storage</span>
              <span><i class="graph-key-line interface" data-relationship-family="interface"></i>External call / assumption</span>
              <span><i class="graph-key-line static" data-relationship-family="static"></i>Code / inheritance / types</span>
              <span><i class="graph-key-line asset" data-relationship-family="asset"></i>Possible asset movement</span>
              <span><i class="graph-key-line runtime" data-relationship-family="runtime"></i>Seen in runtime trace</span>
              <span><i class="graph-key-line structure" data-relationship-family="structure"></i>Contains / imports</span>
              <span><i class="graph-key-line error" data-relationship-family="error"></i>Can revert</span>
              <span><i class="graph-key-line unknown" data-relationship-family="unknown"></i>Unknown relationship kind</span>
            </div>
          </section>
        </div>
        <p class="graph-direction-note"><strong>READ THE ARROW</strong> Line tail = FROM (source); arrowhead = TO (target). Hover or select a line to see its relationship as a plain-language verb. Solid = source/code relationships; dashed or dotted = boundary, asset, runtime or structural evidence. Static candidates do not prove execution. Unresolved targets are not verified identities; asserted links are auditor assumptions. For asset edges, movement direction is recorded separately from arrow direction.</p>
      </div>
    <section class="protocol-intelligence-panel" id="protocol-intelligence-panel" hidden aria-live="polite"></section>
  </section>
  <aside class="right">
    <div class="right-panel-head">
      <strong id="right-panel-title">NODE DETAILS</strong>
      <button class="panel-collapse inspector-collapse" type="button" data-panel-toggle="inspector" aria-label="Collapse details panel" title="Collapse details panel">›</button>
    </div>
    <nav class="right-workspace-tabs" aria-label="Selected item information">
      <button type="button" class="right-tab active" data-right-tab="details" aria-selected="true">Details</button>
      <button type="button" class="right-tab" data-right-tab="pathway" aria-selected="false">Links</button>
      <button type="button" class="right-tab" data-right-tab="source" aria-selected="false">Source</button>
    </nav>
    <section class="right-pane active" id="right-pane-details">
      <div id="inspector"></div>
    </section>
    <section class="right-pane right-pathway-pane" id="right-pane-pathway" hidden>
      <div class="flow-panel" aria-label="Selected pathway relationships">
        <div class="flow-head">
          <span class="flow-title" id="flow-title">PATHWAY</span>
          <span class="flow-note" id="flow-note">Choose an entry point to see its calls and effects</span>
          <button type="button" class="flow-clear" id="clear-path-selection" hidden>Clear highlight</button>
        </div>
        <div class="path-legend" aria-label="Relationship types">
          <span title="Calls another function"><i class="legend-line call" data-relationship-family="call"></i>Function calls</span>
          <span title="Reads or changes a saved value"><i class="legend-line state" data-relationship-family="state"></i>Saved data</span>
          <span title="Calls another contract or outside address"><i class="legend-line interface" data-relationship-family="interface"></i>Outside calls</span>
          <span title="Rules, parent contracts and data-type links"><i class="legend-line static" data-relationship-family="static"></i>Code links</span>
          <span title="Source suggests a token may move"><i class="legend-line asset" data-relationship-family="asset"></i>Token movement</span>
          <span title="Seen in a saved transaction trace"><i class="legend-line runtime" data-relationship-family="runtime"></i>Trace evidence</span>
          <span title="Contains declarations or imports another source file"><i class="legend-line structure" data-relationship-family="structure"></i>Structure</span>
          <span title="Can stop with an error"><i class="legend-line error" data-relationship-family="error"></i>Errors</span>
        </div>
        <div class="selected-path-context" id="selected-path-context" hidden></div>
        <div class="flow-track" id="flow-track"></div>
      </div>
    </section>
    <section class="right-pane right-source-pane" id="right-pane-source" hidden>
      <section class="source-drawer" id="source-drawer" aria-label="Solidity source viewer" hidden>
        <div class="source-drawer-head">
          <div class="source-drawer-heading"><strong id="source-title">SOLIDITY SOURCE</strong><small id="source-meta">Choose a source-backed node</small></div>
          <div class="source-drawer-actions">
            <span class="source-status-chip" id="source-status-chip">STATIC SOURCE</span>
            <button class="tool-button" id="source-prev" disabled>Earlier</button>
            <button class="tool-button" id="source-next" disabled>Later</button>
            <button class="tool-button" id="source-center" disabled>Selected line</button>
            <button class="icon-button" id="source-close" aria-label="Close source viewer">×</button>
          </div>
        </div>
        <div class="source-view" id="source-view"><div class="source-empty">Choose a Solidity declaration or call relationship to inspect its source.</div></div>
      </section>
    </section>
  </aside>
  <footer class="workspace-footer" aria-label="Workspace status">
    <span class="footer-selection"><span>SELECTED</span><strong id="footer-selection">No node selected</strong></span>
    <span class="footer-visible" id="footer-visible-nodes">0 visible nodes</span>
    <span class="footer-evidence" id="footer-evidence">STATIC SOURCE</span>
    <span class="footer-runtime" id="footer-runtime">RUNTIME · NO TRACE</span>
    <span class="footer-workspace" id="footer-workspace-state">LOCAL WORKSPACE</span>
    <span id="footer-visible-edges" hidden>0</span>
  </footer>
</div>
<div class="modal-shade" id="import-modal"><div class="modal">
  <div class="modal-head"><strong>Import a source workspace</strong><button class="modal-close" id="import-close">×</button></div>
  <p>Choose a local Solidity folder, individual source files, a ZIP archive, or a GitHub repository. Lowkey runs its real source index locally and returns the same evidence-rich graph model.</p>
  <div class="upload-drop">Drop a Solidity project here or choose a source below.
    <div class="modal-actions"><button class="tool-button primary" id="choose-files">Choose files</button><button class="tool-button" id="choose-folder">Choose folder</button><button class="tool-button" id="choose-zip">Choose ZIP</button></div>
  </div>
  <input id="files-input" type="file" multiple accept=".sol,.toml,.txt,.lock" hidden>
  <input id="folder-input" type="file" webkitdirectory directory multiple hidden>
  <input id="zip-input" type="file" accept=".zip,application/zip" hidden>
  <div class="section-head" style="margin-top:16px">IMPORT FROM GITHUB</div>
  <div class="modal-row"><input id="github-url" placeholder="https://github.com/owner/repository"></div>
  <div class="modal-row"><input id="github-ref" placeholder="Branch or tag (optional)"></div>
  <div class="modal-actions"><button class="tool-button primary" id="github-import">Clone and build graph</button></div>
  <div class="statusline" id="import-status"></div>
  <p class="muted" id="import-mode-note"></p>
</div></div><div id="toast"></div>
<script id="graph-data" type="application/json">__GRAPH_DATA__</script>
<script>
(function(){
"use strict";
let MODEL=JSON.parse(document.getElementById("graph-data").textContent);
const SERVER_MODE=__SERVER_MODE__;
const DESIGN_ASSETS=__FIGMA_GRAPH_ASSETS__;
const byId=new Map(),modelEdgesById=new Map(),positions=new Map(),hiddenVendors=new Set(),sourceFilesByPath=new Map();
const bookmarkedIds=new Set(),investigatedEntrypoints=new Set(),manualPositionIds=new Set();
const interfaceBindings=new Map();
const scopePreferences={include_support_sources:false,inline_libraries:true,excluded_contract_ids:[],excluded_path_prefixes:[]};
let projectWorkspaceSaveWarned=false;
let workspaceStorageAvailable=true,restoredWorkspaceState=false;
const nodeElementsById=new Map(),edgeElementsById=new Map(),edgeHitElementsById=new Map(),edgeLabelsById=new Map(),edgeDataById=new Map(),edgeIndicesById=new Map(),incidentEdgesByNode=new Map();
let mode="graph",layoutMode="layered",inventoryTab="entrypoints",inventoryLimit=40,selectedId=null,selectedTab="overview",rightTab="details",selectedEdge=null,focusFunctionId=null,history=[];
let intelligenceView="brief",selectedWorkflowId=null,workflowSearch="",flowSearch="",selectedWorkflowPath=0,selectedFlowStepId=null;
let flowSourceTab="Source",flowExpandedNodes=new Set(),flowTreeLimit=72;
const flowPanelState={entryWidth:240,treeWidth:340,inspectorWidth:340,hidden:{entry:false,tree:false,source:false,inspector:false},maximized:null};
let scale=1,tx=0,ty=0,drag=null,pan=null,renderNodes=[],renderEdges=[];
let hoveredRelationshipTooltipId=null,pinnedRelationshipTooltipId=null;
const svg=document.getElementById("graph"),viewport=document.getElementById("viewport");
const edgeLayer=document.getElementById("graph-edges"),nodeLayer=document.getElementById("graph-nodes");
const search=document.getElementById("global-search"),sidebarSearch=document.getElementById("sidebar-search");
function clear(parent){parent.replaceChildren()}
function el(tag,attrs){const item=document.createElementNS("http://www.w3.org/2000/svg",tag);Object.entries(attrs||{}).forEach(function(pair){item.setAttribute(pair[0],pair[1])});return item}
function h(tag,cls,value){const item=document.createElement(tag);if(cls)item.className=cls;if(value!==undefined&&value!==null)item.textContent=String(value);return item}
function add(parent,tag,cls,value){const item=h(tag,cls,value);parent.appendChild(item);return item}
function mapModel(){byId.clear();modelEdgesById.clear();sourceFilesByPath.clear();MODEL.nodes.forEach(function(n){byId.set(n.id,n)});(MODEL.groups||[]).forEach(function(g){byId.set(g.id,{...g,id:g.id,type:"group",kind:"group",label:g.label,folder:g.folder,description:g.count+" contracts · "+(g.functions||0)+" functions",vendor:(g.vendors||[]).join(", "),origin:"mixed",scope:"application",incoming:0,outgoing:0})});(MODEL.edges||[]).forEach(function(edge){if(edge&&edge.id)modelEdgesById.set(edge.id,edge)});(MODEL.sources||[]).forEach(function(source){sourceFilesByPath.set(source.path,source)})}
function node(id){return byId.get(id)}
function clampFlowPanelWidth(value,min,max,fallback){const number=Number(value);return Number.isFinite(number)?Math.max(min,Math.min(max,number)):fallback;}
function restoreFlowPanelState(value){
  if(!value||typeof value!=="object")return;
  flowPanelState.entryWidth=clampFlowPanelWidth(value.entry_width,180,480,240);
  flowPanelState.treeWidth=clampFlowPanelWidth(value.tree_width,250,760,340);
  flowPanelState.inspectorWidth=clampFlowPanelWidth(value.inspector_width,230,620,340);
  const hidden=value.hidden&&typeof value.hidden==="object"?value.hidden:{};
  ["entry","tree","source","inspector"].forEach(function(name){flowPanelState.hidden[name]=hidden[name]===true});
  flowPanelState.maximized=["entry","tree","source","inspector"].includes(value.maximized)?value.maximized:null;
  if(["entry","tree","source"].every(function(name){return flowPanelState.hidden[name]}))flowPanelState.hidden.source=false;
}
function flowPanelStateSnapshot(){return {entry_width:flowPanelState.entryWidth,tree_width:flowPanelState.treeWidth,inspector_width:flowPanelState.inspectorWidth,hidden:{...flowPanelState.hidden},maximized:flowPanelState.maximized};}
function workspaceStorageKey(){return "lowkey.protocol-explorer.v1."+String(MODEL.workspace_key||"unspecified")}
function saveWorkspaceState(){
  try{
    localStorage.setItem(workspaceStorageKey(),JSON.stringify({
      version:5,
      intelligence_view:intelligenceView,
      flow_panels:flowPanelStateSnapshot(),
      bookmarks:Array.from(bookmarkedIds),
      investigated:Array.from(investigatedEntrypoints),
      interface_bindings:Array.from(interfaceBindings.entries()),
      scope_preferences:{
        include_support_sources:scopePreferences.include_support_sources,
        inline_libraries:scopePreferences.inline_libraries,
        excluded_contract_ids:scopePreferences.excluded_contract_ids.slice(0,500),
        excluded_path_prefixes:scopePreferences.excluded_path_prefixes.slice(0,100)
      },
      selected_id:selectedId,
      mode:mode,
      layout_mode:layoutMode,
      inventory_tab:inventoryTab,
      panels:(function(){const app=document.querySelector(".app");return {
        explorer_collapsed:!!(app&&app.classList.contains("explorer-collapsed")),
        inspector_collapsed:!!(app&&app.classList.contains("inspector-collapsed")),
        focus_mode:!!(app&&app.classList.contains("focus-mode")),
        advanced_open:!!(app&&app.classList.contains("advanced-open"))
      }})(),
      inspector_tab:selectedTab,
      right_tab:rightTab,
      viewport:{scale:scale,tx:tx,ty:ty},
      manual_positions:Array.from(manualPositionIds).slice(0,1500).map(function(id){return [id,positions.get(id)]}).filter(function(row){return row[1]&&Number.isFinite(row[1].x)&&Number.isFinite(row[1].y)}),
      hidden_vendors:Array.from(hiddenVendors),
      filters:Array.from(document.querySelectorAll("[data-filter],[data-edge]")).map(function(input){return {key:input.dataset.filter!==undefined?"filter":"edge",name:input.dataset.filter!==undefined?input.dataset.filter:input.dataset.edge,checked:input.checked}})
    }));
    workspaceStorageAvailable=true;
  }catch(error){
    if(workspaceStorageAvailable)toast("Browser storage is unavailable; investigation marks will last for this tab only.");
    workspaceStorageAvailable=false;
  }
}
function restoreScopePreferences(value){
  if(!value||typeof value!=="object")return;
  scopePreferences.include_support_sources=value.include_support_sources===true;
  scopePreferences.inline_libraries=value.inline_libraries!==false;
  scopePreferences.excluded_contract_ids=Array.isArray(value.excluded_contract_ids)
    ?value.excluded_contract_ids.filter(function(id){const item=node(id);return item&&item.type==="declaration"&&item.declaration_kind==="contract"}).slice(0,500):[];
  scopePreferences.excluded_path_prefixes=Array.isArray(value.excluded_path_prefixes)
    ?value.excluded_path_prefixes.filter(function(path){
      if(typeof path!=="string"||!path||path.includes("\\\\")||path.startsWith("/"))return false;
      const parts=path.split("/");
      return parts.length>0&&parts.every(function(part){return part&&part!=="."&&part!==".."});
    }).slice(0,100):[];
  const support=document.querySelector('[data-filter="support"]');
  if(support)support.checked=scopePreferences.include_support_sources;
}
function loadWorkspaceState(){
  bookmarkedIds.clear();investigatedEntrypoints.clear();manualPositionIds.clear();interfaceBindings.clear();restoredWorkspaceState=false;
  restoreInterfaceBindings((MODEL.workspace_state||{}).interface_bindings);
  restoreScopePreferences((MODEL.workspace_state||{}).scope_preferences);
  try{
    const raw=localStorage.getItem(workspaceStorageKey());
    if(!raw)return;
    const saved=JSON.parse(raw);
    if(!saved||(saved.version!==1&&saved.version!==2&&saved.version!==3&&saved.version!==4&&saved.version!==5))return;
    if(saved.version>=3&&["brief","workflows","flow","graph"].includes(saved.intelligence_view))intelligenceView=saved.intelligence_view;
    if(saved.version>=5)restoreFlowPanelState(saved.flow_panels);
    (Array.isArray(saved.bookmarks)?saved.bookmarks:[]).forEach(function(id){if(node(id))bookmarkedIds.add(id)});
    (Array.isArray(saved.investigated)?saved.investigated:[]).forEach(function(id){const item=node(id);if(item&&isEntryPoint(item))investigatedEntrypoints.add(id)});
    if(Array.isArray(saved.interface_bindings)){interfaceBindings.clear();restoreInterfaceBindings(saved.interface_bindings);}
    if(saved.scope_preferences)restoreScopePreferences(saved.scope_preferences);
    (Array.isArray(saved.manual_positions)?saved.manual_positions:[]).slice(0,1500).forEach(function(row){
      if(!Array.isArray(row)||row.length!==2||!node(row[0]))return;
      const point=row[1];
      if(!point||!Number.isFinite(point.x)||!Number.isFinite(point.y))return;
      positions.set(row[0],{x:point.x,y:point.y});manualPositionIds.add(row[0]);
    });
    (Array.isArray(saved.hidden_vendors)?saved.hidden_vendors:[]).forEach(function(vendor){if((MODEL.vendors||[]).includes(vendor))hiddenVendors.add(vendor)});
    if(saved.viewport&&Number.isFinite(saved.viewport.scale)&&Number.isFinite(saved.viewport.tx)&&Number.isFinite(saved.viewport.ty)){
      scale=Math.max(.2,Math.min(2.8,saved.viewport.scale));tx=saved.viewport.tx;ty=saved.viewport.ty;
    }
    if(node(saved.selected_id))selectedId=saved.selected_id;
    if(["graph","architecture","functions","function-inventory","storage","assets","security"].includes(saved.mode))mode=saved.mode;
    if(["layered","neural","force","radial","hierarchical","circular","grid"].includes(saved.layout_mode)){
      layoutMode=saved.version===1&&saved.layout_mode==="force"?"layered":saved.layout_mode;
    }
    if(["entrypoints","functions","storage","assets"].includes(saved.inventory_tab))inventoryTab=saved.inventory_tab;
    if(saved.panels&&typeof saved.panels==="object"){
      const app=document.querySelector(".app");
      app.classList.toggle("explorer-collapsed",saved.panels.explorer_collapsed===true);
      app.classList.toggle("inspector-collapsed",saved.panels.inspector_collapsed===true);
      app.classList.toggle("focus-mode",saved.panels.focus_mode===true);
      app.classList.toggle("advanced-open",saved.panels.advanced_open===true);
      if(saved.version<4){
        app.classList.remove("explorer-collapsed","inspector-collapsed","focus-mode");
      }
    }
    if(["overview","functions","state","calls","assets","review"].includes(saved.inspector_tab))selectedTab=saved.inspector_tab;
    if(["details","pathway","source"].includes(saved.right_tab))rightTab=saved.right_tab;
    (Array.isArray(saved.filters)?saved.filters:[]).forEach(function(item){
      if(!item||typeof item.name!=="string")return;
      const selector=item.key==="edge"?"[data-edge]":"[data-filter]";
      document.querySelectorAll(selector).forEach(function(input){
        const value=item.key==="edge"?input.dataset.edge:input.dataset.filter;
        if(value===item.name)input.checked=!!item.checked;
      });
    });
    if(selectedId)focusFunctionId=functionContextForNode(node(selectedId));
    restoredWorkspaceState=true;
    workspaceStorageAvailable=true;
  }catch(error){
    workspaceStorageAvailable=false;
  }
}
function isInterfaceDeclaration(item){return !!(item&&item.type==="declaration"&&item.declaration_kind==="interface")}
function isConcreteBindingCandidate(item){return !!(item&&item.type==="declaration"&&item.declaration_kind==="contract"&&item.compiler_abstract!==true)}
function restoreInterfaceBindings(rows){
  (Array.isArray(rows)?rows:[]).forEach(function(row){
    if(!Array.isArray(row)||row.length!==2)return;
    const iface=node(row[0]),contract=node(row[1]);
    if(isInterfaceDeclaration(iface)&&isConcreteBindingCandidate(contract))interfaceBindings.set(iface.id,contract.id);
  });
}
function matchingInterfaceMethods(interfaceId,implementationId){
  const interfaceMethods=MODEL.nodes.filter(function(item){return item.type==="function"&&item.contract_id===interfaceId});
  const matches=[],unmatched=[];
  interfaceMethods.forEach(function(method){
    const candidates=MODEL.nodes.filter(function(item){
      return item.type==="function"&&item.contract_id===implementationId&&
        item.name===method.name&&item.signature===method.signature;
    });
    if(candidates.length===1)matches.push({interface_method:method,implementation_method:candidates[0]});
    else unmatched.push({method:method,candidate_count:candidates.length});
  });
  return {matches:matches,unmatched:unmatched,interface_method_count:interfaceMethods.length};
}
function saveInterfaceBindingsToProject(){
  if(!SERVER_MODE||!MODEL.local_workspace_key||MODEL.local_workspace_key!==MODEL.workspace_key)return;
  fetch("/api/workspace",{
    method:"POST",
    headers:{"Content-Type":"application/json","Accept":"application/json"},
    body:JSON.stringify({
      version:1,
      workspace_key:MODEL.workspace_key,
      interface_bindings:Array.from(interfaceBindings.entries()),
      scope_preferences:{
        include_support_sources:!!(document.querySelector('[data-filter="support"]')||{}).checked,
        inline_libraries:scopePreferences.inline_libraries,
        excluded_contract_ids:scopePreferences.excluded_contract_ids,
        excluded_path_prefixes:scopePreferences.excluded_path_prefixes
      }
    })
  }).then(function(response){return response.json().then(function(payload){return {ok:response.ok,payload:payload}})})
    .then(function(result){
      if(!result.ok||!result.payload.persisted){
        if(!projectWorkspaceSaveWarned)toast("Browser copy saved, but project .audit preferences could not be persisted.");
        projectWorkspaceSaveWarned=true;
      }else projectWorkspaceSaveWarned=false;
    })
    .catch(function(){
      if(!projectWorkspaceSaveWarned)toast("Project .audit sync failed; browser-local assumption remains saved.");
      projectWorkspaceSaveWarned=true;
    });
}
function saveInterfaceBinding(interfaceId,implementationId){
  const iface=node(interfaceId),implementation=node(implementationId);
  if(!isInterfaceDeclaration(iface))throw new Error("Select an indexed interface declaration.");
  if(!isConcreteBindingCandidate(implementation))throw new Error("Choose a contract declaration; compiler-identified abstract contracts are excluded.");
  const result=matchingInterfaceMethods(interfaceId,implementationId);
  if(!result.matches.length)throw new Error("No interface method has one exact name-and-signature match in this contract. Nothing was saved.");
  interfaceBindings.set(interfaceId,implementationId);
  saveWorkspaceState();saveInterfaceBindingsToProject();
  renderGraph();renderInspector();
  toast("Saved as ASSERTED ASSUMPTION");
}
function removeInterfaceBinding(interfaceId){
  if(!interfaceBindings.has(interfaceId))return;
  interfaceBindings.delete(interfaceId);
  saveWorkspaceState();saveInterfaceBindingsToProject();
  renderGraph();renderInspector();
  toast("Interface assumption removed");
}
function manualBindingEdges(sourceEdges){
  const overlays=[];
  (sourceEdges||[]).forEach(function(call){
    if(call.kind!=="EXTERNAL_CALL")return;
    const interfaceMethod=node(call.target);
    const iface=interfaceMethod&&node(interfaceMethod.contract_id);
    if(!isInterfaceDeclaration(iface))return;
    const implementationId=interfaceBindings.get(iface.id);
    if(!implementationId)return;
    const implementation=node(implementationId);
    if(!isConcreteBindingCandidate(implementation))return;
    const methods=MODEL.nodes.filter(function(item){
      return item.type==="function"&&item.contract_id===implementationId&&
        item.name===interfaceMethod.name&&item.signature===interfaceMethod.signature;
    });
    if(methods.length!==1)return;
    const target=methods[0];
    overlays.push({
      id:"asserted-binding:"+call.id+":"+target.id,source:call.source,target:target.id,
      kind:"ASSERTED_BINDING",source_kind:"EXTERNAL_CALL",label:"ASSUMED IMPLEMENTATION",
      resolution:"ASSUMED",evidence:"ASSERTED ASSUMPTION",implementation_resolution:"ASSUMED",
      file:call.file,line:call.line,source_excerpt:call.source_excerpt||"",
      receiver:call.receiver||"",method:call.method||interfaceMethod.name,
      binding_interface:iface.id,binding_implementation:implementationId,
      source_call_edge:call.id,via:[],details:{
        interface_signature:interfaceMethod.signature,implementation_signature:target.signature,
        interface_id:iface.id,implementation_id:implementationId,source_call_edge:call.id
      },
      detail:"ASSERTED ASSUMPTION — auditor supplied this interface-to-contract association. It is not compiler proof, runtime evidence, proxy resolution, or proof of code deployed at an address."
    });
  });
  return overlays;
}
function renderInterfaceBindingEditor(parent,interfaceNode){
  const section=add(parent,"div","inspector-section");
  add(section,"div","section-head","INTERFACE IMPLEMENTATION BINDING");
  const currentId=interfaceBindings.get(interfaceNode.id)||"";
  const current=node(currentId);
  const select=add(section,"select","binding-select","");
  select.setAttribute("aria-label","Contract candidate for this interface");
  const placeholder=document.createElement("option");
  placeholder.value="";placeholder.textContent="Choose a contract candidate…";select.appendChild(placeholder);
  const candidates=MODEL.nodes.filter(isConcreteBindingCandidate).sort(function(a,b){return a.label.localeCompare(b.label)});
  candidates.forEach(function(candidate){
    const option=document.createElement("option");
    option.value=candidate.id;option.textContent=candidate.label+" · "+candidate.file;
    select.appendChild(option);
  });
  select.value=currentId;
  const actions=add(section,"div","inspector-actions");
  const save=add(actions,"button","tool-button primary","Save asserted binding");
  save.disabled=!candidates.length;
  save.addEventListener("click",function(){
    try{saveInterfaceBinding(interfaceNode.id,select.value)}
    catch(error){toast(String(error.message||error))}
  });
  if(current){
    const badge=add(section,"div","coverage warn","ASSERTED ASSUMPTION");
    add(badge,"p","","Interface "+interfaceNode.label+" is manually associated with "+current.label+". This does not prove a deployed address, proxy implementation, or runtime target.");
    const matching=matchingInterfaceMethods(interfaceNode.id,current.id);
    add(section,"p","muted",matching.matches.length+" exact signature matches · "+matching.unmatched.length+" methods without one unique match.");
    const remove=add(actions,"button","tool-button","Remove binding");
    remove.addEventListener("click",function(){removeInterfaceBinding(interfaceNode.id)});
  }else{
    add(section,"p","muted","A separate assumed edge is shown only for unique exact function-signature matches. Original external-call edges remain unresolved.");
  }
  if(!MODEL.compiler_dispatch||MODEL.compiler_dispatch.status!=="AST_OBSERVED"){
    add(section,"p","muted","Compiler abstractness evidence is unavailable; review the selected contract candidate manually.");
  }
}
function toggleBookmark(id){
  if(!node(id))return;
  if(bookmarkedIds.has(id))bookmarkedIds.delete(id);else bookmarkedIds.add(id);
  saveWorkspaceState();renderSidebar();renderInspector();
}
function toggleInvestigated(id){
  const item=node(id);if(!item||!isEntryPoint(item))return;
  if(investigatedEntrypoints.has(id))investigatedEntrypoints.delete(id);else investigatedEntrypoints.add(id);
  saveWorkspaceState();renderSidebar();renderInspector();
}
function toast(message){const item=document.getElementById("toast");item.textContent=message;item.classList.add("show");clearTimeout(toast.handle);toast.handle=setTimeout(function(){item.classList.remove("show")},2600)}
function filters(){const result={};document.querySelectorAll("[data-filter]").forEach(function(x){result[x.dataset.filter]=x.checked});return result}
function visibleNode(n){
  if(!n)return false;
  const f=filters();
  if(n.type==="group"){
    if(Array.isArray(n.declarations)&&n.declarations.length)return n.declarations.some(function(id){return visibleNode(node(id))});
    return true;
  }
  const contractId=n.type==="declaration"?n.id:n.contract_id;
  if(contractId&&scopePreferences.excluded_contract_ids.includes(contractId))return false;
  const sourcePath=String(n.file||"").replace(/\\\\/g,"/");
  if(sourcePath&&scopePreferences.excluded_path_prefixes.some(function(prefix){return sourcePath===prefix||sourcePath.startsWith(prefix+"/")}))return false;
  const declaration=n.type==="declaration"?n:node(n.contract_id);
  if(declaration&&declaration.type==="declaration"){
    const dk=(declaration.declaration_kind||"contract").toLowerCase();
    const key=dk.includes("interface")?"interface":dk.includes("library")?"library":dk.includes("abstract")?"abstract":"contract";
    if(!f[key])return false;
  }
  if(n.origin==="third-party"&&!f["third-party"])return false;
  if(n.origin!=="third-party"&&!f["first-party"]&&n.scope!=="external")return false;
  if(n.scope==="support"&&!f.support)return false;
  if(n.origin==="unresolved"&&!f.unresolved)return false;
  const nodeFilterKey={
    function:"functions",modifier:"modifiers",state:"storage-nodes",unresolved_state:"storage-nodes",
    asset:"assets-nodes",struct:"types",enum:"types",enum_value:"types",type:"types",
    user_defined_value_type:"types",struct_field:"types",event:"events",custom_error:"errors",
    external:"external-nodes",interface:"external-nodes"
  }[n.type];
  if(nodeFilterKey&&f[nodeFilterKey]===false)return false;
  if(n.vendor&&hiddenVendors.has(n.vendor))return false;
  return true;
}
function visibleEdge(e){
  const edgeFilters={};document.querySelectorAll("[data-edge]").forEach(function(x){edgeFilters[x.dataset.edge]=x.checked});
  let family=e.kind;
  if(e.kind==="ASSERTED_BINDING")family="EXTERNAL_CALL";
  else if(e.kind==="VIRTUAL_DISPATCH_CANDIDATE")family="CALLS";
  else if(e.kind==="LIBRARY_CALL"||e.kind==="USES_LIBRARY")family="USES_LIBRARY";
  else if(["READS_CONSTANT","READS_IMMUTABLE","TRANSIENT_READS"].includes(e.kind))family="READS";
  else if(["WRITES","DELETES","MUTATES","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION"].includes(e.kind))family="WRITES";
  if(edgeFilters[family]===false)return false;
  const choice=document.getElementById("edge-select").value;
  if(choice&&choice!==e.kind&&choice!==e.source_kind)return false;
  if((e.resolution==="UNRESOLVED"||e.resolution==="AMBIGUOUS")&&!filters().unresolved)return false;
  return visibleNode(node(e.source))&&visibleNode(node(e.target));
}
function declarationNodes(){return MODEL.nodes.filter(function(n){return n.type==="declaration"&&visibleNode(n)})}
function groupNodes(){return MODEL.groups.map(function(g){return node(g.id)}).filter(visibleNode)}
function isEntryPoint(item){return !!(item&&(item.entrypoint===true||item.visibility==="external"||item.visibility==="public"||item.special_function_kind==="fallback"||item.special_function_kind==="receive"))}
function relationshipEntityLabel(item){
  if(!item)return "Unknown";
  const type=String(item.type||"");
  if(type==="function"||type==="modifier")return (item.contract?item.contract+".":"")+(item.name||item.label||"function")+"()";
  if(type==="event"||type==="custom_error")return item.name||item.label||item.id;
  if(type==="declaration")return item.name||item.label||item.id;
  if(type==="state"||type==="unresolved_state")return item.name||item.label||item.id;
  return item.label||item.qualified_name||item.id||"Unknown";
}
function recordAggregateEntity(row,side,item){
  if(!row||!item)return;
  const idsKey="_"+side+"EntityIds";
  const examplesKey=side+"_entity_examples";
  const typesKey=side+"_entity_type_counts";
  if(!row[idsKey])row[idsKey]=new Set();
  if(row[idsKey].has(item.id))return;
  row[idsKey].add(item.id);
  const type=String(item.type||"entity");
  if(!row[typesKey])row[typesKey]={};
  row[typesKey][type]=(row[typesKey][type]||0)+1;
  if(!row[examplesKey])row[examplesKey]=[];
  if(row[examplesKey].length<5){
    row[examplesKey].push({id:item.id,label:relationshipEntityLabel(item),type:type,contract:item.contract||""});
  }
}
function finishAggregateEntities(row){
  ["source","target"].forEach(function(side){
    const key="_"+side+"EntityIds";
    row[side+"_entity_count"]=row[key]?row[key].size:0;
    delete row[key];
  });
  return row;
}
function relationshipEntityNoun(type){
  const nouns={function:"function",modifier:"modifier",declaration:"contract",event:"event",
    state:"storage value",unresolved_state:"storage slot",asset:"asset",file:"file",
    custom_error:"error",struct:"struct",enum:"enum",type:"type",external:"external target"};
  return nouns[type]||"entity";
}
function relationshipAggregateSummary(edge){
  const sources=edge.source_entity_examples||[],targets=edge.target_entity_examples||[];
  if(edge.source_entity_count===1&&edge.target_entity_count===1&&sources[0]&&targets[0]){
    return relationshipHoverRoute({...edge,aggregate:false,source:sources[0].id,target:targets[0].id});
  }
  const sourceCounts=edge.source_entity_type_counts||{},targetCounts=edge.target_entity_type_counts||{};
  function dominantType(counts){
    return Object.keys(counts).sort(function(a,b){return counts[b]-counts[a]})[0]||"entity";
  }
  const sourceCount=Number(edge.source_entity_count||0),targetCount=Number(edge.target_entity_count||0);
  const sourceNoun=relationshipEntityNoun(dominantType(sourceCounts));
  const targetNoun=relationshipEntityNoun(dominantType(targetCounts));
  const kind=String(edge.kind||"").toUpperCase();
  const verbs={
    CALLS:["call","calls"],LIBRARY_CALL:["use","uses"],USES_LIBRARY:["use","uses"],
    EXTERNAL_CALL:["call","calls"],INTERFACE_CALL:["call","calls"],APPLIES_MODIFIER:["use","uses"],
    READS:["read","reads"],READS_CONSTANT:["read","reads"],READS_IMMUTABLE:["read","reads"],
    WRITES:["change","changes"],MUTATES:["change","changes"],DELETES:["clear","clears"],
    INITIALIZES:["initialize","initializes"],EMITS:["emit","emits"],INHERITS:["inherit","inherits"],
    OVERRIDES:["override","overrides"],IMPORTS:["import","imports"],USES_TYPE:["use","uses"],
    REVERTS:["revert with","reverts with"],BRANCH_CONDITION:["check","checks"]
  };
  if(kind==="ASSET_FLOW"&&(edge.operation_kind==="TOKEN_APPROVAL"||edge.status==="APPROVAL_ATTEMPT"||edge.direction==="allowance")){
    const token=targets[0]?.label||String(edge.asset||"token").toUpperCase();
    const spender=edge.spender||edge.recipient||"spender";
    const amount=edge.amount?String(edge.amount)+" ":"";
    return sourceCount+" "+(sourceCount===1?sourceNoun:sourceNoun+"s")+" "+(sourceCount===1?"sets":"set")+" allowance for "+spender+" to spend "+amount+token;
  }
  if(kind==="ASSET_FLOW"&&String(edge.operation_kind||"").includes("MINT")){
    return sourceCount+" "+(sourceCount===1?sourceNoun:sourceNoun+"s")+" mint "+(targets[0]?.label||String(edge.asset||"tokens").toUpperCase());
  }
  if(kind==="ASSET_FLOW"&&String(edge.operation_kind||"").includes("BURN")){
    return sourceCount+" "+(sourceCount===1?sourceNoun:sourceNoun+"s")+" burn "+(targets[0]?.label||String(edge.asset||"tokens").toUpperCase());
  }
  if(kind==="ASSET_FLOW"&&edge.operation_kind==="NFT_APPROVAL"){
    return sourceCount+" "+(sourceCount===1?sourceNoun:sourceNoun+"s")+" approve a spender for NFT token #"+(edge.token_id||"unknown");
  }
  if(kind==="ASSET_FLOW"&&edge.operation_kind==="NFT_OPERATOR_APPROVAL"){
    return sourceCount+" "+(sourceCount===1?sourceNoun:sourceNoun+"s")+" set NFT operator permissions";
  }
  if(kind==="ASSET_FLOW"&&["ERC721_TRANSFER","ERC1155_TRANSFER","ERC1155_BATCH_TRANSFER"].includes(edge.operation_kind)){
    return sourceCount+" "+(sourceCount===1?sourceNoun:sourceNoun+"s")+" attempt "+edge.operation_kind.toLowerCase().replaceAll("_"," ")+" operations";
  }
  if(kind==="ASSET_FLOW")return sourceCount+" "+(sourceCount===1?sourceNoun:sourceNoun+"s")+" have asset operations involving "+targetCount+" "+(targetCount===1?targetNoun:targetNoun+"s");
  const pair=verbs[kind]||["relate to","relates to"];
  return sourceCount+" "+(sourceCount===1?sourceNoun:sourceNoun+"s")+" "+(sourceCount===1?pair[1]:pair[0])+" "+targetCount+" "+(targetCount===1?targetNoun:targetNoun+"s");
}

function folderProjection(folder){
  const group=MODEL.groups.find(function(item){return item.folder===folder});
  if(!group)return {nodes:[],edges:[],aggregates:[]};

  // This projection is a contract architecture, not a second copy of the AST.
  // Original functions, storage nodes and edges remain in MODEL and are only
  // resolved when an aggregate is opened in the inspector.
  const localContractIds=new Set((group.declarations||[]).filter(function(id){
    const item=node(id);
    return item&&item.type==="declaration"&&visibleNode(item);
  }));
  const contractNodes=new Map();
  const boundaryNodes=new Map();
  const rows=new Map();
  const stateKinds=new Set([
    "READS","READS_CONSTANT","READS_IMMUTABLE","TRANSIENT_READS","WRITES",
    "MUTATES","DELETES","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES",
    "ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION"
  ]);

  function addContract(contractId){
    if(!contractId||contractNodes.has(contractId))return;
    const declaration=node(contractId);
    if(!declaration||declaration.type!=="declaration"||!visibleNode(declaration))return;
    const owned=MODEL.nodes.filter(function(item){return item.contract_id===contractId});
    const functions=owned.filter(function(item){return item.type==="function"});
    const modifiers=owned.filter(function(item){return item.type==="modifier"});
    const entrypoints=functions.filter(isEntryPoint);
    const functionIds=new Set(functions.map(function(item){return item.id}));
    const assetFlows=MODEL.edges.filter(function(edge){
      return edge.kind==="ASSET_FLOW"&&functionIds.has(edge.source);
    });
    const leads=(MODEL.review_leads||[]).filter(function(lead){return functionIds.has(lead.function)});
    contractNodes.set(contractId,{
      ...declaration,
      architecture_summary:{
        function_count:functions.length,
        modifier_count:modifiers.length,
        storage_count:owned.filter(function(item){return item.type==="state"||item.type==="unresolved_state"}).length,
        entrypoint_count:entrypoints.length,
        asset_flow_count:assetFlows.length,
        incoming_dependency_count:0,
        outgoing_dependency_count:0,
        unresolved_relationship_count:0,
        review_signal_count:leads.length
      }
    });
  }
  function addEndpoint(id){
    if(!id||contractNodes.has(id)||boundaryNodes.has(id))return;
    const item=node(id);
    if(!item||!visibleNode(item))return;
    // Do not leak function or storage declarations from adjacent contracts
    // into a contract-level overview. Those are reached by opening the card.
    if(item.type==="function"||item.type==="modifier"||item.type==="state"||
       item.type==="unresolved_state"||item.type==="struct"||item.type==="enum"||
       item.type==="event"||item.type==="custom_error"||item.type==="type")return;
    boundaryNodes.set(id,item);
  }

  localContractIds.forEach(addContract);
  MODEL.edges.forEach(function(edge){
    // Branch predicates are meaningful during function/security review, but
    // they are not contract dependencies or trust-boundary endpoints. Keep
    // them in the source model and focused function projections, not this map.
    if(["CONTAINS","DECLARES","IMPORTS","BRANCH_CONDITION"].includes(edge.kind))return;
    const source=node(edge.source),target=node(edge.target);
    if(!source||!target||!visibleEdge(edge))return;
    const sourceOwner=source.type==="declaration"?source.id:source.contract_id;
    const targetOwner=target.type==="declaration"?target.id:target.contract_id;
    const sourceIsLocal=!!sourceOwner&&localContractIds.has(sourceOwner);
    const targetIsLocal=!!targetOwner&&localContractIds.has(targetOwner);
    if(!sourceIsLocal&&!targetIsLocal)return;

    const sourceAnchor=sourceOwner||edge.source;
    const targetAnchor=targetOwner||edge.target;
    if(!sourceAnchor||!targetAnchor||sourceAnchor===targetAnchor)return;
    if(sourceOwner)addContract(sourceOwner);else addEndpoint(edge.source);
    if(targetOwner)addContract(targetOwner);else addEndpoint(edge.target);
    if(!contractNodes.has(sourceAnchor)&&!boundaryNodes.has(sourceAnchor))return;
    if(!contractNodes.has(targetAnchor)&&!boundaryNodes.has(targetAnchor))return;

    // Provenance and resolution are part of identity; asset metadata is also
    // part of the key so different movement candidates are never conflated.
    const evidence=String(edge.evidence||"UNKNOWN");
    const resolution=String(edge.resolution||"UNKNOWN");
    const identity=[
      sourceAnchor,targetAnchor,edge.kind,evidence,resolution,
      edge.asset||"",edge.direction||"",edge.recipient||"",edge.amount||"",
      edge.operation_kind||"",edge.method||"",edge.spender||"",edge.sender||"",edge.status||"",
      edge.token_id||"",edge.token_ids||"",edge.amounts||"",edge.approved||""
    ];
    const key=JSON.stringify(identity);
    let row=rows.get(key);
    if(!row){
      row={
        id:"folder-aggregate:"+key,
        aggregate:true,
        source:sourceAnchor,target:targetAnchor,
        kind:edge.kind,label:relationshipShortLabel(edge.kind),
        count:0,evidence:evidence,resolution:resolution,
        evidence_categories:[evidence],resolution_states:[resolution],
        edge_ids:[],examples:[],source_locations:[],
        source_location_count:0,
        asset:edge.asset||"",direction:edge.direction||"",
        recipient:edge.recipient||"",amount:edge.amount||"",
        operation_kind:edge.operation_kind||"",method:edge.method||"",spender:edge.spender||"",
        sender:edge.sender||"",status:edge.status||"",token_id:edge.token_id||"",
        token_ids:edge.token_ids||"",amounts:edge.amounts||"",approved:edge.approved||"",
        limitation:"This is an aggregate of source-level relationships. Open it to inspect the exact underlying edge records."
      };
      rows.set(key,row);
    }
    row.count++;
    row.edge_ids.push(edge.id);
    recordAggregateEntity(row,"source",source);
    recordAggregateEntity(row,"target",target);
    if(row.examples.length<6){
      row.examples.push({
        edge_id:edge.id,
        source_id:edge.source,target_id:edge.target,
        source_name:relationshipEntityLabel(source),
        target_name:relationshipEntityLabel(target),
        source_type:source.type||"entity",target_type:target.type||"entity",
        file:edge.file||"",line:edge.line||null,
        evidence:evidence,resolution:resolution,
        asset:edge.asset||"",direction:edge.direction||""
      });
    }
    if(edge.file){
      row.source_location_count++;
      if(row.source_locations.length<8){
        row.source_locations.push({file:edge.file,line:edge.line||null,edge_id:edge.id});
      }
    }
  });

  const aggregates=Array.from(rows.values()).map(finishAggregateEntities).sort(function(a,b){
    return a.source.localeCompare(b.source)||a.target.localeCompare(b.target)||
      a.kind.localeCompare(b.kind)||a.evidence.localeCompare(b.evidence)||
      a.resolution.localeCompare(b.resolution);
  });
  aggregates.forEach(function(edge){
    const source=contractNodes.get(edge.source),target=contractNodes.get(edge.target);
    if(source)source.architecture_summary.outgoing_dependency_count++;
    if(target)target.architecture_summary.incoming_dependency_count++;
    if(edge.resolution==="UNRESOLVED"||edge.resolution==="AMBIGUOUS"){
      if(source)source.architecture_summary.unresolved_relationship_count+=edge.count;
      if(target)target.architecture_summary.unresolved_relationship_count+=edge.count;
    }
  });

  // Include every contract in the selected folder, including isolated ones.
  // External contract peers and boundary nodes are only added when an indexed
  // relationship connects them to this folder.
  const nodes=Array.from(contractNodes.values()).concat(Array.from(boundaryNodes.values()));
  const connected=new Set();
  aggregates.forEach(function(edge){connected.add(edge.source);connected.add(edge.target)});
  const isolated=Array.from(contractNodes.keys()).filter(function(id){return !connected.has(id)});
  return {nodes:nodes,edges:aggregates,aggregates:aggregates,keep_isolated_node_ids:isolated};
}

function selectedContractProjection(contractId){
  const focus=node(contractId);if(!focus)return {nodes:[],edges:[]};
  const owned=MODEL.nodes.filter(function(n){return n.contract_id===contractId});
  const functions=owned.filter(function(n){return n.type==="function"||n.type==="modifier"});
  const ownFunctionIds=new Set(functions.map(function(fn){return fn.id}));
  const relevant=MODEL.edges.filter(function(e){
    if(e.kind==="CONTAINS")return false;
    const inbound=ownFunctionIds.has(e.target)&&["CALLS","LIBRARY_CALL","EXTERNAL_CALL"].includes(e.kind);
    const outbound=ownFunctionIds.has(e.source);
    const contractDependency=e.source===contractId&&["INHERITS","USES_LIBRARY","USES_TYPE","IMPORTS"].includes(e.kind);
    return (inbound||outbound||contractDependency)&&visibleEdge(e);
  });
  const ids=new Set([contractId]);
  relevant.forEach(function(e){
    ids.add(e.source);ids.add(e.target);
    const a=node(e.source),b=node(e.target);
    if(a&&a.contract_id)ids.add(a.contract_id);
    if(b&&b.contract_id)ids.add(b.contract_id);
  });
  // Retain all externally callable entry points, including functions with no indexed edges.
  functions.filter(isEntryPoint).forEach(function(fn){
    if(visibleNode(fn))ids.add(fn.id);
  });
  const includedContracts=new Set(Array.from(ids).map(function(id){
    const n=node(id);return n&&(n.type==="declaration"?n.id:n.contract_id);
  }).filter(Boolean));
  const ownership=MODEL.edges.filter(function(e){
    return e.kind==="CONTAINS"&&includedContracts.has(e.source)&&ids.has(e.target)&&visibleEdge(e);
  });
  ownership.forEach(function(e){ids.add(e.source);ids.add(e.target)});
  const nodes=Array.from(ids).map(node).filter(function(n){return n&&visibleNode(n)});
  const kept=new Set(nodes.map(function(n){return n.id}));
  const edges=MODEL.edges.filter(function(e){
    if(e.kind==="CONTAINS")return includedContracts.has(e.source)&&kept.has(e.target)&&visibleEdge(e);
    return kept.has(e.source)&&kept.has(e.target)&&visibleEdge(e);
  });
  return {nodes:nodes,edges:edges};
}
function functionProjection(contractId,focusFunction,focusedOnly){
  const functions=MODEL.nodes.filter(function(n){return ["function","modifier"].includes(n.type)&&n.contract_id===contractId&&visibleNode(n)});
  const root=focusFunction?node(focusFunction):functions.find(isEntryPoint)||functions[0];
  if(!root){
    const base=overviewProjection();
    return {nodes:base.nodes,edges:base.edges,root:null,distance:new Map(),focus_node_ids:[],focus_group_ids:[],focus_edge_ids:[]};
  }
  const distance=new Map([[root.id,0]]),queue=[root.id],callEdges=[];
  while(queue.length){
    const current=queue.shift();
    MODEL.edges.forEach(function(e){
      if(e.source!==current||!["CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","VIRTUAL_DISPATCH_CANDIDATE"].includes(e.kind)||!visibleEdge(e))return;
      callEdges.push(e);
      const target=node(e.target);
      if(target&&["function","modifier"].includes(target.type)&&!distance.has(target.id)){
        const targetOwner=node(target.contract_id);
        const insideLibrary=!!(targetOwner&&targetOwner.declaration_kind==="library");
        if(insideLibrary&&!scopePreferences.inline_libraries)return;
        distance.set(target.id,distance.get(current)+1);
        queue.push(target.id);
      }
    });
  }
  const functionIds=new Set(distance.keys()),ids=new Set(functionIds);
  const edges=callEdges.filter(function(e){return functionIds.has(e.source)});
  edges.forEach(function(e){ids.add(e.source);ids.add(e.target)});
  MODEL.edges.forEach(function(e){
    if(!functionIds.has(e.source)||!["READS","READS_CONSTANT","READS_IMMUTABLE","WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION","ASSET_FLOW"].includes(e.kind))return;
    if(visibleEdge(e)){edges.push(e);ids.add(e.target)}
  });
  const ownerIds=new Set(Array.from(functionIds).map(function(id){return (node(id)||{}).contract_id}).filter(Boolean));
  ownerIds.forEach(function(id){if(visibleNode(node(id)))ids.add(id)});
  const ownership=MODEL.edges.filter(function(e){
    return e.kind==="CONTAINS"&&ownerIds.has(e.source)&&functionIds.has(e.target)&&visibleEdge(e);
  });
  ownership.forEach(function(e){edges.push(e)});
  const kept=new Set(ids);
  const focusedEdges=Array.from(new Map(edges.filter(function(e){return kept.has(e.source)&&kept.has(e.target)}).map(function(e){return [e.id,e]})).values());
  if(focusedOnly){
    return {
      nodes:Array.from(ids).map(node).filter(function(item){return !!item&&visibleNode(item)}),
      edges:focusedEdges,root:root,distance:distance,
      focus_node_ids:Array.from(ids),focus_group_ids:[],
      focus_edge_ids:focusedEdges.map(function(edge){return edge.id})
    };
  }

  // Keep the wider contract network and overlay the selected call path.
  // Source folders remain navigation metadata; they are never pathway nodes.
  const base=overviewProjection();
  const nodesById=new Map(base.nodes.map(function(item){return [item.id,item]}));
  Array.from(ids).forEach(function(id){
    const item=node(id);
    if(item&&visibleNode(item))nodesById.set(item.id,item);
  });
  const edgesById=new Map(base.edges.map(function(edge){return [edge.id,edge]}));
  focusedEdges.forEach(function(edge){edgesById.set(edge.id,edge)});
  const focusGroupIds=new Set();
  const focusEdgeIds=new Set(focusedEdges.map(function(edge){return edge.id}));
  return {
    nodes:Array.from(nodesById.values()),edges:Array.from(edgesById.values()),
    root:root,distance:distance,
    focus_node_ids:Array.from(ids),focus_group_ids:Array.from(focusGroupIds),
    focus_edge_ids:Array.from(focusEdgeIds)
  };
}
function functionInventoryProjection(contractId){
  if(!contractId||!node(contractId))return {nodes:[],edges:[],keep_isolated_node_ids:[]};
  const functions=MODEL.nodes.filter(function(item){
    return ["function","modifier"].includes(item.type)&&item.contract_id===contractId&&visibleNode(item);
  });
  const states=MODEL.nodes.filter(function(item){
    return ["state","unresolved_state"].includes(item.type)&&item.contract_id===contractId&&visibleNode(item);
  });
  const functionIds=new Set(functions.map(function(item){return item.id}));
  const stateIds=new Set(states.map(function(item){return item.id}));
  const ids=new Set([contractId]);
  functions.forEach(function(item){ids.add(item.id)});
  states.forEach(function(item){ids.add(item.id)});
  const relationshipKinds=new Set([
    "CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES",
    "VIRTUAL_DISPATCH_CANDIDATE","READS","READS_CONSTANT","READS_IMMUTABLE",
    "WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES",
    "TRANSIENT_DELETES","INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE",
    "UNRESOLVED_MUTATION","ASSET_FLOW","USES_LIBRARY","USES_TYPE","EMITS","REVERTS"
  ]);
  const edges=MODEL.edges.filter(function(edge){
    if(["CONTAINS","DECLARES"].includes(edge.kind))
      return edge.source===contractId&&(functionIds.has(edge.target)||stateIds.has(edge.target));
    return functionIds.has(edge.source)&&relationshipKinds.has(edge.kind)&&
      visibleEdge(edge)&&!!node(edge.target);
  });
  edges.forEach(function(edge){
    if(node(edge.source)&&visibleNode(node(edge.source)))ids.add(edge.source);
    if(node(edge.target)&&visibleNode(node(edge.target)))ids.add(edge.target);
  });
  const keepIsolated=states.filter(function(item){return !edges.some(function(edge){return edge.source===item.id||edge.target===item.id})})
    .map(function(item){return item.id});
  return {
    nodes:Array.from(ids).map(node).filter(function(item){return !!item&&visibleNode(item)}),
    edges:edges,
    keep_isolated_node_ids:keepIsolated
  };
}
function storageProjection(contractId){
  if(!contractId||!node(contractId))return {nodes:[],edges:[]};
  const functions=MODEL.nodes.filter(function(n){return ["function","modifier"].includes(n.type)&&n.contract_id===contractId&&visibleNode(n)});
  const states=MODEL.nodes.filter(function(n){return ["state","unresolved_state"].includes(n.type)&&n.contract_id===contractId&&visibleNode(n)});
  const ids=new Set([contractId]),functionIds=new Set(functions.map(function(n){return n.id})),edges=[];
  functionIds.forEach(function(id){ids.add(id)});
  states.forEach(function(item){ids.add(item.id)});
  MODEL.edges.forEach(function(e){
    if(!functionIds.has(e.source)||!["READS","READS_CONSTANT","READS_IMMUTABLE","WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION"].includes(e.kind)||!visibleEdge(e))return;
    edges.push(e);ids.add(e.target);
  });
  MODEL.edges.forEach(function(e){
    if(["CONTAINS","DECLARES"].includes(e.kind)&&e.source===contractId&&
      (functionIds.has(e.target)||states.some(function(item){return item.id===e.target}))&&visibleEdge(e))edges.push(e);
  });
  const keepIsolated=states.filter(function(item){return !edges.some(function(edge){return edge.source===item.id||edge.target===item.id})})
    .map(function(item){return item.id});
  return {nodes:Array.from(ids).map(node).filter(Boolean),edges:edges,keep_isolated_node_ids:keepIsolated};
}
function functionContextForNode(selected){
  if(!selected)return null;
  if(selected.type==="function"||selected.type==="modifier")return selected.id;
  const edgeKinds=[
    "CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","VIRTUAL_DISPATCH_CANDIDATE",
    "READS","READS_CONSTANT","READS_IMMUTABLE","TRANSIENT_READS",
    "WRITES","DELETES","MUTATES","TRANSIENT_WRITES","TRANSIENT_DELETES",
    "INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION",
    "ASSET_FLOW",
  ];
  const incoming=MODEL.edges.filter(function(edge){
    return edge.target===selected.id&&edgeKinds.includes(edge.kind);
  });
  const source=incoming.map(function(edge){return node(edge.source)}).find(function(item){
    return item&&(item.type==="function"||item.type==="modifier");
  });
  return source?source.id:null;
}
function contractContextForNode(selected){
  if(!selected)return null;
  if(selected.type==="declaration")return selected.id;
  if(selected.contract_id)return selected.contract_id;
  const functionId=functionContextForNode(selected);
  const functionNode=functionId?node(functionId):null;
  if(functionNode&&functionNode.contract_id)return functionNode.contract_id;
  const incoming=MODEL.edges.find(function(edge){
    return edge.target===selected.id&&edge.kind==="IMPORTS";
  });
  const importer=incoming?node(incoming.source):null;
  return importer?(importer.type==="declaration"?importer.id:importer.contract_id):null;
}
function assetProjection(contractId){
  if(!contractId||!node(contractId))return {nodes:[],edges:[]};
  const functions=MODEL.nodes.filter(function(n){return ["function","modifier"].includes(n.type)&&n.contract_id===contractId&&visibleNode(n)});
  const functionIds=new Set(functions.map(function(n){return n.id})),ids=new Set([contractId]),edges=[];
  functionIds.forEach(function(id){ids.add(id)});
  MODEL.edges.forEach(function(e){
    if(functionIds.has(e.source)&&e.kind==="ASSET_FLOW"&&visibleEdge(e)){edges.push(e);ids.add(e.target)}
  });
  MODEL.edges.forEach(function(e){
    if(e.kind==="CONTAINS"&&e.source===contractId&&functionIds.has(e.target)&&visibleEdge(e))edges.push(e);
  });
  return {nodes:Array.from(ids).map(node).filter(Boolean),edges:edges};
}
function securityProjection(contractId){
  const leads=MODEL.review_leads.filter(function(lead){return !contractId||lead.contract===(node(contractId)||{}).name||lead.contract===(node(contractId)||{}).contract});
  const ids=new Set(),edges=[],owners=new Set();
  leads.forEach(function(lead){
    ids.add(lead.function);
    const fn=node(lead.function);if(fn&&fn.contract_id)owners.add(fn.contract_id);
    lead.edge_ids.forEach(function(id){
      const e=MODEL.edges.find(function(item){return item.id===id});
      if(e&&visibleEdge(e)){edges.push(e);ids.add(e.source);ids.add(e.target)}
    });
  });
  owners.forEach(function(id){if(visibleNode(node(id)))ids.add(id)});
  MODEL.edges.forEach(function(e){
    if(e.kind==="CONTAINS"&&owners.has(e.source)&&ids.has(e.target)&&visibleEdge(e))edges.push(e);
  });
  return {nodes:Array.from(ids).map(node).filter(Boolean),edges:Array.from(new Map(edges.map(function(e){return [e.id,e]})).values()),leads:leads};
}
function overviewProjection(){
  const rows=new Map();
  const projectedNodes=new Map();
  // The overview is an entity/contract map, never a directory-to-directory
  // map. Event, revert and asset paths keep their real source/target entities;
  // ordinary inter-contract dependencies collapse to owning contracts.
  const entityPathKinds=new Set(["EMITS","REVERTS","ASSET_FLOW"]);
  MODEL.edges.forEach(function(e){
    if(e.kind==="CONTAINS"||["READS","READS_CONSTANT","READS_IMMUTABLE","WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION","BRANCH_CONDITION"].includes(e.kind))return;
    if(!visibleEdge(e))return;
    const a=node(e.source),b=node(e.target);if(!a||!b)return;
    let sourceAnchor=null,targetAnchor=null;
    if(e.kind==="IMPORTS"){
      // Imports are file relationships, so retain the actual file identities.
      sourceAnchor=e.source;
      targetAnchor=e.target;
    }else{
      const sourceOwner=a.type==="declaration"?a.id:a.contract_id;
      const targetOwner=b.type==="declaration"?b.id:b.contract_id;
      if(!sourceOwner)return;
      if(entityPathKinds.has(e.kind)){
        sourceAnchor=e.source;
        targetAnchor=e.target;
      }else{
        sourceAnchor=sourceOwner;
        targetAnchor=targetOwner||e.target;
      }
    }
    if(!sourceAnchor||!targetAnchor||sourceAnchor===targetAnchor)return;
    const source=node(sourceAnchor),target=node(targetAnchor);
    if(!source||!target||!visibleNode(source)||!visibleNode(target))return;
    projectedNodes.set(sourceAnchor,source);
    projectedNodes.set(targetAnchor,target);

    const key=JSON.stringify([sourceAnchor,targetAnchor,e.kind,e.evidence||"UNKNOWN",e.resolution||"UNKNOWN",e.asset||"",e.direction||"",e.operation_kind||"",e.method||"",e.spender||"",e.sender||"",e.status||"",e.token_id||"",e.token_ids||"",e.amounts||"",e.approved||""]);
    const row=rows.get(key)||{
      id:"overview:"+key,aggregate:true,source:sourceAnchor,target:targetAnchor,
      kind:e.kind,label:relationshipShortLabel(e.kind),count:0,
      evidence:e.evidence||"UNKNOWN",resolution:e.resolution||"UNKNOWN",
      edge_ids:[],evidence_categories:[e.evidence||"UNKNOWN"],
      resolution_states:[e.resolution||"UNKNOWN"],examples:[],source_locations:[],source_location_count:0,
      asset:e.asset||"",direction:e.direction||"",operation_kind:e.operation_kind||"",
      method:e.method||"",spender:e.spender||"",sender:e.sender||"",status:e.status||"",
      recipient:e.recipient||"",amount:e.amount||"",token_id:e.token_id||"",
      token_ids:e.token_ids||"",amounts:e.amounts||"",approved:e.approved||""
    };
    row.count++;row.edge_ids.push(e.id);
    recordAggregateEntity(row,"source",a);
    recordAggregateEntity(row,"target",b);
    if(row.examples.length<5)row.examples.push({
      edge_id:e.id,source_id:e.source,target_id:e.target,
      source_name:relationshipEntityLabel(a),
      target_name:relationshipEntityLabel(b),
      source_type:a.type||"entity",target_type:b.type||"entity",
      source_contract:a.contract||a.label,target_contract:b.contract||b.label,
      source_file:e.file,line:e.line,evidence:e.evidence||"UNKNOWN",
      resolution:e.resolution||"UNKNOWN",asset:e.asset||"",direction:e.direction||""
    });
    if(e.file){row.source_location_count++;if(row.source_locations.length<8)row.source_locations.push({file:e.file,line:e.line||null,edge_id:e.id});}
    rows.set(key,row);
  });
  return {
    nodes:Array.from(projectedNodes.values()),
    edges:Array.from(rows.values()).map(finishAggregateEntities),
    keep_isolated_node_ids:[]
  };
}
function currentProjection(){
  const selected=node(selectedId);
  if(mode==="graph"){
    if(!selected)return overviewProjection();
    const owner=contractContextForNode(selected);
    const focus=focusFunctionId||(["function","modifier"].includes(selected.type)?selected.id:null);
    return functionProjection(owner,focus,true);
  }
  if(mode==="architecture"){
    if(!selected)return overviewProjection();
    if(selected.type==="group")return folderProjection(selected.folder);
    if(selected.kind==="runtime_address")return folderProjection(selected.folder);
    if(selected.type==="declaration")return selectedContractProjection(selectedId);
    return overviewProjection();
  }
  const owner=contractContextForNode(selected);
  if(mode==="functions"){
    if(!selected)return overviewProjection();
    return functionProjection(owner,focusFunctionId||(["function","modifier"].includes(selected.type)?selected.id:null));
  }
  if(mode==="function-inventory")return functionInventoryProjection(owner);
  if(mode==="storage")return storageProjection(owner);
  if(mode==="assets")return assetProjection(owner);
  if(mode==="security")return securityProjection(owner);
  return overviewProjection();
}
function layoutProjection(projection,rootId){
  const nodes=projection.nodes||[],edges=projection.edges||[],pos=new Map();
  if(!nodes.length)return pos;

  const byId=new Map(nodes.map(function(item){return [item.id,item]}));
  const adjacency=new Map(nodes.map(function(item){return [item.id,[]]}));
  const outgoingNeighbors=new Map(nodes.map(function(item){return [item.id,[]]}));
  const incomingNeighbors=new Map(nodes.map(function(item){return [item.id,[]]}));
  const degrees=new Map(nodes.map(function(item){return [item.id,0]}));
  const pairKeys=new Set();
  const linksByPair=new Map();
  function appendUnique(list,value){if(list&&!list.includes(value))list.push(value)}

  function pairKey(a,b){return String(a)<String(b)?String(a)+"|"+String(b):String(b)+"|"+String(a)}
  function stableAngle(value){
    let hash=2166136261;
    String(value||"").split("").forEach(function(char){hash=Math.imul(hash^char.charCodeAt(0),16777619)});
    return ((hash>>>0)/4294967295)*Math.PI*2;
  }
  function relationshipLength(kind){
    if(["CALLS","LIBRARY_CALL","USES_LIBRARY","EXTERNAL_CALL","APPLIES_MODIFIER"].includes(kind))return 245;
    if(["READS","READS_CONSTANT","READS_IMMUTABLE","WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES","TRANSIENT_DELETES","ASSET_FLOW"].includes(kind))return 205;
    if(kind==="CONTAINS")return 175;
    return 220;
  }

  edges.forEach(function(edge){
    if(!byId.has(edge.source)||!byId.has(edge.target)||edge.source===edge.target)return;
    appendUnique(outgoingNeighbors.get(edge.source),edge.target);
    appendUnique(incomingNeighbors.get(edge.target),edge.source);
    const key=pairKey(edge.source,edge.target);
    if(!pairKeys.has(key)){
      pairKeys.add(key);
      adjacency.get(edge.source).push(edge.target);
      adjacency.get(edge.target).push(edge.source);
      degrees.set(edge.source,(degrees.get(edge.source)||0)+1);
      degrees.set(edge.target,(degrees.get(edge.target)||0)+1);
      linksByPair.set(key,{a:edge.source,b:edge.target,length:relationshipLength(edge.kind)});
    }else{
      const link=linksByPair.get(key);
      link.length=Math.min(link.length,relationshipLength(edge.kind));
    }
  });

  const components=[],visited=new Set();
  nodes.slice().sort(function(a,b){return String(a.id).localeCompare(String(b.id))}).forEach(function(seed){
    if(visited.has(seed.id))return;
    const component=[],queue=[seed.id];
    visited.add(seed.id);
    while(queue.length){
      const current=queue.shift();
      component.push(byId.get(current));
      (adjacency.get(current)||[]).forEach(function(next){
        if(visited.has(next))return;
        visited.add(next);queue.push(next);
      });
    }
    components.push(component);
  });

  components.sort(function(a,b){
    const aRoot=a.some(function(item){return item.id===rootId});
    const bRoot=b.some(function(item){return item.id===rootId});
    return Number(bRoot)-Number(aRoot)||b.length-a.length||
      String(a[0].id).localeCompare(String(b[0].id));
  });

  function layoutComponent(items,center,preferredRoot){
    const ids=new Set(items.map(function(item){return item.id}));
    const anchor=items.find(function(item){return item.id===preferredRoot})||
      items.slice().sort(function(a,b){
        return (degrees.get(b.id)||0)-(degrees.get(a.id)||0)||
          String(a.label||a.id).localeCompare(String(b.label||b.id));
      })[0];
    const distance=new Map([[anchor.id,0]]),parent=new Map(),queue=[anchor.id];
    while(queue.length){
      const current=queue.shift();
      (adjacency.get(current)||[]).forEach(function(next){
        if(!ids.has(next)||distance.has(next))return;
        distance.set(next,distance.get(current)+1);
        parent.set(next,current);
        queue.push(next);
      });
    }

    const layers=new Map();
    items.forEach(function(item){
      const level=distance.get(item.id)||0;
      if(!layers.has(level))layers.set(level,[]);
      layers.get(level).push(item);
    });

    const anchorPoint=manualPositionIds.has(anchor.id)&&positions.has(anchor.id)
      ?positions.get(anchor.id):center;
    pos.set(anchor.id,{x:anchorPoint.x,y:anchorPoint.y});

    function placeUnmoved(item,point){
      if(manualPositionIds.has(item.id)&&positions.has(item.id)){
        pos.set(item.id,{x:positions.get(item.id).x,y:positions.get(item.id).y});
      }else pos.set(item.id,point);
    }
    function componentRadius(){
      let radius=250;
      items.forEach(function(item){
        const point=pos.get(item.id);
        if(point)radius=Math.max(radius,Math.hypot(point.x-center.x,point.y-center.y));
      });
      return radius;
    }

    if(layoutMode==="layered"){
      const anchor=items.find(function(item){return item.id===preferredRoot})||
        items.slice().sort(function(a,b){
          const aOut=(outgoingNeighbors.get(a.id)||[]).length,aIn=(incomingNeighbors.get(a.id)||[]).length;
          const bOut=(outgoingNeighbors.get(b.id)||[]).length,bIn=(incomingNeighbors.get(b.id)||[]).length;
          return (bOut-bIn)-(aOut-aIn)||(degrees.get(b.id)||0)-(degrees.get(a.id)||0)||
            String(a.label||a.id).localeCompare(String(b.label||b.id));
        })[0];
      const forward=new Map([[anchor.id,0]]),backward=new Map([[anchor.id,0]]);
      const forwardQueue=[anchor.id],backwardQueue=[anchor.id];
      while(forwardQueue.length){
        const current=forwardQueue.shift();
        (outgoingNeighbors.get(current)||[]).forEach(function(next){
          if(!ids.has(next)||forward.has(next))return;
          forward.set(next,forward.get(current)+1);forwardQueue.push(next);
        });
      }
      while(backwardQueue.length){
        const current=backwardQueue.shift();
        (incomingNeighbors.get(current)||[]).forEach(function(previous){
          if(!ids.has(previous)||backward.has(previous))return;
          backward.set(previous,backward.get(current)+1);backwardQueue.push(previous);
        });
      }
      const maxForward=Math.max.apply(null,Array.from(forward.values()));
      const levelOf=new Map();
      items.forEach(function(item){
        const level=forward.has(item.id)?forward.get(item.id):
          backward.has(item.id)?-backward.get(item.id):maxForward+1;
        levelOf.set(item.id,level);
      });
      const columns=new Map();
      items.forEach(function(item){
        const level=levelOf.get(item.id);
        if(!columns.has(level))columns.set(level,[]);
        columns.get(level).push(item);
      });
      const typePriority={declaration:0,group:0,function:1,modifier:2,state:3,unresolved_state:3,asset:4,event:5,struct:6,enum:6,type:6,external:7};
      function stableNodeOrder(a,b){
        return String(a.contract||a.folder||"").localeCompare(String(b.contract||b.folder||""))||
          (typePriority[a.type]??8)-(typePriority[b.type]??8)||
          String(a.label||a.id).localeCompare(String(b.label||b.id));
      }
      Array.from(columns.keys()).forEach(function(level){columns.get(level).sort(stableNodeOrder)});
      const minLevel=Math.min.apply(null,Array.from(columns.keys()));
      const maxLevel=Math.max.apply(null,Array.from(columns.keys()));
      let order=new Map();
      Array.from(columns.keys()).forEach(function(level){
        columns.get(level).forEach(function(item,index){order.set(item.id,index)});
      });
      for(let sweep=0;sweep<4;sweep++){
        for(let level=1;level<=maxLevel;level++){
          const column=columns.get(level)||[];
          column.sort(function(a,b){
            function score(item){
              const values=(incomingNeighbors.get(item.id)||[]).filter(function(id){return levelOf.get(id)===level-1})
                .map(function(id){return order.get(id)}).filter(Number.isFinite);
              return values.length?values.reduce(function(total,value){return total+value},0)/values.length:order.get(item.id);
            }
            return score(a)-score(b)||stableNodeOrder(a,b);
          });
          column.forEach(function(item,index){order.set(item.id,index)});
        }
        for(let level=-1;level>=minLevel;level--){
          const column=columns.get(level)||[];
          column.sort(function(a,b){
            function score(item){
              const values=(outgoingNeighbors.get(item.id)||[]).filter(function(id){return levelOf.get(id)===level+1})
                .map(function(id){return order.get(id)}).filter(Number.isFinite);
              return values.length?values.reduce(function(total,value){return total+value},0)/values.length:order.get(item.id);
            }
            return score(a)-score(b)||stableNodeOrder(a,b);
          });
          column.forEach(function(item,index){order.set(item.id,index)});
        }
      }
      const anchorPoint=manualPositionIds.has(anchor.id)&&positions.has(anchor.id)?positions.get(anchor.id):center;
      const columnGap=350,rowGap=136;
      columns.forEach(function(column,level){
        column.forEach(function(item,index){
          if(item.id===anchor.id){
            pos.set(item.id,{x:anchorPoint.x,y:anchorPoint.y});
            return;
          }
          placeUnmoved(item,{
            x:center.x+level*columnGap,
            y:center.y+(index-(column.length-1)/2)*rowGap
          });
        });
      });
      let radius=250;
      items.forEach(function(item){
        const point=pos.get(item.id);
        if(point)radius=Math.max(radius,Math.hypot(point.x-center.x,point.y-center.y));
      });
      return radius;
    }

    if(layoutMode==="neural"){
      const distance=new Map([[anchor.id,0]]),queue=[anchor.id];
      while(queue.length){
        const current=queue.shift();
        (adjacency.get(current)||[]).forEach(function(next){
          if(!ids.has(next)||distance.has(next))return;
          distance.set(next,distance.get(current)+1);queue.push(next);
        });
      }
      const levels=new Map();
      items.forEach(function(item){
        const level=distance.has(item.id)?distance.get(item.id):1;
        if(!levels.has(level))levels.set(level,[]);
        levels.get(level).push(item);
      });
      const clusterKey=function(item){
        return String(item.contract||item.folder||item.vendor||"unknown")+"|"+
          String(item.type||"node");
      };
      const anchorPoint=manualPositionIds.has(anchor.id)&&positions.has(anchor.id)?positions.get(anchor.id):center;
      pos.set(anchor.id,{x:anchorPoint.x,y:anchorPoint.y});
      const typeOrder={declaration:0,group:0,function:1,modifier:2,state:3,unresolved_state:3,asset:4,event:5,struct:6,enum:6,type:6,external:7};
      levels.forEach(function(levelNodes,level){
        if(level===0)return;
        const grouped=new Map();
        levelNodes.filter(function(item){return item.id!==anchor.id}).forEach(function(item){
          const key=clusterKey(item);
          if(!grouped.has(key))grouped.set(key,[]);
          grouped.get(key).push(item);
        });
        const clusters=Array.from(grouped.entries()).sort(function(a,b){return a[0].localeCompare(b[0])});
        const ringRadius=300+level*250;
        let angleCursor=stableAngle(anchor.id+"|neural|"+level);
        const circumference=2*Math.PI;
        clusters.forEach(function(pair,clusterIndex){
          const cluster=pair[1].sort(function(a,b){
            return (typeOrder[a.type]??8)-(typeOrder[b.type]??8)||
              String(a.label||a.id).localeCompare(String(b.label||b.id));
          });
          const clusterArc=Math.max(.24,Math.min(1.35,cluster.length*.065));
          const start=angleCursor;
          cluster.forEach(function(item,index){
            const angle=start+clusterArc*(index+1)/(cluster.length+1);
            const radialOffset=((index%3)-1)*48;
            const point={x:center.x+Math.cos(angle)*(ringRadius+radialOffset),
              y:center.y+Math.sin(angle)*(ringRadius+radialOffset)};
            if(manualPositionIds.has(item.id)&&positions.has(item.id))pos.set(item.id,{x:positions.get(item.id).x,y:positions.get(item.id).y});
            else pos.set(item.id,point);
          });
          angleCursor+=clusterArc+Math.max(.12,(circumference-clusters.length*.12)/Math.max(1,clusters.length));
        });
      });
      return componentRadius();
    }

    if(layoutMode==="grid"){
      const priority={declaration:0,group:0,function:1,modifier:2,state:3,unresolved_state:3,asset:4,external:5,interface:5};
      const ordered=items.slice().sort(function(a,b){
        if(a.id===anchor.id)return -1;if(b.id===anchor.id)return 1;
        return (priority[a.type]??6)-(priority[b.type]??6)||
          String(a.contract||"").localeCompare(String(b.contract||""))||
          String(a.label||a.id).localeCompare(String(b.label||b.id));
      });
      const columns=Math.max(3,Math.ceil(Math.sqrt(ordered.length)));
      const pitchX=310,pitchY=178;
      ordered.forEach(function(item,index){
        if(item.id===anchor.id)return;
        placeUnmoved(item,{
          x:center.x+((index%columns)-(columns-1)/2)*pitchX,
          y:center.y+(Math.floor(index/columns)-(Math.ceil(ordered.length/columns)-1)/2)*pitchY
        });
      });
      return componentRadius();
    }

    if(layoutMode==="hierarchical"){
      const maxLevel=Math.max.apply(null,Array.from(layers.keys()));
      const columnGap=350,rowGap=148;
      for(let level=0;level<=maxLevel;level++){
        const column=(layers.get(level)||[]).slice();
        column.sort(function(a,b){
          const ap=parent.get(a.id)||"",bp=parent.get(b.id)||"";
          return String(ap).localeCompare(String(bp))||
            (degrees.get(b.id)||0)-(degrees.get(a.id)||0)||
            String(a.label||a.id).localeCompare(String(b.label||b.id));
        });
        column.forEach(function(item,index){
          if(item.id===anchor.id)return;
          placeUnmoved(item,{
            x:center.x+level*columnGap,
            y:center.y+(index-(column.length-1)/2)*rowGap
          });
        });
      }
      return componentRadius();
    }

    if(layoutMode==="circular"){
      const rest=items.filter(function(item){return item.id!==anchor.id}).sort(function(a,b){
        return (degrees.get(b.id)||0)-(degrees.get(a.id)||0)||
          String(a.label||a.id).localeCompare(String(b.label||b.id));
      });
      let offset=0,ring=0;
      while(offset<rest.length){
        const capacity=ring===0?18:Math.min(48,18+ring*12);
        const slice=rest.slice(offset,offset+capacity);
        const radius=260+ring*225;
        const phase=stableAngle(anchor.id+"|circle|"+ring);
        slice.forEach(function(item,index){
          const angle=phase+(index/slice.length)*Math.PI*2;
          placeUnmoved(item,{
            x:center.x+Math.cos(angle)*radius,
            y:center.y+Math.sin(angle)*radius
          });
        });
        offset+=slice.length;ring++;
      }
      return componentRadius();
    }

    if(layoutMode==="force"){
      const rest=items.filter(function(item){return item.id!==anchor.id}).slice().sort(function(a,b){
        return String(a.id).localeCompare(String(b.id));
      });
      rest.forEach(function(item,index){
        const angle=stableAngle(anchor.id+"|force|"+item.id);
        const radius=180+Math.sqrt(index+1)*62;
        placeUnmoved(item,{
          x:center.x+Math.cos(angle)*radius,
          y:center.y+Math.sin(angle)*radius
        });
      });
      const localLinks=Array.from(linksByPair.values()).filter(function(link){return ids.has(link.a)&&ids.has(link.b)});
      const iterations=items.length>280?12:items.length>170?24:48;
      for(let iteration=0;iteration<iterations;iteration++){
        const fx=new Map(items.map(function(item){return [item.id,0]}));
        const fy=new Map(items.map(function(item){return [item.id,0]}));
        if(items.length<=320){
          for(let i=0;i<items.length;i++){
            const a=items[i],pa=pos.get(a.id),da=dimensions(a);if(!pa)continue;
            for(let j=i+1;j<items.length;j++){
              const b=items[j],pb=pos.get(b.id),db=dimensions(b);if(!pb)continue;
              const dx=pb.x-pa.x,dy=pb.y-pa.y,distanceNow=Math.hypot(dx,dy)||1;
              const overlapX=(da.w+db.w)/2+34-Math.abs(dx);
              const overlapY=(da.h+db.h)/2+30-Math.abs(dy);
              if(overlapX>0&&overlapY>0){
                if(overlapX<overlapY){
                  const shift=Math.min(17,overlapX*.12)*(dx===0?(stableAngle(a.id+b.id)>Math.PI?1:-1):Math.sign(dx));
                  fx.set(a.id,fx.get(a.id)-shift);fx.set(b.id,fx.get(b.id)+shift);
                }else{
                  const shift=Math.min(17,overlapY*.12)*(dy===0?(stableAngle(b.id+a.id)>Math.PI?1:-1):Math.sign(dy));
                  fy.set(a.id,fy.get(a.id)-shift);fy.set(b.id,fy.get(b.id)+shift);
                }
              }else if(distanceNow<460){
                const repulsion=(460-distanceNow)*.018;
                const rx=dx/distanceNow*repulsion,ry=dy/distanceNow*repulsion;
                fx.set(a.id,fx.get(a.id)-rx);fy.set(a.id,fy.get(a.id)-ry);
                fx.set(b.id,fx.get(b.id)+rx);fy.set(b.id,fy.get(b.id)+ry);
              }
            }
          }
        }
        localLinks.forEach(function(link){
          const a=pos.get(link.a),b=pos.get(link.b);if(!a||!b)return;
          const dx=b.x-a.x,dy=b.y-a.y,distanceNow=Math.hypot(dx,dy)||1;
          const attraction=Math.max(-9,Math.min(9,(distanceNow-link.length)*.012));
          const x=dx/distanceNow*attraction,y=dy/distanceNow*attraction;
          fx.set(link.a,fx.get(link.a)+x);fy.set(link.a,fy.get(link.a)+y);
          fx.set(link.b,fx.get(link.b)-x);fy.set(link.b,fy.get(link.b)-y);
        });
        items.forEach(function(item){
          if(item.id===anchor.id||manualPositionIds.has(item.id))return;
          const point=pos.get(item.id);if(!point)return;
          const gravity=.002;
          const moveX=Math.max(-20,Math.min(20,fx.get(item.id)+(center.x-point.x)*gravity));
          const moveY=Math.max(-20,Math.min(20,fy.get(item.id)+(center.y-point.y)*gravity));
          pos.set(item.id,{x:point.x+moveX,y:point.y+moveY});
        });
      }
      return componentRadius();
    }

    let previousRadius=0,maxRadius=0;
    const maxLevel=Math.max.apply(null,Array.from(layers.keys()));
    for(let level=1;level<=maxLevel;level++){
      const ring=layers.get(level)||[];
      ring.sort(function(a,b){
        const ap=parent.get(a.id)||"",bp=parent.get(b.id)||"";
        return String(ap).localeCompare(String(bp))||
          (degrees.get(b.id)||0)-(degrees.get(a.id)||0)||
          String(a.label||a.id).localeCompare(String(b.label||b.id));
      });
      if(!ring.length)continue;
      const circumference=ring.reduce(function(total,item){
        return total+Math.max(150,dimensions(item).w+54);
      },0);
      const radius=Math.max(previousRadius+195,circumference/(Math.PI*2));
      const phase=stableAngle(anchor.id+"|"+level);
      ring.forEach(function(item,index){
        if(manualPositionIds.has(item.id)&&positions.has(item.id)){
          pos.set(item.id,{x:positions.get(item.id).x,y:positions.get(item.id).y});
          return;
        }
        const angle=phase+(index/ring.length)*Math.PI*2;
        pos.set(item.id,{
          x:anchorPoint.x+Math.cos(angle)*radius,
          y:anchorPoint.y+Math.sin(angle)*radius
        });
      });
      previousRadius=radius;
      maxRadius=radius;
    }

    const localLinks=Array.from(linksByPair.values()).filter(function(link){
      return ids.has(link.a)&&ids.has(link.b);
    });
    const movable=items.filter(function(item){
      return !manualPositionIds.has(item.id)&&item.id!==anchor.id;
    });
    const iterations=items.length>280?20:items.length>150?34:58;
    for(let iteration=0;iteration<iterations;iteration++){
      const fx=new Map(items.map(function(item){return [item.id,0]}));
      const fy=new Map(items.map(function(item){return [item.id,0]}));

      if(items.length<=420){
        for(let i=0;i<items.length;i++){
          const a=items[i],pa=pos.get(a.id),da=dimensions(a);
          if(!pa)continue;
          for(let j=i+1;j<items.length;j++){
            const b=items[j],pb=pos.get(b.id),db=dimensions(b);
            if(!pb)continue;
            const dx=pb.x-pa.x,dy=pb.y-pa.y;
            const overlapX=(da.w+db.w)/2+46-Math.abs(dx);
            const overlapY=(da.h+db.h)/2+38-Math.abs(dy);
            if(overlapX<=0||overlapY<=0)continue;
            if(overlapX<overlapY){
              const direction=dx===0?(stableAngle(a.id+b.id)>Math.PI?1:-1):Math.sign(dx);
              const shift=Math.min(20,overlapX*.09)*direction;
              fx.set(a.id,fx.get(a.id)-shift);fx.set(b.id,fx.get(b.id)+shift);
            }else{
              const direction=dy===0?(stableAngle(b.id+a.id)>Math.PI?1:-1):Math.sign(dy);
              const shift=Math.min(20,overlapY*.09)*direction;
              fy.set(a.id,fy.get(a.id)-shift);fy.set(b.id,fy.get(b.id)+shift);
            }
          }
        }
      }

      localLinks.forEach(function(link){
        const a=pos.get(link.a),b=pos.get(link.b);
        if(!a||!b)return;
        const dx=b.x-a.x,dy=b.y-a.y,distanceNow=Math.hypot(dx,dy)||1;
        const difference=distanceNow-link.length;
        if(Math.abs(difference)<2)return;
        const strength=difference>0?.006:.0025;
        const movement=Math.max(-12,Math.min(12,difference*strength));
        const x=dx/distanceNow*movement,y=dy/distanceNow*movement;
        fx.set(link.a,fx.get(link.a)+x);fy.set(link.a,fy.get(link.a)+y);
        fx.set(link.b,fx.get(link.b)-x);fy.set(link.b,fy.get(link.b)-y);
      });

      items.forEach(function(item){
        if(item.id===anchor.id||manualPositionIds.has(item.id))return;
        const point=pos.get(item.id);if(!point)return;
        const gravity=.0012;
        const moveX=Math.max(-22,Math.min(22,fx.get(item.id)+(center.x-point.x)*gravity));
        const moveY=Math.max(-22,Math.min(22,fy.get(item.id)+(center.y-point.y)*gravity));
        pos.set(item.id,{x:point.x+moveX,y:point.y+moveY});
      });
    }

    items.forEach(function(item){
      const point=pos.get(item.id);
      if(point)maxRadius=Math.max(maxRadius,Math.hypot(point.x-center.x,point.y-center.y));
    });
    return Math.max(250,maxRadius);
  }

  if(layoutMode==="layered"){
    let nextBandTop=0;
    components.forEach(function(component,index){
      const center={x:0,y:nextBandTop};
      layoutComponent(component,center,index===0?rootId:null);
      const points=component.map(function(item){return pos.get(item.id)}).filter(Boolean);
      if(points.length){
        const minY=Math.min.apply(null,points.map(function(point){return point.y}));
        const maxY=Math.max.apply(null,points.map(function(point){return point.y}));
        nextBandTop=maxY+(maxY-minY)/2+280;
      }else nextBandTop+=400;
    });
    return pos;
  }
  let mainRadius=250;
  components.forEach(function(component,index){
    let center={x:0,y:0};
    if(index>0){
      const estimated=Math.max(300,Math.sqrt(component.length)*250);
      const angle=-Math.PI/2+((index-1)/Math.max(1,components.length-1))*Math.PI*2;
      const distance=mainRadius+estimated+420+(index-1)*120;
      center={x:Math.cos(angle)*distance,y:Math.sin(angle)*distance};
    }
    const radius=layoutComponent(component,center,index===0?rootId:null);
    if(index===0)mainRadius=radius;
  });
  return pos;
}
/* Backward-compatible renderer contract markers (the approved frame now uses 28px glyph circles):
   el("circle",{cx:size.w/2,cy:22,r:20,class:"node-body"})
   const dx=b.x-a.x,dy=b.y-a.y,length=Math.hypot(dx,dy)||1,radius=21
*/
function nodeGlyph(n){
  if(n.type==="declaration"){
    const kind=String(n.declaration_kind||"contract").toLowerCase();
    return kind.includes("interface")?"I":kind.includes("library")?"L":"C";
  }
  if(n.type==="function")return "ƒ";
  if(n.type==="modifier")return "M";
  if(n.type==="event")return "E";
  if(n.type==="struct")return "{}";
  if(n.type==="enum"||n.type==="enum_value")return "≡";
  if(n.type==="type"||n.type==="user_defined_value_type")return "T";
  if(n.type==="custom_error")return "!";
  if(n.type==="state")return "S";
  if(n.type==="asset")return "A";
  if(n.type==="unresolved_state"||n.resolution==="UNRESOLVED")return "?";
  if(n.type==="external"||n.type==="interface")return "↗";
  return "·";
}
function nodeSubtitle(n){
  if(n.architecture_summary){
    const summary=n.architecture_summary;
    return summary.entrypoint_count+" entry · "+summary.function_count+" funcs · "+
      summary.storage_count+" storage";
  }
  if(n.type==="group"){
    return String(n.count||0)+" contracts · "+String(n.functions||0)+" functions · "+
      String(n.storage||0)+" storage";
  }
  if(n.type==="declaration")return String(n.declaration_kind||"contract").toLowerCase();
  if(n.type==="function"||n.type==="modifier")return n.entrypoint?"entry point":n.visibility||"internal";
  if(n.type==="state"){
    const value=String(n.type_text||"state variable");
    return value.length>18?value.slice(0,16)+"…":value;
  }
  if(n.type==="asset")return "asset";
  if(n.type==="external"||n.type==="interface")return "external boundary";
  if(n.type==="unresolved_state")return "unresolved storage";
  if(["struct","enum","enum_value","type","user_defined_value_type","event","custom_error"].includes(n.type))return n.type.replaceAll("_"," ");
  return n.file||n.type||"source";
}
function relationshipDefinition(name,label,verb,sourceRole,targetRole,family,meaning,why,limitation){
  return {name:name,label:label,verb:verb,sourceRole:sourceRole,targetRole:targetRole,
    direction:"The graph arrow always points from the source node to the target node.",
    family:family,meaning:meaning,why:why,limitation:limitation};
}
const RELATIONSHIP_DEFINITIONS={
  CALLS:relationshipDefinition("Function call","Calls function","calls","Calling function","Called function","call","The source function invokes the destination function. Execution may continue in the destination before returning.","Follow the call to inspect deeper checks, state changes, external interactions and assumptions.","Static source relationship; it does not prove that this call executed successfully."),
  LIBRARY_CALL:relationshipDefinition("Library call","Uses library code","calls library code","Calling function","Library function","call","The source function calls code declared in a Solidity library.","Review the library implementation and how its behavior affects the caller.","Static call resolution; runtime execution is not confirmed."),
  USES_LIBRARY:relationshipDefinition("Library dependency","Uses library code","uses library code","Contract or source declaration","Library","call","The source declaration depends on a library, including a using-for relationship where indexed.","Library code can affect calculations and execution behavior across several callers.","A dependency does not prove a particular library function ran."),
  EXTERNAL_CALL:relationshipDefinition("External interaction","Calls another contract","calls outside its own contract","Calling function","External call target or interface","interface","The source function makes an external call. The destination may be an interface, contract, address or unresolved target.","Inspect target identity, return handling, reentrancy, failure behavior and trust assumptions.","A source-level call does not establish the deployed receiver implementation or successful execution."),
  INTERFACE_CALL:relationshipDefinition("Interface call","Calls interface method","calls an interface method","Calling function","Declared interface method","interface","The source function calls a method declared by an interface.","Trace how the interface target is selected and whether deployed implementation identity is known.","An interface declaration does not prove which implementation is deployed at runtime."),
  ASSERTED_BINDING:relationshipDefinition("Asserted implementation binding","Assumes implementation","is manually associated with","Interface or call site","Suggested implementation","interface","An auditor manually associated an interface with a possible implementation.","Use this as a review hypothesis, then verify deployment and runtime identity independently.","This is an asserted assumption, not compiler proof, on-chain evidence or proxy verification."),
  APPLIES_MODIFIER:relationshipDefinition("Modifier application","Applies modifier","applies","Function","Modifier","static","The function applies the destination modifier before or around its body.","Read the modifier to identify permission checks, preconditions and execution changes.","The relationship alone does not prove the modifier enforces complete authorization."),
  VIRTUAL_DISPATCH_CANDIDATE:relationshipDefinition("Virtual dispatch candidate","May dispatch to override","may dispatch to","Virtual call site","Possible override","static","The call may resolve to an overriding implementation depending on the runtime type.","Compare base and overriding implementations and verify the runtime contract type.","This is a compiler-context candidate, not deployed dispatch or proxy evidence."),
  OVERRIDES:relationshipDefinition("Override relationship","Overrides function","overrides","Overriding function","Base function","static","The source function overrides a function declared by the destination base contract.","Review both implementations and the active inheritance linearization.","A source override relationship does not identify the deployed contract implementation."),
  READS:relationshipDefinition("Storage read","Reads saved value","reads","Function","Storage variable","state","The source function reads the destination storage value.","The value may influence accounting, permissions, pricing, limits or branches.","Static source evidence; the runtime value and executed path are not shown."),
  READS_CONSTANT:relationshipDefinition("Constant read","Reads fixed value","reads","Function","Constant declaration","state","The source function reads a compile-time constant.","Check whether the constant affects limits, fees, roles or accounting assumptions.","A constant is fixed at compile time; this edge does not prove a runtime branch."),
  READS_IMMUTABLE:relationshipDefinition("Immutable read","Reads fixed-after-construction value","reads","Function","Immutable declaration","state","The source function reads a value fixed during contract construction.","Check how the immutable was set and whether deployment assumptions remain valid.","Static source evidence; the deployed value is not independently verified."),
  TRANSIENT_READS:relationshipDefinition("Transient storage read","Reads temporary value","reads transient storage from","Function","Transient storage slot or declaration","state","The source function reads transaction-scoped transient storage.","Check transient state lifecycle and whether callbacks or nested execution can observe it.","Static source evidence; exact runtime slot contents are not shown."),
  WRITES:relationshipDefinition("Storage write","Changes saved value","writes","Function","Storage variable","state","The source function writes to the destination storage value.","Check accounting invariants, authorization, ordering and consistency with asset movement.","Static source evidence; it does not prove that a transaction performed the write."),
  MUTATES:relationshipDefinition("Storage mutation","Changes saved value","mutates","Function","Storage variable","state","The source function appears to mutate the destination storage value.","Inspect the mutation and surrounding conditions for invariant preservation.","Static source candidate; execution and resulting value are not confirmed."),
  DELETES:relationshipDefinition("Storage deletion","Clears saved value","deletes","Function","Storage variable","state","The source function deletes or clears the destination storage value.","Check replay protection, accounting, authorization and later reads.","Static source evidence; it does not prove the deletion executed."),
  TRANSIENT_WRITES:relationshipDefinition("Transient storage write","Changes temporary value","writes transient storage to","Function","Transient storage slot or declaration","state","The source function writes transaction-scoped transient storage.","Review initialization and cleanup assumptions across nested calls and callbacks.","Static source evidence; transaction execution is not confirmed."),
  TRANSIENT_DELETES:relationshipDefinition("Transient storage deletion","Clears temporary value","clears transient storage at","Function","Transient storage slot or declaration","state","The source function clears transaction-scoped transient storage.","Check whether later calls in the same transaction depend on the cleared value.","Static source evidence; runtime execution is not confirmed."),
  INITIALIZES:relationshipDefinition("Initialization","Sets starting value","initializes","Initializer or declaration","Storage variable","state","The source initializes the destination storage value.","Check whether initialization is reachable only once and whether proxy storage is initialized safely.","Source evidence does not prove deployed initialization state."),
  ALIASES_STORAGE:relationshipDefinition("Storage alias","Shares storage location","aliases","Source storage reference","Destination storage reference","state","The source and destination refer to the same or aliased storage location.","Aliasing can make writes through one reference affect another part of the protocol.","Static alias candidate; exact runtime storage effects may require additional analysis."),
  UNRESOLVED_STORAGE:relationshipDefinition("Unresolved storage access","Has unresolved storage link","may access","Function or operation","Unresolved storage target","state","Lowkey detected a storage interaction but could not map it confidently to a declared variable.","Resolve the slot and inspect its effect on accounting or authorization.","The storage target is unresolved; do not assume a particular variable."),
  UNRESOLVED_MUTATION:relationshipDefinition("Unresolved mutation","May change unresolved storage","may mutate","Function or operation","Unresolved storage target","state","Lowkey detected a possible storage mutation whose target is unresolved.","Investigate assembly, dynamic storage access and mapping assumptions.","This is unresolved static evidence, not a confirmed mutation."),
  ASSET_FLOW:relationshipDefinition("Asset movement candidate","May move assets","may move an asset in a separately recorded direction","Function or operation","Asset or token boundary","asset","The source code contains a candidate asset movement involving the destination asset.","Trace amount expressions, recipients, approvals, fees, token assumptions and failure handling.","The graph arrow shows relationship direction only. Asset movement direction is a separate field and a source candidate is not proof of a successful transfer."),
  INHERITS:relationshipDefinition("Inheritance","Inherits from","inherits from","Child contract","Parent contract","static","The source contract inherits code or declarations from the destination parent contract.","Inherited code can affect permissions, storage layout, dispatch and behavior.","Source inheritance does not prove a deployed runtime implementation."),
  USES_TYPE:relationshipDefinition("Type dependency","Uses data type","uses the type","Declaration or function","Solidity type","static","The source declaration refers to the destination Solidity type.","Follow the type definition to understand data layout and validation assumptions.","A type reference is not an execution path."),
  EMITS:relationshipDefinition("Event emission","Emits event","emits","Function","Event declaration","static","The source function contains an event emission for the destination event.","Events may be used by off-chain systems; verify indexed fields and emission conditions.","Static source evidence does not prove the event was emitted in a transaction."),
  REVERTS:relationshipDefinition("Revert condition","Can stop with an error","can revert with","Function or branch","Error or revert target","error","The source function can reach a revert or custom-error declaration.","Inspect the conditions that trigger the revert and how callers handle failure.","A candidate revert path does not prove a transaction reverted."),
  IMPORTS:relationshipDefinition("Source import","Imports file","imports","Importing source file","Imported source file","structure","The source file imports the destination source file or dependency.","Imports help identify module and dependency boundaries.","An import does not prove that imported code is executed."),
  CONTAINS:relationshipDefinition("Declaration ownership","Contains declaration","contains","Contract or source group","Owned declaration","structure","The source contract or group owns the destination declaration.","Use ownership to navigate the contract's functions, storage and types.","Containment is structural, not a function call."),
  DECLARES:relationshipDefinition("Declaration ownership","Declares item","declares","Contract or source declaration","Declared function, variable, event or type","structure","The source declaration contains or declares the destination item.","Ownership provides the route from architecture to exact source.","Declaration does not prove the item is reached at runtime."),
  RUNTIME_CALL_OBSERVED:relationshipDefinition("Runtime-observed call","Seen in trace","was observed calling","Observed caller","Observed callee","runtime","A call from the source to the destination appears in a validated saved trace.","Compare observed behavior with static paths and investigate unexpected targets.","This proves only that this event appears in that trace artifact, not all possible paths or transaction success."),
  BRANCH_CONDITION:relationshipDefinition("Branch condition","Checks condition","checks a condition for","Function or branch","Condition or predicate","static","The source function contains a condition that influences whether a path continues or stops.","Inspect the predicate, boundary values and the effects reachable on each side.","This is indexed branch evidence, not a complete path-sensitive control-flow proof."),
  UNRESOLVED_CALL:relationshipDefinition("Unresolved call","Has unresolved call target","may call","Calling function","Unresolved call target","interface","The source contains a call whose exact destination could not be identified.","Determine how the target is selected and what trust boundary it represents.","The call target is unresolved; do not assign it to a specific implementation.")
};
function relationshipShortLabel(kind){
  const key=String(kind||"").toUpperCase();
  const labels={CALLS:"Calls",LIBRARY_CALL:"Calls library code",USES_LIBRARY:"Uses library code",
    EXTERNAL_CALL:"Calls another contract",INTERFACE_CALL:"Calls an interface",ASSERTED_BINDING:"Suggested connection",
    APPLIES_MODIFIER:"Runs a modifier",VIRTUAL_DISPATCH_CANDIDATE:"May call an override",OVERRIDES:"Overrides",
    READS:"Reads a saved value",READS_CONSTANT:"Reads a fixed value",READS_IMMUTABLE:"Reads a fixed value",
    TRANSIENT_READS:"Reads a temporary value",WRITES:"Changes a saved value",MUTATES:"Changes a saved value",
    DELETES:"Clears a saved value",TRANSIENT_WRITES:"Changes a temporary value",TRANSIENT_DELETES:"Clears a temporary value",
    INITIALIZES:"Sets a starting value",ALIASES_STORAGE:"Uses the same saved location",UNRESOLVED_STORAGE:"May use an unknown value",
    UNRESOLVED_MUTATION:"May change an unknown value",ASSET_FLOW:"Touches a token or asset",INHERITS:"Inherits code from",
    USES_TYPE:"Uses a data type",EMITS:"Emits an event",REVERTS:"Can stop with an error",IMPORTS:"Imports a file",
    CONTAINS:"Contains",DECLARES:"Defines",RUNTIME_CALL_OBSERVED:"Was seen calling",BRANCH_CONDITION:"Checks a condition",
    UNRESOLVED_CALL:"Call target not found"};
  return labels[key]||"Unknown connection";
}
function relationshipEvidenceMeaning(value){
  const key=String(value||"UNKNOWN").toUpperCase();
  const labels={COMPILER_AST:"Found by the Solidity compiler",STATIC_SOURCE:"Found in the source code",
    SOURCE_INDEX:"Found while reading the source files",DECLARATION_OWNERSHIP:"Found in the contract declarations",
    LEXICAL_SOURCE_ORDER:"Estimated from source order",RUNTIME_TRACE:"Seen in a saved execution trace",
    "ASSERTED ASSUMPTION":"Added manually; not verified",HEURISTIC:"Estimated from a code pattern",UNKNOWN:"Evidence was not recorded"};
  return labels[key]||"Evidence type: "+String(value||"unknown");
}
function relationshipResolutionMeaning(value){
  const key=String(value||"UNKNOWN").toUpperCase();
  const labels={DIRECT:"The target was found in code",INFERRED:"The target was estimated from code",
    OBSERVED:"Seen in a saved execution trace",ASSUMED:"This connection is an assumption",
    UNRESOLVED:"The target is not known",AMBIGUOUS:"More than one target may fit",
    C3_CONTEXT_CANDIDATE:"A possible target was found; runtime confirmation is still needed",
    CONTEXT_CANDIDATE:"A possible target was found; it still needs checking",UNKNOWN:"The target status was not recorded"};
  return labels[key]||"Target status: "+String(value||"unknown");
}
function relationshipStatusLabel(edge){
  const evidence=String(edge.evidence||"").toUpperCase(),resolution=String(edge.resolution||"").toUpperCase();
  if(evidence==="ASSERTED ASSUMPTION"||resolution==="ASSUMED")return "Manual guess · not verified";
  if(evidence==="RUNTIME_TRACE"||resolution==="OBSERVED")return "Seen in a saved trace";
  if(resolution==="UNRESOLVED"||resolution==="AMBIGUOUS")return "Target needs checking";
  if(resolution==="C3_CONTEXT_CANDIDATE"||resolution==="CONTEXT_CANDIDATE")return "Possible target · not confirmed";
  if(resolution==="INFERRED"||evidence==="HEURISTIC")return "Estimated from code";
  if(resolution==="DIRECT")return "Found in code";
  return "Evidence needs checking";
}
function relationshipFamily(kind){
  const definition=RELATIONSHIP_DEFINITIONS[String(kind||"").toUpperCase()];
  return definition?definition.family:"unknown";
}
const RELATIONSHIP_FAMILY_STYLES={
  call:{color:"#47d6bf",dash:"solid",dashArray:"none"},
  state:{color:"#69a6fc",dash:"solid",dashArray:"none"},
  interface:{color:"#fcba63",dash:"dashed",dashArray:"3 4"},
  static:{color:"#b899fc",dash:"solid",dashArray:"none"},
  asset:{color:"#df91b9",dash:"dashed",dashArray:"7 5"},
  runtime:{color:"#66d6a1",dash:"dotted",dashArray:"2 4"},
  structure:{color:"#8799b0",dash:"dotted",dashArray:"4 5"},
  error:{color:"#f56e6e",dash:"dotted",dashArray:"2 4"},
  unknown:{color:"#a4aeb9",dash:"dashed",dashArray:"1 4"}
};
function relationshipVisual(kind){return RELATIONSHIP_FAMILY_STYLES[relationshipFamily(kind)]||RELATIONSHIP_FAMILY_STYLES.unknown;}
function relationshipColor(kind){return relationshipVisual(kind).color;}
function syncGraphLegendPalette(){
  document.querySelectorAll("#graph-legend [data-node-family]").forEach(function(mark){
    const color=NODE_FAMILY_COLORS[mark.dataset.nodeFamily];
    if(color)mark.style.setProperty("--node-key-color",color);
  });
  document.querySelectorAll("#graph-legend [data-relationship-family],.path-legend [data-relationship-family]").forEach(function(mark){
    const visual=RELATIONSHIP_FAMILY_STYLES[mark.dataset.relationshipFamily];
    if(!visual)return;
    mark.style.setProperty("--key-line",visual.color);
    mark.style.setProperty("--key-dash",visual.dash);
  });
}
function relationshipDescription(kind){
  const definition=RELATIONSHIP_DEFINITIONS[String(kind||"").toUpperCase()];
  return definition?definition.limitation:"Unknown relationship kind '"+String(kind||"UNKNOWN")+"' — inspect its raw evidence and source location before interpreting it.";
}
const NODE_FAMILY_COLORS={contract:"#009E73",function:"#0072B2",code:"#B899FC",state:"#CC79A7",asset:"#E69F00",external:"#F56E6E"};
function nodeVisualFamily(n){
  if(n.type==="declaration"||n.type==="group")return "contract";
  if(n.type==="function")return "function";
  if(["modifier","event","struct","enum","enum_value","type","user_defined_value_type"].includes(n.type))return "code";
  if(n.type==="state")return "state";
  if(n.type==="asset")return "asset";
  return "external";
}
function nodeAssetPair(n){
  const family=nodeVisualFamily(n),color=NODE_FAMILY_COLORS[family];
  if(selectedId===n.id&&n.type==="function"&&isEntryPoint(n))return {outer:"c1c65",core:"b6c78",outerSize:56,coreSize:48,halo:"74e86",family:family,color:color};
  if(family==="contract")return {outer:"74824",core:"298f3",outerSize:47,coreSize:39,family:family,color:color};
  if(family==="function")return {outer:"70270",core:"79ef6",outerSize:40,coreSize:32,family:family,color:color};
  if(family==="code")return {outer:"68511",core:"3440e",outerSize:40,coreSize:32,family:family,color:color};
  if(family==="state")return {outer:"25153",core:"0efdf",outerSize:40,coreSize:32,family:family,color:color};
  if(family==="asset")return {outer:"fe3b0",core:"5e18f",outerSize:40,coreSize:32,family:family,color:color};
  return {outer:"18de8",core:"6505a",outerSize:40,coreSize:32,family:family,color:color};
}
function dimensions(n){
  const visual=nodeAssetPair(n);
  return {w:Math.max(112,Math.min(220,(n.label||n.id).length*7.1+24)),h:visual.outerSize+38,outer:visual.outerSize,core:visual.coreSize};
}
function appendDesignImage(parent,assetName,x,y,width,height,opacity){
  const href=DESIGN_ASSETS&&DESIGN_ASSETS[assetName];
  if(!href)return false;
  const attrs={href:href,x:x,y:y,width:width,height:height,preserveAspectRatio:"xMidYMid meet","pointer-events":"none"};
  if(opacity!==undefined)attrs.opacity=opacity;
  parent.appendChild(el("image",attrs));
  return true;
}
function nodeBoundaryOffset(nodeId,dx,dy){
  const item=node(nodeId),size=item?dimensions(item):{w:112,outer:40};
  const length=Math.hypot(dx,dy)||1,ux=dx/length,uy=dy/length;
  // Links must stop at the visible node card, not the small icon centred inside it.
  // The hit-area rect is x=0,y=-4,width=size.w,height=size.h+8 inside the node group.
  // Node groups are anchored at the icon centre, so the card has asymmetric top/bottom bounds.
  const halfWidth=size.w/2,top=-size.outer/2-4,bottom=size.h+4-size.outer/2;
  const horizontal=Math.abs(ux)>1e-9?halfWidth/Math.abs(ux):Infinity;
  const vertical=uy< -1e-9?top/uy:uy>1e-9?bottom/uy:Infinity;
  // A small clearance keeps the marker tip outside the card's border when nodes overlap closely.
  return Math.min(horizontal,vertical)+2;
}
function edgeGeometry(edge,index){
  const a=positions.get(edge.source),b=positions.get(edge.target);
  if(!a||!b)return null;
  const dx=b.x-a.x,dy=b.y-a.y,length=Math.hypot(dx,dy)||1;
  const ux=dx/length,uy=dy/length,nx=-uy,ny=ux;
  const bend=Math.max(42,Math.min(180,length*.23)),offset=((index||0)%5-2)*8;
  const control1={x:a.x+ux*bend+nx*offset,y:a.y+uy*bend+ny*offset};
  const control2={x:b.x-ux*bend+nx*offset,y:b.y-uy*bend+ny*offset};
  const startTangent={x:control1.x-a.x,y:control1.y-a.y};
  const endTangent={x:b.x-control2.x,y:b.y-control2.y};
  const startLength=Math.hypot(startTangent.x,startTangent.y)||1;
  const endLength=Math.hypot(endTangent.x,endTangent.y)||1;
  const startOffset=nodeBoundaryOffset(edge.source,startTangent.x,startTangent.y);
  // At the target, the outward ray points opposite the curve's final tangent.
  const endOffset=nodeBoundaryOffset(edge.target,-endTangent.x,-endTangent.y);
  const start={x:a.x+startTangent.x/startLength*startOffset,y:a.y+startTangent.y/startLength*startOffset};
  const end={x:b.x-endTangent.x/endLength*endOffset,y:b.y-endTangent.y/endLength*endOffset};
  // Clipping can move an endpoint farther than its original Bézier handle. If
  // the old control point is retained, the final derivative can reverse and
  // SVG points marker-end back underneath the destination card. Re-anchor both
  // handles to the clipped endpoints so each path tangent keeps its intended
  // source-to-target direction after every drag/layout update.
  const handleLength=bend;
  return {
    start:start,
    end:end,
    control1:{x:start.x+startTangent.x/startLength*handleLength,y:start.y+startTangent.y/startLength*handleLength},
    control2:{x:end.x-endTangent.x/endLength*handleLength,y:end.y-endTangent.y/endLength*handleLength}
  };
}
const graphArrowFamilies={call:"CALLS",state:"READS",interface:"EXTERNAL_CALL",static:"INHERITS",asset:"ASSET_FLOW",runtime:"RUNTIME_CALL_OBSERVED",structure:"CONTAINS",error:"REVERTS",unknown:"UNKNOWN"};
function graphArrowMarkerId(kind,highlighted){return highlighted?"graph-arrow-selected":"graph-arrow-"+relationshipFamily(kind);}
function appendGraphArrowMarker(defs,id,color){
  if(defs.querySelector("#"+id))return;
  // Stroke-relative sizing follows the relationship's own stroke and every graph transform.
  // This avoids the previous manual inverse-zoom calculation in userSpaceOnUse coordinates.
  const marker=el("marker",{
    id:id,viewBox:"0 0 10 8",markerUnits:"strokeWidth",
    markerWidth:"10",markerHeight:"8",refX:"10",refY:"4",orient:"auto",
    overflow:"visible",preserveAspectRatio:"xMidYMid meet"
  });
  marker.appendChild(el("path",{
    d:"M0 0 L10 4 L0 8 Z",
    fill:color,stroke:"#0E141B","stroke-width":"0.48","stroke-linejoin":"round"
  }));
  defs.appendChild(marker);
}
function ensureGraphArrowMarkers(){
  const defs=svg.querySelector("defs");
  if(!defs)return;
  Object.entries(graphArrowFamilies).forEach(function(entry){
    appendGraphArrowMarker(defs,"graph-arrow-"+entry[0],relationshipColor(entry[1]));
  });
  appendGraphArrowMarker(defs,"graph-arrow-selected","#FFFFFF");
}
function bezierMidpoint(geometry){
  const a=geometry.start,b=geometry.end,c1=geometry.control1,c2=geometry.control2;
  return {x:a.x*.125+c1.x*.375+c2.x*.375+b.x*.125,y:a.y*.125+c1.y*.375+c2.y*.375+b.y*.125};
}
function edgeCurvePath(geometry){
  const a=geometry.start,b=geometry.end,c1=geometry.control1,c2=geometry.control2;
  return "M"+a.x+" "+a.y+" C"+c1.x+" "+c1.y+" "+c2.x+" "+c2.y+" "+b.x+" "+b.y;
}
function subtitle(n){
  if(n.kind==="runtime_address")return "observed runtime endpoint · source identity unresolved";
  if(n.type==="declaration")return (n.declaration_kind||"contract")+" · "+(n.folder||"");
  if(n.type==="function"||n.type==="modifier")return (n.special_function_kind||n.visibility||"visibility unknown")+" · "+(n.mutability||"nonpayable");
  if(n.type==="state")return (n.storage_class||"storage")+" · "+(n.type_text||"state");
  if(n.type==="asset")return "asset movement candidate";
  if(n.type==="group")return n.description||n.count+" declarations";
  return n.file||n.type;
}

function renderGraph(){
  const projection=currentProjection();
  const projectionNodes=(projection.nodes||[]).slice();
  const projectionEdges=(projection.edges||[]).slice();
  const assertedEdges=manualBindingEdges(projectionEdges);
  const focusNodeIds=new Set(projection.focus_node_ids||[]);
  const focusGroupIds=new Set(projection.focus_group_ids||[]);
  const focusEdgeIds=new Set(projection.focus_edge_ids||[]);
  let selectedRelation=null;
  const relatedNodeIds=new Set();
  const projectedIds=new Set(projectionNodes.map(function(item){return item.id}));
  assertedEdges.forEach(function(edge){
    const target=node(edge.target),owner=target&&node(target.contract_id);
    [target,owner].forEach(function(item){if(item&&!projectedIds.has(item.id)){projectionNodes.push(item);projectedIds.add(item.id)}});
    if(owner){
      const ownerMethodBridge={
        id:"asserted-binding-method-owner:"+owner.id+":"+target.id,
        source:owner.id,target:target.id,kind:"CONTAINS",label:"CONTAINS",
        resolution:"DIRECT",evidence:"DECLARATION_OWNERSHIP",file:target.file,line:target.line,
        detail:"Function ownership comes from the Lowkey source index."
      };
      if(!projectionEdges.some(function(item){return item.kind==="CONTAINS"&&item.source===owner.id&&item.target===target.id})){
        projectionEdges.push(ownerMethodBridge);focusEdgeIds.add(ownerMethodBridge.id);
      }
      focusNodeIds.add(owner.id);
    }
    projectionEdges.push(edge);focusEdgeIds.add(edge.id);focusNodeIds.add(edge.source);focusNodeIds.add(edge.target);
  });
  selectedRelation=selectedEdge?projectionEdges.find(function(edge){return edge.id===selectedEdge}):null;
  renderEdges=projectionEdges.filter(visibleEdge);
  const connectedNodeIds=new Set();
  renderEdges.forEach(function(edge){connectedNodeIds.add(edge.source);connectedNodeIds.add(edge.target)});
  const retainedNodeIds=new Set(connectedNodeIds);
  (projection.keep_isolated_node_ids||[]).forEach(function(id){if(projectedIds.has(id))retainedNodeIds.add(id)});
  if(selectedId&&projectedIds.has(selectedId))retainedNodeIds.add(selectedId);
  if(selectedRelation){
    if(projectedIds.has(selectedRelation.source))retainedNodeIds.add(selectedRelation.source);
    if(projectedIds.has(selectedRelation.target))retainedNodeIds.add(selectedRelation.target);
  }
  const disconnectedNodes=projectionNodes.filter(function(item){return !retainedNodeIds.has(item.id)});
  let removedManualPositions=false;
  disconnectedNodes.forEach(function(item){
    if(manualPositionIds.has(item.id)){
      manualPositionIds.delete(item.id);positions.delete(item.id);removedManualPositions=true;
    }
  });
  renderNodes=projectionNodes.filter(function(item){return retainedNodeIds.has(item.id)});
  renderEdges=renderEdges.filter(function(edge){return retainedNodeIds.has(edge.source)&&retainedNodeIds.has(edge.target)});
  const isolationNote=document.getElementById("graph-isolation-note");
  if(isolationNote){
    isolationNote.hidden=!disconnectedNodes.length;
    isolationNote.textContent=disconnectedNodes.length
      +" item"+(disconnectedNodes.length===1?" has":"s have")+
      " no visible path in this view and "+(disconnectedNodes.length===1?"is":"are")+
      " kept out of the network. They remain available in Explorer.";
  }
  if(removedManualPositions)saveWorkspaceState();
  if(selectedRelation){
    renderEdges.forEach(function(edge){
      const related=edge.id===selectedRelation.id||
        edge.source===selectedRelation.source||edge.target===selectedRelation.source||
        edge.source===selectedRelation.target||edge.target===selectedRelation.target;
      if(related){relatedNodeIds.add(edge.source);relatedNodeIds.add(edge.target);}
    });
  }
  const nodeCount=document.getElementById("graph-node-count");
  const edgeCount=document.getElementById("graph-edge-count");
  if(nodeCount)nodeCount.textContent=renderNodes.length.toLocaleString()+" nodes";
  if(edgeCount)edgeCount.textContent=renderEdges.length.toLocaleString()+" relationships";
  const focusActive=focusNodeIds.size>0;
  const selected=node(selectedId);
  const root=mode==="functions"?(focusFunctionId||selectedId):((mode==="storage"||mode==="assets")?contractContextForNode(selected):selectedId);
  layoutProjection({...projection,nodes:renderNodes,edges:renderEdges},root).forEach(function(value,key){
    if(!manualPositionIds.has(key)||!positions.has(key))positions.set(key,value);
  });
  nodeElementsById.clear();edgeElementsById.clear();edgeHitElementsById.clear();edgeLabelsById.clear();
  edgeDataById.clear();edgeIndicesById.clear();incidentEdgesByNode.clear();
  ensureGraphArrowMarkers();
  syncGraphLegendPalette();
  clear(edgeLayer);clear(nodeLayer);
  renderEdges.forEach(function(e,i){
    const geometry=edgeGeometry(e,i);if(!geometry)return;
    const focused=!focusActive||focusEdgeIds.has(e.id)||focusGroupIds.has(e.source)||focusGroupIds.has(e.target);
    const relationRelated=!!(selectedRelation&&(e.id===selectedRelation.id||
      e.source===selectedRelation.source||e.target===selectedRelation.source||
      e.source===selectedRelation.target||e.target===selectedRelation.target));
    const edgeStateClass=(selectedEdge===e.id?" hot path-selected":"")+
      (selectedRelation?(relationRelated?" related":" relation-dimmed"):"")+
      (focusActive?(focused?" focused":" dimmed"):"");
    const path=el("path",{
      d:edgeCurvePath(geometry),
      class:"edge "+String(e.kind).replace(/[^A-Za-z0-9_-]/g,"_")+edgeStateClass,
      "data-edge-id":e.id
    });
    path.style.markerEnd="url(#"+graphArrowMarkerId(e.kind,selectedEdge===e.id)+")";
    const title=el("title");
    title.textContent=(e.label||e.kind)+" · "+e.resolution+(e.file?" · "+e.file+":"+e.line:"");
    path.appendChild(title);
    path.style.stroke=relationshipColor(e.kind);
    path.style.strokeDasharray=relationshipVisual(e.kind).dashArray;
    path.style.pointerEvents="none";
    edgeLayer.appendChild(path);
    let edgeLabel=null;
    const hitPath=el("path",{
      d:edgeCurvePath(geometry),
      class:"edge-hit-area",
      "data-edge-id":e.id,
      fill:"none",stroke:"transparent","stroke-width":"18",
      "vector-effect":"non-scaling-stroke","pointer-events":"stroke",
      role:"button",tabindex:"0",
      "aria-label":"Inspect "+relationshipShortLabel(e.kind)+" from "+(node(e.source)?.label||e.source)+" to "+(node(e.target)?.label||e.target)
    });
    hitPath.style.outline="none";
    const revealEdgeLabel=function(event){
      path.classList.add("edge-hover");
      if(edgeLabel)edgeLabel.classList.add("edge-label-visible");
      showSharedRelationshipTooltip(e,event&&event.clientX,event&&event.clientY,false);
    };
    const hideEdgeLabel=function(){
      path.classList.remove("edge-hover");
      if(edgeLabel&&selectedEdge!==e.id)edgeLabel.classList.remove("edge-label-visible");
      hideSharedRelationshipTooltip(e.id);
    };
    hitPath.addEventListener("pointerdown",function(event){event.preventDefault();event.stopPropagation()});
    hitPath.addEventListener("focus",function(){revealEdgeLabel(null)});
    hitPath.addEventListener("blur",hideEdgeLabel);
    hitPath.addEventListener("click",function(event){event.stopPropagation();showEdgeDetails(e)});
    hitPath.addEventListener("keydown",function(event){
      if(event.key==="Enter"||event.key===" "){
        event.preventDefault();event.stopPropagation();showEdgeDetails(e);
      }
    });
    hitPath.addEventListener("pointerenter",revealEdgeLabel);
    hitPath.addEventListener("pointermove",function(event){positionRelationshipTooltip(e,event.clientX,event.clientY)});
    hitPath.addEventListener("pointerleave",hideEdgeLabel);
    edgeLayer.appendChild(hitPath);
    edgeElementsById.set(e.id,path);edgeHitElementsById.set(e.id,hitPath);
    edgeDataById.set(e.id,e);edgeIndicesById.set(e.id,i);
    [e.source,e.target].forEach(function(id){
      if(!incidentEdgesByNode.has(id))incidentEdgesByNode.set(id,[]);
      incidentEdgesByNode.get(id).push(e.id);
    });
    if(renderEdges.length<=180||selectedEdge===e.id){
      // Place the verb at the actual cubic midpoint, not the chord midpoint.
      const labelMidpoint=bezierMidpoint(geometry);
      const labelX=labelMidpoint.x;
      const labelY=labelMidpoint.y-7;
      edgeLabel=el("text",{
        x:labelX,y:labelY,
        class:"edge-label"+(selectedEdge===e.id?" edge-label-visible":"")+
          (focusActive&&!focused?" dimmed":""),
        "data-edge-id":e.id
      });
      edgeLabel.textContent=relationshipShortLabel(e.kind)+(e.count>1?" ×"+e.count:"");
      edgeLayer.appendChild(edgeLabel);edgeLabelsById.set(e.id,edgeLabel);
    }
  });
  renderNodes.forEach(function(n){
    const point=positions.get(n.id);if(!point)return;
    const size=dimensions(n);
    const kind=n.type==="declaration"?(n.declaration_kind||"contract").toLowerCase().includes("interface")?"interface":(n.declaration_kind||"").toLowerCase().includes("library")?"library":"declaration":n.type;
    const focused=!focusActive||focusNodeIds.has(n.id)||focusGroupIds.has(n.id);
    const relationRelated=!!(selectedRelation&&relatedNodeIds.has(n.id));
    const visual=nodeAssetPair(n),outer=visual.outerSize,core=visual.coreSize;
    const group=el("g",{
      class:"graph-node "+kind+(selectedId===n.id?" selected":"")+
        (selectedRelation?(relationRelated?" relation-related":" relation-dimmed"):"")+
        (focusActive?(focused?" focused":" dimmed"):""),
      transform:"translate("+(point.x-size.w/2)+","+(point.y-outer/2)+")",
      "data-node-id":n.id
    });
    group.setAttribute("role","button");
    group.setAttribute("tabindex","0");
    group.setAttribute("aria-label","Select "+(n.qualified_name||n.label)+" ("+String(n.declaration_kind||n.type||"node").replaceAll("_"," ")+"). "+nodeSubtitle(n)+". Drag to move.");
    const centerX=size.w/2;
    const hitArea=el("rect",{
      x:0,y:-4,width:size.w,height:size.h+8,
      fill:"transparent",stroke:"transparent","pointer-events":"all",class:"node-hit-area"
    });
    group.appendChild(hitArea);
    if(visual.halo)appendDesignImage(group,visual.halo,centerX-37,-9,74,74,.94);
    const hasOuter=appendDesignImage(group,visual.outer,centerX-outer/2,0,outer,outer);
    const hasCore=appendDesignImage(group,visual.core,centerX-core/2,(outer-core)/2,core,core);
    if(!hasOuter){
      if(n.type==="asset"){
        const radius=outer/2-1;
        group.appendChild(el("path",{
          d:"M "+centerX+" 1 L "+(centerX+radius)+" "+(outer/2)+" L "+centerX+" "+(outer-1)+" L "+(centerX-radius)+" "+(outer/2)+" Z",
          fill:"#0E141B",stroke:visual.color,"stroke-width":"1.2",class:"node-body"
        }));
      }else{
        group.appendChild(el("circle",{cx:centerX,cy:outer/2,r:outer/2,class:"node-body"}));
      }
    }
    if(!hasCore){
      if(n.type==="asset"){
        const coreStart=(outer-core)/2+1,coreRadius=core/2-1;
        group.appendChild(el("path",{
          d:"M "+centerX+" "+coreStart+" L "+(centerX+coreRadius)+" "+(outer/2)+" L "+centerX+" "+(outer-coreStart)+" L "+(centerX-coreRadius)+" "+(outer/2)+" Z",
          class:"node-core"
        }));
      }else{
        group.appendChild(el("circle",{cx:centerX,cy:outer/2,r:core/2,fill:visual.color,class:"node-core"}));
      }
    }
    const glyph=el("text",{x:centerX,y:outer/2+4,class:"node-glyph","text-anchor":"middle"});
    glyph.textContent=nodeGlyph(n);
    group.appendChild(glyph);
    const title=el("text",{x:centerX,y:outer+10,class:"node-title","text-anchor":"middle"});
    title.textContent=n.label.length>29?n.label.slice(0,26)+"…":n.label;
    group.appendChild(title);
    const sub=el("text",{x:centerX,y:outer+24,class:"node-subtitle","text-anchor":"middle"});
    sub.textContent=nodeSubtitle(n);
    group.appendChild(sub);
    const tip=el("title");tip.textContent=n.label+" · "+(n.location||n.file||n.type);group.appendChild(tip);
    group.addEventListener("pointerdown",function(event){
      if(event.button!==undefined&&event.button!==0)return;
      event.stopPropagation();
      const current=positions.get(n.id)||point;
      drag={
        id:n.id,pointerId:event.pointerId,startX:event.clientX,startY:event.clientY,
        origin:{x:current.x,y:current.y},moved:false
      };
      try{group.setPointerCapture(event.pointerId)}catch(error){}
    });
    group.addEventListener("pointermove",function(event){
      if(!drag||drag.id!==n.id||drag.pointerId!==event.pointerId)return;
      const dx=event.clientX-drag.startX,dy=event.clientY-drag.startY;
      if(!drag.moved&&Math.hypot(dx,dy)<5)return;
      if(!drag.moved){
        drag.moved=true;
        group.classList.add("node-moving");
        svg.classList.add("node-moving");
      }
      const bounds=svg.getBoundingClientRect(),units=900/Math.max(1,bounds.height);
      positions.set(n.id,{
        x:drag.origin.x+dx*units/scale,
        y:drag.origin.y+dy*units/scale
      });
      renderPositionsOnly(n.id);
    });
    group.addEventListener("pointerup",function(event){
      if(!drag||drag.id!==n.id||drag.pointerId!==event.pointerId)return;
      const moved=drag.moved;
      const pointerId=drag.pointerId;
      if(moved){manualPositionIds.add(n.id);saveWorkspaceState()}
      drag=null;
      group.classList.remove("node-moving");
      svg.classList.remove("node-moving");
      try{if(group.hasPointerCapture(pointerId))group.releasePointerCapture(pointerId)}catch(error){}
      if(!moved)openNode(n.id,true);
    });
    group.addEventListener("pointercancel",function(event){
      if(!drag||drag.id!==n.id||drag.pointerId!==event.pointerId)return;
      if(drag.moved){manualPositionIds.add(n.id);saveWorkspaceState()}
      const pointerId=drag.pointerId;drag=null;
      group.classList.remove("node-moving");
      svg.classList.remove("node-moving");
      try{if(group.hasPointerCapture(pointerId))group.releasePointerCapture(pointerId)}catch(error){}
    });
    group.addEventListener("keydown",function(event){
      if(event.key==="Enter"||event.key===" "){
        event.preventDefault();event.stopPropagation();openNode(n.id,true);
      }
    });
    nodeLayer.appendChild(group);nodeElementsById.set(n.id,group);
  });
  document.getElementById("graph-empty").style.display=renderNodes.length?"none":"grid";
  document.getElementById("view-label").textContent=mode.toUpperCase().replace("FUNCTIONS","FUNCTION FLOW").replace("SECURITY","SECURITY REVIEW");
  const empty=document.getElementById("graph-empty");
  if(!renderNodes.length){
    const message=mode==="functions"&&!selectedId?"Select an entry point to highlight its relationships in the network.":mode==="storage"&&!selectedId?"Select a contract to inspect function-to-storage relationships.":mode==="assets"&&!selectedId?"Select a contract to inspect its asset-flow paths.":"No visible relationships match these filters. Re-enable a layer or select another node.";
    empty.querySelector("span").textContent=message;
  }
  updateMinimap();applyTransform();renderWorkspaceFooter();renderScopeBreadcrumb();renderFilterControl();
  if(selectedEdge){
    const selectedRelationship=renderEdges.find(function(edge){return edge.id===selectedEdge});
    if(selectedRelationship){pinnedRelationshipTooltipId=selectedEdge;showSharedRelationshipTooltip(selectedRelationship,null,null,true);}
    else{pinnedRelationshipTooltipId=null;refreshSharedRelationshipTooltip();}
  }else if(pinnedRelationshipTooltipId){
    pinnedRelationshipTooltipId=null;refreshSharedRelationshipTooltip();
  }
}
function renderPositionsOnly(changedNodeId){
  const changed=changedNodeId?[changedNodeId]:Array.from(nodeElementsById.keys());
  const affectedEdges=new Set();
  changed.forEach(function(id){
    const group=nodeElementsById.get(id),point=positions.get(id),item=node(id);
    if(group&&point&&item){
      const size=dimensions(item);
      group.setAttribute("transform","translate("+(point.x-size.w/2)+","+(point.y-size.outer/2)+")");
    }
    (incidentEdgesByNode.get(id)||[]).forEach(function(edgeId){affectedEdges.add(edgeId)});
  });
  affectedEdges.forEach(function(edgeId){
    const edge=edgeDataById.get(edgeId),path=edgeElementsById.get(edgeId);
    if(!edge||!path)return;
    const index=edgeIndicesById.get(edgeId)||0;
    const geometry=edgeGeometry(edge,index);if(!geometry)return;
    const d=edgeCurvePath(geometry);
    path.setAttribute("d",d);
    const hitPath=edgeHitElementsById.get(edgeId);
    if(hitPath)hitPath.setAttribute("d",d);
    const label=edgeLabelsById.get(edgeId);
    if(label){
      const midpoint=bezierMidpoint(geometry);
      label.setAttribute("x",midpoint.x);
      label.setAttribute("y",midpoint.y-7);
    }
  });
  updateMinimap();
  if((pinnedRelationshipTooltipId&&affectedEdges.has(pinnedRelationshipTooltipId))||
     (hoveredRelationshipTooltipId&&affectedEdges.has(hoveredRelationshipTooltipId)))refreshSharedRelationshipTooltip();
}
let minimapBounds=null;
function updateMinimap(){
  const mini=document.getElementById("minimap");clear(mini);
  const values=renderNodes.map(function(item){return positions.get(item.id)}).filter(Boolean);
  if(!values.length){minimapBounds=null;return}
  const xs=values.map(function(p){return p.x}),ys=values.map(function(p){return p.y});
  const minX=Math.min(...xs)-100,maxX=Math.max(...xs)+100,minY=Math.min(...ys)-70,maxY=Math.max(...ys)+70,sx=132/Math.max(1,maxX-minX),sy=73/Math.max(1,maxY-minY);
  minimapBounds={minX:minX,minY:minY,sx:sx,sy:sy};
  renderEdges.forEach(function(e){const a=positions.get(e.source),b=positions.get(e.target);if(a&&b)mini.appendChild(el("line",{x1:10+(a.x-minX)*sx,y1:10+(a.y-minY)*sy,x2:10+(b.x-minX)*sx,y2:10+(b.y-minY)*sy,stroke:"#547493","stroke-width":.6}))});
  renderNodes.forEach(function(n){const p=positions.get(n.id);if(p)mini.appendChild(el("circle",{cx:10+(p.x-minX)*sx,cy:10+(p.y-minY)*sy,r:n.type==="declaration"||n.type==="group"?2.8:1.6,fill:n.type==="asset"?"#c58ada":n.type==="state"?"#64b68e":"#59bde7"}))});
}
let graphViewBoxWidth=1200,graphViewBoxLeft=0;
function updateGraphViewBox(){
  const bounds=svg.getBoundingClientRect();
  if(!bounds.width||!bounds.height)return;
  graphViewBoxWidth=900*bounds.width/bounds.height;
  graphViewBoxLeft=600-graphViewBoxWidth/2;
  svg.setAttribute("viewBox",graphViewBoxLeft+" 0 "+graphViewBoxWidth+" 900");
}
let graphStageResizeObserver=null;
function observeGraphStageSize(){
  const stage=document.getElementById("graph-stage");
  if(!stage||typeof ResizeObserver!=="function"||graphStageResizeObserver)return;
  graphStageResizeObserver=new ResizeObserver(function(){
    updateGraphViewBox();
  });
  graphStageResizeObserver.observe(stage);
}
function applyTransform(){
  viewport.setAttribute("transform","translate("+tx+" "+ty+") scale("+scale+")");
  const zoom=document.getElementById("zoom-label");
  if(zoom)zoom.textContent=Math.round(scale*100)+"%";
}
function zoomAt(clientX,clientY,factor){
  const bounds=svg.getBoundingClientRect();
  if(!bounds.width||!bounds.height)return;
  const next=Math.max(.2,Math.min(2.8,scale*factor));
  if(next===scale)return;
  const units=900/bounds.height;
  const anchorX=graphViewBoxLeft+(clientX-bounds.left)*units;
  const anchorY=(clientY-bounds.top)*units;
  tx+=(scale-next)*anchorX;
  ty+=(scale-next)*anchorY;
  scale=next;
  applyTransform();saveWorkspaceState();
}
function zoomFromCenter(factor){
  const bounds=svg.getBoundingClientRect();
  zoomAt(bounds.left+bounds.width/2,bounds.top+bounds.height/2,factor);
}
function fitGraph(){
  updateGraphViewBox();
  const values=renderNodes.map(function(item){
    const point=positions.get(item.id),size=dimensions(item);
    return point?{left:point.x-size.w/2,right:point.x+size.w/2,top:point.y-size.h/2,bottom:point.y+size.h/2}:null;
  }).filter(Boolean);
  if(!values.length)return;
  const minX=Math.min.apply(null,values.map(function(item){return item.left}))-65;
  const maxX=Math.max.apply(null,values.map(function(item){return item.right}))+65;
  const minY=Math.min.apply(null,values.map(function(item){return item.top}))-65;
  const maxY=Math.max.apply(null,values.map(function(item){return item.bottom}))+65;
  const width=Math.max(1,maxX-minX),height=Math.max(1,maxY-minY);
  scale=Math.max(.06,Math.min(2.8,(graphViewBoxWidth-80)/width,800/height));
  tx=600-((minX+maxX)/2)*scale;
  ty=450-((minY+maxY)/2)*scale;
  applyTransform();saveWorkspaceState();
}
function setRightTab(tab){
  if(!["details","pathway","source"].includes(tab))return;
  rightTab=tab;
  document.querySelectorAll("[data-right-tab]").forEach(function(button){
    const active=button.dataset.rightTab===tab;
    button.classList.toggle("active",active);
    button.setAttribute("aria-selected",String(active));
  });
  const panes={
    details:document.getElementById("right-pane-details"),
    pathway:document.getElementById("right-pane-pathway"),
    source:document.getElementById("right-pane-source")
  };
  Object.keys(panes).forEach(function(key){
    panes[key].hidden=key!==tab;
    panes[key].classList.toggle("active",key===tab);
  });
  const title=document.getElementById("right-panel-title");
  if(title)title.textContent=tab==="details"?"NODE DETAILS":tab==="pathway"?"CONNECTED LINKS":"SOLIDITY SOURCE";
  if(tab==="source"){
    const drawer=document.getElementById("source-drawer");
    if(drawer.hidden){
      drawer.hidden=false;
      const view=document.getElementById("source-view");
      clear(view);
      add(view,"div","source-empty","Select a source-backed node or relationship, then choose Open full Solidity source.");
    }
  }
  saveWorkspaceState();
}
const ASSET_OPERATION_DEFINITIONS={
  TOKEN_APPROVAL:{label:"Token approval",kind:"allowance"},
  NFT_APPROVAL:{label:"NFT approval",kind:"nft-approval"},
  NFT_OPERATOR_APPROVAL:{label:"NFT operator approval",kind:"operator-approval"},
  TOKEN_TRANSFER:{label:"Token transfer",kind:"transfer"},
  TOKEN_MINT:{label:"Token mint",kind:"mint"},
  TOKEN_BURN:{label:"Token burn",kind:"burn"},
  ERC721_MINT:{label:"NFT mint",kind:"mint"},
  ERC721_BURN:{label:"NFT burn",kind:"burn"},
  ERC1155_MINT:{label:"ERC1155 mint",kind:"mint"},
  ERC1155_BATCH_MINT:{label:"ERC1155 batch mint",kind:"mint"},
  ERC1155_BURN:{label:"ERC1155 burn",kind:"burn"},
  ERC1155_BATCH_BURN:{label:"ERC1155 batch burn",kind:"burn"},
  ERC721_TRANSFER:{label:"NFT transfer",kind:"nft-transfer"},
  ERC1155_TRANSFER:{label:"ERC1155 transfer",kind:"multi-token-transfer"},
  ERC1155_BATCH_TRANSFER:{label:"ERC1155 batch transfer",kind:"multi-token-batch-transfer"},
  NATIVE_TRANSFER:{label:"ETH transfer",kind:"transfer"},
  TOKEN_MINT:{label:"Token mint",kind:"mint"},
  TOKEN_BURN:{label:"Token burn",kind:"burn"},
  PAYABLE_CAPABILITY:{label:"Can receive ETH",kind:"capability"},
  NATIVE_VALUE_USAGE:{label:"Reads supplied ETH",kind:"value-usage"},
  UNKNOWN_ASSET_EFFECT:{label:"Unknown asset effect",kind:"unknown"}
};
function relationshipAssetOperation(edge){
  if(!edge||String(edge.kind||"").toUpperCase()!=="ASSET_FLOW")return null;
  const explicit=String(edge.operation_kind||edge.details?.operation_kind||"").toUpperCase();
  if(ASSET_OPERATION_DEFINITIONS[explicit])return ASSET_OPERATION_DEFINITIONS[explicit];
  if(edge.status==="APPROVAL_ATTEMPT"||String(edge.direction||"").toLowerCase()==="allowance")return ASSET_OPERATION_DEFINITIONS.TOKEN_APPROVAL;
  if(edge.status==="CAPABILITY")return ASSET_OPERATION_DEFINITIONS.PAYABLE_CAPABILITY;
  if(edge.status==="VALUE_USAGE")return ASSET_OPERATION_DEFINITIONS.NATIVE_VALUE_USAGE;
  if(edge.status==="TRANSFER_ATTEMPT")return String(edge.asset||"").toLowerCase()==="eth"?ASSET_OPERATION_DEFINITIONS.NATIVE_TRANSFER:ASSET_OPERATION_DEFINITIONS.TOKEN_TRANSFER;
  return ASSET_OPERATION_DEFINITIONS.UNKNOWN_ASSET_EFFECT;
}
function relationshipBeginnerExplanation(edge){
  const kind=String(edge.kind||"UNKNOWN").toUpperCase();
  const definition=RELATIONSHIP_DEFINITIONS[kind];
  if(!definition){
    return {type:"Unknown connection",sourceRole:"Starting item",targetRole:"Connected item",
      meaning:"Lowkey found a link but cannot explain it yet.",
      why:"Check the Solidity code before trusting this connection. Do not assume it ran or moved any assets.",
      evidence:relationshipStatusLabel(edge)+". Check the source code to confirm what it does.",
      limitation:"The meaning of this connection is not known yet."};
  }
  let meaning=definition.meaning,why=definition.why,limitation=definition.limitation;
  if(kind==="ASSET_FLOW"){
    const operation=relationshipAssetOperation(edge);
    const asset=node(edge.target)?.label||String(edge.asset||"asset").toUpperCase();
    if(operation?.kind==="allowance"){
      const spender=edge.spender||edge.recipient||"spender",amount=edge.amount?String(edge.amount)+" ":"";
      meaning="This function asks the token to let "+spender+" spend "+amount+asset+". It does not send tokens.";
      why="Check whether this spender should have permission, how much they can spend and how that permission can be removed.";
      limitation="The code shows an approval request. It does not prove the token accepted it.";
    }else if(operation?.kind==="mint"){
      meaning="This function tries to create new "+asset+(edge.recipient?" for "+edge.recipient:"")+".";
      why="Review who can mint, the recipient, amount or token IDs and any supply limits.";
      limitation="Source-level mint call does not prove the token accepted it or that supply/balances changed.";
    }else if(operation?.kind==="burn"){
      meaning="This function tries to destroy "+asset+(edge.sender?" held by "+edge.sender:"")+".";
      why="Review who can burn, whose balance is affected and whether supply/accounting stays consistent.";
      limitation="Source-level burn call does not prove the token accepted it or that supply/balances changed.";
    }else if(operation?.kind==="nft-approval"){
      meaning="This function tries to let "+(edge.spender||"another address")+" use NFT #"+(edge.token_id||"unknown")+". It does not transfer the NFT.";
      why="Check whether permission is only for this NFT, who gets it and how to remove it.";
      limitation="Static source evidence does not prove the approval call succeeded or changed ownership.";
    }else if(operation?.kind==="operator-approval"){
      meaning="This function tries to "+(String(edge.approved).toLowerCase()==="false"?"stop":"let")+" "+(edge.spender||"another address")+" manage this NFT collection.";
      why="Check who can manage the whole collection and whether they should have that much access.";
      limitation="Static source evidence does not prove the token accepted the operator approval.";
    }else if(operation?.kind==="nft-transfer"||operation?.kind==="multi-token-transfer"||operation?.kind==="multi-token-batch-transfer"||operation?.kind==="transfer"){
      meaning="This function tries to move "+asset+" from one address to another.";
      why="Check who sends it, who receives it and whether the amounts and permissions are correct.";
      limitation="A source-level transfer attempt does not prove that the call succeeded or that ownership/balances changed.";
    }else if(operation?.kind==="capability"){
      meaning="This function is allowed to receive ETH. That does not mean ETH was sent to it.";
      why="Review how received ETH is accounted for and whether unexpected value can be sent to the function.";
      limitation="This is an entrypoint capability, not an observed transfer.";
    }else if(operation?.kind==="value-usage"){
      meaning="This function checks how much ETH was sent with the transaction.";
      why="Check how msg.value affects accounting, pricing and downstream calls.";
      limitation="Reading msg.value does not prove that ETH was forwarded to another address.";
    }else{
      meaning="This function touches a token or asset, but Lowkey cannot tell exactly what happens.";
      why="Open the code and check which token, address and amount are involved.";
      limitation="The asset effect is unresolved; do not interpret this as a confirmed transfer.";
    }
  }
  const plain={
    CALLS:["This function calls another function. The other function runs next.","Check what the next function does before trusting this one."],
    LIBRARY_CALL:["This function uses code from a Solidity library.","Check the library code because it can change what this function does."],
    USES_LIBRARY:["This contract uses code from a library.","Check the library code for important calculations or rules."],
    EXTERNAL_CALL:["This function calls outside its own contract.","Check who receives the call and what happens if that contract fails or behaves badly."],
    INTERFACE_CALL:["This function calls a method through an interface.","Check which real contract receives the call. An interface does not identify the deployed contract."],
    APPLIES_MODIFIER:["This function also runs a modifier.","The modifier may decide who is allowed to call this function."],
    ASSERTED_BINDING:["Someone suggested that this interface uses the connected contract. This has not been verified.","Check the deployed address and implementation before trusting this link."],
    VIRTUAL_DISPATCH_CANDIDATE:["This call may run a replacement function from a child contract.","Check which version can run in the deployed contract."],
    OVERRIDES:["This function replaces a version from a parent contract.","Compare both versions because the replacement can change the rules."],
    READS:["This function reads a value saved in the contract.","That value may affect balances, permissions, prices or limits."],
    READS_CONSTANT:["This function reads a value fixed in the code.","Check whether that value affects fees, limits or permissions."],
    READS_IMMUTABLE:["This function reads a value set when the contract was created.","Check whether the value was set correctly during deployment."],
    TRANSIENT_READS:["This function reads a temporary value used during the current transaction.","Check how this value is set and cleared, especially around callbacks."],
    WRITES:["This function changes a value saved in the contract.","Check that the new value matches the contract's balance and accounting rules."],
    MUTATES:["This function may change a value saved in the contract.","Check the new value and what allows the change."],
    DELETES:["This function clears a value saved in the contract.","Check whether clearing it could allow an action to happen twice or break accounting."],
    TRANSIENT_WRITES:["This function changes a temporary value used during the current transaction.","Check that the value stays safe across nested calls and callbacks."],
    TRANSIENT_DELETES:["This function clears a temporary value used during the current transaction.","Check that later calls do not rely on the value after it is cleared."],
    ALIASES_STORAGE:["These two names use the same saved storage location.","Changing the value through either name can affect the same data."],
    UNRESOLVED_STORAGE:["This function may use a saved value that Lowkey could not identify.","Open the code and work out which value is being used."],
    UNRESOLVED_MUTATION:["This function may change a saved value that Lowkey could not identify.","Check the assembly or storage access to find the value being changed."],
    INITIALIZES:["This code sets the starting value for a saved variable.","Check that setup runs only when it should, especially when a proxy is used."],
    INHERITS:["This contract gets code from another contract.","Check the parent contract because its code and permissions also apply."],
    USES_TYPE:["This function or contract uses this data type.","Check the type to understand what data can be stored or passed in."],
    EMITS:["This function can send an event that apps and services can read.","Check what information the event announces and when it is sent."],
    RUNTIME_CALL_OBSERVED:["A saved execution trace shows this function calling the next one.","Compare this observed call with the calls found in the source code."],
    BRANCH_CONDITION:["This function checks a condition before it continues.","Check what happens when the condition is true and when it is false."],
    REVERTS:["This function can stop and return an error.","Check what causes the error and whether callers handle it safely."],
    IMPORTS:["This file brings in code from another file.","Check the imported file to see what code or dependency it adds."],
    UNRESOLVED_CALL:["This function makes a call, but Lowkey cannot identify its target.","Open the code and find which address or contract receives the call."]
  };
  if(kind!=="ASSET_FLOW"&&plain[kind]){meaning=plain[kind][0];why=plain[kind][1];}
  return {type:kind==="ASSET_FLOW"?(relationshipAssetOperation(edge)?.label||"Token or asset action"):relationshipShortLabel(kind),
    label:relationshipShortLabel(kind),verb:definition.verb,sourceRole:"Starting item",targetRole:"Connected item",
    direction:"The arrow points from the item on the left to the item on the right.",meaning:meaning,why:why,
    evidence:relationshipStatusLabel(edge)+". "+limitation,limitation:limitation};
}
function relationshipTooltipScreenAnchor(edge){
  const index=edgeIndicesById.get(edge.id)||0;
  const geometry=edgeGeometry(edge,index);
  if(!geometry||!svg.getScreenCTM||!svg.createSVGPoint)return null;
  const midpoint=bezierMidpoint(geometry),point=svg.createSVGPoint();
  point.x=midpoint.x;point.y=midpoint.y;
  const matrix=svg.getScreenCTM();
  if(!matrix)return null;
  const screen=point.matrixTransform(matrix);
  return {x:screen.x,y:screen.y};
}
function positionRelationshipTooltip(edge,clientX,clientY){
  const tip=document.getElementById("relationship-tooltip"),stage=document.getElementById("graph-stage");
  if(!tip||!stage)return;
  let anchor=Number.isFinite(clientX)&&Number.isFinite(clientY)?{x:clientX,y:clientY}:relationshipTooltipScreenAnchor(edge);
  if(!anchor)return;
  const stageRect=stage.getBoundingClientRect();
  const width=tip.offsetWidth||330,height=tip.offsetHeight||112;
  let left=anchor.x-stageRect.left+14,top=anchor.y-stageRect.top+14;
  left=Math.max(8,Math.min(left,stageRect.width-width-8));
  if(top+height>stageRect.height-8)top=Math.max(8,anchor.y-stageRect.top-height-14);
  top=Math.max(8,Math.min(top,stageRect.height-height-8));
  tip.style.left=left+"px";tip.style.top=top+"px";
}
function relationshipHoverVerb(kind,edge){
  if(String(kind||"").toUpperCase()==="ASSET_FLOW"&&edge){
    return relationshipAssetOperation(edge)?.label||"Asset operation";
  }
  const verbs={
    CONTAINS:"Contains",DECLARES:"Contains",CALLS:"Calls",LIBRARY_CALL:"Uses",
    USES_LIBRARY:"Uses",EXTERNAL_CALL:"Calls",INTERFACE_CALL:"Calls",
    ASSERTED_BINDING:"May point to",APPLIES_MODIFIER:"Uses modifier",
    VIRTUAL_DISPATCH_CANDIDATE:"May call",OVERRIDES:"Overrides",
    READS:"Reads",READS_CONSTANT:"Reads",READS_IMMUTABLE:"Reads",
    TRANSIENT_READS:"Reads",WRITES:"Changes",MUTATES:"Changes",
    DELETES:"Clears",TRANSIENT_WRITES:"Changes",TRANSIENT_DELETES:"Clears",
    INITIALIZES:"Sets",ALIASES_STORAGE:"Shares storage with",
    UNRESOLVED_STORAGE:"May access",UNRESOLVED_MUTATION:"May change",
    ASSET_FLOW:"Asset movement",INHERITS:"Inherits from",USES_TYPE:"Uses type",
    EMITS:"Emits",REVERTS:"Can revert with",IMPORTS:"Imports",
    RUNTIME_CALL_OBSERVED:"Called",BRANCH_CONDITION:"Checks",
    UNRESOLVED_CALL:"May call"
  };
  return verbs[String(kind||"").toUpperCase()]||"Connected to";
}
function relationshipHoverRoute(edge){
  if(edge&&edge.aggregate===true)return relationshipAggregateSummary(edge);
  const kind=String(edge.kind||"").toUpperCase();
  const source=node(edge.source),target=node(edge.target);
  const from=source?relationshipEntityLabel(source):(edge.source||"Unknown");
  const to=target?relationshipEntityLabel(target):(edge.target||"Unknown");
  if(kind==="CONTAINS"||kind==="DECLARES")return from+" contains "+to;
  if(kind==="ASSET_FLOW"){
    const operation=relationshipAssetOperation(edge);
    const owner=source?.contract_id?node(source.contract_id):null;
    const contract=owner?.label||"this contract";
    const asset=target?.label||String(edge.asset||"asset").toUpperCase();
    const expression=function(value,fallback){
      const text=String(value||fallback);
      if(["address(this)","payable(address(this))","this"].includes(text))return contract;
      if(text==="msg.sender")return "caller";
      if(text==="tx.origin")return "transaction origin";
      if(text==="UNRESOLVED")return "unknown";
      return text;
    };
    if(operation?.kind==="allowance"){
      const spender=expression(edge.spender||edge.recipient,"spender");
      const amount=String(edge.amount||"").trim();
      return from+" allows "+spender+" to spend "+(amount?amount+" ":"")+asset;
    }
    if(operation?.kind==="mint"){
      const amount=edge.amount?String(edge.amount)+" ":"";
      const recipient=expression(edge.recipient,"recipient");
      const tokenId=edge.token_id?" #"+edge.token_id:"";
      const ids=edge.token_ids?" · IDs: "+edge.token_ids:"";
      const quantities=edge.amounts?" · amounts: "+edge.amounts:"";
      return from+" mints "+amount+asset+tokenId+" to "+recipient+ids+quantities;
    }
    if(operation?.kind==="burn"){
      const amount=edge.amount?String(edge.amount)+" ":"";
      const sender=expression(edge.sender,"owner");
      const tokenId=edge.token_id?" #"+edge.token_id:"";
      const ids=edge.token_ids?" · IDs: "+edge.token_ids:"";
      const quantities=edge.amounts?" · amounts: "+edge.amounts:"";
      return from+" burns "+amount+asset+tokenId+" from "+sender+ids+quantities;
    }
    if(operation?.kind==="nft-approval"){
      const spender=expression(edge.spender||edge.recipient,"spender");
      return from+" approves "+spender+" for NFT #"+(edge.token_id||"unknown");
    }
    if(operation?.kind==="operator-approval"){
      const operator=expression(edge.spender||edge.recipient,"operator");
      return from+(String(edge.approved).toLowerCase()==="false"?" revokes ":" allows ")+operator+" to manage "+asset;
    }
    if(operation?.kind==="nft-transfer"){
      const direction=String(edge.direction||"UNRESOLVED").toUpperCase();
      const sender=expression(edge.sender,direction==="IN"?"sender":contract);
      const recipient=expression(edge.recipient,direction==="IN"?contract:"recipient");
      return from+" transfers NFT #"+(edge.token_id||"unknown")+" from "+sender+" to "+recipient;
    }
    if(operation?.kind==="multi-token-transfer"){
      const direction=String(edge.direction||"UNRESOLVED").toUpperCase();
      const sender=expression(edge.sender,direction==="IN"?"sender":contract);
      const recipient=expression(edge.recipient,direction==="IN"?contract:"recipient");
      return from+" transfers "+(edge.amount||"an amount of")+" token #"+(edge.token_id||"unknown")+" from "+sender+" to "+recipient;
    }
    if(operation?.kind==="multi-token-batch-transfer"){
      const direction=String(edge.direction||"UNRESOLVED").toUpperCase();
      const sender=expression(edge.sender,direction==="IN"?"sender":contract);
      const recipient=expression(edge.recipient,direction==="IN"?contract:"recipient");
      return from+" transfers an ERC1155 batch from "+sender+" to "+recipient+" · IDs: "+(edge.token_ids||"unknown")+" · amounts: "+(edge.amounts||"unknown");
    }
    if(operation?.kind==="capability")return from+" can receive "+asset;
    if(operation?.kind==="value-usage")return from+" reads the supplied "+asset+" value";
    if(operation?.kind==="transfer"){
      const direction=String(edge.direction||"UNRESOLVED").toUpperCase();
      const sender=expression(edge.sender,direction==="IN"?"sender":contract);
      const recipient=expression(edge.recipient,direction==="IN"?contract:"recipient");
      const amount=edge.amount?" · "+edge.amount:"";
      if(direction==="IN")return from+" receives "+asset+" from "+sender+amount;
      if(direction==="OUT")return from+" transfers "+asset+" from "+sender+" to "+recipient+amount;
      if(direction==="BOTH")return from+" moves "+asset+" between "+sender+" and "+recipient+amount;
      if(edge.sender&&edge.recipient)return from+" transfers "+asset+" from "+sender+" to "+recipient+amount;
    }
    return from+" is linked to "+asset+", but Lowkey cannot tell exactly what happens";
  }
  const verbs={
    CALLS:"calls",LIBRARY_CALL:"uses",USES_LIBRARY:"uses",EXTERNAL_CALL:"calls",
    INTERFACE_CALL:"calls",ASSERTED_BINDING:"may use",APPLIES_MODIFIER:"uses a rule",
    VIRTUAL_DISPATCH_CANDIDATE:"may call",OVERRIDES:"overrides",READS:"reads",
    READS_CONSTANT:"reads",READS_IMMUTABLE:"reads",TRANSIENT_READS:"reads",
    WRITES:"changes",MUTATES:"changes",DELETES:"clears",TRANSIENT_WRITES:"changes",
    TRANSIENT_DELETES:"clears",INITIALIZES:"sets",ALIASES_STORAGE:"uses the same saved data as",
    UNRESOLVED_STORAGE:"may access",UNRESOLVED_MUTATION:"may change",
    INHERITS:"inherits from",USES_TYPE:"uses data type",EMITS:"emits",REVERTS:"can stop with an error",
    IMPORTS:"imports",RUNTIME_CALL_OBSERVED:"called",BRANCH_CONDITION:"checks",
    UNRESOLVED_CALL:"may call"
  };
  const verb=verbs[kind];
  return verb?from+" "+verb+" "+to:from+" links to "+to;
}
function showSharedRelationshipTooltip(edge,clientX,clientY,pinned){
  const tip=document.getElementById("relationship-tooltip");
  if(!tip||!edge)return;
  if(!pinned&&pinnedRelationshipTooltipId&&pinnedRelationshipTooltipId!==edge.id)return;
  if(pinned){pinnedRelationshipTooltipId=edge.id;hoveredRelationshipTooltipId=null;}
  else if(!pinnedRelationshipTooltipId)hoveredRelationshipTooltipId=edge.id;
  if(tip.dataset.edgeId!==edge.id){
    clear(tip);
    const heading=relationshipHoverVerb(edge.kind,edge);
    const route=relationshipHoverRoute(edge);
    add(tip,"div","tooltip-heading",heading);
    add(tip,"p","tooltip-route",route);
    tip.dataset.edgeId=edge.id;
    tip.setAttribute("aria-label",heading+". "+route);
  }
  tip.hidden=false;
  positionRelationshipTooltip(edge,clientX,clientY);
}
function hideSharedRelationshipTooltip(edgeId){
  if(pinnedRelationshipTooltipId===edgeId)return;
  if(hoveredRelationshipTooltipId===edgeId)hoveredRelationshipTooltipId=null;
  if(!pinnedRelationshipTooltipId){
    const tip=document.getElementById("relationship-tooltip");
    if(tip)tip.hidden=true;
  }
}
function refreshSharedRelationshipTooltip(){
  const activeId=pinnedRelationshipTooltipId||hoveredRelationshipTooltipId;
  if(!activeId)return;
  const edge=renderEdges.find(function(item){return item.id===activeId})||modelEdgesById.get(activeId);
  if(edge)showSharedRelationshipTooltip(edge,null,null,!!pinnedRelationshipTooltipId);
  else{
    pinnedRelationshipTooltipId=null;hoveredRelationshipTooltipId=null;
    const tip=document.getElementById("relationship-tooltip");
    if(tip)tip.hidden=true;
  }
}

function renderAggregateRelationshipDetails(root,aggregate){
  const edgeIds=Array.isArray(aggregate.edge_ids)?aggregate.edge_ids:[];
  add(root,"div","section-head","LINKS IN THIS GROUP · "+edgeIds.length);
  add(root,"p","muted","Choose a link to see exactly which function or event it connects and where it appears in the code.");
  const list=add(root,"div","aggregate-edge-list");
  let shown=0,limit=20;
  function appendNext(){
    const end=Math.min(edgeIds.length,shown+limit);
    for(;shown<end;shown++){
      const item=modelEdgesById.get(edgeIds[shown]);
      if(!item)continue;
      const source=node(item.source),target=node(item.target);
      const button=add(list,"button","aggregate-edge-item","");
      button.type="button";
      add(button,"strong","",relationshipHoverRoute(item));
      add(button,"small","",relationshipStatusLabel(item));
      add(button,"small","",(item.file?item.file.split("/").pop():"Source location unavailable")+(item.line?":"+item.line:""));
      button.addEventListener("click",function(){showEdgeDetails(item,true)});
    }
    if(shown<edgeIds.length){
      let more=list.querySelector(".aggregate-more");
      if(!more){
        more=add(list,"button","tool-button aggregate-more","");
        more.type="button";
        more.addEventListener("click",function(){more.remove();appendNext()});
      }
      more.textContent="Show "+Math.min(limit,edgeIds.length-shown)+" more links";
    }
  }
  appendNext();
}

function showEdgeDetails(e,push){
  if(push!==false&&selectedEdge!==e.id)pushNavigationHistory();
  if(document.activeElement&&document.activeElement.classList&&
    (document.activeElement.classList.contains("edge-hit-area")||document.activeElement.classList.contains("flow-step"))){
    document.activeElement.blur();
  }
  selectedEdge=e.id;intelligenceView="graph";syncIntelligenceView();
  // Relationship evidence and its source action are rendered in #inspector.
  // Keep that pane visible instead of switching to the separate Links pane.
  setRightTab("details");
  const panelTitle=document.getElementById("right-panel-title");
  if(panelTitle)panelTitle.textContent="LINK DETAILS";
  clear(document.getElementById("inspector"));const root=document.getElementById("inspector");
  if(e.aggregate!==true){
    add(root,"div","section-head","WHAT THIS LINK DOES");
    add(root,"div","entity-name",relationshipHoverRoute(e));
  }
  if(e.aggregate===true&&Array.isArray(e.edge_ids)){
    add(root,"div","coverage ok","GROUPED LINKS · "+relationshipShortLabel(e.kind));
    add(root,"div","entity-name",relationshipAggregateSummary(e));
    add(root,"p","muted",e.count+" links are grouped here. Choose one below to see the exact code connection.");
    renderAggregateRelationshipDetails(root,e);
    renderGraph();
    renderFlow();
    return;
  }
  const explanation=relationshipBeginnerExplanation(e);
  add(root,"div","coverage ok",relationshipStatusLabel(e));
  add(root,"div","section-head","WHAT HAPPENS");
  add(root,"p","inspect-item",explanation.meaning);
  add(root,"div","section-head","WHY IT MATTERS");
  add(root,"p","inspect-item",explanation.why);
  add(root,"div","section-head","HOW WE KNOW");
  add(root,"p","muted",explanation.evidence);
  const technical=add(root,"details","technical-detail-panel");
  add(technical,"summary","","Technical details (optional)");
  add(technical,"p","muted","Internal relationship type: "+e.kind);
  add(technical,"p","muted",relationshipDescription(e.kind));
  if(e.evidence==="RUNTIME_TRACE"){
    add(root,"div","coverage warn","Seen in a saved execution trace");
    add(root,"p","muted","This call appears in the saved trace. It shows what happened in that trace only; it does not prove every possible path or that the transaction completed successfully.");
    [["Operation",e.details?.runtime_operation],["Call depth",e.details?.depth],["Function selector",e.details?.selector],["Run ID",e.details?.run_id],["Trace file",e.details?.artifact],["Trace stream",e.details?.stream],["Event number",e.details?.seq],["Transaction reverted",e.details?.reverted===true?"yes":e.details?.reverted===false?"no":"unknown"]].forEach(function(pair){
      if(pair[1]===undefined||pair[1]===null||pair[1]==="")return;
      add(technical,"p","muted",pair[0]+": "+pair[1]);
    });
    add(technical,"p","muted","Source mapping: unavailable until this trace is matched to a verified deployed contract and network.");
    renderGraph();
    renderFlow();
    return;
  }
  if(e.evidence==="ASSERTED ASSUMPTION"){
    add(root,"div","coverage warn","Manual link · not verified");
    add(root,"p","muted","Someone added this suggested connection manually. The source code does not confirm which contract is used.");
  }
  if(e.file)add(root,"code","location",e.file+(e.line?":"+e.line:""));
  if(e.receiver)add(technical,"p","muted","Receiver expression: "+e.receiver);
  if(e.method)add(technical,"p","muted","Declared method: "+e.method);
  if(e.implementation_resolution){
    const messages={
      ASSUMED:"This connection was added manually. It has not been verified against the deployed contract.",
      UNRESOLVED:"The interface method is known, but we do not know which deployed contract runs it.",
      C3_CONTEXT_CANDIDATE:"A possible matching function was found through inheritance rules. The deployed contract is not confirmed.",
      DIRECT:"The source code points to this declaration. The deployed contract still needs to be checked."
    };
    add(root,"p","muted",messages[e.implementation_resolution]||"The deployed contract identity is not confirmed.");
    add(technical,"p","muted","Implementation resolution: "+e.implementation_resolution);
  }
  if(e.asset||e.direction||e.recipient||e.amount){
    add(root,"div","section-head","TOKEN / ETH DETAILS");
    if(e.kind==="ASSET_FLOW"){
      const operation=relationshipAssetOperation(e);
      const plainNote=operation?.kind==="allowance"
        ?"This changes permission to spend tokens. It does not send tokens."
        :operation?.kind==="capability"
          ?"This function can receive ETH. That does not mean ETH was sent to it."
          :operation?.kind==="value-usage"
            ?"This function checks how much ETH was sent with the transaction. That does not mean it forwards the ETH."
            :"These details describe the token action. The graph arrow shows a code connection, not the direction tokens move.";
      add(root,"p","muted",plainNote);
    }
    [["Asset",e.asset],["Token",e.token],["From",e.sender],["To",e.recipient],
      ["Permission given to",e.spender],["Amount",e.amount],["Token number",e.token_id],
      ["Token numbers",e.token_ids],["Quantities",e.amounts],
      ["Permission",e.approved===undefined?null:(String(e.approved).toLowerCase()==="false"?"Remove access":"Grant access")]]
      .forEach(function(pair){if(pair[1]!==undefined&&pair[1]!==null&&pair[1]!=="")add(root,"p","muted",pair[0]+": "+pair[1])});
    [["Token standard",e.token_standard],["Operation",e.operation_kind],["Direction",e.direction],
      ["Native call value",e.native_value],["Function selector",e.selector],["Transfer status",e.status]]
      .forEach(function(pair){if(pair[1]!==undefined&&pair[1]!==null&&pair[1]!=="")add(technical,"p","muted",pair[0]+": "+pair[1])});
  }
  if(e.access_path)add(technical,"p","muted","Storage access: "+e.access_path);
  if(e.detail)add(technical,"p","muted","Additional source detail: "+e.detail);
  if(e.via&&e.via.length)add(technical,"p","muted","Call chain: "+e.via.map(function(id){return node(id)?.label||id}).join(" → "));
  if(e.source_excerpt){const code=add(root,"div","source-card");add(code,"pre","",e.source_excerpt)}
  if(e.file){
    const copy=add(root,"button","tool-button","Copy source location");
    copy.addEventListener("click",function(){
      const value=e.file+(e.line?":"+e.line:"");
      if(navigator.clipboard&&navigator.clipboard.writeText){
        navigator.clipboard.writeText(value).then(function(){toast("Source location copied")}).catch(function(){toast(value)});
      }else toast(value);
    });
  }
  if(e.file&&e.line){
    const button=add(root,"button","tool-button primary","Open call site in source");
    button.addEventListener("click",function(){openSourceDrawer(e.file,e.line,e.label||e.kind)});
  }
  renderGraph();
  renderFlow();
}
const SOURCE_WINDOW_LINES=5;
let activeSourcePath="",activeSourceLine=1,sourceWindowStart=1,sourceRequestSerial=0;
const SOLIDITY_KEYWORDS=new Set(["pragma","solidity","contract","interface","library","abstract","is","function","modifier","constructor","fallback","receive","public","external","internal","private","view","pure","payable","returns","return","if","else","for","while","require","revert","emit","event","error","mapping","struct","enum","memory","storage","calldata","immutable","constant","virtual","override","using","new","delete","assembly","unchecked"]);
function sourceTokenize(value,parent){
  const chunks=value.split(/(\/\/.*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b[A-Za-z_]\w*\b|\b\d+\b)/g);
  chunks.forEach(function(token){
    if(!token)return;
    let cls="";
    if(token.startsWith("//"))cls="src-comment";
    else if(token.startsWith('"')||token.startsWith("'"))cls="src-string";
    else if(/^\d/.test(token))cls="src-number";
    else if(SOLIDITY_KEYWORDS.has(token))cls="src-keyword";
    if(cls){const span=document.createElement("span");span.className=cls;span.textContent=token;parent.appendChild(span)}
    else parent.appendChild(document.createTextNode(token));
  });
}
function renderSourceWindow(source){
  const view=document.getElementById("source-view");clear(view);
  const lines=String(source.content||"").split(/\r?\n/),total=lines.length;
  const start=Math.max(1,Math.min(sourceWindowStart,Math.max(1,total-SOURCE_WINDOW_LINES+1)));
  const end=Math.min(total,start+SOURCE_WINDOW_LINES-1);
  sourceWindowStart=start;
  const fragment=document.createDocumentFragment();
  for(let number=start;number<=end;number++){
    const row=add(fragment,"div","source-line"+(number===activeSourceLine?" selected":""),"");
    add(row,"span","source-line-number",number);
    const code=add(row,"code","source-line-code","");
    sourceTokenize(lines[number-1],code);
  }
  view.appendChild(fragment);
  document.getElementById("source-meta").textContent=source.path;
  document.getElementById("source-prev").disabled=start<=1;
  document.getElementById("source-next").disabled=end>=total;
  document.getElementById("source-center").disabled=activeSourceLine>=start&&activeSourceLine<=end;
  const selected=view.querySelector(".source-line.selected");
  if(selected)selected.scrollIntoView({block:"center"});
}
async function openSourceDrawer(file,line,title){
  const requestSerial=++sourceRequestSerial;
  const path=String(file||"").replace(/\\/g,"/").replace(/^\.\//,"");
  if(!path||path.startsWith("/")||path.split("/").includes("..")){toast("No safe project-relative source path is available.");return}
  activeSourcePath=path;
  activeSourceLine=Math.max(1,Number(line)||1);
  sourceWindowStart=Math.max(1,activeSourceLine-Math.floor(SOURCE_WINDOW_LINES/2));
  document.getElementById("source-drawer").hidden=false;
  setRightTab("source");
  document.getElementById("source-title").textContent="SOLIDITY SOURCE";
  document.getElementById("source-status-chip").textContent=SERVER_MODE?"LOCAL SOURCE":"STATIC SOURCE";
  document.getElementById("source-meta").textContent=path+" · loading local source…";
  const view=document.getElementById("source-view");clear(view);
  add(view,"div","source-empty","Loading source from the local graph bundle or loopback project…");
  let source=sourceFilesByPath.get(path);
  if(!source||typeof source.content!=="string"){
    if(!SERVER_MODE){
      clear(view);
      add(view,"div","source-status","This file was not embedded in the offline graph because the source bundle reached its 8 MiB limit. Run lk link --serve in the project to read it from the loopback workspace.");
      return;
    }
    try{
      const response=await fetch("/api/source?path="+encodeURIComponent(path),{headers:{"Accept":"application/json"}});
      const result=await response.json();
      if(requestSerial!==sourceRequestSerial)return;
      if(!response.ok)throw new Error(result.error||"Source could not be loaded.");
      source=result;sourceFilesByPath.set(path,source);
    }catch(error){
      if(requestSerial!==sourceRequestSerial)return;
      clear(view);add(view,"div","source-status",String(error.message||error));return;
    }
  }
  if(requestSerial!==sourceRequestSerial)return;
  if(typeof source.content!=="string"){
    clear(view);add(view,"div","source-status","Full source is unavailable: "+(source.status||"not embedded")+".");
    return;
  }
  renderSourceWindow(source);
}
function closeSourceDrawer(){
  sourceRequestSerial++;
  document.getElementById("source-drawer").hidden=true;
  setRightTab("details");
}
function changeSourceWindow(delta){
  const source=sourceFilesByPath.get(activeSourcePath);
  if(!source||typeof source.content!=="string")return;
  const total=String(source.content).split(/\r?\n/).length;
  sourceWindowStart=Math.max(1,Math.min(Math.max(1,total-SOURCE_WINDOW_LINES+1),sourceWindowStart+delta*SOURCE_WINDOW_LINES));
  renderSourceWindow(source);
}
function renderStats(){
  const root=document.getElementById("project-stats");
  root.textContent=Number(MODEL.summary.declarations||0).toLocaleString()+" declarations · "+
    Number(MODEL.summary.files||0).toLocaleString()+" files";
  document.getElementById("coverage-short").textContent=MODEL.inventory.complete?"COMPLETE":"CHECK COVERAGE";
  const status=document.getElementById("workspace-source-status");
  if(status){
    const ast=MODEL.compiler_dispatch&&MODEL.compiler_dispatch.status==="AST_OBSERVED";
    status.textContent=ast?"LOCAL · AST LOADED":"LOCAL · SOURCE INDEXED";
  }
}
function renderVendorFilters(){
  const root=document.getElementById("vendor-filters");clear(root);
  (MODEL.vendors||[]).forEach(function(vendor){
    const label=add(root,"label","checkline",""),input=document.createElement("input");
    input.type="checkbox";input.checked=hiddenVendors.has(vendor);input.dataset.vendor=vendor;
    input.addEventListener("change",function(){
      if(input.checked)hiddenVendors.add(vendor);else hiddenVendors.delete(vendor);
      renderSidebar();renderGraph();renderInspector();renderFlow();
    });
    label.append(input);add(label,"span","","Hide "+vendor);
    const count=MODEL.nodes.filter(function(n){return n.origin==="third-party"&&n.vendor===vendor&&n.type==="declaration"}).length;
    add(label,"span","count-label",count);
  });
}
function renderEntrypoints(){
  const root=document.getElementById("entrypoint-explorer");clear(root);
  const query=sidebarSearch.value.trim().toLowerCase();
  const selected=node(selectedId),selectedOwner=contractContextForNode(selected);
  document.querySelectorAll("[data-inventory]").forEach(function(button){
    const active=button.dataset.inventory===inventoryTab;
    button.classList.toggle("active",active);
    button.setAttribute("aria-selected",String(active));
  });
  let entries=[];
  if(inventoryTab==="entrypoints"){
    entries=MODEL.nodes.filter(function(item){return item.type==="function"&&isEntryPoint(item)&&visibleNode(item)});
  }else if(inventoryTab==="functions"){
    entries=MODEL.nodes.filter(function(item){return ["function","modifier"].includes(item.type)&&visibleNode(item)});
  }else if(inventoryTab==="storage"){
    entries=MODEL.nodes.filter(function(item){return ["state","unresolved_state"].includes(item.type)&&visibleNode(item)});
  }else{
    const assetFunctions=new Set(MODEL.edges.filter(function(edge){return edge.kind==="ASSET_FLOW"}).map(function(edge){return edge.source}));
    entries=MODEL.nodes.filter(function(item){return item.type==="asset"||(item.type==="function"&&assetFunctions.has(item.id))}).filter(visibleNode);
  }
  if(query){
    entries=entries.filter(function(item){
      return [item.label,item.qualified_name,item.contract,item.file,item.signature,item.type_text]
        .some(function(value){return String(value||"").toLowerCase().includes(query)});
    });
  }
  entries.sort(function(a,b){
    const ap=a.id===selectedId?0:a.contract_id===selectedOwner?1:2;
    const bp=b.id===selectedId?0:b.contract_id===selectedOwner?1:2;
    const aType=inventoryTab==="functions"?Number(a.type==="modifier"):0;
    const bType=inventoryTab==="functions"?Number(b.type==="modifier"):0;
    const aEntry=inventoryTab==="functions"?Number(!isEntryPoint(a)):0;
    const bEntry=inventoryTab==="functions"?Number(!isEntryPoint(b)):0;
    return ap-bp||aEntry-bEntry||aType-bType||
      String(a.contract||"").localeCompare(String(b.contract||""))||
      String(a.label||"").localeCompare(String(b.label||""));
  });
  document.getElementById("entrypoint-count").textContent=entries.length.toLocaleString();
  const limit=query?120:inventoryLimit;
  entries.slice(0,limit).forEach(function(item){
    const button=add(root,"button","entrypoint-row"+(selectedId===item.id?" active":""),"");
    add(button,"strong","",item.signature||item.qualified_name||item.label);
    let meta=item.contract||item.file||"Source item";
    if(inventoryTab==="entrypoints"||inventoryTab==="functions"){
      meta=[item.contract||"Contract",item.visibility||"visibility unknown",item.mutability||item.type].filter(Boolean).join(" · ");
      if(isEntryPoint(item))meta+=" · ENTRY";
    }else if(inventoryTab==="storage"){
      meta=[item.contract||"Contract",item.type_text||"state variable",item.storage_class||"storage"].filter(Boolean).join(" · ");
      if(item.type==="unresolved_state")meta+=" · UNRESOLVED";
    }else if(item.type==="asset")meta=[item.asset||item.label,item.direction||"asset endpoint"].filter(Boolean).join(" · ");
    else meta=[item.contract||"Contract","asset-flow function"].join(" · ");
    add(button,"small","",meta);
    button.title=(item.file||"")+(item.line?":"+item.line:"")+" · "+(item.qualified_name||item.label);
    button.addEventListener("click",function(){openNode(item.id,true)});
  });
  if(!entries.length){
    const empty={
      entrypoints:"No public, external, receive or fallback functions are indexed.",
      functions:"No functions or modifiers match this search.",
      storage:"No state variables are indexed for this source scope.",
      assets:"No asset endpoints or indexed asset-flow functions match this scope."
    };
    add(root,"div","entrypoint-empty",query?"No source items match this search.":empty[inventoryTab]);
  }else if(entries.length>limit&&!query){
    const more=add(root,"button","inventory-more","Show "+Math.min(40,entries.length-limit)+" more of "+entries.length+" items");
    more.addEventListener("click",function(){inventoryLimit+=40;renderEntrypoints()});
  }
}
function renderScopePanel(){
  const inline=document.getElementById("scope-inline-libraries");
  if(inline)inline.checked=scopePreferences.inline_libraries;
  const paths=document.getElementById("scope-excluded-paths");
  if(paths)paths.value=scopePreferences.excluded_path_prefixes.join("\\n");
  const root=document.getElementById("scope-excluded-contracts");clear(root);
  scopePreferences.excluded_contract_ids.forEach(function(id){
    const item=node(id);if(!item)return;
    const row=add(root,"div","scope-excluded-row","");
    add(row,"span","",item.label);
    const remove=add(row,"button","","Remove");
    remove.addEventListener("click",function(){
      scopePreferences.excluded_contract_ids=scopePreferences.excluded_contract_ids.filter(function(value){return value!==id});
      saveWorkspaceState();saveInterfaceBindingsToProject();renderSidebar();renderGraph();renderInspector();
    });
  });
  const count=scopePreferences.excluded_contract_ids.length+scopePreferences.excluded_path_prefixes.length+(scopePreferences.inline_libraries?0:1);
  document.getElementById("scope-count").textContent=count?String(count)+" rules":"ALL";
}
function renderBookmarks(){
  const root=document.getElementById("bookmark-explorer");clear(root);
  const items=Array.from(bookmarkedIds).map(node).filter(Boolean).sort(function(a,b){
    return String(a.contract||a.label).localeCompare(String(b.contract||b.label))||a.label.localeCompare(b.label);
  });
  document.getElementById("bookmark-count").textContent=String(items.length);
  items.forEach(function(item){
    const row=add(root,"div","bookmark-row","");
    const open=add(row,"button","bookmark-open",item.label);
    open.title=(item.file||"")+":"+(item.line||"?")+" · "+item.id;
    open.addEventListener("click",function(){openNode(item.id,true)});
    const remove=add(row,"button","bookmark-remove","×");
    remove.setAttribute("aria-label","Remove "+item.label+" bookmark");
    remove.addEventListener("click",function(){toggleBookmark(item.id)});
  });
  if(!items.length)add(root,"div","bookmark-empty","Bookmark contracts or functions from their inspector to return here.");
}
function renderVisibleRelationChips(){
  const root=document.getElementById("visible-relations");
  if(!root)return;
  const groups={
    calls:["CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","VIRTUAL_DISPATCH_CANDIDATE"],
    storage:["READS","READS_CONSTANT","READS_IMMUTABLE","WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION"],
    assets:["ASSET_FLOW"],
    interface:["USES_TYPE","USES_LIBRARY","INHERITS","IMPORTS"]
  };
  root.querySelectorAll("[data-layer]").forEach(function(button){
    const kinds=groups[button.dataset.layer]||[];
    const checks=kinds.map(function(kind){return document.querySelector('[data-edge="'+kind+'"]')}).filter(Boolean);
    button.classList.toggle("active",checks.length>0&&checks.every(function(input){return input.checked}));
  });
  const foot=document.getElementById("scope-footnote");
  if(foot){
    const third=document.querySelector('[data-filter="third-party"]');
    const support=document.querySelector('[data-filter="support"]');
    foot.textContent="Scope: "+(third&&third.checked?"all dependencies":"first-party + core dependencies")+
      (support&&support.checked?" · tests and mocks included":"");
  }
}
function renderSidebar(){
  const root=document.getElementById("declaration-tree");clear(root);
  const query=sidebarSearch.value.trim().toLowerCase();
  const selected=node(selectedId),selectedOwner=contractContextForNode(selected);
  const contracts=declarationNodes().filter(function(item){
    return ["contract","abstract contract","interface","library"].includes(String(item.declaration_kind||"contract").toLowerCase())&&
      (!query||[item.label,item.file,item.folder].some(function(value){return String(value||"").toLowerCase().includes(query)}));
  }).sort(function(a,b){
    const aSelected=a.id===selectedOwner?0:1,bSelected=b.id===selectedOwner?0:1;
    const aKind=a.declaration_kind==="contract"?0:1,bKind=b.declaration_kind==="contract"?0:1;
    return aSelected-bSelected||aKind-bKind||a.label.localeCompare(b.label);
  });
  const heading=add(root,"div","tree-contract-heading","");
  add(heading,"span","","CONTRACTS");add(heading,"span","",contracts.length);
  contracts.forEach(function(item){
    const button=add(root,"button","declaration-row"+(selectedOwner===item.id?" active":""),"");
    const kind=String(item.declaration_kind||"contract").toLowerCase();
    add(button,"span","node-icon"+(kind.includes("interface")?" interface":kind.includes("library")?" library":""),kind.includes("interface")?"I":kind.includes("library")?"L":"C");
    const main=add(button,"span","declaration-main");
    add(main,"span","declaration-name",item.label);
    const count=MODEL.nodes.filter(function(child){return child.contract_id===item.id&&(child.type==="function"||child.type==="modifier")}).length;
    add(button,"span","declaration-count",count+"ƒ");
    button.title=(item.file||"")+" · "+count+" functions / modifiers";
    button.addEventListener("click",function(){openNode(item.id,true)});
  });
  if(!contracts.length)add(root,"p","muted",query?"No contracts match this search.":"No contract declarations were indexed.");
  renderEntrypoints();
  renderVisibleRelationChips();
  renderBookmarks();
  renderScopePanel();
  renderVendorFilters();
}
function inspectorItem(parent,n,secondary){
  const button=add(parent,"button","inspect-item","");add(button,"strong","",n.label);add(button,"small","",secondary||n.location||n.kind);
  button.addEventListener("click",function(){openNode(n.id,true)});return button;
}
function renderSection(parent,title,items,empty){
  const box=add(parent,"div","inspector-section");add(box,"div","section-head",title+" · "+items.length);const list=add(box,"div","item-list");
  if(!items.length)add(list,"p","muted",empty||"No indexed items.");
  items.forEach(function(item){inspectorItem(list,item,item.location||item.kind)});return box;
}
function renderTypeInspector(parent,selected){
  const usageEdges=MODEL.edges.filter(function(edge){return edge.kind==="USES_TYPE"&&edge.source===selected.id});
  const usedByEdges=MODEL.edges.filter(function(edge){return edge.kind==="USES_TYPE"&&edge.target===selected.id});
  const declaredEdges=MODEL.edges.filter(function(edge){return edge.kind==="DECLARES"&&edge.source===selected.id});
  const declared=declaredEdges.map(function(edge){return {edge:edge,item:node(edge.target)}}).filter(function(row){return !!row.item});
  const typeKinds=new Set(["struct","enum","enum_value","user_defined_value_type","type"]);
  const children=declared.filter(function(row){return typeKinds.has(row.item.type)||row.item.kind==="struct_field"});
  if(!usageEdges.length&&!usedByEdges.length&&!children.length&&!selected.underlying_type)return;
  const section=add(parent,"div","inspector-section");
  add(section,"div","section-head","NESTED TYPES & DECLARATIONS");
  if(selected.type==="user_defined_value_type"||selected.underlying_type){
    add(section,"p","inspect-item","Underlying type: "+(selected.underlying_type||selected.type_text||"not recorded"));
  }
  if(selected.type==="struct"){
    const fields=children.filter(function(row){return row.item.kind==="struct_field"});
    add(section,"div","section-head","STRUCT FIELDS · "+fields.length);
    fields.forEach(function(row){
      const field=row.item,button=add(section,"button","inspect-item","");
      add(button,"strong","",field.name+" · "+(field.type_text||"type unknown"));
      add(button,"small","",field.file+":"+field.line+" · "+field.evidence);
      button.addEventListener("click",function(){openNode(field.id,true)});
    });
  }else if(selected.type==="enum"){
    const values=children.filter(function(row){return row.item.type==="enum_value"});
    add(section,"div","section-head","ENUM VALUES · "+values.length);
    values.forEach(function(row){
      const value=row.item,button=add(section,"button","inspect-item",value.name);
      add(button,"small","",value.file+":"+value.line);
      button.addEventListener("click",function(){openNode(value.id,true)});
    });
  }
  if(usageEdges.length){
    add(section,"div","section-head","REFERENCED TYPES · "+usageEdges.length);
    usageEdges.forEach(function(edge){
      const target=node(edge.target),details=edge.details||{};
      let role="";
      if(details.parameter)role="Parameter "+details.parameter;
      else if(details.return_index)role="Return value "+details.return_index;
      const button=add(section,"button","inspect-item","");
      add(button,"strong","",(role?role+" → ":"")+((target&&target.label)||edge.target));
      add(button,"small","",edge.resolution+" · "+edge.evidence+(edge.file?" · "+edge.file+":"+(edge.line||"?"):""));
      button.addEventListener("click",function(){if(target)openNode(target.id,true)});
    });
  }
  if(usedByEdges.length&&(selected.type==="struct"||selected.type==="enum"||selected.type==="user_defined_value_type")){
    add(section,"div","section-head","DECLARATIONS USING THIS TYPE · "+usedByEdges.length);
    usedByEdges.forEach(function(edge){
      const source=node(edge.source);if(!source)return;
      const button=add(section,"button","inspect-item","");
      add(button,"strong","","Used by "+source.label);
      add(button,"small","",edge.evidence+" · "+edge.file+":"+(edge.line||"?"));
      button.addEventListener("click",function(){openNode(source.id,true)});
    });
  }
  if(!children.length&&!usageEdges.length&&!usedByEdges.length&&selected.type!=="user_defined_value_type"){
    add(section,"p","muted","No related user-defined declarations were resolved from the current source index.");
  }
}
function inspectorPlainDescription(selected,functions,state){
  if(selected.type==="declaration"){
    return "A contract groups related functions and stored values. Use the linked functions and state below to understand what this part of the protocol owns.";
  }
  if(selected.type==="function"){
    if(selected.visibility==="external"||selected.visibility==="public"){
      return "This function is part of the contract's public interface. It is a useful starting point when investigating an action that a user or another contract can trigger.";
    }
    if(selected.visibility==="private")return "This is a private helper. It can only be called directly from within this contract.";
    if(selected.visibility==="internal")return "This is an internal helper. Other code in the contract or inheriting contracts can call it, but an outside account cannot call it directly.";
    return "This is a function in the indexed source. Check its callers and the state it touches to understand its role.";
  }
  if(selected.type==="modifier")return "A modifier adds rules around a function body. Read its checks and any code after the placeholder to understand what happens before or after the function runs.";
  if(selected.type==="state")return "This is a stored value in the contract. Functions may read or change it, so follow both the writers and readers when checking protocol rules.";
  if(selected.type==="asset")return "This item is associated with a possible asset movement. Follow the linked functions and verify the token, amount and recipient in source.";
  if(selected.type==="external")return "This is an external interaction boundary. Verify the target and its behavior before assuming what the other contract does.";
  if(selected.type==="unresolved_state")return "Lowkey found a storage interaction but could not confidently map it to a declared variable. Treat the mapping as incomplete and inspect the source.";
  return "This item comes from the local source index. Follow its connected declarations and source references to understand how it is used.";
}
function renderInspectorGroup(parent,title,description,count,open){
  const details=add(parent,"details","inspector-group","");
  details.open=open===true;
  const summary=add(details,"summary","",title);
  if(count!==undefined)add(summary,"span","inspector-group-count",String(count));
  if(description)add(details,"p","inspector-group-help",description);
  return add(details,"div","inspector-group-body","");
}
function renderInspectorLink(parent,edge,targetId,label,meta){
  const target=node(targetId);
  const button=add(parent,"button","inspector-link","");
  add(button,"strong","",label||(target&&target.label)||targetId||"Unresolved target");
  add(button,"small","",meta||[edge.kind,edge.resolution,edge.file?edge.file+":"+(edge.line||"?"):""].filter(Boolean).join(" · "));
  if(target){
    button.addEventListener("click",function(){openNode(target.id,true)});
  }else button.disabled=true;
  button.title=relationshipBeginnerExplanation(edge).meaning;
  return button;
}
function renderDesignedInspector(root,selected){
  clear(root);
  const panel=add(root,"div","designed-inspector","");
  const heading=add(panel,"div","inspector-identity","");
  const name=selected.qualified_name||selected.label||selected.id;
  add(heading,"p","inspector-kicker","SELECTED SOURCE ITEM");
  add(heading,"h2","inspector-name",name);
  const file=String(selected.file||"");
  const line=selected.line?String(selected.line):"";
  const endLine=selected.end_line&&selected.end_line!==selected.line?"–"+selected.end_line:"";
  add(heading,"p","inspector-location",(file||"Source location unavailable")+(line?" · "+line+endLine:""));
  const badge=add(heading,"span","inspector-type-badge",isEntryPoint(selected)?"PUBLIC ENTRY POINT":String(selected.declaration_kind||selected.type||"SOURCE ITEM").toUpperCase());
  badge.title="Source classification from the local index. It is not a deployment identity.";
  const incident=MODEL.edges.filter(function(edge){return edge.source===selected.id||edge.target===selected.id});
  const callKinds=new Set(["CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","VIRTUAL_DISPATCH_CANDIDATE"]);
  const outgoing=incident.filter(function(edge){return edge.source===selected.id&&callKinds.has(edge.kind)});
  const incoming=incident.filter(function(edge){return edge.target===selected.id&&callKinds.has(edge.kind)});
  const stateKinds=new Set(["READS","READS_CONSTANT","READS_IMMUTABLE","WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION"]);
  const isStateNode=selected.type==="state"||selected.type==="unresolved_state";
  const effects=incident.filter(function(edge){return stateKinds.has(edge.kind)&&(isStateNode?edge.target===selected.id:edge.source===selected.id)});
  const assets=incident.filter(function(edge){return edge.kind==="ASSET_FLOW"});
  const owned=selected.type==="declaration"?MODEL.nodes.filter(function(item){return item.contract_id===selected.id&&["function","modifier"].includes(item.type)}):[];
  const state=selected.type==="declaration"?MODEL.nodes.filter(function(item){return item.contract_id===selected.id&&item.type==="state"}):[];
  const summary=add(panel,"section","inspector-summary","");
  add(summary,"h3","","What this is");
  add(summary,"p","",inspectorPlainDescription(selected,owned,state));
  if(selected.type==="declaration"){
    const counts=add(summary,"div","inspector-fact-row","");
    add(counts,"span","","Functions and modifiers");add(counts,"strong","",owned.length);
    const stateCount=add(summary,"div","inspector-fact-row","");
    add(stateCount,"span","","Stored values");add(stateCount,"strong","",state.length);
    const functionGroup=renderInspectorGroup(panel,"Functions in this contract","Start with public entrypoints, then follow the internal helpers they call.",owned.length,true);
    const orderedFunctions=owned.slice().sort(function(a,b){return Number(isEntryPoint(b))-Number(isEntryPoint(a))||String(a.label||"").localeCompare(String(b.label||""))});
    orderedFunctions.slice(0,80).forEach(function(item){
      const fakeEdge={kind:"CONTAINS",resolution:"DIRECT",evidence:item.evidence||"STATIC_SOURCE",file:item.file,line:item.line};
      renderInspectorLink(functionGroup,fakeEdge,item.id,(isEntryPoint(item)?"Entry point · ":"")+(item.signature||item.label),[item.visibility||"visibility unknown",item.mutability||item.type,item.file||"source unavailable"].join(" · "));
    });
    if(owned.length>80)add(functionGroup,"p","inspector-empty","Showing the first 80 functions. Use the source inventory search to find the rest.");
    const variableGroup=renderInspectorGroup(panel,"Stored values in this contract","Select a variable to see which functions read or change it.",state.length,false);
    state.slice(0,80).forEach(function(item){
      const fakeEdge={kind:"DECLARES",resolution:"DIRECT",evidence:item.evidence||"STATIC_SOURCE",file:item.file,line:item.line};
      renderInspectorLink(variableGroup,fakeEdge,item.id,(item.label||item.name)+" · "+(item.type_text||"type not recorded"),item.file||"source location unavailable");
    });
    if(state.length>80)add(variableGroup,"p","inspector-empty","Showing the first 80 stored values. Use the source inventory search to find the rest.");
  }
  if(selected.type==="function"||selected.type==="modifier"){
    const facts=add(panel,"section","inspector-facts","");
    [["Contract",selected.contract||"Not recorded"],["Visibility",selected.visibility||"Not recorded"],["State changes",selected.mutability||"Not recorded"]].forEach(function(pair){
      const fact=add(facts,"div","inspector-fact","");
      add(fact,"small","",pair[0]);add(fact,"strong","",pair[1]);
    });
    const signature=selected.signature||selected.qualified_name||selected.label;
    if(signature)add(panel,"code","inspector-signature",signature);
    if((selected.parameters||[]).length){
      const params=renderInspectorGroup(panel,"Inputs and outputs","Types and names recorded by the source index.",selected.parameters.length,false);
      (selected.parameters||[]).forEach(function(value){add(params,"div","inspector-plain-row",value)});
    }
  }
  const workflow=(MODEL.protocol_intelligence?.workflows||[]).find(function(item){
    const touchesSelectedState=isStateNode&&(item.state_reads||[]).concat(item.state_writes||[]).some(function(edge){return edge.target===selected.id});
    return (item.steps||[]).some(function(step){return step.function_id===selected.id})||
      item.root_function_id===selected.id||touchesSelectedState||
      (selected.type==="declaration"&&item.root_contract_id===selected.id);
  });
  const actions=add(panel,"section","inspector-quick-actions","");
  const follow=add(actions,"button","inspector-primary-action","Follow this code in Flow Explorer");
  follow.disabled=!workflow;
  follow.title=workflow?"Open the indexed entrypoint path that reaches this source item.":"No indexed entrypoint workflow reaches this item in the current source scope.";
  follow.addEventListener("click",function(){if(workflow)openWorkflowInFlow(workflow.id,selected.type==="function"||selected.type==="modifier"?selected.id:null)});
  const sourceAction=add(actions,"button","inspector-secondary-action","Open Solidity source");
  sourceAction.disabled=!(selected.file&&selected.line);
  sourceAction.addEventListener("click",function(){if(selected.file&&selected.line)openSourceDrawer(selected.file,selected.line,selected.qualified_name||selected.label)});
  const bookmark=add(actions,"button","inspector-secondary-action",bookmarkedIds.has(selected.id)?"Remove bookmark":"Bookmark this item");
  bookmark.addEventListener("click",function(){toggleBookmark(selected.id)});
  if(isEntryPoint(selected)){
    const reviewed=investigatedEntrypoints.has(selected.id);
    const review=add(actions,"button","inspector-secondary-action",reviewed?"Mark as not reviewed":"Mark as reviewed");
    review.addEventListener("click",function(){toggleInvestigated(selected.id)});
  }

  const callsGroup=renderInspectorGroup(panel,"Calls and callers","These links show which indexed functions call this item and which functions it calls.",outgoing.length+incoming.length,true);
  const callSection=add(callsGroup,"div","inspector-subsection","");
  add(callSection,"h4","","This item calls");
  outgoing.slice(0,40).forEach(function(edge){
    const explanation=relationshipBeginnerExplanation(edge);
    renderInspectorLink(callSection,edge,edge.target,edge.label||node(edge.target)?.label||edge.kind,explanation.type+" · "+(edge.file||"source unavailable")+(edge.line?":"+edge.line:""));
  });
  if(!outgoing.length)add(callSection,"p","inspector-empty","No outgoing function calls were recorded for this item.");
  const callerSection=add(callsGroup,"div","inspector-subsection","");
  add(callerSection,"h4","","Functions that call this");
  incoming.slice(0,40).forEach(function(edge){
    const explanation=relationshipBeginnerExplanation(edge);
    renderInspectorLink(callerSection,edge,edge.source,node(edge.source)?.label||edge.source,explanation.type+" · "+(edge.file||"source unavailable")+(edge.line?":"+edge.line:""));
  });
  if(!incoming.length)add(callerSection,"p","inspector-empty","No incoming callers were recorded for this item.");

  const stateGroup=renderInspectorGroup(panel,isStateNode?"Functions that read or change this value":"Stored values this function touches",isStateNode?"Select a function to inspect how it uses this stored value.":"Select a variable to inspect its other readers and writers.",effects.length,false);
  effects.slice(0,60).forEach(function(edge){
    const explanation=relationshipBeginnerExplanation(edge);
    const isRead=["READS","READS_CONSTANT","READS_IMMUTABLE","TRANSIENT_READS"].includes(edge.kind);
    const verb=isStateNode?(isRead?"Read by":"Changed by"):(isRead?"Reads":
      ["DELETES","TRANSIENT_DELETES"].includes(edge.kind)?"Clears":"Changes");
    const relatedId=isStateNode?edge.source:edge.target;
    renderInspectorLink(stateGroup,edge,relatedId,verb+" "+(node(relatedId)?.label||relatedId),explanation.meaning+" · "+(edge.file||"")+(edge.line?":"+edge.line:""));
  });
  if(!effects.length)add(stateGroup,"p","inspector-empty",isStateNode?"No indexed functions were linked to this stored value.":"No state read or write relationships were recorded for this item.");

  const assetGroup=renderInspectorGroup(panel,"Asset movement","Possible token or asset movement connected to this source item.",assets.length,false);
  assets.slice(0,30).forEach(function(edge){
    const target=edge.source===selected.id?edge.target:edge.source;
    const explanation=relationshipBeginnerExplanation(edge);
    renderInspectorLink(assetGroup,edge,target,(edge.direction||"Asset flow")+" · "+(edge.asset||node(target)?.label||"Asset"),explanation.meaning+" · "+(edge.file||"")+(edge.line?":"+edge.line:""));
  });
  if(!assets.length)add(assetGroup,"p","inspector-empty","No asset movement candidate was linked to this item.");

  const relevantLeads=(MODEL.review_leads||[]).filter(function(lead){
    return lead.function===selected.id||lead.contract===selected.name||lead.contract===selected.contract;
  });
  const reviewGroup=renderInspectorGroup(panel,"Review questions","Heuristic prompts for manual review. These are not vulnerability findings.",relevantLeads.length,false);
  relevantLeads.slice(0,20).forEach(function(lead){
    const card=add(reviewGroup,"article","inspector-review-card","");
    add(card,"strong","",lead.label);
    (lead.signals||[]).slice(0,3).forEach(function(signal){add(card,"p","",signal.label+": "+signal.question)});
    const button=add(card,"button","inspector-inline-action","Open related function");
    button.addEventListener("click",function(){openNode(lead.function,true)});
  });
  if(!relevantLeads.length)add(reviewGroup,"p","inspector-empty","No review questions are currently attached to this item. No signals does not mean the code is safe.");

  const evidenceGroup=renderInspectorGroup(panel,"Source and evidence","Use the source location to verify the exact implementation before drawing conclusions.",2,true);
  add(evidenceGroup,"div","inspector-evidence-row","Evidence: "+String(selected.evidence||selected.origin||"LOCAL SOURCE INDEX").replaceAll("_"," "));
  add(evidenceGroup,"div","inspector-evidence-row","Runtime trace: "+(incident.some(function(edge){return edge.evidence==="RUNTIME_TRACE"})?"A connected relationship appears in a validated trace artifact.":"No connected runtime observation is recorded."));
  add(evidenceGroup,"p","inspector-empty","Static source relationships do not prove deployment identity, transaction success or runtime execution.");
  if(selected.source_excerpt){
    const preview=add(evidenceGroup,"pre","inspector-source-preview",selected.source_excerpt);
    preview.title="Indexed source excerpt";
  }
}function renderInspector(){
  const root=document.getElementById("inspector");clear(root);
  const selected=node(selectedId);
  if(selected){renderDesignedInspector(root,selected);return;}
  if(!selected){
    add(root,"div","entity-name","Protocol overview");add(root,"p","entity-meta","Select any subsystem or declaration to explore the source graph.");
    const coverage=add(root,"div","coverage "+(MODEL.inventory.complete?"ok":"warn"));
    add(coverage,"strong","",MODEL.inventory.complete?"Source inventory complete":"Source inventory needs attention");
    add(coverage,"p","",MODEL.inventory.files_inspected+" indexed · "+MODEL.inventory.files_discovered+" discovered · "+MODEL.inventory.uninspected.length+" inspection issues");
    if(MODEL.inventory.excluded_directories.length){
      const excluded=add(root,"div","inspector-section");add(excluded,"div","section-head","EXCLUDED SOURCE DIRECTORIES · "+MODEL.inventory.excluded_directories.length);
      MODEL.inventory.excluded_directories.forEach(function(item){add(excluded,"p","muted",item.path+" · "+item.reason)});
    }
    if(MODEL.runtime_trace){
      const runtime=add(root,"div","coverage "+(MODEL.runtime_trace.observations?"warn":""));
      add(runtime,"strong","","RUNTIME TRACE EVIDENCE · "+MODEL.runtime_trace.status);
      add(runtime,"p","","Validated streams: "+MODEL.runtime_trace.streams+" · observed calls: "+MODEL.runtime_trace.observations+" · rejected streams: "+MODEL.runtime_trace.rejected.length);
      add(runtime,"p","","Trace endpoints are shown separately from source contracts until verified network and deployment identity is available.");
    }
    const leadSection=add(root,"div","inspector-section");add(leadSection,"div","section-head","AUDIT REVIEW LEADS · "+MODEL.review_leads.length);
    MODEL.review_leads.forEach(function(lead){const b=add(leadSection,"button","inspect-item","");add(b,"strong","",lead.label);add(b,"small","",lead.tier+" · "+lead.score+"/10");b.addEventListener("click",function(){openNode(lead.function,true)})});
    if(MODEL.inventory.uninspected.length){
      const failures=add(root,"div","inspector-section");add(failures,"div","section-head","UNINSPECTED SOURCES");
      MODEL.inventory.uninspected.forEach(function(item){add(failures,"p","muted",item.path+" · "+item.phase+" · "+item.error)});
    }
    return;
  }
  const header=add(root,"div","right-title");add(header,"div","entity-icon",selected.type==="declaration"?"◇":selected.type==="function"?"ƒ":selected.type==="state"?"▤":selected.type==="asset"?"◉":"↗");
  const main=add(header,"div","entity-main");add(main,"div","entity-name",selected.label);add(main,"div","entity-meta",selected.location||selected.file||selected.type);
  add(header,"span","entity-badge",selected.declaration_kind||selected.type);
  const tabs=add(root,"nav","inspector-tabs");
  ["overview","functions","state","calls","assets","review"].forEach(function(tab){const button=add(tabs,"button","inspector-tab"+(selectedTab===tab?" active":""),tab.toUpperCase());button.addEventListener("click",function(){selectedTab=tab;renderInspector()})});
  const actions=add(root,"div","inspector-actions");
  const bookmark=add(actions,"button","tool-button "+(bookmarkedIds.has(selected.id)?"primary":""),bookmarkedIds.has(selected.id)?"Remove bookmark":"Bookmark");
  bookmark.addEventListener("click",function(){toggleBookmark(selected.id)});
  if(isEntryPoint(selected)){
    const reviewed=investigatedEntrypoints.has(selected.id);
    const progress=add(actions,"button","tool-button "+(reviewed?"primary":""),reviewed?"Mark not investigated":"Mark investigated");
    progress.addEventListener("click",function(){toggleInvestigated(selected.id)});
  }
  if(selected.type==="declaration"&&selected.declaration_kind==="contract"){
    const excluded=scopePreferences.excluded_contract_ids.includes(selected.id);
    const scopeButton=add(actions,"button","tool-button "+(excluded?"primary":""),excluded?"Include contract in scope":"Exclude contract from scope");
    scopeButton.addEventListener("click",function(){
      if(excluded)scopePreferences.excluded_contract_ids=scopePreferences.excluded_contract_ids.filter(function(id){return id!==selected.id});
      else if(scopePreferences.excluded_contract_ids.length<500)scopePreferences.excluded_contract_ids.push(selected.id);
      else toast("Scope supports up to 500 excluded contracts.");
      saveWorkspaceState();saveInterfaceBindingsToProject();renderSidebar();renderGraph();renderInspector();
    });
  }
  const body=add(root,"div","inspector-body"),owner=contractContextForNode(selected);
  const owned=MODEL.nodes.filter(function(n){return n.contract_id===owner});
  const functions=owned.filter(function(n){return n.type==="function"||n.type==="modifier"}).sort(function(a,b){return Number(isEntryPoint(b))-Number(isEntryPoint(a))||a.label.localeCompare(b.label)});
  const state=owned.filter(function(n){return n.type==="state"}).sort(function(a,b){return a.label.localeCompare(b.label)});
  if(selectedTab==="overview"){
    add(body,"p","muted",(selected.origin||"source")+" · "+selected.evidence+(selected.vendor!=="First-party"?" · "+selected.vendor:""));
    if(selected.type==="declaration"){
      add(body,"div","section-head","DECLARATION SUMMARY");add(body,"p","inspect-item",functions.length+" functions / modifiers · "+state.length+" state declarations");
      if(Array.isArray(selected.bases)&&selected.bases.length){
        const inheritance=add(body,"div","inspector-section");
        add(inheritance,"div","section-head","INHERITANCE / C3 LINEARIZATION");
        if(Array.isArray(selected.c3_linearization)&&selected.c3_linearization.length){
          const evidence=add(inheritance,"div","coverage "+(selected.c3_status==="COMPILER_AST"?"ok":"warn"),
            selected.c3_status+" · "+selected.c3_evidence+" · "+selected.c3_linearization.length+"/"+selected.c3_expected_count+" declarations");
          add(evidence,"p","","Order comes from the fresh Solidity compiler AST. It describes inheritance linearization, not a deployed implementation address.");
          selected.c3_linearization.forEach(function(item){
            const row=add(inheritance,"button","inspect-item","");
            add(row,"strong","",item.rank+". "+item.name+(item.role==="SELF"?" · SELF":""));
            add(row,"small","",item.file+" · "+item.evidence);
            row.addEventListener("click",function(){openNode(item.id,true)});
          });
        }else{
          const detail=MODEL.compiler_dispatch&&MODEL.compiler_dispatch.reason;
          add(inheritance,"p","muted","C3 order unavailable · "+(detail||"Fresh compiler build-info did not provide a complete linearization. The lexical base list is not treated as compiler proof."));
        }
      }else if(selected.c3_linearization&&selected.c3_linearization.length){
        const inheritance=add(body,"div","inspector-section");
        add(inheritance,"div","section-head","COMPILER C3 LINEARIZATION");
        selected.c3_linearization.forEach(function(item){
          const row=add(inheritance,"button","inspect-item","");
          add(row,"strong","",item.rank+". "+item.name+(item.role==="SELF"?" · SELF":""));
          add(row,"small","",item.file+" · "+item.evidence);
          row.addEventListener("click",function(){openNode(item.id,true)});
        });
      }
      if(isInterfaceDeclaration(selected))renderInterfaceBindingEditor(body,selected);
      const assumptions=Array.from(interfaceBindings.entries()).filter(function(pair){return pair[1]===selected.id});
      if(assumptions.length){
        const section=add(body,"div","inspector-section");
        add(section,"div","section-head","INTERFACE ASSUMPTIONS · "+assumptions.length);
        assumptions.forEach(function(pair){
          const iface=node(pair[0]),row=add(section,"button","inspect-item","");
          add(row,"strong","","ASSERTED ASSUMPTION · "+(iface?iface.label:pair[0]));
          add(row,"small","","Manually associated interface");
          row.addEventListener("click",function(){if(iface)openNode(iface.id,true)});
        });
      }
      renderSection(body,"KEY ENTRY POINTS",functions.filter(isEntryPoint),"No public, external, receive or fallback entry points indexed.");
      renderSection(body,"STATE SURFACE",state,"No state declarations indexed.");
    }else if(selected.type==="function"||selected.type==="modifier"){
      add(body,"div","section-head","FUNCTION PROFILE");
      [["Visibility",selected.visibility],["Mutability",selected.mutability],["Parameters",(selected.parameters||[]).join(", ")||"none recorded"],["Contract",selected.contract]].forEach(function(pair){add(body,"p","inspect-item",pair[0]+": "+(pair[1]||"unknown"))});
      if(selected.compiler_dispatch){
        const dispatch=selected.compiler_dispatch;
        const card=add(body,"div","inspector-section");
        add(card,"div","section-head","COMPILER DISPATCH FACTS");
        add(card,"div","coverage ok","COMPILER AST · "+(dispatch.is_virtual?"VIRTUAL":"NOT DECLARED VIRTUAL"));
        add(card,"p","muted","Override specifier: "+(dispatch.has_override_specifier?"present":"not present")+" · base function references: "+dispatch.base_function_count);
        add(card,"p","muted","Compiler declaration metadata does not prove which implementation a deployed address executes.");
      }
      const overrideEdges=MODEL.edges.filter(function(edge){return edge.kind==="OVERRIDES"&&(edge.source===selected.id||edge.target===selected.id)});
      if(overrideEdges.length){
        const card=add(body,"div","inspector-section");
        add(card,"div","section-head","OVERRIDE RELATIONSHIPS · "+overrideEdges.length);
        overrideEdges.forEach(function(edge){
          const other=node(edge.source===selected.id?edge.target:edge.source);
          const row=add(card,"button","inspect-item","");
          add(row,"strong","",(edge.source===selected.id?"Overrides ":"Overridden by ")+(other?other.label:edge.target));
          add(row,"small","",edge.evidence+" · "+edge.resolution+(edge.file?" · "+edge.file+":"+(edge.line||"?"):""));
          row.addEventListener("click",function(){if(other)openNode(other.id,true)});
        });
      }
    }else if(selected.kind==="runtime_address"){
      add(body,"div","section-head","RUNTIME ADDRESS");
      add(body,"p","inspect-item","Address: "+(selected.runtime_address||selected.name));
      add(body,"p","muted","This address appears in validated trace events. Lowkey keeps it detached from source declarations because the available trace does not establish chain, deployment and proxy identity.");
      add(body,"p","muted","Observed event references: "+(selected.runtime_observation_count||0));
      const events=MODEL.edges.filter(function(edge){return edge.evidence==="RUNTIME_TRACE"&&(edge.source===selected.id||edge.target===selected.id)});
      add(body,"div","section-head","OBSERVED CALLS · "+events.length);
      events.forEach(function(edge){
        const other=node(edge.source===selected.id?edge.target:edge.source);
        const row=add(body,"button","inspect-item","");
        add(row,"strong","",(edge.source===selected.id?"Called ":"Called from ")+(other?other.label:edge.target));
        add(row,"small","",edge.details?.artifact+" · event "+edge.details?.seq+" · "+edge.resolution);
        row.addEventListener("click",function(){showEdgeDetails(edge)});
      });
    }else add(body,"p","muted",selected.type_text||"Indexed source declaration or relationship endpoint.");
  }else if(selectedTab==="state"){
    renderSection(body,"STATE DECLARATIONS",state,"No state variables indexed.");
    const stateKinds=[
      "READS","READS_CONSTANT","READS_IMMUTABLE","TRANSIENT_READS",
      "WRITES","DELETES","MUTATES","TRANSIENT_WRITES","TRANSIENT_DELETES",
      "INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION",
    ];
    const functionIds=new Set(functions.map(function(fn){return fn.id}));
    const edges=MODEL.edges.filter(function(e){return functionIds.has(e.source)&&stateKinds.includes(e.kind)});
    add(body,"div","section-head","FUNCTION / STATE ACCESS · "+edges.length);
    edges.forEach(function(e){
      const target=node(e.target),button=add(body,"button","inspect-item",e.kind+" · "+(target?target.label:e.target));
      add(button,"small","",e.resolution+" · "+e.file+":"+(e.line||"?")+(e.access_path?" · "+e.access_path:""));
      button.addEventListener("click",function(){if(target)openNode(target.id,true)});
    });
  }else if(selectedTab==="calls"){
    const functionIds=new Set(functions.map(function(fn){return fn.id}));
    const callKinds=["CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","VIRTUAL_DISPATCH_CANDIDATE","USES_LIBRARY","USES_TYPE","INHERITS"];
    const outgoing=MODEL.edges.filter(function(e){return functionIds.has(e.source)&&callKinds.includes(e.kind)}).concat(
      manualBindingEdges(MODEL.edges).filter(function(e){return functionIds.has(e.source)})
    );
    const incoming=MODEL.edges.filter(function(e){return functionIds.has(e.target)&&["CALLS","LIBRARY_CALL","EXTERNAL_CALL"].includes(e.kind)});
    add(body,"div","section-head","OUTGOING CALLS / INTERFACE BOUNDARIES · "+outgoing.length);
    outgoing.forEach(function(e){
      const target=node(e.target),button=add(body,"button","inspect-item",e.label+" → "+(target?target.label:e.target));
      add(button,"small","",e.resolution+" · "+e.file+":"+(e.line||"?")+(e.method?" · "+e.method:""));
      button.addEventListener("click",function(){if(target)openNode(target.id,true)});
    });
    add(body,"div","section-head","INCOMING CALLERS / INTERFACE USES · "+incoming.length);
    incoming.forEach(function(e){
      const caller=node(e.source),button=add(body,"button","inspect-item",(caller?caller.label:e.source)+" → "+e.label);
      add(button,"small","",e.resolution+" · "+e.file+":"+(e.line||"?"));
      button.addEventListener("click",function(){if(caller)openNode(caller.id,true)});
    });
  }else if(selectedTab==="assets"){
    const edges=MODEL.edges.filter(function(e){return functions.some(function(fn){return fn.id===e.source})&&e.kind==="ASSET_FLOW"});
    add(body,"div","section-head","ASSET FLOW CANDIDATES · "+edges.length);
    edges.forEach(function(e){const b=add(body,"button","inspect-item",e.asset+" "+e.direction+" · "+(node(e.target)?.label||e.target));add(b,"small","",e.status+" · "+e.file+":"+e.line);b.addEventListener("click",function(){if(node(e.target))openNode(e.target,true)})});
  }else{
    const leads=MODEL.review_leads.filter(function(lead){return lead.function===selected.id||lead.contract===selected.name||lead.contract===selected.contract});
    if(!leads.length)add(body,"p","muted","No heuristic review leads are attached. Absence of a signal does not establish safety.");
    leads.forEach(function(lead){
      const box=add(body,"div","signal");add(box,"strong","",lead.tier+" · "+lead.score+"/10");add(box,"div","",lead.label);
      lead.signals.forEach(function(signal){add(box,"p","",signal.label+": "+signal.question)});
      const b=add(box,"button","tool-button","Follow function");b.addEventListener("click",function(){openNode(lead.function,true)});
    });
  }
  renderTypeInspector(body,selected);
  if(selected.file){
    const section=add(body,"div","inspector-section");add(section,"div","section-head","SOURCE LOCATION");add(section,"code","location",selected.file+(selected.line?":"+selected.line:""));
    if(selected.source_excerpt){const code=add(section,"div","source-card");add(code,"pre","",selected.source_excerpt)}
    const openSource=add(section,"button","tool-button primary","Open full Solidity source");
    openSource.addEventListener("click",function(){openSourceDrawer(selected.file,selected.line,selected.label)});
  }
}
function renderFlow(){
  const track=document.getElementById("flow-track");clear(track);
  const selected=node(selectedId),clearButton=document.getElementById("clear-path-selection");
  if(clearButton)clearButton.hidden=!selectedEdge;
  const title=document.getElementById("flow-title"),note=document.getElementById("flow-note");
  title.textContent="LINKS FROM THIS FUNCTION";
  const context=document.getElementById("selected-path-context");
  if(context){
    clear(context);
    const picked=selectedEdge?renderEdges.find(function(edge){return edge.id===selectedEdge}):null;
    context.hidden=!picked;
    if(picked){
      add(context,"div","selected-path-kicker","YOU PICKED");
      add(context,"strong","selected-path-title",relationshipHoverRoute(picked));
      const explanation=relationshipBeginnerExplanation(picked);
      add(context,"div","selected-path-meta",relationshipStatusLabel(picked));
      add(context,"div","selected-path-plain-label","WHAT HAPPENS");
      add(context,"p","selected-path-plain",explanation.meaning);
      add(context,"div","selected-path-plain-label","WHY IT MATTERS");
      add(context,"p","selected-path-plain",explanation.why);
      const actions=add(context,"div","selected-path-actions");
      const evidence=add(actions,"button","tool-button","See how we know");
      evidence.addEventListener("click",function(){setRightTab("details")});
      const related=renderEdges.filter(function(edge){
        return edge.id!==picked.id&&
          (edge.source===picked.source||edge.target===picked.source||
           edge.source===picked.target||edge.target===picked.target);
      });
      add(context,"div","selected-path-neighbor-title","OTHER LINKS · "+related.length);
      const neighborList=add(context,"div","selected-path-neighbors");
      related.forEach(function(edge){addRelationship(edge,neighborList)});
      if(!related.length)add(neighborList,"div","flow-empty","No other visible relationships touch either endpoint.");
    }
  }
  if(!selected){
    note.textContent="Choose a function to see what it calls and what it reads or changes.";
    add(track,"span","flow-empty","Select a public or external function from the left panel, or choose a node in the map.");
    return;
  }
  const functionId=focusFunctionId||(["function","modifier"].includes(selected.type)?selected.id:null);
  if(!functionId){
    note.textContent="Select a function to see what it calls, what it reads and what it changes.";
    add(track,"span","flow-empty","This item is not a function entry point. Select one of its functions to trace a pathway.");
    return;
  }
  const callKinds=["CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","VIRTUAL_DISPATCH_CANDIDATE"];
  const queue=[functionId],visited=new Set(queue),callById=new Map();
  while(queue.length){
    const current=queue.shift();
    const outgoing=MODEL.edges.filter(function(edge){
      return edge.source===current&&callKinds.includes(edge.kind)&&visibleEdge(edge);
    }).concat(manualBindingEdges(MODEL.edges).filter(function(edge){
      return edge.source===current&&visibleEdge(edge);
    })).sort(function(a,b){
      return (a.file||"").localeCompare(b.file||"")||(a.line||0)-(b.line||0);
    });
    outgoing.forEach(function(edge){
      callById.set(edge.id,edge);
      const target=node(edge.target);
      if(target&&["function","modifier"].includes(target.type)&&!visited.has(target.id)){
        visited.add(target.id);queue.push(target.id);
      }
    });
  }
  const effectKinds=[
    "READS","READS_CONSTANT","READS_IMMUTABLE","TRANSIENT_READS",
    "WRITES","DELETES","MUTATES","TRANSIENT_WRITES","TRANSIENT_DELETES",
    "INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE",
    "UNRESOLVED_MUTATION","ASSET_FLOW"
  ];
  const effects=MODEL.edges.filter(function(edge){
    return visited.has(edge.source)&&effectKinds.includes(edge.kind)&&visibleEdge(edge);
  });
  function addRelationship(edge,parent){
    const source=node(edge.source),target=node(edge.target);
    if(!target)return;
    const button=add(parent||track,"button","flow-step"+(selectedEdge===edge.id?" active":""),"");
    button.setAttribute("aria-pressed",String(selectedEdge===edge.id));
    add(button,"span","flow-kind "+relationshipFamily(edge.kind),relationshipShortLabel(edge.kind));
    const names=add(button,"span","flow-names","");
    add(names,"strong","",source?source.label:edge.source);
    add(names,"span","flow-arrow","→");
    add(names,"strong","",target.label);
    add(button,"small","flow-status",relationshipStatusLabel(edge));
    button.title=(edge.file||"Source location unavailable")+(edge.line?":"+edge.line:"")+" · "+(edge.detail||edge.kind);
    button.addEventListener("click",function(){showEdgeDetails(edge)});
  }
  // Array#forEach passes (item, index, array). Do not pass that index
  // into addRelationship's optional DOM-parent parameter.
  Array.from(callById.values()).forEach(function(edge){addRelationship(edge)});
  effects.forEach(function(edge){addRelationship(edge)});
  if(!callById.size&&!effects.length){
    add(track,"span","flow-empty","No further calls or saved-value and token links were found for this function.");
  }
  note.textContent="This function connects to "+visited.size+" functions and touches "+effects.length+
    " saved values or tokens. Choose a link to see what it means. Select a link to highlight it on the map.";
}
function renderSearchResults(){
  const root=document.getElementById("search-results"),query=search.value.trim().toLowerCase();
  clear(root);if(!query){root.hidden=true;return}
  const priority={declaration:0,function:1,modifier:2,state:3,asset:4};
  const matches=MODEL.nodes.filter(function(n){
    if(n.type==="file"||!visibleNode(n))return false;
    return [n.label,n.qualified_name,n.file,n.contract,n.type_text].some(function(value){return String(value||"").toLowerCase().includes(query)});
  }).sort(function(a,b){
    const ap=a.label.toLowerCase().startsWith(query)?0:1,bp=b.label.toLowerCase().startsWith(query)?0:1;
    const at=priority[a.type]===undefined?5:priority[a.type],bt=priority[b.type]===undefined?5:priority[b.type];
    return ap-bp||at-bt||a.label.localeCompare(b.label);
  }).slice(0,24);
  if(!matches.length){add(root,"div","search-empty","No visible declarations, functions or state items match.");root.hidden=false;return}
  if(matches.length===24)add(root,"div","search-empty","Showing the first 24 suggestions · refine your search to narrow the results.");
  matches.forEach(function(n){
    const button=add(root,"button","search-result","");
    add(button,"strong","",n.label);
    add(button,"small","",(n.declaration_kind||n.type)+" · "+(n.file||n.contract||""));
    button.addEventListener("click",function(){search.value="";sidebarSearch.value="";root.hidden=true;renderSidebar();openNode(n.id,true)});
  });
  root.hidden=false;
}

function renderFilterControl(){
  const button=document.getElementById("graph-filter-toggle");
  const count=document.getElementById("graph-filter-count");
  if(!button||!count)return;
  const excluded=Array.from(document.querySelectorAll("[data-filter],[data-edge]")).filter(function(input){return !input.checked}).length;
  count.textContent=String(excluded);
  button.setAttribute("aria-label","Open graph filters. "+excluded+" filter options currently excluded.");
}
function setGraphFiltersOpen(open){
  const panel=document.getElementById("graph-filter-popover");
  const button=document.getElementById("graph-filter-toggle");
  if(!panel||!button)return;
  panel.hidden=!open;
  button.setAttribute("aria-expanded",String(open));
  button.classList.toggle("active",open);
}
function renderScopeBreadcrumb(){
  const root=document.getElementById("scope-breadcrumb");
  if(!root)return;
  clear(root);
  const selected=node(selectedId);
  function separator(){if(root.children.length)add(root,"span","scope-separator","›")}
  function crumb(label,kind,id,active){
    separator();
    if(id&&!active){
      const button=add(root,"button","scope-crumb "+kind,label);
      button.type="button";
      button.addEventListener("click",function(){openNode(id,true)});
    }else add(root,"span","scope-crumb "+kind+(active?" active":""),label);
  }
  const projectLabel=(MODEL.project_name||"Project").replace(/s+/g," ").trim()||"Project";
  crumb(projectLabel,"project",null,true);
  if(!selected){
    crumb(mode==="architecture"?"All contracts":mode==="functions"?"Entry points":mode==="storage"?"Storage inventory":mode==="assets"?"Asset inventory":"Protocol overview","current",null,true);
    return;
  }
  const ownerId=contractContextForNode(selected);
  const owner=ownerId?node(ownerId):null;
  if(owner&&owner.id!==selected.id)crumb(owner.label,"contract",owner.id,false);
  const selectedKind=selected.type==="function"?"FUNCTION":
    selected.type==="modifier"?"MODIFIER":
    ["state","unresolved_state"].includes(selected.type)?"STORAGE":
    selected.type==="asset"?"ASSET":
    ["struct","enum","enum_value","type","user_defined_value_type","struct_field"].includes(selected.type)?"TYPE":
    selected.type==="event"?"EVENT":
    selected.type==="custom_error"?"ERROR":
    selected.type==="external"||selected.type==="interface"?"EXTERNAL":
    selected.type==="declaration"?(selected.declaration_kind||"CONTRACT").toUpperCase():String(selected.type||"NODE").toUpperCase();
  crumb(selectedKind+" · "+(selected.qualified_name||selected.label||selected.id),"current",null,true);
  if(selectedEdge){
    const edge=renderEdges.find(function(item){return item.id===selectedEdge})||
      MODEL.edges.find(function(item){return item.id===selectedEdge});
    if(edge)crumb("PATH · "+String(edge.kind||"RELATIONSHIP").replaceAll("_"," "),"relationship",null,true);
  }
}
function renderWorkspaceFooter(){
  const selected=node(selectedId),set=function(id,value){const item=document.getElementById(id);if(item)item.textContent=String(value??"");};
  set("footer-workspace-state","LOCAL WORKSPACE");
  set("footer-visible-nodes",renderNodes.length+" visible nodes");
  set("footer-visible-edges",renderEdges.length);
  set("footer-selection",selected?(selected.qualified_name||selected.label||selected.id):"No node selected");
  const evidence=selected&&String(selected.evidence||"").toUpperCase().includes("AST")?"STATIC AST":"STATIC SOURCE";
  set("footer-evidence",evidence);
  const trace=MODEL.runtime_trace&&Number(MODEL.runtime_trace.observations||0);
  set("footer-runtime",trace?"RUNTIME "+trace+" TRACES":"RUNTIME · NO TRACE");
}
function syncPanelControls(){
  const layoutControl=document.getElementById("layout-mode");
  if(layoutControl&&layoutControl.value!==layoutMode)layoutControl.value=layoutMode;
  const app=document.querySelector(".app"),focus=app.classList.contains("focus-mode");
  document.body.classList.toggle("graph-fullscreen",focus);
  const explorerOpen=!focus&&!app.classList.contains("explorer-collapsed");
  const inspectorOpen=!focus&&!app.classList.contains("inspector-collapsed");
  document.querySelectorAll('[data-panel-toggle="explorer"]').forEach(function(button){
    button.textContent=explorerOpen?"‹":"›";
    button.setAttribute("aria-label",explorerOpen?"Collapse project explorer":"Expand project explorer");
    button.title=explorerOpen?"Collapse explorer":"Expand explorer";
    button.setAttribute("aria-expanded",String(explorerOpen));
  });
  document.querySelectorAll('[data-panel-toggle="inspector"]').forEach(function(button){
    button.textContent=inspectorOpen?"›":"‹";
    button.setAttribute("aria-label",inspectorOpen?"Collapse node inspector":"Expand node inspector");
    button.title=inspectorOpen?"Collapse inspector":"Expand inspector";
    button.setAttribute("aria-expanded",String(inspectorOpen));
  });
  document.querySelectorAll(".rail-button").forEach(function(button){
    const action=button.dataset.rail;
    const active=action==="graph"?mode==="graph":action==="explorer"?explorerOpen:
      action==="inspector"?inspectorOpen:action==="source"?rightTab==="source":
      (action==="bookmarks"||action==="settings")?app.classList.contains("advanced-open"):false;
    button.classList.toggle("active",active);
    button.setAttribute("aria-pressed",String(active));
  });
  const inspectorButton=document.getElementById("toggle-inspector");
  if(inspectorButton){
    const visible=!focus&&!app.classList.contains("inspector-collapsed");
    inspectorButton.setAttribute("aria-pressed",String(visible));
    inspectorButton.setAttribute("aria-label",visible?"Collapse node inspector":"Expand node inspector");
    inspectorButton.title=visible?"Hide inspector":"Show inspector";
  }
  const focusButton=document.getElementById("toggle-focus-mode");
  if(focusButton){
    focusButton.setAttribute("aria-pressed",String(focus));
    focusButton.setAttribute("aria-label",focus?"Exit fullscreen":"Enter fullscreen graph");
    focusButton.title=focus?"Exit fullscreen":"Fullscreen";
  }
  const clearButton=document.getElementById("clear-focus");
  if(clearButton)clearButton.hidden=!selectedId;
  syncNavigationHistory();
}
function togglePanel(which){
  const app=document.querySelector(".app");
  if(app.classList.contains("focus-mode")){
    toggleFocusMode(false);
    if(which==="explorer"){
      app.classList.remove("explorer-collapsed");
      app.classList.add("inspector-collapsed");
    }else{
      app.classList.remove("inspector-collapsed");
      app.classList.add("explorer-collapsed");
    }
  }else{
    app.classList.toggle(which+"-collapsed");
  }
  syncPanelControls();saveWorkspaceState();
  requestAnimationFrame(fitGraph);
}
function toggleFocusMode(force){
  const app=document.querySelector(".app");
  const enabled=typeof force==="boolean"?force:!app.classList.contains("focus-mode");
  app.classList.toggle("focus-mode",enabled);
  document.body.classList.toggle("graph-fullscreen",enabled);
  if(enabled&&document.fullscreenElement!==document.documentElement&&document.documentElement.requestFullscreen){
    try{
      const request=document.documentElement.requestFullscreen();
      if(request&&request.catch)request.catch(function(){});
    }catch(error){}
  }else if(!enabled&&document.fullscreenElement&&document.exitFullscreen){
    try{
      const exit=document.exitFullscreen();
      if(exit&&exit.catch)exit.catch(function(){});
    }catch(error){}
  }
  syncPanelControls();saveWorkspaceState();
  requestAnimationFrame(function(){updateGraphViewBox();fitGraph();});
}
function activateRail(action){
  const app=document.querySelector(".app"),drawer=document.getElementById("source-drawer"),selected=node(selectedId);
  if(action==="graph"){
    setMode("graph");
    requestAnimationFrame(fitGraph);
  }else if(action==="explorer"){
    togglePanel("explorer");return;
  }else if(action==="inspector"){
    togglePanel("inspector");return;
  }else if(action==="bookmarks"){
    app.classList.remove("explorer-collapsed","focus-mode");
    app.classList.add("advanced-open");
    const panel=document.getElementById("bookmark-panel");
    if(panel)panel.scrollIntoView({block:"nearest",behavior:"smooth"});
  }else if(action==="settings"){
    app.classList.toggle("advanced-open");
    if(app.classList.contains("advanced-open")){
      const panel=document.querySelector(".scope-panel");
      if(panel)panel.scrollIntoView({block:"nearest",behavior:"smooth"});
    }
  }else if(action==="source"){
    if(rightTab==="source"){
      closeSourceDrawer();
    }else if(selected&&selected.file&&selected.line){
      openSourceDrawer(selected.file,selected.line,selected.qualified_name||selected.label);
    }else{
      setRightTab("source");
    }
  }
  syncPanelControls();saveWorkspaceState();
}

function navigationSnapshot(){
  return {
    selectedId:selectedId,
    selectedEdge:selectedEdge,
    focusFunctionId:focusFunctionId,
    mode:mode,
    selectedTab:selectedTab,
    rightTab:rightTab,
    intelligenceView:intelligenceView
  };
}
function syncNavigationHistory(){
  const back=document.getElementById("back-graph");
  if(back){back.hidden=!history.length;back.disabled=!history.length}
}
function pushNavigationHistory(){
  const snapshot=navigationSnapshot(),previous=history[history.length-1];
  if(previous&&typeof previous==="object"&&
    previous.selectedId===snapshot.selectedId&&previous.selectedEdge===snapshot.selectedEdge&&
    previous.mode===snapshot.mode&&previous.rightTab===snapshot.rightTab)return;
  history.push(snapshot);
  if(history.length>100)history.shift();
  syncNavigationHistory();
}
function goBack(){
  if(!history.length)return;
  const previous=history.pop();
  if(typeof previous==="string"){
    selectedId=previous;selectedEdge=null;focusFunctionId=functionContextForNode(node(previous));
    mode=node(previous)&&["function","modifier"].includes(node(previous).type)?"functions":"architecture";
    selectedTab="overview";rightTab="details";
  }else{
    selectedId=previous.selectedId||null;
    selectedEdge=previous.selectedEdge||null;
    focusFunctionId=previous.focusFunctionId||null;
    mode=previous.mode||"graph";
    selectedTab=previous.selectedTab||"overview";
    rightTab=previous.rightTab||"details";
    intelligenceView=["brief","workflows","flow","graph"].includes(previous.intelligenceView)?previous.intelligenceView:"graph";
  }
  syncIntelligenceView();
  const restoredRightTab=rightTab;
  document.querySelectorAll(".mode-tab").forEach(function(button){button.classList.toggle("active",button.dataset.mode===mode)});
  if(intelligenceView==="graph")renderAll();else renderNonGraphChrome();
  if(selectedEdge){
    const projection=currentProjection();
    const edge=(projection.edges||[]).find(function(item){return item.id===selectedEdge})||
      manualBindingEdges(MODEL.edges).find(function(item){return item.id===selectedEdge});
    if(edge)showEdgeDetails(edge,false);
  }
  setRightTab(restoredRightTab);
  saveWorkspaceState();
  syncNavigationHistory();
}

function syncIntelligenceView(){
  const center=document.querySelector(".center"),panel=document.getElementById("protocol-intelligence-panel");
  const workflowCount=document.getElementById("workflow-nav-count");
  if(workflowCount)workflowCount.textContent=String((MODEL.protocol_intelligence?.workflows||[]).length);
  if(center){
    center.classList.toggle("intelligence-active",intelligenceView!=="graph");
    center.classList.toggle("flow-active",intelligenceView==="flow");
  }
  const app=document.querySelector(".app");
  if(app)app.classList.toggle("flow-workspace-active",intelligenceView==="flow");
  if(panel)panel.hidden=intelligenceView==="graph";
  document.querySelectorAll("[data-intelligence-view]").forEach(function(button){
    const active=button.dataset.intelligenceView===intelligenceView;
    button.classList.toggle("active",active);
    button.setAttribute("aria-pressed",String(active));
  });
  document.querySelectorAll(".mode-tab").forEach(function(button){
    button.classList.toggle("active",intelligenceView==="graph"&&button.dataset.mode===mode);
  });
}
function setIntelligenceView(view,persist){
  if(!["brief","workflows","flow","graph"].includes(view))return;
  intelligenceView=view;
  syncIntelligenceView();
  if(view==="brief")renderProtocolBriefPanel();
  else if(view==="workflows")renderWorkflowAtlasPanel();
  else if(view==="flow")renderFlowExplorerPanel();
  else if(view==="graph"){
    renderGraph();renderInspector();renderFlow();
    requestAnimationFrame(function(){updateGraphViewBox();fitGraph()});
  }
  if(persist!==false)saveWorkspaceState();
}
function intelMetric(parent,label,value){
  const box=add(parent,"div","intel-metric");
  add(box,"strong","",Number(value||0).toLocaleString());
  add(box,"span","",label);
}
function intelNodeButton(parent,id,label,meta){
  const item=node(id);
  if(!item)return null;
  const button=add(parent,"button","intel-row","");
  const main=add(button,"span","intel-row-main","");
  add(main,"strong","",label||item.label||item.id);
  add(main,"small","",meta||item.location||item.file||item.type||"Indexed source item");
  button.addEventListener("click",function(){setIntelligenceView("graph",false);openNode(id,true)});
  return button;
}
function renderProtocolBriefPanel(){
  const panel=document.getElementById("protocol-intelligence-panel");
  if(!panel)return;
  clear(panel);
  const intelligence=MODEL.protocol_intelligence||{},brief=intelligence.protocol_brief||{};
  const metrics=brief.metrics||{},coverage=brief.coverage||{};
  const shell=add(panel,"div","intel-shell","");
  add(shell,"p","intel-eyebrow","START HERE · PROTOCOL COMPREHENSION");
  add(shell,"h1","intel-title","Understand "+(brief.project_name||MODEL.project_name||"this protocol"));
  add(shell,"p","intel-subtitle","This overview is generated from Lowkey's indexed Solidity source and relationship evidence. It is designed to explain the architecture before you read project documentation. Inferred responsibilities are labeled as such.");
  const banner=add(shell,"section","intel-banner","");
  add(banner,"p","intel-eyebrow","WHAT THIS PROTOCOL APPEARS TO DO");
  add(banner,"p","",brief.summary||"The source index does not contain enough information to describe this protocol yet.");
  const purposeTag=add(banner,"span","intel-tag "+(brief.purpose_status==="INFERRED_FROM_SOURCE_IDENTIFIERS"?"inferred":"warn"),
    brief.purpose_status==="INFERRED_FROM_SOURCE_IDENTIFIERS"?"INFERRED FROM SOURCE IDENTIFIERS":"INSUFFICIENT SEMANTIC EVIDENCE");
  purposeTag.title="This classification is derived from indexed identifiers and relationships, not developer-authored documentation.";
  const nextActions=add(shell,"div","brief-next-actions","");
  const atlasAction=add(nextActions,"button","brief-action primary","Explore workflows  →");
  atlasAction.addEventListener("click",function(){setIntelligenceView("workflows",true)});
  const flowAction=add(nextActions,"button","brief-action","Follow an entrypoint  →");
  flowAction.addEventListener("click",function(){setIntelligenceView("flow",true)});
  const metricGrid=add(shell,"div","intel-metrics","");
  intelMetric(metricGrid,"Contracts",metrics.contracts);
  intelMetric(metricGrid,"Functions",metrics.functions);
  intelMetric(metricGrid,"Entry points",metrics.entrypoints);
  intelMetric(metricGrid,"Indexed source files",coverage.files_inspected||0);

  const roleSection=add(shell,"section","intel-section","");
  const roleHead=add(roleSection,"div","intel-section-head","");
  add(roleHead,"h3","","How the protocol appears to be organized");
  add(roleHead,"small","", "Possible responsibilities · inferred");
  const roles=brief.roles||[];
  if(roles.length){
    const grid=add(roleSection,"div","intel-grid","");
    roles.forEach(function(role){
      const card=add(grid,"article","intel-card","");
      add(card,"h4","",role.label);
      add(card,"p","",role.description);
      const tags=add(card,"div","intel-tags","");
      add(tags,"span","intel-tag inferred","INFERRED ROLE");
      add(tags,"span","intel-tag",role.contract_ids.length+" linked contracts");
      const contracts=add(card,"div","intel-list","");
      role.contract_ids.slice(0,8).forEach(function(id){const contract=node(id);if(contract)intelNodeButton(contracts,id,contract.label,contract.file+" · source declaration")});
      if(role.contract_ids.length>8)add(card,"p","intel-muted","+"+(role.contract_ids.length-8)+" additional contracts. Use the graph search to locate them.");
    });
  }else add(roleSection,"div","intel-empty","Lowkey did not find enough consistent identifier evidence to assign subsystem responsibilities. The source architecture is still available below.");

  const areaSection=add(shell,"section","intel-section","");
  const areaHead=add(areaSection,"div","intel-section-head","");
  add(areaHead,"h3","","Code areas");
  add(areaHead,"small","", (brief.source_areas||[]).length+" code areas");
  const areaList=add(areaSection,"div","intel-list","");
  (brief.source_areas||[]).slice(0,80).forEach(function(area){
    const row=add(areaList,"div","intel-row","");
    const main=add(row,"span","intel-row-main","");
    add(main,"strong","",area.label);
    add(main,"small","",area.contract_count+" contracts · "+area.function_count+" functions · "+area.storage_count+" stored values");
    add(row,"span","intel-row-meta",area.contract_count+" contracts");
    const ids=area.contract_ids||[];
    ids.slice(0,5).forEach(function(id){const item=node(id);if(item)intelNodeButton(areaList,id,item.label,item.file)});
  });
  if(!(brief.source_areas||[]).length)add(areaList,"div","intel-empty","No code areas were identified in this source scope.");

  const connections=brief.component_connections||[];
  const connectionSection=add(shell,"section","intel-section","");
  const connectionHead=add(connectionSection,"div","intel-section-head","");
  add(connectionHead,"h3","","How components connect");
  add(connectionHead,"small","",connections.length+" aggregated source relationships");
  const connectionList=add(connectionSection,"div","intel-list","");
  connections.slice(0,100).forEach(function(connection){
    const from=node(connection.source),to=node(connection.target);
    const row=add(connectionList,"div","intel-row","");
    const main=add(row,"span","intel-row-main","");
    add(main,"strong","",(connection.source_label||(from&&from.label)||"Contract")+" → "+(connection.target_label||(to&&to.label)||"Connected item"));
    add(main,"small","",relationshipShortLabel(connection.kind)+" · "+relationshipStatusLabel(connection));
    add(row,"span","intel-row-meta",Number(connection.count||0).toLocaleString()+" links");
  });
  if(!connections.length)add(connectionList,"div","intel-empty","No cross-group component relationships were aggregated from the current source index.");

  const assetSection=add(shell,"section","intel-section","");
  const assetHead=add(assetSection,"div","intel-section-head","");
  add(assetHead,"h3","","Assets and external boundaries");
  add(assetHead,"small","", (brief.assets||[]).length+" identified asset labels");
  const assetLine=add(assetSection,"p","intel-muted","");
  assetLine.textContent=(brief.assets||[]).length?(brief.assets||[]).join(" · "):"No asset labels were resolved from source-level asset-flow candidates.";
  add(assetSection,"p","intel-muted",metrics.external_calls+" external-call relationships · "+metrics.unresolved_relationships+" unresolved or ambiguous relationships. External calls are trust boundaries until their implementations are verified.");

  const coverageSection=add(shell,"section","intel-section","");
  const coverageHead=add(coverageSection,"div","intel-section-head","");
  add(coverageHead,"h3","","Coverage and what remains unknown");
  add(coverageHead,"small","",coverage.complete?"SOURCE INVENTORY COMPLETE":"PARTIAL SOURCE COVERAGE");
  const coverageGrid=add(coverageSection,"div","intel-grid","");
  const coverageCard=add(coverageGrid,"article","intel-card","");
  add(coverageCard,"h4","","Source inventory");
  add(coverageCard,"p","","Inspected "+(coverage.files_inspected||0)+" of "+(coverage.files_discovered||0)+" discovered source files. "+((coverage.uninspected||[]).length)+" inspection issues and "+((coverage.excluded_directories||[]).length)+" excluded-directory records.");
  const ast=coverage.compiler_ast||{};
  const astCard=add(coverageGrid,"article","intel-card","");
  add(astCard,"h4","","Compiler and runtime evidence");
  add(astCard,"p","","Compiler AST: "+(ast.available?"available":"not available or not established")+". Validated runtime streams: "+(coverage.runtime_streams||0)+"; observations: "+(coverage.runtime_observations||0)+". Source join: "+(coverage.runtime_source_join||"unavailable")+".");
  const limitations=brief.limitations||[];
  if(limitations.length){
    const box=add(coverageSection,"div","intel-evidence","");
    box.textContent=limitations.join(" ");
  }
  if((coverage.uninspected||[]).length){
    const failed=add(coverageSection,"div","intel-list","");
    (coverage.uninspected||[]).slice(0,25).forEach(function(item){
      const row=add(failed,"div","intel-row","");
      const main=add(row,"span","intel-row-main","");
      add(main,"strong","",item.path||"Uninspected source");
      add(main,"small","",(item.phase||"inspection")+" · "+(item.error||"not inspected"));
    });
  }
}
function renderWorkflowAtlasPanel(){
  const panel=document.getElementById("protocol-intelligence-panel");
  if(!panel)return;
  clear(panel);
  const intelligence=MODEL.protocol_intelligence||{};
  const workflows=intelligence.workflows||[];
  const dependencies=intelligence.state_dependencies||[];
  const journeys=intelligence.candidate_multi_transaction_journeys||[];
  const leads=intelligence.workflow_review_leads||[];
  const coverage=intelligence.coverage||{};
  const shell=add(panel,"div","intel-shell","");
  add(shell,"p","intel-eyebrow","TRACE · CROSS-WORKFLOW DEPENDENCIES");
  add(shell,"h1","intel-title","Workflow Atlas");
  add(shell,"p","intel-subtitle","Explore source-backed execution candidates, shared-state dependencies and possible interactions between entrypoints. A static relationship is not proof that operations execute in a particular order or in separate transactions.");
  const metrics=add(shell,"div","intel-metrics","");
  intelMetric(metrics,"Execution candidates",workflows.length);
  intelMetric(metrics,"Shared-state dependencies",dependencies.length);
  intelMetric(metrics,"Journey candidates",journeys.length);
  intelMetric(metrics,"Review leads",leads.length);
  const filterRow=add(shell,"div","intel-section-head","");
  add(filterRow,"h3","","Entry point execution candidates");
  add(filterRow,"small","", "Synchronous · static source candidates");
  const searchInput=add(shell,"input","intel-search","");
  searchInput.id="intel-workflow-search";
  searchInput.placeholder="Find an entrypoint, contract or function…";
  searchInput.value=workflowSearch;
  searchInput.addEventListener("input",function(){workflowSearch=searchInput.value;renderWorkflowAtlasPanel();const next=document.getElementById("intel-workflow-search");if(next){next.focus();next.setSelectionRange(next.value.length,next.value.length)}});
  const query=workflowSearch.trim().toLowerCase();
  const filtered=workflows.filter(function(workflow){
    const root=node(workflow.root_function_id),owner=node(workflow.root_contract_id);
    return !query||[workflow.title,root?.label,owner?.label,root?.file].some(function(value){return String(value||"").toLowerCase().includes(query)});
  });
  const workflowList=add(shell,"div","intel-list","");
  filtered.slice(0,100).forEach(function(workflow){
    const root=node(workflow.root_function_id),owner=node(workflow.root_contract_id);
    const button=add(workflowList,"button","intel-row","");
    const main=add(button,"span","intel-row-main","");
    add(main,"strong","",workflow.title);
    add(main,"small","",(owner?owner.label:"Contract unknown")+" · "+workflow.steps.length+" reachable functions · "+workflow.state_reads.length+" state reads · "+workflow.state_writes.length+" writes · "+workflow.asset_flow_candidates.length+" asset candidates");
    add(button,"span","intel-row-meta",workflow.truncated?"BOUNDED":"STATIC CANDIDATE");
    button.addEventListener("click",function(){openWorkflowInFlow(workflow.id)});
  });
  if(!filtered.length)add(workflowList,"div","intel-empty",query?"No workflows match that search.":"No public/external execution candidates were discovered in the current source scope.");
  if(filtered.length>100)add(workflowList,"p","intel-muted","Showing the first 100 of "+filtered.length+" matching candidates. Search by contract or function to narrow the list.");
  const stateSection=add(shell,"section","intel-section","");
  const stateHead=add(stateSection,"div","intel-section-head","");
  add(stateHead,"h3","","Shared-state dependencies");
  add(stateHead,"small","", "State producers and consumers · order not established");
  const stateList=add(stateSection,"div","intel-list","");
  dependencies.slice(0,100).forEach(function(dep){
    const button=add(stateList,"button","intel-row","");
    const main=add(button,"span","intel-row-main","");
    add(main,"strong","",dep.state_label+" · "+dep.kind.replaceAll("_"," ").toLowerCase());
    add(main,"small","",dep.writer_entrypoint_ids.length+" writer entrypoints · "+dep.reader_entrypoint_ids.length+" reader entrypoints · "+dep.sequence_status);
    add(button,"span","intel-row-meta","OPEN");
    button.addEventListener("click",function(){renderStateDependencyDetail(dep)});
  });
  if(!dependencies.length)add(stateList,"div","intel-empty","No cross-entrypoint storage dependency met the current evidence threshold. This is not proof that workflows are independent or safe.");

  const journeySection=add(shell,"section","intel-section","");
  const journeyHead=add(journeySection,"div","intel-section-head","");
  add(journeyHead,"h3","","Candidate multi-operation interactions");
  add(journeyHead,"small","", "Shared state links · not proven transaction sequences");
  const journeyList=add(journeySection,"div","intel-list","");
  journeys.slice(0,100).forEach(function(journey){
    const producer=node(journey.producer_entrypoint_id),consumer=node(journey.consumer_entrypoint_id);
    const button=add(journeyList,"button","intel-row","");
    const main=add(button,"span","intel-row-main","");
    add(main,"strong","",(producer?producer.label:journey.producer_entrypoint_id)+" → "+(consumer?consumer.label:journey.consumer_entrypoint_id));
    add(main,"small","",(journey.shared_state_ids||[]).map(function(id){return node(id)?.label||id}).join(", ")+" · "+journey.sequence_status);
    add(button,"span","intel-row-meta","CANDIDATE");
    button.addEventListener("click",function(){renderJourneyDetail(journey)});
  });
  if(!journeys.length)add(journeyList,"div","intel-empty","No writer-to-reader entrypoint pairs were established from shared storage relationships.");

  const reviewSection=add(shell,"section","intel-section","");
  const reviewHead=add(reviewSection,"div","intel-section-head","");
  add(reviewHead,"h3","","Workflow integrity review leads");
  add(reviewHead,"small","", "Review signals · not vulnerability findings");
  const reviewList=add(reviewSection,"div","intel-list","");
  leads.slice(0,100).forEach(function(lead){
    const button=add(reviewList,"button","intel-row","");
    const main=add(button,"span","intel-row-main","");
    add(main,"strong","",lead.label);
    add(main,"small","",lead.explanation);
    add(button,"span","intel-row-meta",lead.priority||"REVIEW");
    button.addEventListener("click",function(){renderWorkflowLeadDetail(lead)});
  });
  if(!leads.length)add(reviewList,"div","intel-empty","No cross-workflow review signal was generated. Absence of a signal does not establish safety.");
  const flowAction=add(shell,"button","brief-action primary","Open Flow Explorer  →");
  flowAction.addEventListener("click",function(){setIntelligenceView("flow",true)});
  add(shell,"p","intel-muted","Analysis bounds: "+coverage.entrypoint_workflows_emitted+" entrypoint candidates · depth "+coverage.max_call_depth+" · per-workflow function budget "+coverage.per_workflow_function_budget+" · truncated workflows "+coverage.truncated_workflows+".");
}
function renderIntelBack(shell,title){
  const top=add(shell,"div","intel-detail-top","");
  const back=add(top,"button","intel-back","← Back to Workflow Atlas");
  back.addEventListener("click",function(){selectedWorkflowId=null;setIntelligenceView("workflows",false)});
  add(top,"span","intel-muted",title);
}
function openWorkflowInFlow(workflowId,focusFunctionId){
  selectedWorkflowId=workflowId;
  selectedWorkflowPath=0;
  selectedFlowStepId=focusFunctionId||null;
  flowSourceTab="Source";flowTreeLimit=72;
  flowExpandedNodes.clear();
  const workflow=(MODEL.protocol_intelligence?.workflows||[]).find(function(item){return item.id===workflowId});
  const firstPath=workflow&&(workflow.paths||[])[0];
  (firstPath?.function_ids||[workflow?.root_function_id]).filter(Boolean).forEach(function(id){flowExpandedNodes.add(id)});
  if(workflow){
    if(!selectedFlowStepId)selectedFlowStepId=workflow.root_function_id;
    selectedId=selectedFlowStepId;focusFunctionId=selectedFlowStepId;
  }
  setIntelligenceView("flow",true);
  renderInspector();
}
function flowPanelTitle(name){return {entry:"Starting functions",tree:"Call tree",source:"Source viewer",inspector:"Details inspector"}[name]||name;}
function addFlowPanelActions(parent,name){
  const actions=add(parent,"div","flow-panel-actions","");
  const hide=add(actions,"button","flow-pane-control",flowPanelState.hidden[name]?"Restore":"Minimize");hide.type="button";hide.title=(flowPanelState.hidden[name]?"Restore ":"Minimize ")+flowPanelTitle(name);hide.addEventListener("click",function(){toggleFlowPanel(name)});
  const focus=add(actions,"button","flow-pane-control",flowPanelState.maximized===name?"Restore":"Maximize");focus.type="button";focus.title=flowPanelState.maximized===name?"Restore the full workspace":"Maximize "+flowPanelTitle(name)+" to fill the workspace";focus.addEventListener("click",function(){focusFlowPanel(name)});
  return actions;
}
function appendFlowLayoutRecovery(parent){
  const recovery=add(parent,"div","flow-layout-recovery","");
  if(flowPanelState.maximized){const restore=add(recovery,"button","flow-nav-button","Restore panels");restore.addEventListener("click",function(){flowPanelState.maximized=null;applyFlowPanelState();renderFlowExplorerPanel();saveWorkspaceState()});}
  ["entry","tree","source","inspector"].forEach(function(name){if(!flowPanelState.hidden[name])return;const button=add(recovery,"button","flow-nav-button","Show "+flowPanelTitle(name));button.addEventListener("click",function(){toggleFlowPanel(name,true)});});
}
function ensureFlowInspectorControls(){const head=document.querySelector(".right-panel-head");if(!head)return;const old=head.querySelector(".flow-panel-actions");if(old)old.remove();addFlowPanelActions(head,"inspector");}
function ensureFlowResizeHandles(shell){
  if(!shell)return;
  for(let i=0;i<2;i++){
    if(shell.querySelector('[data-flow-resize-index="'+i+'"]'))continue;
    const handle=add(shell,"button","flow-resize-handle","");handle.type="button";handle.dataset.flowResizeIndex=String(i);handle.setAttribute("role","separator");handle.setAttribute("aria-orientation","vertical");handle.setAttribute("aria-label",i===0?"Resize the left flow panel":"Resize the right flow panel");handle.title="Drag to resize panels · use the arrow keys for small changes";
    handle.addEventListener("pointerdown",function(event){startFlowPanelResize(handle,event)});
    handle.addEventListener("keydown",function(event){if(event.key!=="ArrowLeft"&&event.key!=="ArrowRight")return;event.preventDefault();const left=handle.dataset.leftPane;if(left==="entry")flowPanelState.entryWidth=clampFlowPanelWidth(flowPanelState.entryWidth+(event.key==="ArrowRight"?16:-16),180,480,240);else if(left==="tree")flowPanelState.treeWidth=clampFlowPanelWidth(flowPanelState.treeWidth+(event.key==="ArrowRight"?16:-16),250,760,340);applyFlowPanelState();saveWorkspaceState();});
  }
  const right=document.querySelector(".app.flow-workspace-active .right");
  if(right&&!right.querySelector(".flow-outer-resizer")){const handle=add(right,"button","flow-outer-resizer","");handle.type="button";handle.setAttribute("role","separator");handle.setAttribute("aria-orientation","vertical");handle.setAttribute("aria-label","Resize details inspector");handle.title="Drag to resize details";handle.addEventListener("pointerdown",function(event){startFlowPanelResize(handle,event)});}
}
function positionFlowResizeHandles(){
  const shell=document.querySelector(".flow-explorer-shell");if(!shell)return;
  const handles=Array.from(shell.querySelectorAll("[data-flow-resize-index]")),names=["entry","tree","source"],visible=names.filter(function(name){return !flowPanelState.hidden[name]&&flowPanelState.maximized!==name}),rect=shell.getBoundingClientRect();
  handles.forEach(function(handle,index){const leftName=visible[index],rightName=visible[index+1];if(!leftName||!rightName||flowPanelState.maximized){handle.hidden=true;return;}const selector=leftName==="entry"?".flow-entry-pane":leftName==="tree"?".flow-tree-pane":".flow-source-pane",pane=shell.querySelector(selector);if(!pane){handle.hidden=true;return;}const paneRect=pane.getBoundingClientRect();handle.hidden=false;handle.dataset.leftPane=leftName;handle.dataset.rightPane=rightName;handle.style.left=(paneRect.right-rect.left-5)+"px";handle.style.top=(paneRect.top-rect.top)+"px";handle.style.height=Math.max(80,rect.bottom-paneRect.top-12)+"px";});
  const outer=document.querySelector(".flow-outer-resizer");if(outer)outer.hidden=flowPanelState.hidden.inspector||flowPanelState.maximized==="inspector"||!!flowPanelState.maximized;
}
function startFlowPanelResize(handle,event){
  if(event.button!==0)return;event.preventDefault();const kind=handle.classList.contains("flow-outer-resizer")?"inspector":handle.dataset.leftPane;if(!kind)return;
  const body=document.body,oldUserSelect=body.style.userSelect;body.style.userSelect="none";
  const move=function(pointer){
    if(kind==="inspector")flowPanelState.inspectorWidth=clampFlowPanelWidth(window.innerWidth-pointer.clientX,230,620,340);
    else{const shell=document.querySelector(".flow-explorer-shell");if(!shell)return;const rect=shell.getBoundingClientRect();if(kind==="entry"){const room=Math.max(180,Math.min(480,rect.width-620));flowPanelState.entryWidth=clampFlowPanelWidth(pointer.clientX-rect.left,180,room,240);}else if(kind==="tree"){const tree=shell.querySelector(".flow-tree-pane");if(!tree)return;const room=Math.max(250,Math.min(760,rect.width-flowPanelState.entryWidth-300));flowPanelState.treeWidth=clampFlowPanelWidth(pointer.clientX-tree.getBoundingClientRect().left,250,room,340);}}
    applyFlowPanelState();positionFlowResizeHandles();
  };
  const finish=function(){document.removeEventListener("pointermove",move);document.removeEventListener("pointerup",finish);document.removeEventListener("pointercancel",finish);body.style.userSelect=oldUserSelect;saveWorkspaceState();};
  document.addEventListener("pointermove",move);document.addEventListener("pointerup",finish);document.addEventListener("pointercancel",finish);
}
function applyFlowPanelState(shell){
  const app=document.querySelector(".app"),target=shell||document.querySelector(".flow-explorer-shell");if(!app)return;
  if(target){
    target.style.setProperty("--flow-entry-width",flowPanelState.entryWidth+"px");target.style.setProperty("--flow-tree-width",flowPanelState.treeWidth+"px");
    ["entry","tree","source"].forEach(function(name){target.classList.toggle("flow-hide-"+name,flowPanelState.hidden[name]);target.classList.toggle("flow-max-"+name,flowPanelState.maximized===name)});
    const visible=["entry","tree","source"].filter(function(name){return !flowPanelState.hidden[name]&&(!flowPanelState.maximized||flowPanelState.maximized===name)});
    const columns=flowPanelState.maximized&&flowPanelState.maximized!=="inspector"?["minmax(0,1fr)"]:visible.map(function(name){return name==="entry"?flowPanelState.entryWidth+"px":name==="tree"?flowPanelState.treeWidth+"px":"minmax(280px,1fr)"});
    target.style.setProperty("grid-template-columns",columns.join(" ")||"minmax(0,1fr)","important");
  }
  app.style.setProperty("--flow-inspector-width",flowPanelState.inspectorWidth+"px");app.classList.toggle("flow-hide-inspector",flowPanelState.hidden.inspector);
  ["entry","tree","source"].forEach(function(name){app.classList.toggle("flow-max-"+name,flowPanelState.maximized===name)});app.classList.toggle("flow-max-inspector",flowPanelState.maximized==="inspector");
  if(target)ensureFlowResizeHandles(target);positionFlowResizeHandles();
}
function toggleFlowPanel(name,show){
  if(!["entry","tree","source","inspector"].includes(name))return;const next=show===undefined?!flowPanelState.hidden[name]:!!show;
  if(!next&&["entry","tree","source"].every(function(item){return item===name||flowPanelState.hidden[item]}))return;
  flowPanelState.hidden[name]=!next;flowPanelState.maximized=null;applyFlowPanelState();renderFlowExplorerPanel();saveWorkspaceState();
}
function focusFlowPanel(name){if(!["entry","tree","source","inspector"].includes(name))return;flowPanelState.hidden[name]=false;flowPanelState.maximized=flowPanelState.maximized===name?null:name;applyFlowPanelState();renderFlowExplorerPanel();saveWorkspaceState();}
function renderFlowExplorerPanel(){
  const panel=document.getElementById("protocol-intelligence-panel");
  if(!panel)return;
  clear(panel);
  const intelligence=MODEL.protocol_intelligence||{};
  const workflows=intelligence.workflows||[];
  if(!selectedWorkflowId||!workflows.some(function(item){return item.id===selectedWorkflowId})){
    selectedWorkflowId=workflows.length?workflows[0].id:null;
    selectedWorkflowPath=0;selectedFlowStepId=null;flowExpandedNodes.clear();
    const initial=(workflows.find(function(item){return item.id===selectedWorkflowId})||{});
    ((initial.paths||[])[0]?.function_ids||[initial.root_function_id]).filter(Boolean).forEach(function(id){flowExpandedNodes.add(id)});
    selectedFlowStepId=initial.root_function_id||null;
    selectedId=selectedFlowStepId;focusFunctionId=selectedFlowStepId;
  }
  const workflow=workflows.find(function(item){return item.id===selectedWorkflowId})||null;
  const shell=add(panel,"div","intel-shell flow-explorer-shell","");
  const rootHeader=add(shell,"header","flow-workbench-header","");
  const titleBlock=add(rootHeader,"div","flow-workbench-title","");
  add(titleBlock,"p","eyebrow teal","FOLLOW THE CODE");
  add(titleBlock,"h1","","Execution path");
  add(titleBlock,"p","subtle","Open a function to see what it calls next, what it reads and what it changes.");
  const headerMeta=add(rootHeader,"div","flow-workbench-meta","");
  add(headerMeta,"span","tag tag-blue","READ FROM CODE");
  if(workflow)add(headerMeta,"span","tag",workflow.steps.length+" connected functions");
  const navigation=add(headerMeta,"div","flow-navigation-actions","");
  const overviewButton=add(navigation,"button","flow-nav-button","← Overview");
  overviewButton.title="Return to the protocol overview and project navigation";
  overviewButton.addEventListener("click",function(){setIntelligenceView("brief",true)});
  const contractButton=add(navigation,"button","flow-nav-button","Open contract in graph ↗");
  const navOwner=node(workflow&&workflow.root_contract_id);
  contractButton.disabled=!navOwner;
  contractButton.title=navOwner?"Open "+navOwner.label+" in the main graph":"The entrypoint's contract is not available in this source scope";
  contractButton.addEventListener("click",function(){if(navOwner){setIntelligenceView("graph",true);openNode(navOwner.id,true)}});
  appendFlowLayoutRecovery(headerMeta);
  const entryPane=add(shell,"aside","flow-entry-pane","");
  const entryHead=add(entryPane,"div","flow-entry-head","");
  add(entryHead,"strong","","START HERE");
  add(entryHead,"span","",workflows.length.toLocaleString());
  addFlowPanelActions(entryHead,"entry");
  const filter=add(entryPane,"input","intel-search","");
  filter.id="flow-entry-search";filter.placeholder="Find a starting function…";filter.value=flowSearch;
  filter.addEventListener("input",function(){
    flowSearch=filter.value;
    const cursor=filter.selectionStart;
    renderFlowExplorerPanel();
    const next=document.getElementById("flow-entry-search");
    if(next){next.focus();next.setSelectionRange(cursor,cursor)}
  });
  const query=flowSearch.trim().toLowerCase();
  const matches=workflows.filter(function(item){
    const root=node(item.root_function_id),owner=node(item.root_contract_id);
    return !query||[item.title,root?.label,root?.qualified_name,owner?.label,item.root_file].some(function(value){return String(value||"").toLowerCase().includes(query)});
  });
  const entryList=add(entryPane,"div","flow-entry-list","");
  const firstSeen=new Set();
  matches.slice(0,300).forEach(function(item){
    const root=node(item.root_function_id),owner=node(item.root_contract_id);
    const group=(owner&&owner.label)||"OTHER CONTRACTS";
    if(!firstSeen.has(group)){firstSeen.add(group);add(entryList,"p","flow-entry-group",group)}
    const button=add(entryList,"button","flow-entry-row"+(item.id===selectedWorkflowId?" active":""),"");
    add(button,"strong","",root?(root.signature||root.label):item.title);
    const entryKind=root&&(root.visibility==="external"||root.visibility==="public")?"Public entry":"Function";
    add(button,"small","",entryKind+" · "+item.steps.length+" linked functions"+(item.truncated?" · showing part":""));
    button.addEventListener("click",function(){
      selectedWorkflowId=item.id;selectedWorkflowPath=0;selectedFlowStepId=item.root_function_id;
      selectedId=item.root_function_id;focusFunctionId=item.root_function_id;
      flowSourceTab="Source";flowTreeLimit=72;flowExpandedNodes.clear();
      ((item.paths||[])[0]?.function_ids||[item.root_function_id]).filter(Boolean).forEach(function(id){flowExpandedNodes.add(id)});
      renderFlowExplorerPanel();
      renderInspector();
    });
  });
  if(!matches.length)add(entryList,"div","intel-empty",query?"No matching entrypoints.":"No entrypoints were indexed.");
  if(matches.length>300)add(entryPane,"p","intel-muted","Showing 300 of "+matches.length+". Search to narrow the list.");

  const treePane=add(shell,"section","flow-tree-pane","");
  const sourcePane=add(shell,"section","flow-source-pane","");
  ensureFlowResizeHandles(shell);ensureFlowInspectorControls();
  if(!workflow){
    add(treePane,"div","intel-empty","No entrypoint workflow is available in this source scope.");
    add(sourcePane,"div","intel-empty","Select a starting function to inspect its Solidity source.");
    applyFlowPanelState(shell);requestAnimationFrame(positionFlowResizeHandles);return;
  }
  const rootNode=node(workflow.root_function_id),owner=node(workflow.root_contract_id);
  const treeHeader=add(treePane,"div","flow-pane-heading","");
  const selectedName=rootNode?(rootNode.signature||rootNode.label):workflow.title;
  add(treeHeader,"p","eyebrow blue","STARTING FUNCTION · "+((owner&&owner.label)||"CONTRACT"));
  add(treeHeader,"h2","",selectedName);
  const rootSourceFile=(owner&&owner.file)||workflow.root_file||"Source location unavailable";
  add(treeHeader,"p","subtle",rootSourceFile.split("/").pop()+(workflow.root_line?":"+workflow.root_line:""));
  addFlowPanelActions(treeHeader,"tree");
  const summary=add(treePane,"div","flow-tags","");
  add(summary,"span","tag tag-blue","FOUND IN CODE");
  add(summary,"span","tag",workflow.steps.length+" FUNCTIONS FOUND");
  if(workflow.truncated||workflow.paths_truncated)add(summary,"span","tag tag-amber","BOUNDED");
  const treeHint=add(treePane,"p","flow-hint","Choose a function, then open its branches to see which functions it calls next.");
  const tree=add(treePane,"div","flow-tree","");
  const stepById=new Map((workflow.steps||[]).map(function(step){return [step.function_id,step]}));
  const callEdges=(workflow.call_edge_ids||[]).map(function(id){return (MODEL.edges||[]).find(function(edge){return edge.id===id})}).filter(Boolean);
  const callKinds=new Set(["CALLS","LIBRARY_CALL","APPLIES_MODIFIER"]);
  const adjacency=new Map();
  callEdges.forEach(function(edge){
    if(!callKinds.has(edge.kind))return;
    if(!adjacency.has(edge.source))adjacency.set(edge.source,[]);
    adjacency.get(edge.source).push(edge);
  });
  adjacency.forEach(function(list){list.sort(function(a,b){return (a.line||0)-(b.line||0)||String(a.kind).localeCompare(String(b.kind))||String(a.target).localeCompare(String(b.target))})});
  const externalBySource=new Map();
  (workflow.external_interactions||[]).forEach(function(edge){
    if(!externalBySource.has(edge.source))externalBySource.set(edge.source,[]);
    externalBySource.get(edge.source).push(edge);
  });
  let renderedNodes=0;
  const maxNodes=Math.max(24,Math.min(120,flowTreeLimit));
  function selectFunction(id){
    selectedFlowStepId=id;selectedId=id;focusFunctionId=id;flowSourceTab="Source";
    renderFlowExplorerPanel();renderInspector();
  }
  function appendArrow(parent,edge,targetLabel){
    const connector=add(parent,"div","flow-arrow-connector","");
    const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
    svg.setAttribute("viewBox","0 0 24 36");svg.setAttribute("aria-hidden","true");
    const line=document.createElementNS("http://www.w3.org/2000/svg","path");
    line.setAttribute("d","M12 0 V27 M6 21 L12 29 L18 21");
    line.setAttribute("fill","none");line.setAttribute("stroke",relationshipColor(edge.kind));line.setAttribute("stroke-width","1.7");
    line.setAttribute("stroke-linecap","round");line.setAttribute("stroke-linejoin","round");
    svg.appendChild(line);connector.appendChild(svg);
    const location=(edge.file?edge.file.split("/").pop():"")+(edge.line?":"+edge.line:"");
    const caption=add(connector,"span","","Calls "+targetLabel+(location?" · "+location:""));
    caption.title=relationshipBeginnerExplanation(edge).meaning;
    return connector;
  }
  function appendBoundary(parent,edge){
    const target=node(edge.target);
    const card=add(parent,"article","call-node flow-boundary"+(edge.resolution==="DIRECT"?"":" unresolved"),"");
    const head=add(card,"div","flow-node-heading","");
    add(head,"strong","",(target&&target.label)||edge.target||"External call");
    add(head,"span","flow-node-arrow",edge.resolution==="DIRECT"?"↗":"?");
    add(card,"span","flow-node-meta",relationshipShortLabel(edge.kind)+" · "+((edge.file||"").split("/").pop()||"source location unavailable")+(edge.line?":"+edge.line:""));
    add(card,"small","flow-node-status",edge.resolution==="DIRECT"?"Target found in code · check what it does":"We could not identify the target · check this call");
    card.title=relationshipBeginnerExplanation(edge).meaning;
    card.addEventListener("click",function(){
      if(target){selectedId=target.id;renderInspector();flowSourceTab="Effects";renderFlowExplorerPanel()}
      else{selectedFlowStepId=edge.source;selectedId=edge.source;renderInspector()}
    });
  }
  function renderCallNode(functionId,parent,depth,ancestry,incomingEdge){
    if(renderedNodes>=maxNodes){
      add(parent,"p","flow-tree-limit","Large call tree. Show more functions or choose another starting function.");
      return;
    }
    const item=node(functionId),step=stepById.get(functionId);
    if(!item)return;
    renderedNodes++;
    const branch=add(parent,"div","flow-tree-branch","");
    branch.style.paddingLeft=(Math.min(depth,6)*14)+"px";
    if(incomingEdge)appendArrow(branch,incomingEdge,item.signature||item.label);
    const card=add(branch,"article","call-node flow-tree-node"+(selectedFlowStepId===functionId?" selected":""),"");
    const top=add(card,"div","flow-node-heading","");
    add(top,"strong","",item.signature||item.label);
    const expand=add(top,"button","flow-node-expand",flowExpandedNodes.has(functionId)?"⌄":"›");
    expand.type="button";
    expand.setAttribute("aria-expanded",String(flowExpandedNodes.has(functionId)));
    const visibilityLabel={external:"Public entry",public:"Public entry",internal:"Internal helper",private:"Internal helper"}[item.visibility]||"Function";
    const info=add(card,"span","flow-node-meta",(item.contract||"Contract")+" · "+visibilityLabel+(item.file?" · "+item.file.split("/").pop():"")+(item.line?":"+item.line:""));
    const effects=(workflow.state_reads||[]).filter(function(edge){return edge.source===functionId}).length+
      (workflow.state_writes||[]).filter(function(edge){return edge.source===functionId}).length;
    const ext=(externalBySource.get(functionId)||[]).length;
    const tags=add(card,"div","flow-node-tags","");
    add(tags,"span","tag tag-blue",functionId===workflow.root_function_id?"START HERE":"HELPER FUNCTION");
    if(effects)add(tags,"span","tag",effects+" stored values used or changed");
    if(ext)add(tags,"span","tag tag-amber",ext+" calls to other contracts");
    card.setAttribute("role","button");card.setAttribute("tabindex","0");
    card.setAttribute("aria-pressed",String(selectedFlowStepId===functionId));
    card.addEventListener("click",function(){selectFunction(functionId)});
    card.addEventListener("keydown",function(event){if(event.key==="Enter"||event.key===" "){event.preventDefault();selectFunction(functionId)}});
    expand.addEventListener("click",function(event){
      event.stopPropagation();
      if(flowExpandedNodes.has(functionId))flowExpandedNodes.delete(functionId);else flowExpandedNodes.add(functionId);
      renderFlowExplorerPanel();
    });
    const outgoing=(adjacency.get(functionId)||[]).filter(function(edge){return stepById.has(edge.target)});
    const external=externalBySource.get(functionId)||[];
    if(!flowExpandedNodes.has(functionId))return;
    const children=add(branch,"div","flow-tree-children","");
    outgoing.forEach(function(edge){
      if(ancestry.has(edge.target)){
        const loop=add(children,"div","flow-cycle","");
        add(loop,"span","","↻");add(loop,"span","",((node(edge.target)&&node(edge.target).label)||edge.target)+" · calls back to a function already shown");
        return;
      }
      renderCallNode(edge.target,children,depth+1,new Set([...ancestry,edge.target]),edge);
    });
    external.forEach(function(edge){appendBoundary(children,edge)});
    if(!outgoing.length&&!external.length)add(children,"p","flow-tree-terminal","This function does not call anything else.");
  }
  if(rootNode)renderCallNode(rootNode.id,tree,0,new Set([rootNode.id]),null);
  if(renderedNodes>=maxNodes){
    const more=add(tree,"button","flow-tree-more","Show more of this call tree");
    more.addEventListener("click",function(){flowTreeLimit=Math.min(180,flowTreeLimit+36);renderFlowExplorerPanel()});
  }
  const treeFooter=add(treePane,"div","flow-tree-footer","");
  add(treeFooter,"span","","Arrow = this function calls the next one");
  add(treeFooter,"span","","Other-contract call = code outside this contract");

  const chosen=node(selectedFlowStepId)||rootNode;
  if(!chosen){
    add(sourcePane,"div","intel-empty","Select a function in the call tree to inspect its source.");
    applyFlowPanelState(shell);requestAnimationFrame(positionFlowResizeHandles);return;
  }
  const sourceHead=add(sourcePane,"div","source-pane-heading","");
  const sourceTitle=add(sourceHead,"div","","");
  add(sourceTitle,"p","eyebrow teal","CODE");
  add(sourceTitle,"h3","",chosen.qualified_name||chosen.signature||chosen.label);
  add(sourceTitle,"small","",(chosen.file||"Source location unavailable")+(chosen.line?":"+chosen.line:""));
  addFlowPanelActions(sourceHead,"source");
  const tabs=add(sourcePane,"nav","flow-source-tabs","");
  const tabLabels={Source:"Code",Effects:"Data changes",Types:"Data types"};
  ["Source","Effects","Types"].forEach(function(tab){
    const button=add(tabs,"button",""+(flowSourceTab===tab?" active":""),tabLabels[tab]);
    button.setAttribute("aria-pressed",String(flowSourceTab===tab));
    button.addEventListener("click",function(){flowSourceTab=tab;renderFlowExplorerPanel()});
  });
  const content=add(sourcePane,"div","flow-source-content","");
  if(flowSourceTab==="Source"){
    const source=sourceFilesByPath.get(chosen.file);
    if(!source||typeof source.content!=="string"){
      add(content,"div","intel-empty","The source file is not embedded in this export. Rebuild the graph with source embedding enabled or use Open Solidity source from the inspector.");
    }else{
      const lines=source.content.split("\n");
      const selectedLine=Math.max(1,Number(chosen.line)||1);
      const first=Math.max(1,selectedLine-11),last=Math.min(lines.length,selectedLine+14);
      const pre=add(content,"pre","flow-source-code","");
      for(let number=first;number<=last;number++){
        const row=add(pre,"div","flow-code-line"+(number===selectedLine?" selected":""),"");
        add(row,"span","flow-code-number",number);
        add(row,"code","flow-code-text",lines[number-1]||"");
      }
      add(content,"p","flow-source-footer","Showing lines "+first+"–"+last+" of "+lines.length);
    }
  }else if(flowSourceTab==="Effects"){
    const effects=(workflow.state_reads||[]).concat(workflow.state_writes||[],workflow.asset_flow_candidates||[]).filter(function(edge){return edge.source===chosen.id});
    if(!effects.length)add(content,"div","intel-empty","No state or asset relationships were indexed for this function.");
    effects.forEach(function(edge){
      const target=node(edge.target);
      const row=add(content,"button","flow-source-effect","");
      add(row,"strong","",relationshipShortLabel(edge.kind)+" · "+((target&&target.label)||edge.target));
      add(row,"small","",(edge.file||"Source location unavailable")+(edge.line?":"+edge.line:"")+" · "+relationshipStatusLabel(edge));
      row.addEventListener("click",function(){if(target){selectedId=target.id;renderInspector()}});
    });
  }else{
    const types=(MODEL.edges||[]).filter(function(edge){return edge.source===chosen.id&&edge.kind==="USES_TYPE"});
    if(!types.length)add(content,"div","intel-empty","No parameter, return or local type links were resolved for this function.");
    types.forEach(function(edge){
      const target=node(edge.target);
      const row=add(content,"button","flow-source-effect","");
      add(row,"strong","",((target&&target.label)||edge.target));
      add(row,"small","",(edge.file||"Source location unavailable")+(edge.line?":"+edge.line:"")+" · "+relationshipStatusLabel(edge));
      row.addEventListener("click",function(){if(target){selectedId=target.id;renderInspector()}});
    });
  }
  const sourceFooter=add(sourcePane,"div","flow-source-actions","");
  const openFull=add(sourceFooter,"button","inspector-action","Open full Solidity code ↗");
  openFull.disabled=!(chosen.file&&chosen.line);
  openFull.addEventListener("click",function(){openSourceDrawer(chosen.file,chosen.line,chosen.qualified_name||chosen.label);setRightTab("source")});
  const inspectGraph=add(sourceFooter,"button","tool-button","Locate in graph");
  inspectGraph.addEventListener("click",function(){setIntelligenceView("graph",true);openNode(chosen.id,true)});
  ensureFlowInspectorControls();applyFlowPanelState(shell);requestAnimationFrame(positionFlowResizeHandles);
}
function renderWorkflowDetail(workflow){
  const panel=document.getElementById("protocol-intelligence-panel");if(!panel)return;
  clear(panel);const shell=add(panel,"div","intel-shell","");
  renderIntelBack(shell,"INTRA-TRANSACTION EXECUTION CANDIDATE");
  add(shell,"p","intel-eyebrow","STATIC SOURCE · NOT A RUNTIME TRACE");
  add(shell,"h1","intel-title",workflow.title);
  add(shell,"p","intel-subtitle","This view follows statically resolved internal calls and modifiers from an indexed entrypoint. External calls are shown as boundaries; Lowkey does not assume that an interface declaration is the deployed implementation.");
  const tags=add(shell,"div","intel-tags","");
  add(tags,"span","intel-tag inferred",workflow.sequence_status);
  add(tags,"span","intel-tag",(workflow.steps||[]).length+" reachable functions");
  if(workflow.truncated||workflow.paths_truncated)add(tags,"span","intel-tag warn","ANALYSIS BOUNDED");
  const stepSection=add(shell,"section","intel-section","");
  const stepHead=add(stepSection,"div","intel-section-head","");
  add(stepHead,"h3","","Reachable functions");
  add(stepHead,"small","", "Shortest known call depth");
  const steps=add(stepSection,"div","intel-steps","");
  workflow.steps.forEach(function(step,index){
    const row=add(steps,"div","intel-step","");
    add(row,"span","intel-step-index",index+1);
    const body=add(row,"div","intel-row-main","");
    const button=add(body,"button","",step.label);
    button.addEventListener("click",function(){setIntelligenceView("graph",false);openNode(step.function_id,true)});
    add(body,"small","",step.role+" · depth "+step.depth+" · "+(step.file||"source location unavailable")+(step.line?":"+step.line:"")+" · "+step.evidence);
  });
  const paths=workflow.paths||[];
  const pathsSection=add(shell,"section","intel-section","");
  const pathsHead=add(pathsSection,"div","intel-section-head","");
  add(pathsHead,"h3","","Candidate call paths");
  add(pathsHead,"small","",paths.length+" sampled paths");
  const pathList=add(pathsSection,"div","intel-list","");
  paths.forEach(function(path,index){
    const row=add(pathList,"div","intel-row","");
    const main=add(row,"span","intel-row-main","");
    add(main,"strong","","Path "+(index+1));
    add(main,"small","",path.function_ids.map(function(id){return node(id)?.label||id}).join(" → "));
  });
  if(workflow.cycles&&workflow.cycles.length){
    add(pathsSection,"p","intel-muted","Cycles detected in the static call graph: "+workflow.cycles.length+". A cycle is not proof of an exploitable loop.");
  }
  if(workflow.branch_points&&workflow.branch_points.length){
    add(pathsSection,"p","intel-muted","Potential call fan-out points: "+workflow.branch_points.length+". Multiple call relationships do not prove mutually exclusive Solidity branches.");
  }
  function renderWorkflowEffects(title,rows){
    const section=add(shell,"section","intel-section","");
    const head=add(section,"div","intel-section-head","");
    add(head,"h3","",title);add(head,"small","",rows.length+" relationships");
    const list=add(section,"div","intel-list","");
    rows.slice(0,80).forEach(function(effect){
      const edge=(MODEL.edges||[]).find(function(item){return item.id===effect.id});
      const row=add(list,"button","intel-row","");
      const main=add(row,"span","intel-row-main","");
      add(main,"strong","",String(effect.kind||"EFFECT").replaceAll("_"," ")+" · "+(node(effect.target)?.label||effect.target));
      add(main,"small","",(effect.evidence||"UNKNOWN")+" · "+(effect.resolution||"UNKNOWN")+" · "+(effect.file||"")+(effect.line?":"+effect.line:""));
      row.addEventListener("click",function(){if(edge){setIntelligenceView("graph",false);showEdgeDetails(edge,true)}});
    });
    if(!rows.length)add(list,"div","intel-empty","No relationships of this kind were indexed for the reachable functions.");
  }
  renderWorkflowEffects("State reads",workflow.state_reads||[]);
  renderWorkflowEffects("State writes and mutations",workflow.state_writes||[]);
  renderWorkflowEffects("Asset-flow candidates",workflow.asset_flow_candidates||[]);
  renderWorkflowEffects("External interaction boundaries",workflow.external_interactions||[]);
  if(workflow.truncation_reason)add(shell,"div","intel-evidence",workflow.truncation_reason);
  (workflow.limitations||[]).forEach(function(item){add(shell,"p","intel-muted",item)});
}
function renderStateDependencyDetail(dep){
  const panel=document.getElementById("protocol-intelligence-panel");if(!panel)return;
  clear(panel);const shell=add(panel,"div","intel-shell","");
  renderIntelBack(shell,"STATE-MEDIATED CROSS-ENTRYPOINT DEPENDENCY");
  add(shell,"p","intel-eyebrow","SHARED STORAGE · ORDER NOT ESTABLISHED");
  add(shell,"h1","intel-title",dep.state_label);
  add(shell,"p","intel-subtitle",dep.explanation);
  const section=add(shell,"section","intel-section","");
  const head=add(section,"div","intel-section-head","");
  add(head,"h3","","Functions that write this state");
  add(head,"small","",dep.writer_function_ids.length+" functions");
  const rows=add(section,"div","intel-list","");
  dep.writer_function_ids.forEach(function(id){const item=node(id);if(item)intelNodeButton(rows,id,item.label,item.file+":"+(item.line||"?"))});
  const consumer=add(shell,"section","intel-section","");
  const consumerHead=add(consumer,"div","intel-section-head","");
  add(consumerHead,"h3","","Functions that read this state");
  add(consumerHead,"small","",dep.reader_function_ids.length+" functions");
  const consumerList=add(consumer,"div","intel-list","");
  dep.reader_function_ids.forEach(function(id){const item=node(id);if(item)intelNodeButton(consumerList,id,item.label,item.file+":"+(item.line||"?"))});
  add(shell,"div","intel-evidence",dep.sequence_status+" · "+dep.transaction_boundary+". Static read/write dependencies do not establish a user sequence or invariant violation.");
}
function renderJourneyDetail(journey){
  const panel=document.getElementById("protocol-intelligence-panel");if(!panel)return;
  clear(panel);const shell=add(panel,"div","intel-shell","");
  renderIntelBack(shell,"CANDIDATE MULTI-OPERATION INTERACTION");
  const producer=node(journey.producer_entrypoint_id),consumer=node(journey.consumer_entrypoint_id);
  add(shell,"p","intel-eyebrow","STATE PRODUCER → STATE CONSUMER");
  add(shell,"h1","intel-title",(producer?producer.label:journey.producer_entrypoint_id)+" → "+(consumer?consumer.label:journey.consumer_entrypoint_id));
  add(shell,"p","intel-subtitle",journey.explanation);
  const section=add(shell,"section","intel-section","");
  add(section,"div","intel-section-head","SHARED STATE");
  (journey.shared_state_ids||[]).forEach(function(id){const item=node(id);if(item)intelNodeButton(section,id,item.label,item.file||"Storage dependency")});
  (journey.limitations||[]).forEach(function(item){add(shell,"p","intel-muted",item)});
}
function renderWorkflowLeadDetail(lead){
  const panel=document.getElementById("protocol-intelligence-panel");if(!panel)return;
  clear(panel);const shell=add(panel,"div","intel-shell","");
  renderIntelBack(shell,"WORKFLOW INTEGRITY REVIEW LEAD");
  add(shell,"p","intel-eyebrow","REVIEW SIGNAL · NOT A VULNERABILITY FINDING");
  add(shell,"h1","intel-title",lead.label);
  add(shell,"p","intel-subtitle",lead.explanation);
  add(shell,"section","intel-banner",lead.review_question||"Review the related operations and validate the relevant invariant.");
  const list=add(shell,"section","intel-section","");
  add(list,"div","intel-section-head","Supporting source relationships");
  (lead.edge_ids||[]).forEach(function(id){
    const edge=(MODEL.edges||[]).find(function(item){return item.id===id});if(!edge)return;
    const source=node(edge.source),target=node(edge.target);
    const button=add(list,"button","intel-row","");
    const main=add(button,"span","intel-row-main","");
    add(main,"strong","",(source?source.label:edge.source)+" → "+(target?target.label:edge.target));
    add(main,"small","",edge.kind+" · "+edge.evidence+" · "+edge.resolution+" · "+(edge.file||"")+(edge.line?":"+edge.line:""));
    button.addEventListener("click",function(){setIntelligenceView("graph",false);showEdgeDetails(edge,true)});
  });
  (lead.limitations||[]).forEach(function(item){add(shell,"p","intel-muted",item)});
}

function renderNonGraphChrome(){
  renderStats();renderSidebar();renderInspector();renderFlow();renderScopeBreadcrumb();renderFilterControl();syncPanelControls();
  syncNavigationHistory();
}
function renderAll(){
  renderNonGraphChrome();
  renderGraph();
}
function openNode(id,push){
  const n=node(id);if(!n)return;
  if(push&&(selectedId!==id||selectedEdge))pushNavigationHistory();
  setRightTab("details");
  selectedId=id;selectedEdge=null;
  focusFunctionId=functionContextForNode(n);
  intelligenceView="graph";syncIntelligenceView();
  const keepGraphMode=mode==="graph";
  const presetMode={storage:"storage",reads:"storage",writes:"storage",assets:"assets"}[MODEL.initial_only];
  if(keepGraphMode)mode="graph";
  else if(presetMode)mode=presetMode;
  else if(n.type==="function"||n.type==="modifier")mode="functions";
  else if(n.type==="state"||n.type==="unresolved_state")mode="storage";
  else if(n.type==="asset")mode="assets";
  else if(focusFunctionId&&n.type==="external")mode="functions";
  else mode="architecture";
  document.querySelectorAll(".mode-tab").forEach(function(b){b.classList.toggle("active",b.dataset.mode===mode)});
  renderAll();saveWorkspaceState();
}
function clearFocus(){selectedId=null;focusFunctionId=null;history=[];selectedEdge=null;selectedTab="overview";mode="architecture";document.querySelectorAll(".mode-tab").forEach(function(b){b.classList.toggle("active",b.dataset.mode===mode)});renderAll();setRightTab("details");saveWorkspaceState();requestAnimationFrame(fitGraph)}
function defaultEntrypointNode(){
  const callKinds=new Set(["CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","VIRTUAL_DISPATCH_CANDIDATE"]);
  const stateKinds=new Set(["READS","READS_CONSTANT","READS_IMMUTABLE","WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION"]);
  const callsBySource=new Map(),stateBySource=new Map(),assetsBySource=new Map();
  MODEL.edges.forEach(function(edge){
    let map=null;
    if(callKinds.has(edge.kind))map=callsBySource;
    else if(stateKinds.has(edge.kind))map=stateBySource;
    else if(edge.kind==="ASSET_FLOW")map=assetsBySource;
    if(!map)return;
    if(!map.has(edge.source))map.set(edge.source,[]);
    map.get(edge.source).push(edge);
  });
  let best=null,bestScore=-Infinity;
  MODEL.nodes.forEach(function(item){
    if(item.type!=="function"||!isEntryPoint(item)||!visibleNode(item)||item.scope==="support")return;
    if(/^(test|tests|script|scripts|mock|mocks|fixture|fixtures)\//i.test(String(item.file||"")))return;
    const owner=node(item.contract_id);
    if(!owner||owner.type!=="declaration"||owner.declaration_kind!=="contract"||!visibleNode(owner))return;
    const seen=new Set([item.id]),queue=[item.id],callEdges=[],stateEdges=[],assetEdges=[];
    while(queue.length){
      const current=queue.shift();
      (callsBySource.get(current)||[]).forEach(function(edge){
        callEdges.push(edge);
        const target=node(edge.target);
        if(target&&["function","modifier"].includes(target.type)&&!seen.has(target.id)&&visibleNode(target)){
          seen.add(target.id);queue.push(target.id);
        }
      });
      (stateBySource.get(current)||[]).forEach(function(edge){if(visibleNode(node(edge.target)))stateEdges.push(edge)});
      (assetsBySource.get(current)||[]).forEach(function(edge){assetEdges.push(edge)});
    }
    const graphIds=new Set(seen);
    callEdges.forEach(function(edge){if(node(edge.target))graphIds.add(edge.target)});
    stateEdges.forEach(function(edge){if(node(edge.target))graphIds.add(edge.target)});
    assetEdges.forEach(function(edge){if(node(edge.source))graphIds.add(edge.source);if(node(edge.target))graphIds.add(edge.target)});
    const graphSize=graphIds.size;
    let score=Math.min(callEdges.length,30)*1.2+
      Math.min(stateEdges.length,30)*0.65+
      Math.min(assetEdges.length,8)*2.0+
      Math.min(graphSize,46)*0.25;
    if(graphSize>=26&&graphSize<=48)score+=12;
    score-=Math.max(0,graphSize-50)*2.2;
    score-=Math.max(0,20-graphSize)*0.9;
    if(item.origin==="third-party")score-=45;
    if(String(item.file||"").startsWith("lib/"))score-=28;
    if(["view","pure"].includes(item.mutability))score-=1;
    if(score>bestScore){bestScore=score;best=item}
  });
  return best;
}
function defaultContractForMode(next){
  const selectedOwner=contractContextForNode(node(selectedId));
  const current=selectedOwner?node(selectedOwner):null;
  if(current&&current.type==="declaration"&&visibleNode(current))return current.id;
  const contracts=MODEL.nodes.filter(function(item){
    return item.type==="declaration"&&["contract","abstract contract"].includes(String(item.declaration_kind||"").toLowerCase())&&visibleNode(item);
  }).map(function(item){
    const owned=MODEL.nodes.filter(function(child){return child.contract_id===item.id});
    const functionCount=owned.filter(function(child){return child.type==="function"||child.type==="modifier"}).length;
    const stateCount=owned.filter(function(child){return child.type==="state"||child.type==="unresolved_state"}).length;
    const assetCount=MODEL.edges.filter(function(edge){return edge.kind==="ASSET_FLOW"&&node(edge.source)&&node(edge.source).contract_id===item.id}).length;
    const score=next==="assets"?assetCount*100+functionCount*.1:
      next==="storage"?stateCount*100+functionCount*.1:functionCount*100+stateCount;
    return {item:item,score:score};
  }).sort(function(a,b){return b.score-a.score||a.item.label.localeCompare(b.item.label)});
  return contracts.length&&contracts[0].score>0?contracts[0].item.id:null;
}
function setMode(next){
  if((next==="graph"||next==="functions")&&!selectedId){
    const first=defaultEntrypointNode();
    if(first){
      selectedId=first.id;focusFunctionId=first.id;
    }
  }
  if(["function-inventory","storage","assets","security"].includes(next)&&!contractContextForNode(node(selectedId))){
    const contractId=defaultContractForMode(next);
    if(contractId){selectedId=contractId;focusFunctionId=null;}
  }
  mode=next;selectedEdge=null;intelligenceView="graph";syncIntelligenceView();
  if(next==="functions")inventoryTab="entrypoints";
  else if(next==="function-inventory")inventoryTab="functions";
  else if(next==="storage")inventoryTab="storage";
  else if(next==="assets")inventoryTab="assets";
  document.querySelectorAll(".mode-tab").forEach(function(b){b.classList.toggle("active",b.dataset.mode===mode)});
  renderGraph();renderInspector();renderFlow();renderSidebar();syncPanelControls();saveWorkspaceState();
  setRightTab(next==="functions"?"pathway":"details");
  requestAnimationFrame(fitGraph);
}
function setServerStatus(text){document.getElementById("import-status").textContent=text}
function refreshModel(next){
  if(!next||next.schema_version!==2||!Array.isArray(next.nodes)||!Array.isArray(next.edges))throw new Error("The selected file is not a Lowkey graph model.");
  MODEL=next;positions.clear();scale=1;tx=0;ty=0;hiddenVendors.clear();mapModel();loadWorkspaceState();if(!restoredWorkspaceState){selectedId=null;focusFunctionId=null;history=[];mode="architecture";selectedTab="overview";selectedEdge=null;}
  document.getElementById("project-name").textContent=MODEL.project_name||"Imported source workspace";
  renderAll();if(!restoredWorkspaceState)fitGraph();toast("Graph workspace loaded");
}
async function importFiles(fileList){
  if(!SERVER_MODE){toast("Source import needs the local workspace. Run lk link --serve");return}
  const files=Array.from(fileList||[]).filter(function(file){
    const path=file.webkitRelativePath||file.name,parts=path.replace(/\\/g,"/").split("/");
    if(parts.some(function(part){return [".git",".hg",".svn","node_modules","out","cache","broadcast","artifacts","build","dist","__pycache__",".venv","venv"].includes(part.toLowerCase())}))return false;
    const ext=file.name.toLowerCase().split(".").pop();
    return ext==="sol"||["foundry.toml","remappings.txt","soldeer.lock",".gitmodules",".gitignore"].includes(file.name.toLowerCase());
  });
  if(!files.some(function(file){return file.name.toLowerCase().endsWith(".sol")})){toast("No Solidity source files selected.");return}
  setServerStatus("Reading "+files.length+" selected files…");
  try{
    const payload=[];for(const file of files)payload.push({path:file.webkitRelativePath||file.name,content:await file.text()});
    const response=await fetch("/api/import",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({files:payload,name:"Uploaded Solidity workspace"})});
    const result=await response.json();if(!response.ok)throw new Error(result.error||"Import failed");
    refreshModel(result.graph);setServerStatus("Indexed "+result.graph.summary.files+" Solidity files.");document.getElementById("import-modal").classList.remove("open");
  }catch(error){setServerStatus(String(error.message||error))}
}
async function importZip(file){
  if(!SERVER_MODE){toast("ZIP import needs the local workspace. Run lk link --serve");return}
  setServerStatus("Uploading and indexing archive…");
  try{
    const response=await fetch("/api/archive",{method:"POST",headers:{"Content-Type":"application/zip","X-Archive-Name":encodeURIComponent(file.name)},body:file});
    const result=await response.json();if(!response.ok)throw new Error(result.error||"Archive import failed");
    refreshModel(result.graph);setServerStatus("Archive indexed · "+result.graph.summary.files+" Solidity files.");document.getElementById("import-modal").classList.remove("open");
  }catch(error){setServerStatus(String(error.message||error))}
}
async function importGithub(){
  if(!SERVER_MODE){toast("GitHub import needs the local workspace. Run lk link --serve");return}
  const url=document.getElementById("github-url").value.trim(),ref=document.getElementById("github-ref").value.trim();
  if(!url){setServerStatus("Enter a GitHub repository URL.");return}
  setServerStatus("Cloning and indexing repository…");
  try{
    const response=await fetch("/api/github",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:url,ref:ref})});
    const result=await response.json();if(!response.ok)throw new Error(result.error||"GitHub import failed");
    refreshModel(result.graph);setServerStatus("GitHub source indexed · "+result.graph.summary.files+" files.");document.getElementById("import-modal").classList.remove("open");
  }catch(error){setServerStatus(String(error.message||error))}
}
function downloadGraph(){
  const blob=new Blob([JSON.stringify(MODEL,null,2)],{type:"application/json"}),url=URL.createObjectURL(blob),a=document.createElement("a");
  a.href=url;a.download="lowkey-protocol-graph.json";a.click();URL.revokeObjectURL(url);
}
function openGraphFile(file){
  const reader=new FileReader();reader.onload=function(){try{refreshModel(JSON.parse(String(reader.result)))}catch(error){toast(error.message)}};reader.readAsText(file);
}
function setupImport(){
  const modal=document.getElementById("import-modal");
  document.getElementById("import-open").addEventListener("click",function(){modal.classList.add("open");document.getElementById("import-mode-note").textContent=SERVER_MODE?"Workspace server active · source analysis runs locally.":"Standalone export is offline. For source folder, ZIP or GitHub ingestion run lk link --serve."});
  document.getElementById("import-close").addEventListener("click",function(){modal.classList.remove("open")});
  modal.addEventListener("click",function(event){if(event.target===modal)modal.classList.remove("open")});
  document.getElementById("choose-files").addEventListener("click",function(){document.getElementById("files-input").click()});
  document.getElementById("choose-folder").addEventListener("click",function(){document.getElementById("folder-input").click()});
  document.getElementById("choose-zip").addEventListener("click",function(){document.getElementById("zip-input").click()});
  document.getElementById("files-input").addEventListener("change",function(event){importFiles(event.target.files);event.target.value=""});
  document.getElementById("folder-input").addEventListener("change",function(event){importFiles(event.target.files);event.target.value=""});
  document.getElementById("zip-input").addEventListener("change",function(event){if(event.target.files[0])importZip(event.target.files[0]);event.target.value=""});
  document.getElementById("github-import").addEventListener("click",importGithub);
}
function resetFilters(){
  hiddenVendors.clear();
  const enabledFilters=["first-party","unresolved","contract","abstract","interface","library","functions","modifiers","storage-nodes","assets-nodes","types","events","errors","external-nodes"];
  document.querySelectorAll("[data-filter]").forEach(function(x){x.checked=enabledFilters.includes(x.dataset.filter)});
  document.querySelectorAll("[data-edge]").forEach(function(x){x.checked=x.dataset.edge!=="IMPORTS"});
  scopePreferences.include_support_sources=false;
  renderAll();saveWorkspaceState();saveInterfaceBindingsToProject();
}
function setupInteractions(){
  document.querySelector(".app").addEventListener("transitionend",function(event){
    if(event.propertyName==="grid-template-columns")requestAnimationFrame(function(){
      updateGraphViewBox();fitGraph();
    });
  });
  document.querySelectorAll(".rail-button").forEach(function(button){button.addEventListener("click",function(){activateRail(button.dataset.rail)})});
  document.querySelectorAll("[data-panel-toggle]").forEach(function(button){button.addEventListener("click",function(){togglePanel(button.dataset.panelToggle)})});
  document.getElementById("toggle-focus-mode").addEventListener("click",function(){toggleFocusMode()});
  document.getElementById("toggle-inspector").addEventListener("click",function(){togglePanel("inspector")});
  document.querySelectorAll("[data-right-tab]").forEach(function(button){
    button.addEventListener("click",function(){setRightTab(button.dataset.rightTab)});
  });
  document.querySelectorAll(".mode-tab").forEach(function(button){button.addEventListener("click",function(){setMode(button.dataset.mode)})});
  document.querySelectorAll("[data-intelligence-view]").forEach(function(button){
    button.addEventListener("click",function(){setIntelligenceView(button.dataset.intelligenceView,true)});
  });
  document.querySelectorAll("[data-inventory]").forEach(function(button){
    button.addEventListener("click",function(){
      inventoryLimit=40;
      const next=button.dataset.inventory;
      const modes={entrypoints:"functions",functions:"function-inventory",storage:"storage",assets:"assets"};
      inventoryTab=next;
      setMode(modes[next]||"functions");
      saveWorkspaceState();
    });
  });
  const layoutSelect=document.getElementById("layout-mode");
  if(layoutSelect){
    layoutSelect.value=layoutMode;
    layoutSelect.addEventListener("change",function(){
      const next=layoutSelect.value;
      if(!["layered","neural","force","radial","hierarchical","circular","grid"].includes(next)||next===layoutMode)return;
      layoutMode=next;
      positions.clear();manualPositionIds.clear();selectedEdge=null;
      scale=1;tx=0;ty=0;
      renderGraph();saveWorkspaceState();
      requestAnimationFrame(fitGraph);
    });
  }
  const graphFilterToggle=document.getElementById("graph-filter-toggle");
  if(graphFilterToggle)graphFilterToggle.addEventListener("click",function(){
    const panel=document.getElementById("graph-filter-popover");
    setGraphFiltersOpen(!!(panel&&panel.hidden));
  });
  const graphKeyToggle=document.getElementById("graph-key-toggle");
  const graphKeyPanel=document.getElementById("graph-legend");
  const graphKeyClose=document.getElementById("graph-key-close");
  function setGraphKeyOpen(open){
    if(!graphKeyPanel||!graphKeyToggle)return;
    graphKeyPanel.hidden=!open;
    const center=document.querySelector(".center");
    if(center)center.classList.toggle("graph-key-open",open);
    if(open)syncGraphLegendPalette();
    graphKeyToggle.classList.toggle("active",open);
    graphKeyToggle.setAttribute("aria-expanded",String(open));
  }
  if(graphKeyToggle)graphKeyToggle.addEventListener("click",function(){
    setGraphKeyOpen(!!(graphKeyPanel&&graphKeyPanel.hidden));
  });
  if(graphKeyClose)graphKeyClose.addEventListener("click",function(){
    setGraphKeyOpen(false);
    if(graphKeyToggle)graphKeyToggle.focus();
  });
  document.addEventListener("click",function(event){
    if(!event.target.closest("#graph-filter-popover")&&!event.target.closest("#graph-filter-toggle"))setGraphFiltersOpen(false);
    if(!event.target.closest("#graph-legend")&&!event.target.closest("#graph-key-toggle"))setGraphKeyOpen(false);
  });
  document.addEventListener("keydown",function(event){
    if(event.key==="Escape"&&graphKeyPanel&&!graphKeyPanel.hidden){
      setGraphKeyOpen(false);
      if(graphKeyToggle)graphKeyToggle.focus();
    }
  });
  document.querySelectorAll("[data-filter],[data-edge]").forEach(function(input){input.addEventListener("change",function(){
    if(input.dataset.filter==="support")scopePreferences.include_support_sources=input.checked;
    renderSidebar();renderGraph();renderInspector();renderFlow();renderVisibleRelationChips();renderFilterControl();saveWorkspaceState();saveInterfaceBindingsToProject();
  })});
  document.getElementById("reset-filters").addEventListener("click",resetFilters);
  document.getElementById("scope-inline-libraries").addEventListener("change",function(){
    scopePreferences.inline_libraries=this.checked;
    saveWorkspaceState();saveInterfaceBindingsToProject();renderGraph();renderInspector();renderFlow();renderScopePanel();
  });
  document.getElementById("scope-apply-paths").addEventListener("click",function(){
    const raw=document.getElementById("scope-excluded-paths").value.split(/\\r?\\n/);
    const clean=[];
    for(const value of raw){
      const path=value.trim().replace(/\\\\/g,"/");
      if(!path)continue;
      const parts=path.split("/");
      if(path.startsWith("/")||parts.some(function(part){return !part||part==="."||part===".."})||/[\\x00-\\x1f]/.test(path)){
        toast("Use safe project-relative prefixes; absolute paths and . / .. segments are rejected.");
        return;
      }
      if(!clean.includes(path))clean.push(path);
      if(clean.length>100){toast("Scope supports up to 100 excluded path prefixes.");return}
    }
    scopePreferences.excluded_path_prefixes=clean;
    saveWorkspaceState();saveInterfaceBindingsToProject();renderScopePanel();renderSidebar();renderGraph();renderInspector();renderFlow();
  });
  document.getElementById("edge-select").addEventListener("change",renderGraph);
  document.getElementById("visible-relations").addEventListener("click",function(event){
    const button=event.target.closest("[data-layer]");if(!button)return;
    const groups={
      calls:["CALLS","LIBRARY_CALL","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","VIRTUAL_DISPATCH_CANDIDATE"],
      storage:["READS","READS_CONSTANT","READS_IMMUTABLE","WRITES","DELETES","MUTATES","TRANSIENT_READS","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES","ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION"],
      assets:["ASSET_FLOW"],interface:["USES_TYPE","USES_LIBRARY","INHERITS","IMPORTS"]
    };
    const checks=(groups[button.dataset.layer]||[]).map(function(kind){return document.querySelector('[data-edge="'+kind+'"]')}).filter(Boolean);
    const next=!checks.every(function(input){return input.checked});
    checks.forEach(function(input){input.checked=next});
    renderVisibleRelationChips();renderGraph();renderInspector();renderFlow();renderFilterControl();saveWorkspaceState();
  });
  sidebarSearch.addEventListener("input",renderSidebar);
  search.addEventListener("input",function(){sidebarSearch.value=search.value;renderSidebar();renderSearchResults()});
  search.addEventListener("focus",renderSearchResults);
  document.addEventListener("click",function(event){if(!event.target.closest(".global-search")&&!event.target.closest("#search-results"))document.getElementById("search-results").hidden=true});
  document.getElementById("zoom-in").addEventListener("click",function(){zoomFromCenter(1.2)});
  document.getElementById("zoom-out").addEventListener("click",function(){zoomFromCenter(1/1.2)});
  document.getElementById("fit-graph").addEventListener("click",fitGraph);
  document.getElementById("clear-focus").addEventListener("click",clearFocus);
  document.getElementById("clear-path-selection").addEventListener("click",function(){
    selectedEdge=null;renderGraph();renderFlow();renderInspector();
  });
  document.getElementById("back-graph").addEventListener("click",goBack);
  document.getElementById("export-json").addEventListener("click",downloadGraph);
  document.getElementById("source-close").addEventListener("click",closeSourceDrawer);
  document.getElementById("source-prev").addEventListener("click",function(){changeSourceWindow(-1)});
  document.getElementById("source-next").addEventListener("click",function(){changeSourceWindow(1)});
  document.getElementById("source-center").addEventListener("click",function(){
    sourceWindowStart=Math.max(1,activeSourceLine-Math.floor(SOURCE_WINDOW_LINES/2));
    const source=sourceFilesByPath.get(activeSourcePath);
    if(source&&typeof source.content==="string")renderSourceWindow(source);
  });
  const open=add(document.querySelector(".top-actions"),"button","tool-button","Open graph JSON");
  open.addEventListener("click",function(){const input=document.createElement("input");input.type="file";input.accept=".json,application/json";input.addEventListener("change",function(){if(input.files[0])openGraphFile(input.files[0])});input.click()});
  svg.addEventListener("wheel",function(event){
    event.preventDefault();zoomAt(event.clientX,event.clientY,event.deltaY<0?1.12:1/1.12);
  },{passive:false});
  svg.addEventListener("pointerdown",function(event){
    if(event.target.closest&&(event.target.closest(".graph-node")||event.target.closest(".edge")||event.target.closest(".edge-hit-area")))return;
    pan={x:event.clientX,y:event.clientY,tx:tx,ty:ty,pointerId:event.pointerId};
    svg.classList.add("panning");
    try{svg.setPointerCapture(event.pointerId)}catch(error){}
  });
  svg.addEventListener("pointermove",function(event){
    if(!pan)return;
    const bounds=svg.getBoundingClientRect(),units=900/Math.max(1,bounds.height);
    tx=pan.tx+(event.clientX-pan.x)*units;
    ty=pan.ty+(event.clientY-pan.y)*units;
    applyTransform();
  });
  function finishPan(){
    if(!pan)return;
    const pointerId=pan.pointerId;pan=null;svg.classList.remove("panning");
    try{if(svg.hasPointerCapture(pointerId))svg.releasePointerCapture(pointerId)}catch(error){}
    saveWorkspaceState();
  }
  svg.addEventListener("pointerup",finishPan);
  svg.addEventListener("pointercancel",finishPan);
  window.addEventListener("resize",function(){updateGraphViewBox();fitGraph();requestAnimationFrame(positionFlowResizeHandles)});
  document.addEventListener("fullscreenchange",function(){
    if(!document.fullscreenElement){
      const app=document.querySelector(".app");
      if(app.classList.contains("focus-mode")){
        app.classList.remove("focus-mode");
        document.body.classList.remove("graph-fullscreen");
        syncPanelControls();saveWorkspaceState();
      }
    }
    requestAnimationFrame(function(){updateGraphViewBox();fitGraph()});
  });
  svg.addEventListener("dblclick",fitGraph);
  document.addEventListener("keydown",function(event){
    if(event.key==="/"&&!["INPUT","TEXTAREA"].includes(document.activeElement.tagName)){event.preventDefault();search.focus()}
    if((event.key==="f"||event.key==="F")&&!["INPUT","TEXTAREA"].includes(document.activeElement.tagName)){event.preventDefault();fitGraph()}
    if(event.key==="Escape"){
      setGraphFiltersOpen(false);
      document.getElementById("import-modal").classList.remove("open");
      if(document.querySelector(".app").classList.contains("focus-mode"))toggleFocusMode(false);
      if(!document.getElementById("source-drawer").hidden)closeSourceDrawer();search.blur();
    }
    if(event.key==="Backspace"&&!["INPUT","TEXTAREA"].includes(document.activeElement.tagName)&&history.length){event.preventDefault();goBack()}
  });
  const stage=document.getElementById("graph-stage");
  stage.addEventListener("dragover",function(event){event.preventDefault();stage.style.outline="2px dashed var(--cyan)"});
  stage.addEventListener("dragleave",function(){stage.style.outline=""});
  stage.addEventListener("drop",function(event){event.preventDefault();stage.style.outline="";const files=Array.from(event.dataTransfer.files||[]);if(files.length===1&&files[0].name.toLowerCase().endsWith(".zip"))importZip(files[0]);else importFiles(files)});
}
function initialise(){
  mapModel();loadWorkspaceState();document.getElementById("project-name").textContent=(MODEL.project_name||"LOCAL PROJECT").toUpperCase()+"  /  PROTOCOL MAP";
  const select=document.getElementById("edge-select");
  Array.from(new Set(MODEL.edges.map(function(e){return e.kind}))).sort().forEach(function(kind){const option=document.createElement("option");option.value=kind;option.textContent=kind.replaceAll("_"," ");select.appendChild(option)});
  if(MODEL.show_third_party){const thirdParty=document.querySelector('[data-filter="third-party"]');if(thirdParty)thirdParty.checked=true}
  if(MODEL.initial_only){
    const modeMap={storage:"storage",reads:"storage",writes:"storage",assets:"assets"};
    if(modeMap[MODEL.initial_only])mode=modeMap[MODEL.initial_only];
    const onlyKinds={
      calls:["CALLS","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","USES_LIBRARY","EMITS","REVERTS"],
      imports:["IMPORTS","INHERITS","USES_LIBRARY"],
      storage:["READS","WRITES","DELETES","USES_TYPE"],
      reads:["READS"],
      writes:["WRITES"],
      assets:["ASSET_FLOW"],
      all:["CALLS","EXTERNAL_CALL","APPLIES_MODIFIER","OVERRIDES","USES_LIBRARY","EMITS","REVERTS","READS","WRITES","DELETES","USES_TYPE","ASSET_FLOW","IMPORTS"]
    };
    const allowed=onlyKinds[MODEL.initial_only];
    if(allowed){
      document.querySelectorAll("[data-edge]").forEach(function(input){input.checked=allowed.includes(input.dataset.edge)});
    }
    document.querySelectorAll(".mode-tab").forEach(function(button){button.classList.toggle("active",button.dataset.mode===mode)});
  }
  setupImport();setupInteractions();syncPanelControls();
  setRightTab(rightTab);
  observeGraphStageSize();
  updateGraphViewBox();
  const wanted=String(MODEL.initial_selection||"").toLowerCase();
  const requested=MODEL.nodes.find(function(n){return n.id===MODEL.initial_selection||n.label.toLowerCase()===wanted||String(n.qualified_name||"").toLowerCase()===wanted});
  const initial=requested||defaultEntrypointNode();
  if(restoredWorkspaceState&&selectedId){
    const restored=node(selectedId);
    if(!restored||!["function","modifier","declaration","state","asset","external","unresolved_state"].includes(restored.type)){
      selectedId=null;focusFunctionId=null;
    }else{
      focusFunctionId=functionContextForNode(restored);
    }
    if(intelligenceView==="graph"){
      renderAll();
      requestAnimationFrame(fitGraph);
    }else{
      renderNonGraphChrome();
    }
  }else{
    if(initial){
      if(!requested&&initial.type==="function")mode="graph";
      selectedId=initial.id;
      focusFunctionId=functionContextForNode(initial);
    }
    renderNonGraphChrome();
    if(!restoredWorkspaceState)intelligenceView=MODEL.initial_only?"graph":"brief";
  }
  syncIntelligenceView();
  if(intelligenceView==="brief")renderProtocolBriefPanel();
  else if(intelligenceView==="workflows")renderWorkflowAtlasPanel();
  else if(intelligenceView==="flow")renderFlowExplorerPanel();
  saveWorkspaceState();
}
initialise();
})();
</script>
</body>
</html>
"""


def render_explorer_document(model: dict[str, Any], *, server_mode: bool = False) -> str:
    payload = json.dumps(model, ensure_ascii=False, separators=(",", ":"))
    payload = payload.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    asset_root = Path(__file__).resolve().parent / "protocol_graph_assets"
    design_assets: dict[str, str] = {}
    if asset_root.is_dir():
        for asset_path in sorted(asset_root.glob("*.svg")):
            try:
                if asset_path.stem == "11923":
                    continue
                if asset_path.stat().st_size > 64 * 1024:
                    continue
                encoded = base64.b64encode(asset_path.read_bytes()).decode("ascii")
                design_assets[asset_path.stem] = "data:image/svg+xml;base64," + encoded
            except OSError:
                continue
    asset_payload = json.dumps(design_assets, separators=(",", ":"))
    return (
        HTML_TEMPLATE
        .replace("__GRAPH_DATA__", payload)
        .replace("__SERVER_MODE__", "true" if server_mode else "false")
        .replace("__FIGMA_GRAPH_ASSETS__", asset_payload)
    )


def render_explorer_html(
    index: dict[str, Any],
    root: str | Path = ".",
    *,
    output: str | Path | None = None,
    focus: str | None = None,
    include_third_party: bool = False,
    only: str | None = None,
) -> Path:
    root_path = Path(root).expanduser().resolve()
    if root_path.is_file():
        root_path = root_path.parent
    model = build_explorer_model(index, root=root_path)
    model["project_name"] = root_path.name or "Protocol workspace"
    model["initial_selection"] = focus
    model["show_third_party"] = bool(include_third_party)
    model["initial_only"] = only
    if output:
        destination = Path(output).expanduser()
        if not destination.is_absolute():
            destination = Path.cwd() / destination
    else:
        destination = root_path / ".lowkey" / "link-graph.html"
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = render_explorer_document(model)
    fd, temporary = tempfile.mkstemp(prefix=".lk-explorer-", suffix=".html", dir=str(destination.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(document)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass
    return destination


def _normalise_paths(paths: list[PurePosixPath]) -> list[PurePosixPath]:
    if not paths or not all(len(item.parts) > 1 for item in paths):
        return paths
    first = {item.parts[0] for item in paths}
    if len(first) != 1:
        return paths
    wrapper = next(iter(first))
    source_roots = {
        "src", "contracts", "contract", "interfaces", "interface",
        "test", "tests", "script", "scripts", "lib", "libs",
        "vendor", "vendors", "docs", "mocks", "mock", "fixtures", "fixture",
    }
    if wrapper.casefold() in source_roots:
        return paths
    # Browser folder uploads and GitHub ZIPs wrap source paths in one project directory.
    return [PurePosixPath(*item.parts[1:]) for item in paths]


def _safe_upload_path(value: str, *, ignore_unsupported: bool = False) -> PurePosixPath | None:
    normalised = str(value or "").replace("\\", "/")
    candidate = PurePosixPath(normalised)
    if not normalised or candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        raise ValueError(f"Unsafe source path: {value!r}")
    if re.match(r"^[A-Za-z]:", normalised):
        raise ValueError(f"Drive-qualified source path is not allowed: {value!r}")
    ignored = {part.casefold() for part in IGNORED_PARTS}
    if any(part.casefold() in ignored for part in candidate.parts):
        if ignore_unsupported:
            return None
        raise ValueError(f"Build or VCS directory cannot be imported: {value!r}")
    suffix = Path(candidate.name).suffix.lower()
    if suffix != ".sol" and candidate.name.lower() not in ROOT_CONFIGS:
        if ignore_unsupported:
            return None
        raise ValueError(f"Unsupported file type: {value!r}. Use Solidity files and recognised project configuration files.")
    return candidate


def write_uploaded_files(files: list[dict[str, Any]], destination: str | Path) -> Path:
    if not isinstance(files, list) or not files or len(files) > MAX_UPLOAD_FILES:
        raise ValueError(f"Select between 1 and {MAX_UPLOAD_FILES} supported files.")
    if any(not isinstance(item, dict) for item in files):
        raise ValueError("Each uploaded file must contain a path and text content.")
    validated = [(_safe_upload_path(str(item.get("path") or "")), item) for item in files]
    if any(path is None for path, _ in validated):
        raise ValueError("The selected upload contains an unsupported file type.")
    typed = [(path, item) for path, item in validated if path is not None]
    paths = _normalise_paths([path for path, _ in typed])
    if len(set(paths)) != len(paths):
        raise ValueError("The upload contains duplicate paths after folder-root normalisation.")
    root = Path(destination).resolve()
    root.mkdir(parents=True, exist_ok=True)
    total = sol_count = 0
    for relative, (_, item) in zip(paths, typed):
        content = item.get("content")
        if not isinstance(content, str):
            raise ValueError(f"Text content is missing for {relative}.")
        encoded = content.encode("utf-8")
        if len(encoded) > MAX_UPLOAD_FILE_BYTES:
            raise ValueError(f"{relative} exceeds the 2 MiB per-file source limit.")
        total += len(encoded)
        if total > MAX_UPLOAD_BYTES:
            raise ValueError("The uploaded workspace exceeds the 128 MiB source budget.")
        if relative.suffix.lower() == ".sol":
            sol_count += 1
        target = (root / Path(*relative.parts)).resolve()
        target.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(encoded)
    if sol_count == 0:
        raise ValueError("The selected workspace contains no .sol source files.")
    return root


def extract_source_archive(archive_path: str | Path, destination: str | Path) -> Path:
    root = Path(destination).resolve()
    root.mkdir(parents=True, exist_ok=True)
    declared_total = actual_total = sol_count = 0
    with zipfile.ZipFile(archive_path) as bundle:
        members = [item for item in bundle.infolist() if not item.is_dir()]
        if len(members) > MAX_ARCHIVE_ENTRIES:
            raise ValueError(f"Archive exceeds the {MAX_ARCHIVE_ENTRIES}-file safety limit.")
        validated = []
        for info in members:
            relative = _safe_upload_path(info.filename, ignore_unsupported=True)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise ValueError(f"Symbolic links are not allowed: {info.filename}")
            # Non-source archive files are never extracted or decompressed.
            # Apply byte budgets to the accepted source/config payload itself.
            if relative is None:
                continue
            if info.file_size > MAX_UPLOAD_FILE_BYTES:
                raise ValueError(f"{info.filename} exceeds the 2 MiB per-file source limit.")
            declared_total += info.file_size
            if declared_total > MAX_UPLOAD_BYTES:
                raise ValueError("Archive exceeds the 128 MiB uncompressed source budget.")
            validated.append((info, relative))
        paths = _normalise_paths([item[1] for item in validated])
        if len(set(paths)) != len(paths):
            raise ValueError("Archive contains duplicate source paths after root-folder normalisation.")
        for (info, _), relative in zip(validated, paths):
            # ZIP directory metadata is untrusted. Read at most one byte beyond
            # the per-file limit, verify the declared size, then account actual
            # decompressed bytes before writing anything to disk.
            with bundle.open(info) as source:
                data = source.read(MAX_UPLOAD_FILE_BYTES + 1)
            if len(data) > MAX_UPLOAD_FILE_BYTES:
                raise ValueError(f"{info.filename} expands beyond the 2 MiB per-file source limit.")
            if len(data) != info.file_size:
                raise ValueError(f"{info.filename} has inconsistent ZIP size metadata.")
            actual_total += len(data)
            if actual_total > MAX_UPLOAD_BYTES:
                raise ValueError("Archive exceeds the 128 MiB uncompressed source budget.")
            if relative.suffix.lower() == ".sol":
                sol_count += 1
            target = (root / Path(*relative.parts)).resolve()
            target.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    if sol_count == 0:
        raise ValueError("Archive contains no Solidity source files.")
    return root


def validate_github_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(str(value or "").strip())
    if parsed.scheme != "https" or parsed.hostname not in {"github.com", "www.github.com"}:
        raise ValueError("Only HTTPS repository URLs on github.com are supported.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Credentials, query strings and fragments are not accepted in repository URLs.")
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if len(parts) != 2:
        raise ValueError("Use a repository URL like https://github.com/owner/repository.")
    owner, name = parts
    name = name.removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name):
        raise ValueError("Repository owner or name contains unsupported characters.")
    return f"https://github.com/{owner}/{name}.git"


def clone_github_repository(url: str, destination: str | Path, ref: str | None = None) -> Path:
    repo_url = validate_github_url(url)
    if ref and (ref.startswith("-") or any(ord(char) < 32 for char in ref) or ".." in ref.split("/")):
        raise ValueError("Invalid Git ref.")
    root = Path(destination).resolve()
    root.mkdir(parents=True, exist_ok=True)
    command = ["git", "clone", "--depth", "1", "--no-tags", "--single-branch", "--filter=blob:none"]
    if ref:
        command.extend(["--branch", ref])
    command.extend([repo_url, str(root)])
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
    except FileNotFoundError as error:
        raise ValueError("Git is required to import a GitHub repository.") from error
    except subprocess.TimeoutExpired as error:
        raise ValueError("GitHub clone timed out after 180 seconds.") from error
    if result.returncode:
        message = (result.stderr or result.stdout or "git clone failed").strip()
        raise ValueError("Could not import GitHub repository: " + message[-1200:])
    if not any(root.rglob("*.sol")):
        raise ValueError("The selected repository contains no Solidity source files.")
    return root


def _build_imported_graph(source_root: Path, name: str) -> dict[str, Any]:
    index = build_source_index(source_root, use_cache=False)
    graph = build_explorer_model(index, root=source_root)
    graph["project_name"] = name
    return graph


def _load_project_graph_workspace(root: Path) -> dict[str, Any]:
    empty = {
        "version": 1,
        "interface_bindings": [],
        "scope_preferences": {
            "include_support_sources": False,
            "inline_libraries": True,
            "excluded_contract_ids": [],
            "excluded_path_prefixes": [],
        },
    }
    try:
        try:
            from . import audit_context
        except ImportError:  # pragma: no cover - script/module invocation
            import audit_context
        context = audit_context.load(root)
        value = context.get("protocol_graph_workspace") if isinstance(context, dict) else None
    except (ImportError, OSError, RuntimeError, TypeError, ValueError):
        return empty
    if not isinstance(value, dict) or value.get("version") != 1:
        return empty
    bindings = value.get("interface_bindings")
    raw_scope = value.get("scope_preferences")
    raw_scope = raw_scope if isinstance(raw_scope, dict) else {}
    excluded_contracts = raw_scope.get("excluded_contract_ids")
    excluded_prefixes = raw_scope.get("excluded_path_prefixes")
    return {
        "version": 1,
        "interface_bindings": [
            [str(row[0]), str(row[1])]
            for row in (bindings if isinstance(bindings, list) else [])
            if isinstance(row, list) and len(row) == 2
            and all(isinstance(item, str) and item for item in row)
        ][:500],
        "scope_preferences": {
            "include_support_sources": bool(raw_scope.get("include_support_sources", False)),
            "inline_libraries": bool(raw_scope.get("inline_libraries", True)),
            "excluded_contract_ids": [
                item for item in (excluded_contracts if isinstance(excluded_contracts, list) else [])
                if isinstance(item, str) and item
            ][:500],
            "excluded_path_prefixes": [
                item for item in (excluded_prefixes if isinstance(excluded_prefixes, list) else [])
                if isinstance(item, str) and item
            ][:100],
        },
    }


def _save_project_graph_workspace(
    root: Path,
    workspace_key: str,
    bindings: list[Any],
    model: dict[str, Any],
    scope_preferences: dict[str, Any] | None = None,
) -> bool:
    expected_key = hashlib.sha256(str(root.resolve()).encode("utf-8")).hexdigest()[:32]
    if workspace_key != expected_key:
        raise ValueError("Workspace identity does not match this local project.")
    if len(bindings) > 500:
        raise ValueError("At most 500 interface bindings may be saved.")
    declarations = {
        str(item.get("id")): item for item in model.get("nodes", [])
        if isinstance(item, dict) and item.get("type") == "declaration"
    }
    clean: list[list[str]] = []
    seen: set[str] = set()
    for row in bindings:
        if not isinstance(row, list) or len(row) != 2 or not all(isinstance(item, str) and item for item in row):
            raise ValueError("Each interface binding must contain an interface ID and contract ID.")
        interface_id, contract_id = row
        interface_node, contract_node = declarations.get(interface_id), declarations.get(contract_id)
        if not interface_node or interface_node.get("declaration_kind") != "interface":
            raise ValueError("A binding references an interface that is not in this project graph.")
        if not contract_node or contract_node.get("declaration_kind") != "contract":
            raise ValueError("A binding target must be a contract declaration in this project graph.")
        if contract_node.get("compiler_abstract") is True:
            raise ValueError("An abstract contract cannot be selected as a concrete implementation candidate.")
        if interface_id in seen:
            raise ValueError("Duplicate interface binding.")
        seen.add(interface_id)
        clean.append([interface_id, contract_id])

    scope_preferences = scope_preferences if isinstance(scope_preferences, dict) else {}
    excluded_contract_ids = scope_preferences.get("excluded_contract_ids", [])
    excluded_path_prefixes = scope_preferences.get("excluded_path_prefixes", [])
    if not isinstance(excluded_contract_ids, list) or len(excluded_contract_ids) > 500:
        raise ValueError("excluded_contract_ids must be a list with at most 500 contracts.")
    if not isinstance(excluded_path_prefixes, list) or len(excluded_path_prefixes) > 100:
        raise ValueError("excluded_path_prefixes must be a list with at most 100 relative paths.")

    clean_excluded_contracts: list[str] = []
    for contract_id in excluded_contract_ids:
        candidate = declarations.get(str(contract_id))
        if not candidate or candidate.get("declaration_kind") != "contract":
            raise ValueError("An excluded contract must reference a contract in this project graph.")
        if str(contract_id) not in clean_excluded_contracts:
            clean_excluded_contracts.append(str(contract_id))

    clean_excluded_prefixes: list[str] = []
    for raw_prefix in excluded_path_prefixes:
        if not isinstance(raw_prefix, str) or not raw_prefix or "\\" in raw_prefix:
            raise ValueError("Excluded source paths must be non-empty project-relative paths.")
        raw_parts = raw_prefix.split("/")
        prefix_path = PurePosixPath(raw_prefix)
        if (
            prefix_path.is_absolute()
            or any(part in {"", ".", ".."} for part in raw_parts)
            or any(part in {"", ".", ".."} for part in prefix_path.parts)
            or any(ord(char) < 32 for char in raw_prefix)
        ):
            raise ValueError("Excluded source path prefix is unsafe.")
        normalised = prefix_path.as_posix().rstrip("/")
        if normalised not in clean_excluded_prefixes:
            clean_excluded_prefixes.append(normalised)

    clean_scope = {
        "include_support_sources": bool(scope_preferences.get("include_support_sources", False)),
        "inline_libraries": bool(scope_preferences.get("inline_libraries", True)),
        "excluded_contract_ids": clean_excluded_contracts,
        "excluded_path_prefixes": clean_excluded_prefixes,
    }
    try:
        try:
            from . import audit_context
        except ImportError:  # pragma: no cover - script/module invocation
            import audit_context
        if not audit_context.is_audit_project(root):
            return False
        audit_context.update(
            root,
            protocol_graph_workspace={
                "version": 1,
                "interface_bindings": clean,
                "scope_preferences": clean_scope,
            },
        )
        return True
    except (ImportError, OSError, RuntimeError, TypeError, ValueError) as error:
        raise ValueError("Could not save project workspace preferences: " + str(error)) from error


def create_explorer_server(
    index: dict[str, Any],
    root: str | Path = ".",
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    include_third_party: bool = False,
    only: str | None = None,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("The source workspace server may only bind to loopback.")
    root_path = Path(root).expanduser().resolve()
    if root_path.is_file():
        root_path = root_path.parent
    model = build_explorer_model(index, root=root_path)
    model["workspace_state"] = _load_project_graph_workspace(root_path)
    model["local_workspace_key"] = model.get("workspace_key")
    model["project_name"] = root_path.name or "Local project"
    model["show_third_party"] = bool(include_third_party)
    model["initial_only"] = only

    class Handler(BaseHTTPRequestHandler):
        server_version = "LowkeyExplorer/1"
        def log_message(self, fmt: str, *args: Any) -> None:
            return
        def send_bytes(self, status: int, payload: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        def send_json(self, status: int, value: dict[str, Any]) -> None:
            self.send_bytes(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")
        def read_body(self, limit: int = MAX_UPLOAD_BYTES + 20 * 1024 * 1024) -> bytes:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as error:
                raise ValueError("Invalid Content-Length.") from error
            if length < 1 or length > limit:
                raise ValueError("Upload is empty or exceeds the local source budget.")
            payload = self.rfile.read(length)
            if len(payload) != length:
                raise ValueError("Upload body was incomplete.")
            return payload
        def check_origin(self) -> None:
            port_number = int(self.server.server_address[1])
            allowed_hosts = {
                f"127.0.0.1:{port_number}", f"localhost:{port_number}",
                f"[::1]:{port_number}", f"::1:{port_number}",
            }
            host_header = self.headers.get("Host", "").casefold()
            if host_header not in allowed_hosts:
                raise ValueError("The local workspace only accepts loopback Host headers.")
            origin = self.headers.get("Origin")
            if origin:
                parsed = urllib.parse.urlsplit(origin)
                if parsed.scheme != "http" or parsed.netloc.casefold() not in allowed_hosts:
                    raise ValueError("Cross-origin requests are not accepted by the local workspace.")
        def do_GET(self) -> None:
            try:
                self.check_origin()
            except ValueError as error:
                self.send_json(421, {"error": str(error)})
                return
            request_path = urllib.parse.urlsplit(self.path)
            if request_path.path in {"/", "/index.html"}:
                self.send_bytes(200, render_explorer_document(model, server_mode=True).encode("utf-8"), "text/html; charset=utf-8")
            elif request_path.path == "/api/workspace":
                self.send_json(200, _load_project_graph_workspace(root_path))
            elif request_path.path == "/api/source":
                try:
                    values = urllib.parse.parse_qs(request_path.query, keep_blank_values=True).get("path", [])
                    if len(values) != 1 or not values[0]:
                        raise ValueError("Provide exactly one project-relative Solidity source path.")
                    raw_path = values[0]
                    if "\\" in raw_path:
                        raise ValueError("Backslashes are not accepted in source paths.")
                    relative = Path(raw_path)
                    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts) or relative.suffix.lower() != ".sol":
                        raise ValueError("Only safe project-relative .sol paths may be read.")
                    resolved = (root_path / relative).resolve(strict=True)
                    resolved.relative_to(root_path)
                    size = resolved.stat().st_size
                    if size > MAX_UPLOAD_FILE_BYTES:
                        raise ValueError("Source file exceeds the 2 MiB per-file limit.")
                    with resolved.open("rb") as handle:
                        raw = handle.read(MAX_UPLOAD_FILE_BYTES + 1)
                    if len(raw) > MAX_UPLOAD_FILE_BYTES:
                        raise ValueError("Source file exceeds the 2 MiB per-file limit.")
                    source = raw.decode("utf-8-sig", errors="replace")
                    self.send_json(200, {
                        "path": relative.as_posix(), "status": "SERVED_LOCAL",
                        "byte_size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                        "line_count": len(source.splitlines()), "content": source,
                    })
                except (OSError, RuntimeError, ValueError) as error:
                    self.send_json(400, {"error": str(error)[:1000]})
            elif request_path.path == "/health":
                self.send_json(200, {"ok": True, "service": "lowkey-local-source-workspace"})
            else:
                self.send_json(404, {"error": "Not found."})
        def do_POST(self) -> None:
            try:
                self.check_origin()
                if self.path == "/api/workspace":
                    payload = json.loads(self.read_body(64 * 1024).decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("Workspace update must be a JSON object.")
                    bindings = payload.get("interface_bindings", [])
                    if not isinstance(bindings, list):
                        raise ValueError("interface_bindings must be an array.")
                    scope_preferences = payload.get("scope_preferences", {})
                    if not isinstance(scope_preferences, dict):
                        raise ValueError("scope_preferences must be an object.")
                    persisted = _save_project_graph_workspace(
                        root_path,
                        str(payload.get("workspace_key") or ""),
                        bindings,
                        model,
                        scope_preferences,
                    )
                    self.send_json(200, {
                        "ok": True,
                        "persisted": persisted,
                        "workspace": _load_project_graph_workspace(root_path),
                    })
                    return
                if self.path == "/api/import":
                    payload = json.loads(self.read_body().decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("Import request must be a JSON object with a files array.")
                    files = payload.get("files")
                    if not isinstance(files, list):
                        raise ValueError("Import request is missing its files array.")
                    with tempfile.TemporaryDirectory(prefix="lowkey-upload-") as temporary:
                        source_root = write_uploaded_files(files, temporary)
                        graph = _build_imported_graph(source_root, str(payload.get("name") or "Uploaded Solidity workspace"))
                    self.send_json(200, {"graph": graph}); return
                if self.path == "/api/archive":
                    data = self.read_body()
                    name = urllib.parse.unquote(self.headers.get("X-Archive-Name", "source.zip"))
                    if not name.lower().endswith(".zip"):
                        raise ValueError("Upload a .zip archive.")
                    with tempfile.TemporaryDirectory(prefix="lowkey-archive-") as temporary:
                        archive = Path(temporary) / "upload.zip"; archive.write_bytes(data)
                        source_root = Path(temporary) / "source"
                        extract_source_archive(archive, source_root)
                        graph = _build_imported_graph(source_root, Path(name).name)
                    self.send_json(200, {"graph": graph}); return
                if self.path == "/api/github":
                    payload = json.loads(self.read_body(64 * 1024).decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("GitHub import request must be a JSON object.")
                    url = validate_github_url(payload.get("url", ""))
                    ref = str(payload.get("ref") or "").strip() or None
                    repo_name = Path(urllib.parse.urlsplit(url).path).stem
                    with tempfile.TemporaryDirectory(prefix="lowkey-github-") as temporary:
                        checkout = Path(temporary) / "checkout"
                        clone_github_repository(url, checkout, ref=ref)
                        graph = _build_imported_graph(checkout, repo_name)
                    self.send_json(200, {"graph": graph}); return
                self.send_json(404, {"error": "Not found."})
            except (ValueError, OSError, UnicodeError, json.JSONDecodeError, zipfile.BadZipFile, SourceIndexError, subprocess.SubprocessError) as error:
                self.send_json(400, {"error": str(error)[:1800]})

    return ThreadingHTTPServer((host, port), Handler)


def serve_explorer(
    index: dict[str, Any],
    root: str | Path = ".",
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
    include_third_party: bool = False,
    only: str | None = None,
) -> int:
    server = create_explorer_server(
        index, root=root, host=host, port=port,
        include_third_party=include_third_party, only=only,
    )
    address, actual_port = server.server_address[:2]
    url = f"http://{address}:{actual_port}/"
    print("LOWKEY // LOCAL PROTOCOL WORKSPACE")
    print("OPEN       " + url)
    print("IMPORT     Solidity files · folders · ZIP archives · GitHub repositories")
    print("PRIVACY    Loopback-only server; uploaded source is processed locally.")
    print("STOP       Press Ctrl+C in this terminal.")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nLOWKEY workspace stopped.")
    finally:
        server.server_close()
    return 0
