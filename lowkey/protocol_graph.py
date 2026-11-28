"""Compiler-backed Solidity protocol graph and trace-observed call graph.

Compiler AST edges are static source relationships. They are not runtime reachability.
Runtime edges come only from validated canonical TraceEvent v2 artifacts. State
read/write edges are compiler-derived dependencies, not full SSA proofs.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping

try:
    from .trace_schema import build_trace_event
except ImportError:
    from trace_schema import build_trace_event

MAX_BUILD_INFO_FILES = 64
MAX_BUILD_INFO_BYTES = 32 * 1024 * 1024
MAX_AUDIT_TRACE_FILES = 2500
MAX_TRACE_BYTES = 16 * 1024 * 1024

AST_GRAPH_LIMITATIONS = [
    "Compiler AST is static source structure, not runtime reachability.",
    "Function and state dependency edges are AST-derived candidates, not full SSA or path-sensitive data-flow proofs.",
    "Dynamic dispatch, delegatecall targets and assembly storage semantics require separate runtime or semantic evidence.",
    "Build-info is accepted only when literal source content still matches the current project files.",
]


class ProtocolGraphError(ValueError):
    """A fail-closed error while deriving compiler or runtime graph evidence."""


def strip_solidity_cbor_metadata(bytecode: bytes) -> tuple[bytes, int]:
    """Remove a validated Solidity CBOR trailer for instruction/source-map indexing.

    The complete runtime bytecode remains available to runtime verification and
    hashing. The trailer is not executable EVM code and has no source-map PC.
    """
    if not isinstance(bytecode, bytes) or len(bytecode) < 4:
        return bytecode, 0
    metadata_length = int.from_bytes(bytecode[-2:], "big")
    if metadata_length <= 0 or metadata_length + 2 >= len(bytecode):
        return bytecode, 0
    start = len(bytecode) - metadata_length - 2
    metadata = bytecode[start:-2]
    # Solidity metadata is a CBOR map containing a compiler-version key.
    # Do not strip arbitrary data just because the final two bytes look like
    # a length. The encoded map must identify the compiler-version key.
    if (
        not metadata
        or (metadata[0] >> 5) != 5
        or b"dsolc" not in metadata
    ):
        return bytecode, 0
    return bytecode[:start], metadata_length + 2


def decode_evm_instruction_pcs(bytecode: str) -> list[int]:
    """Return executable EVM byte offsets, skipping PUSH data and Solidity CBOR."""
    if not isinstance(bytecode, str):
        raise ProtocolGraphError("Compiler deployed bytecode must be hexadecimal text.")
    raw = bytecode.strip()
    if raw.startswith(("0x", "0X")):
        raw = raw[2:]
    if not raw or len(raw) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", raw):
        raise ProtocolGraphError("Compiler deployed bytecode is empty, malformed or contains unresolved link placeholders.")
    full_code = bytes.fromhex(raw)
    code, _metadata_length = strip_solidity_cbor_metadata(full_code)
    pcs: list[int] = []
    pc = 0
    while pc < len(code):
        pcs.append(pc)
        opcode = code[pc]
        pc += 1
        if 0x60 <= opcode <= 0x7F:
            # A truncated PUSH at the end is legal EVM bytecode: absent
            # immediate bytes are right-padded with zero by the EVM.
            pc = min(len(code), pc + opcode - 0x5F)
    return pcs


def decode_solidity_source_map(source_map: str) -> list[dict[str, Any]]:
    """Decode solc's compressed source map, including inherited empty fields."""
    if not isinstance(source_map, str) or not source_map:
        raise ProtocolGraphError("Compiler deployed-bytecode sourceMap is missing.")
    previous: list[Any] = [0, 0, -1, "-", 0]
    decoded: list[dict[str, Any]] = []
    for index, encoded in enumerate(source_map.split(";")):
        fields = encoded.split(":")
        if len(fields) > 5:
            raise ProtocolGraphError(f"Source-map entry {index} contains more than five fields.")
        current = list(previous)
        for field_index, value in enumerate(fields):
            if value == "":
                continue
            if field_index in {0, 1, 2, 4}:
                try:
                    current[field_index] = int(value, 10)
                except ValueError as exc:
                    raise ProtocolGraphError(
                        f"Source-map entry {index} has an invalid numeric field."
                    ) from exc
            else:
                if value not in {"i", "o", "-"}:
                    raise ProtocolGraphError(f"Source-map entry {index} has an invalid jump marker.")
                current[field_index] = value
        if current[0] < 0 or current[1] < 0 or current[2] < -1 or current[4] < 0:
            raise ProtocolGraphError(f"Source-map entry {index} has a negative offset, length, file ID or modifier depth.")
        row = {
            "start": current[0],
            "length": current[1],
            "file_id": current[2],
            "jump": current[3],
            "modifier_depth": current[4],
        }
        decoded.append(row)
        previous = current
    return decoded


def _compiler_function_for_source_range(
    build_info: Mapping[str, Any],
    source_name: str,
    contract_name: str,
    start: int,
    length: int,
) -> dict[str, Any] | None:
    """Resolve a source-map byte range to its smallest containing AST function."""
    output = build_info.get("output")
    sources = output.get("sources") if isinstance(output, Mapping) else None
    contracts = output.get("contracts") if isinstance(output, Mapping) else None
    source = sources.get(source_name) if isinstance(sources, Mapping) else None
    source_ast = source.get("ast") if isinstance(source, Mapping) else None
    source_id = source.get("id") if isinstance(source, Mapping) else None
    contract_rows = contracts.get(source_name) if isinstance(contracts, Mapping) else None
    contract = contract_rows.get(contract_name) if isinstance(contract_rows, Mapping) else None
    contract_ast_id = None
    if isinstance(contract, Mapping):
        try:
            contract_ast_id = int(contract.get("metadata", {}).get("settings", {}).get("compilationTarget", {}).get(source_name, -1))
        except (TypeError, ValueError, AttributeError):
            contract_ast_id = None
    if not isinstance(source_ast, Mapping) or type(source_id) is not int:
        return None

    contract_ast = None
    for item in source_ast.get("nodes", []):
        if (
            isinstance(item, Mapping)
            and item.get("nodeType") == "ContractDefinition"
            and item.get("name") == contract_name
        ):
            contract_ast = item
            break
    if not isinstance(contract_ast, Mapping):
        return None

    end = start + length
    candidates = []
    for member in contract_ast.get("nodes", []):
        if not isinstance(member, Mapping) or member.get("nodeType") not in {
            "FunctionDefinition", "ModifierDefinition",
        }:
            continue
        span = member.get("src")
        if not isinstance(span, str):
            continue
        parts = span.split(":")
        if len(parts) != 3:
            continue
        try:
            member_start, member_length, member_file_id = (int(part) for part in parts)
        except ValueError:
            continue
        if (
            member_file_id != source_id
            or member_length <= 0
            or start < member_start
            or end > member_start + member_length
        ):
            continue
        node_kind = str(member.get("nodeType"))
        function_kind = str(member.get("kind") or "function")
        name = str(member.get("name") or function_kind)
        parameter_rows = member.get("parameters", {}).get("parameters", []) if isinstance(member.get("parameters"), Mapping) else []
        parameter_types = []
        for parameter in parameter_rows:
            type_info = parameter.get("typeDescriptions") if isinstance(parameter, Mapping) else None
            type_string = type_info.get("typeString") if isinstance(type_info, Mapping) else None
            if not isinstance(type_string, str) or not type_string:
                parameter_types.append("unknown")
                continue
            # Canonical source-map display omits data-location decorations.
            type_name = type_string.split(" ", 1)[0]
            if type_name.startswith(("contract ", "enum ", "struct ")):
                type_name = type_name.split(" ", 1)[1]
            parameter_types.append(type_name)
        signature_name = (
            "constructor" if function_kind == "constructor"
            else "fallback" if function_kind == "fallback"
            else "receive" if function_kind == "receive"
            else name
        )
        signature = signature_name + "(" + ",".join(parameter_types) + ")"
        candidates.append((
            member_length,
            {
                "ast_id": member.get("id"),
                "kind": "function" if node_kind == "FunctionDefinition" else "modifier",
                "function_kind": function_kind,
                "name": name,
                "signature": signature,
                "contract": contract_name,
                "source": source_name,
                "source_span": span,
                "resolution": "SOLIDITY_COMPILER_AST_CONTAINMENT",
            },
        ))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    smallest = candidates[0][0]
    nearest = [value for width, value in candidates if width == smallest]
    if len(nearest) != 1:
        return {
            "status": "AMBIGUOUS_COMPILER_FUNCTION",
            "candidate_count": len(nearest),
            "candidates": nearest[:8],
        }
    return nearest[0]


def map_verified_runtime_program_counters(
    root: str | Path,
    build_info: Mapping[str, Any],
    source_name: str,
    contract_name: str,
    program_counters: list[int] | tuple[int, ...],
    runtime_verification: Any,
    *,
    deployed_address: str | None = None,
) -> dict[str, Any]:
    """Map runtime PCs to Solidity source only after an exact runtime match.

    This function intentionally accepts the RuntimeVerification result object,
    not a caller-provided boolean. It also checks compiler source bytes against
    the current project files before returning a source location.
    """
    try:
        try:
            from .runtime_verification import contract_kind_from_build_info
        except ImportError:
            from runtime_verification import contract_kind_from_build_info
    except Exception:
        contract_kind_from_build_info = None

    # lk.py historically loads sibling modules as top-level modules after adding
    # lowkey/ to sys.path, while graph callers may import lowkey.* package names.
    # Accept either module identity only when both resolve to this exact source
    # file and the object's class is the module's own RuntimeVerification type.
    runtime_module = sys.modules.get(type(runtime_verification).__module__)
    module_file = getattr(runtime_module, "__file__", None)
    expected_module_file = Path(__file__).with_name("runtime_verification.py").resolve()
    trusted_runtime_result = bool(
        type(runtime_verification).__name__ == "RuntimeVerification"
        and module_file
        and Path(module_file).resolve() == expected_module_file
        and getattr(runtime_module, "RuntimeVerification", None) is type(runtime_verification)
        and hasattr(runtime_verification, "runtime_status")
        and hasattr(runtime_verification, "verification")
        and hasattr(runtime_verification, "actual_size")
    )
    if not trusted_runtime_result:
        return {
            "status": "RUNTIME_IDENTITY_NOT_VERIFIED",
            "locations": [],
            "reason": "A RuntimeVerification result from Lowkey's own runtime_verification.py module is required.",
        }
    if (
        runtime_verification.runtime_status != "DEPLOYED"
        or runtime_verification.verification != "MATCHED"
        or not isinstance(runtime_verification.actual_size, int)
        or runtime_verification.actual_size <= 0
    ):
        return {
            "status": "RUNTIME_IDENTITY_NOT_VERIFIED",
            "locations": [],
            "reason": "The deployed runtime has not been exactly matched to this compiler artifact.",
        }
    if deployed_address is not None and not re.fullmatch(r"0x[0-9a-fA-F]{40}", str(deployed_address)):
        return {"status": "INVALID_DEPLOYMENT_ADDRESS", "locations": [], "reason": "Deployment address is malformed."}
    if not isinstance(build_info, Mapping):
        return {"status": "BUILD_INFO_INVALID", "locations": [], "reason": "Compiler build-info is not an object."}
    if not isinstance(source_name, str) or not source_name or not isinstance(contract_name, str) or not contract_name:
        return {"status": "SOURCE_IDENTITY_INVALID", "locations": [], "reason": "A source-qualified contract identity is required."}
    if not isinstance(program_counters, (list, tuple)) or not program_counters:
        return {"status": "NO_PROGRAM_COUNTERS", "locations": [], "reason": "No runtime program counters were supplied."}

    base = Path(root).expanduser().resolve()
    compiler_input = build_info.get("input")
    compiler_output = build_info.get("output")
    input_sources = compiler_input.get("sources") if isinstance(compiler_input, Mapping) else None
    output_sources = compiler_output.get("sources") if isinstance(compiler_output, Mapping) else None
    output_contracts = compiler_output.get("contracts") if isinstance(compiler_output, Mapping) else None
    if not all(isinstance(item, Mapping) for item in (input_sources, output_sources, output_contracts)):
        return {"status": "BUILD_INFO_INVALID", "locations": [], "reason": "Compiler build-info lacks input sources, output sources or contracts."}
    compiler_source = input_sources.get(source_name)
    source_output = output_sources.get(source_name)
    if not isinstance(compiler_source, Mapping) or not isinstance(source_output, Mapping):
        return {"status": "SOURCE_NOT_IN_BUILD_INFO", "locations": [], "reason": "The source-qualified path is absent from this compiler build."}
    compiler_content = compiler_source.get("content")
    if not isinstance(compiler_content, str):
        return {"status": "SOURCE_CONTENT_UNAVAILABLE", "locations": [], "reason": "Build-info does not contain literal source content."}
    source_path = _inside(base, source_name)
    if source_path is None or not source_path.is_file():
        return {"status": "SOURCE_PATH_INVALID", "locations": [], "reason": "Compiler source path is outside the project or missing."}
    try:
        current_content = source_path.read_bytes()
        compiler_bytes = compiler_content.encode("utf-8")
    except (OSError, UnicodeError) as exc:
        return {"status": "SOURCE_READ_ERROR", "locations": [], "reason": str(exc)[:300]}
    if current_content != compiler_bytes:
        return {
            "status": "SOURCE_CHANGED_SINCE_COMPILATION",
            "locations": [],
            "reason": "Current source bytes do not match the literal compiler input.",
            "source": source_name,
        }

    if contract_kind_from_build_info is None or not contract_kind_from_build_info(build_info, source_name, contract_name):
        return {"status": "CONTRACT_IDENTITY_UNRESOLVED", "locations": [], "reason": "Compiler AST does not uniquely identify this contract in the requested source."}
    contracts_for_source = output_contracts.get(source_name)
    contract_output = contracts_for_source.get(contract_name) if isinstance(contracts_for_source, Mapping) else None
    evm = contract_output.get("evm") if isinstance(contract_output, Mapping) else None
    deployed = evm.get("deployedBytecode") if isinstance(evm, Mapping) else None
    if not isinstance(deployed, Mapping):
        return {"status": "DEPLOYED_BYTECODE_UNAVAILABLE", "locations": [], "reason": "Compiler output does not contain deployed bytecode metadata."}
    object_code = deployed.get("object")
    source_map = deployed.get("sourceMap")
    try:
        object_hex = str(object_code).strip()
        if object_hex[:2].lower() == "0x":
            object_hex = object_hex[2:]
        full_runtime = bytes.fromhex(object_hex)
        _executable_runtime, metadata_length = strip_solidity_cbor_metadata(full_runtime)
        instruction_pcs = decode_evm_instruction_pcs(object_code)
        source_entries = decode_solidity_source_map(source_map)
        terminal_invalid_sentinel_removed = False
        if len(instruction_pcs) == len(source_entries) + 1:
            if (
                instruction_pcs
                and instruction_pcs[-1] == len(_executable_runtime) - 1
                and _executable_runtime[-1] == 0xFE
            ):
                # solc appends a terminal INVALID sentinel after executable
                # code. It is present in the deployed runtime but deliberately
                # has no Solidity source-map entry.
                instruction_pcs = instruction_pcs[:-1]
                terminal_invalid_sentinel_removed = True
    except ProtocolGraphError as exc:
        return {"status": "SOURCE_MAP_INVALID", "locations": [], "reason": str(exc)}
    if len(instruction_pcs) != len(source_entries):
        return {
            "status": "SOURCE_MAP_INSTRUCTION_COUNT_MISMATCH",
            "locations": [],
            "reason": "The compiler source-map entry count does not match decoded deployed-bytecode instructions.",
            "instruction_count": len(instruction_pcs),
            "source_map_entries": len(source_entries),
        }
    pc_to_index = {pc: index for index, pc in enumerate(instruction_pcs)}
    source_id_to_name: dict[int, str] = {}
    source_contents: dict[int, bytes] = {}
    for path_name, output in output_sources.items():
        if not isinstance(path_name, str) or not isinstance(output, Mapping):
            continue
        source_id = output.get("id")
        if type(source_id) is not int or source_id < 0:
            continue
        input_entry = input_sources.get(path_name)
        if not isinstance(input_entry, Mapping) or not isinstance(input_entry.get("content"), str):
            continue
        path = _inside(base, path_name)
        if path is None or not path.is_file():
            continue
        try:
            source_bytes = path.read_bytes()
            expected_bytes = input_entry["content"].encode("utf-8")
        except (OSError, UnicodeError):
            continue
        if source_bytes != expected_bytes:
            continue
        if source_id in source_id_to_name:
            # Duplicate source IDs invalidate identity rather than being
            # resolved by whichever path happens to be visited last.
            return {"status": "SOURCE_ID_AMBIGUOUS", "locations": [], "reason": f"Compiler source ID {source_id} is duplicated."}
        source_id_to_name[source_id] = path_name
        source_contents[source_id] = source_bytes

    locations: list[dict[str, Any]] = []
    seen_pcs: set[int] = set()
    unresolved: list[dict[str, Any]] = []
    for raw_pc in program_counters:
        if isinstance(raw_pc, bool) or not isinstance(raw_pc, int) or raw_pc < 0:
            unresolved.append({"program_counter": raw_pc, "reason": "invalid program counter"})
            continue
        if raw_pc in seen_pcs:
            continue
        seen_pcs.add(raw_pc)
        instruction_index = pc_to_index.get(raw_pc)
        if instruction_index is None:
            unresolved.append({"program_counter": raw_pc, "reason": "not an instruction boundary in the verified deployed bytecode"})
            continue
        entry = source_entries[instruction_index]
        source_id = entry["file_id"]
        path_name = source_id_to_name.get(source_id)
        source_bytes = source_contents.get(source_id)
        start, length = entry["start"], entry["length"]
        if path_name is None or source_bytes is None:
            unresolved.append({"program_counter": raw_pc, "reason": "source map refers to an unavailable or generated source ID"})
            continue
        end = start + length
        if length <= 0 or start < 0 or end > len(source_bytes):
            unresolved.append({"program_counter": raw_pc, "reason": "source range is empty or outside verified source bytes"})
            continue
        newline = bytes([10])
        line = source_bytes.count(newline, 0, start) + 1
        previous_newline = source_bytes.rfind(newline, 0, start)
        column = start - (previous_newline + 1) + 1
        line_end = source_bytes.find(newline, start)
        if line_end < 0:
            line_end = len(source_bytes)
        snippet = source_bytes[start:line_end].decode("utf-8", "replace").strip()
        function_identity = _compiler_function_for_source_range(
            build_info, path_name, contract_name, start, length,
        )
        locations.append({
            "program_counter": raw_pc,
            "instruction_index": instruction_index,
            "source": path_name,
            "start": start,
            "length": length,
            "line": line,
            "column": column,
            "snippet": snippet[:240],
            "function": function_identity,
            "jump": entry["jump"],
            "modifier_depth": entry["modifier_depth"],
        })

    status = "SOURCE_LOCATIONS_RESOLVED" if locations and not unresolved else (
        "SOURCE_LOCATIONS_PARTIAL" if locations else "SOURCE_LOCATIONS_UNAVAILABLE"
    )
    return {
        "status": status,
        "locations": locations,
        "unresolved": unresolved,
        "source_identity": {
            "source": source_name,
            "contract": contract_name,
            "source_sha256": _sha256(compiler_bytes),
            "compiler_version": build_info.get("solcVersion") or build_info.get("compilerVersion"),
            "deployed_bytecode_sha256": _sha256(full_runtime),
            "solidity_cbor_metadata_bytes_excluded_from_pc_index": metadata_length,
            "solc_terminal_invalid_sentinel_omitted_from_source_map": terminal_invalid_sentinel_removed,
            "deployed_address": str(deployed_address).lower() if deployed_address else None,
            "runtime_verification": runtime_verification.verification,
            "runtime_size": runtime_verification.actual_size,
        },
        "evidence": "SOLC_DEPLOYED_BYTECODE_SOURCE_MAP_PLUS_EXACT_RUNTIME_ARTIFACT_MATCH",
        "limitations": [
            "A source location identifies the compiler-mapped instruction range; it does not prove a vulnerability.",
            "The caller must ensure the verified runtime belongs to the exact code address and execution block represented by the trace frame.",
            "Generated/Yul source IDs and unresolved source files are left unmapped.",
        ],
    }


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _inside(root: Path, raw: str) -> Path | None:
    if not isinstance(raw, str) or not raw or "\\" in raw:
        return None
    candidate = (root / raw).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    return candidate


def _walk(node: Any, *, write_context: bool = False):
    if isinstance(node, list):
        for child in node:
            yield from _walk(child, write_context=write_context)
        return
    if not isinstance(node, dict):
        return
    kind = node.get("nodeType")
    for key, value in node.items():
        child_write = write_context
        if kind == "Assignment" and key == "leftHandSide":
            child_write = True
        elif kind == "UnaryOperation" and key == "subExpression" and (
            node.get("operator") in {"++", "--", "delete"} or node.get("isLValue") is True
        ):
            child_write = True
        yield from _walk(value, write_context=child_write)
    yield node, write_context


def _safe_type(node: Any) -> str:
    if not isinstance(node, dict):
        return "unknown"
    details = node.get("typeDescriptions")
    if isinstance(details, dict):
        value = details.get("typeString")
        if isinstance(value, str) and value:
            return value[:240]
    return "unknown"


def _source_entry_current(root: Path, source_name: str, source_input: Any) -> tuple[bool, str | None]:
    path = _inside(root, source_name)
    if path is None:
        return False, "compiler source path escapes the project or is not relative"
    if not isinstance(source_input, dict):
        return False, "compiler input source entry is malformed"
    compiler_content = source_input.get("content")
    if not isinstance(compiler_content, str):
        return False, "compiler build info does not retain literal source content"
    try:
        current = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return False, "source file is missing or unreadable"
    if current != compiler_content:
        return False, "source changed since the compiler AST was produced"
    return True, None


def compiler_ast_graph(
    root: str | Path,
    *,
    build_info_dir: str | Path = "out/build-info",
) -> dict[str, Any]:
    """Read Foundry's standard-JSON build-info without triggering a rebuild."""
    base = Path(root).expanduser().resolve()
    raw_dir = Path(build_info_dir)
    directory = (base / raw_dir).resolve() if not raw_dir.is_absolute() else raw_dir.resolve()
    if not directory.is_relative_to(base) or not directory.is_dir():
        return {
            "status": "AST_UNAVAILABLE",
            "reason": "Foundry build-info directory is unavailable; run forge build --build-info.",
            "build_info_files": 0,
            "nodes": [],
            "edges": [],
            "rejected_sources": [],
            "limitations": list(AST_GRAPH_LIMITATIONS),
        }
    paths = sorted(path for path in directory.glob("*.json") if path.is_file() and not path.is_symlink())
    if len(paths) > MAX_BUILD_INFO_FILES:
        return {
            "status": "AST_REFUSED",
            "reason": f"Build-info file count exceeds safety limit {MAX_BUILD_INFO_FILES}.",
            "build_info_files": len(paths),
            "nodes": [],
            "edges": [],
            "rejected_sources": [],
            "limitations": list(AST_GRAPH_LIMITATIONS),
        }

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    rejected_sources: list[dict[str, str]] = []
    compiler_versions: set[str] = set()
    build_count = 0

    for info_path in paths:
        try:
            if info_path.stat().st_size > MAX_BUILD_INFO_BYTES:
                rejected_sources.append({
                    "build_info": info_path.name,
                    "reason": "build-info file exceeds the configured byte limit",
                })
                continue
            payload = json.loads(info_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            rejected_sources.append({"build_info": info_path.name, "reason": f"invalid build-info: {exc}"})
            continue
        if not isinstance(payload, dict):
            rejected_sources.append({"build_info": info_path.name, "reason": "build-info root is not an object"})
            continue
        compiler_input = payload.get("input")
        compiler_output = payload.get("output")
        if not isinstance(compiler_input, dict) or not isinstance(compiler_output, dict):
            rejected_sources.append({"build_info": info_path.name, "reason": "input/output compiler objects are missing"})
            continue
        input_sources = compiler_input.get("sources")
        output_sources = compiler_output.get("sources")
        if not isinstance(input_sources, dict) or not isinstance(output_sources, dict):
            rejected_sources.append({"build_info": info_path.name, "reason": "compiler sources object is missing"})
            continue
        version = payload.get("solcVersion") or payload.get("compilerVersion")
        if isinstance(version, str):
            compiler_versions.add(version)

        current_sources: dict[str, dict[str, Any]] = {}
        source_ok = True
        for source_name, source_out in output_sources.items():
            source_in = input_sources.get(source_name)
            valid, reason = _source_entry_current(base, source_name, source_in)
            ast = source_out.get("ast") if isinstance(source_out, dict) else None
            if not valid or not isinstance(ast, dict) or ast.get("nodeType") != "SourceUnit":
                source_ok = False
                rejected_sources.append({
                    "build_info": info_path.name,
                    "source": str(source_name),
                    "reason": reason or "compiler output does not contain a Solidity SourceUnit AST",
                })
                continue
            current_sources[str(source_name)] = {
                "ast": ast,
                "source_sha256": _sha256(source_in["content"].encode("utf-8")),
            }
        if not current_sources:
            continue
        build_count += 1

        contract_by_id: dict[int, dict[str, Any]] = {}
        function_by_id: dict[int, dict[str, Any]] = {}
        modifier_by_id: dict[int, dict[str, Any]] = {}
        state_variable_by_id: dict[int, dict[str, Any]] = {}

        for source_name, source_data in current_sources.items():
            ast = source_data["ast"]
            for child in ast.get("nodes", []):
                if not isinstance(child, dict):
                    continue
                kind = child.get("nodeType")
                if kind == "ContractDefinition":
                    name = str(child.get("name") or "<anonymous>")
                    contract_id = child.get("id")
                    key = f"{source_name}:{name}"
                    contract_node = {
                        "id": key,
                        "compiler_id": contract_id,
                        "kind": "contract",
                        "name": name,
                        "source": source_name,
                        "source_sha256": source_data["source_sha256"],
                        "source_span": child.get("src"),
                        "contract_kind": child.get("contractKind"),
                        "abstract": bool(child.get("abstract", False)),
                        "linearized_base_ids": child.get("linearizedBaseContracts", []),
                        "linearized_base_contracts": [],
                    }
                    nodes[key] = contract_node
                    if isinstance(contract_id, int):
                        contract_by_id[contract_id] = contract_node
                    for member in child.get("nodes", []):
                        if not isinstance(member, dict):
                            continue
                        member_kind = member.get("nodeType")
                        if member_kind == "VariableDeclaration" and member.get("stateVariable") is True:
                            variable_id = member.get("id")
                            variable = {
                                "id": f"{key}::state::{member.get('name')}",
                                "kind": "state_variable",
                                "name": str(member.get("name") or "<anonymous>"),
                                "contract": key,
                                "source": source_name,
                                "source_sha256": source_data["source_sha256"],
                                "source_span": member.get("src"),
                                "type": _safe_type(member),
                                "visibility": member.get("visibility"),
                                "storage_location": member.get("storageLocation"),
                            }
                            nodes[variable["id"]] = variable
                            if isinstance(variable_id, int):
                                state_variable_by_id[variable_id] = variable
                        elif member_kind == "ModifierDefinition":
                            modifier_id = member.get("id")
                            modifier_name = str(member.get("name") or "<anonymous>")
                            modifier_key = f"{key}::modifier::{modifier_name}"
                            modifier_node = {
                                "id": modifier_key,
                                "kind": "modifier",
                                "name": modifier_name,
                                "contract": key,
                                "source": source_name,
                                "source_sha256": source_data["source_sha256"],
                                "source_span": member.get("src"),
                                "reads": [],
                                "writes": [],
                            }
                            nodes[modifier_key] = modifier_node
                            if isinstance(modifier_id, int):
                                modifier_by_id[modifier_id] = modifier_node
                        elif member_kind in {
                            "StructDefinition", "EnumDefinition", "EventDefinition",
                            "ErrorDefinition", "UserDefinedValueTypeDefinition", "UsingForDirective",
                        }:
                            declaration_name = str(member.get("name") or member_kind)
                            declaration_kind = {
                                "StructDefinition": "struct",
                                "EnumDefinition": "enum",
                                "EventDefinition": "event",
                                "ErrorDefinition": "error",
                                "UserDefinedValueTypeDefinition": "user_defined_value_type",
                                "UsingForDirective": "using_for",
                            }[member_kind]
                            declaration_key = f"{key}::{declaration_kind}::{declaration_name}"
                            declaration_node = {
                                "id": declaration_key,
                                "kind": declaration_kind,
                                "name": declaration_name,
                                "contract": key,
                                "source": source_name,
                                "source_sha256": source_data["source_sha256"],
                                "source_span": member.get("src"),
                            }
                            if member_kind == "StructDefinition":
                                declaration_node["members"] = [
                                    {"name": item.get("name"), "type": _safe_type(item)}
                                    for item in member.get("members", []) if isinstance(item, dict)
                                ]
                            elif member_kind == "EnumDefinition":
                                declaration_node["members"] = [
                                    item.get("name") for item in member.get("members", [])
                                    if isinstance(item, dict)
                                ]
                            elif member_kind in {"EventDefinition", "ErrorDefinition"}:
                                params = member.get("parameters", {}).get("parameters", [])
                                declaration_node["parameters"] = [
                                    {
                                        "name": item.get("name"),
                                        "type": _safe_type(item),
                                        "indexed": item.get("indexed") is True,
                                    }
                                    for item in params if isinstance(item, dict)
                                ]
                            elif member_kind == "UserDefinedValueTypeDefinition":
                                declaration_node["underlying_type"] = _safe_type(member.get("underlyingType"))
                            elif member_kind == "UsingForDirective":
                                type_name = member.get("typeName")
                                library = member.get("libraryName")
                                declaration_node["type"] = _safe_type(type_name)
                                declaration_node["library_referenced_declaration"] = (
                                    library.get("referencedDeclaration") if isinstance(library, dict) else None
                                )
                            nodes[declaration_key] = declaration_node
                        elif member_kind == "FunctionDefinition":
                            parameters = member.get("parameters", {}).get("parameters", [])
                            signature = str(member.get("name") or member.get("kind") or "function") + "(" + ",".join(
                                _safe_type(item) for item in parameters if isinstance(item, dict)
                            ) + ")"
                            function_id = member.get("id")
                            function_key = key + "::" + signature
                            fn = {
                                "id": function_key,
                                "compiler_id": function_id,
                                "base_function_ids": [item for item in member.get("baseFunctions", []) if isinstance(item, int)],
                                "is_virtual": member.get("virtual") is True,
                                "has_override_specifier": bool(member.get("overrides")),
                                "kind": "function",
                                "name": str(member.get("name") or member.get("kind") or "function"),
                                "signature": signature,
                                "contract": key,
                                "source": source_name,
                                "source_sha256": source_data["source_sha256"],
                                "source_span": member.get("src"),
                                "visibility": member.get("visibility"),
                                "state_mutability": member.get("stateMutability"),
                                "implemented": member.get("implemented") is True,
                                "reads": [],
                                "writes": [],
                            }
                            nodes[function_key] = fn
                            if isinstance(function_id, int):
                                function_by_id[function_id] = fn

        for contract_id, contract_node in contract_by_id.items():
            ast_node = next(
                (item for data in current_sources.values()
                 for item in data["ast"].get("nodes", [])
                 if isinstance(item, dict) and item.get("nodeType") == "ContractDefinition"
                 and item.get("id") == contract_id),
                None,
            )
            if not isinstance(ast_node, dict):
                continue
            linearized_ids = contract_node.get("linearized_base_ids")
            if isinstance(linearized_ids, list):
                contract_node["linearized_base_contracts"] = [
                    contract_by_id[base_id]["id"]
                    for base_id in linearized_ids
                    if isinstance(base_id, int) and base_id in contract_by_id
                ]
            for base_item in ast_node.get("baseContracts", []):
                base_name = base_item.get("baseName") if isinstance(base_item, dict) else None
                base_id = base_name.get("referencedDeclaration") if isinstance(base_name, dict) else None
                parent = contract_by_id.get(base_id) if isinstance(base_id, int) else None
                if parent:
                    edges.append({
                        "kind": "inheritance_candidate",
                        "source": contract_node["id"],
                        "target": parent["id"],
                        "evidence": "compiler_ast",
                        "source_sha256": contract_node["source_sha256"],
                        "source_span": base_item.get("src"),
                    })

        for source_name, source_data in current_sources.items():
            for contract_ast in source_data["ast"].get("nodes", []):
                if not isinstance(contract_ast, dict) or contract_ast.get("nodeType") != "ContractDefinition":
                    continue
                contract_name = str(contract_ast.get("name") or "<anonymous>")
                contract_key = f"{source_name}:{contract_name}"
                for member in contract_ast.get("nodes", []):
                    if not isinstance(member, dict) or member.get("nodeType") not in {"FunctionDefinition", "ModifierDefinition"}:
                        continue
                    function_id = member.get("id")
                    if not isinstance(function_id, int):
                        continue
                    function_node = (
                        function_by_id.get(function_id)
                        if member.get("nodeType") == "FunctionDefinition"
                        else modifier_by_id.get(function_id)
                    )
                    if function_node is None:
                        continue
                    reads: set[str] = set()
                    writes: set[str] = set()
                    for ast_child, in_write_context in _walk(member):
                        if ast_child.get("nodeType") == "Identifier":
                            reference = ast_child.get("referencedDeclaration")
                            variable = state_variable_by_id.get(reference) if isinstance(reference, int) else None
                            if variable:
                                (writes if in_write_context else reads).add(variable["id"])
                        if ast_child.get("nodeType") == "FunctionCall":
                            expression = ast_child.get("expression")
                            reference = expression.get("referencedDeclaration") if isinstance(expression, dict) else None
                            target_fn = (
                                function_by_id.get(reference) or modifier_by_id.get(reference)
                            ) if isinstance(reference, int) else None
                            if target_fn:
                                edges.append({
                                    "kind": "compiler_call_candidate",
                                    "source": function_node["id"],
                                    "target": target_fn["id"],
                                    "evidence": "compiler_ast",
                                    "source_sha256": function_node["source_sha256"],
                                    "source_span": ast_child.get("src"),
                                })
                    function_node["reads"] = sorted(reads)
                    function_node["writes"] = sorted(writes)
                    for modifier_ref in member.get("modifiers", []):
                        modifier_name = modifier_ref.get("modifierName") if isinstance(modifier_ref, dict) else None
                        reference = modifier_name.get("referencedDeclaration") if isinstance(modifier_name, dict) else None
                        modifier_node = modifier_by_id.get(reference) if isinstance(reference, int) else None
                        if modifier_node:
                            edges.append({
                                "kind": "uses_modifier",
                                "source": function_node["id"],
                                "target": modifier_node["id"],
                                "evidence": "compiler_ast",
                                "source_sha256": function_node["source_sha256"],
                                "source_span": modifier_ref.get("src"),
                            })
                    for variable_id in function_node["reads"]:
                        edges.append({
                            "kind": "reads_state_variable",
                            "source": function_node["id"],
                            "target": variable_id,
                            "evidence": "compiler_ast",
                            "source_span": function_node.get("source_span"),
                        })
                    for variable_id in function_node["writes"]:
                        edges.append({
                            "kind": "writes_state_variable",
                            "source": function_node["id"],
                            "target": variable_id,
                            "evidence": "compiler_ast",
                            "source_span": function_node.get("source_span"),
                        })

        # Solc's baseFunctions references are declaration-level override evidence.
        # They do not establish the implementation selected at a runtime address.
        for function_node in function_by_id.values():
            for base_function_id in function_node.get("base_function_ids", []):
                base_function = function_by_id.get(base_function_id)
                if base_function is None:
                    continue
                edges.append({
                    "kind": "compiler_override_candidate",
                    "source": function_node["id"],
                    "target": base_function["id"],
                    "evidence": "compiler_ast",
                    "source_sha256": function_node["source_sha256"],
                    "source_span": function_node.get("source_span"),
                    "certainty": "compiler_declared_base_function",
                })

    # A write-to-read pair is an AST-derived dependency candidate, not proof of
    # reaching-definition or execution order. It remains explicitly qualified.
    writers: dict[str, list[str]] = {}
    readers: dict[str, list[str]] = {}
    for node in nodes.values():
        if node.get("kind") != "function":
            continue
        for variable_id in node.get("writes", []):
            writers.setdefault(variable_id, []).append(node["id"])
        for variable_id in node.get("reads", []):
            readers.setdefault(variable_id, []).append(node["id"])
    for variable_id, sources in writers.items():
        for source in sources:
            for target in readers.get(variable_id, []):
                if source != target:
                    edges.append({
                        "kind": "state_dependency_candidate",
                        "source": source,
                        "target": target,
                        "via": variable_id,
                        "evidence": "compiler_ast_state_access",
                        "certainty": "candidate_only",
                        "source_span": nodes[source].get("source_span"),
                    })

    edges.sort(key=lambda row: (
        row.get("kind", ""), row.get("source", ""), row.get("target", ""), row.get("via", "")
    ))
    return {
        "status": "AST_OBSERVED" if nodes else "AST_UNAVAILABLE",
        "build_info_files": len(paths),
        "accepted_builds": build_count,
        "compiler_versions": sorted(compiler_versions),
        "nodes": sorted(nodes.values(), key=lambda row: row["id"]),
        "edges": edges,
        "rejected_sources": rejected_sources,
        "limitations": list(AST_GRAPH_LIMITATIONS),
    }


def _find_trace_streams(value: Any, *, path: str = "$"):
    if isinstance(value, dict):
        events = value.get("canonical_trace_events")
        if isinstance(events, list):
            yield path, value, events
        for key, child in value.items():
            if isinstance(child, (dict, list)):
                yield from _find_trace_streams(child, path=f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            if isinstance(child, (dict, list)):
                yield from _find_trace_streams(child, path=f"{path}[{index}]")


def runtime_trace_graph(root: str | Path) -> dict[str, Any]:
    """Build only call edges evidenced by saved canonical TraceEvent v2 streams."""
    base = Path(root).expanduser().resolve()
    audit_root = base / ".audit"
    if not audit_root.is_dir():
        return {"status": "RUNTIME_TRACE_UNAVAILABLE", "streams": 0, "edges": [], "rejected": []}
    files = sorted(path for path in audit_root.rglob("*.json") if path.is_file() and not path.is_symlink())
    if len(files) > MAX_AUDIT_TRACE_FILES:
        return {
            "status": "RUNTIME_TRACE_REFUSED",
            "streams": 0, "edges": [],
            "rejected": [{"path": ".audit", "reason": "artifact count exceeds safety limit"}],
        }

    edges: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []
    streams = 0
    expected_project_hash = _sha256(str(base).encode("utf-8"))
    attested_source_map_artifacts: set[tuple[str, str]] = set()
    journal_status = "UNAVAILABLE"
    try:
        try:
            from . import audit_context as _audit_context
        except ImportError:
            import audit_context as _audit_context
        journal = _audit_context.inspect_event_journal(base, include_records=True)
        journal_status = str(journal.get("status") or "UNAVAILABLE")
        if journal_status == "VALID_HASH_CHAIN":
            for event in journal.get("records") or []:
                if not isinstance(event, dict) or event.get("type") != "runtime-source-map-evidence" or event.get("status") != "completed":
                    continue
                data = event.get("data")
                if not isinstance(data, dict) or data.get("project_root_sha256") != expected_project_hash:
                    continue
                artifact_path = data.get("artifact_path")
                digest = data.get("report_sha256")
                if (
                    isinstance(artifact_path, str)
                    and artifact_path.startswith(".audit/runtime-traces/")
                    and not Path(artifact_path).is_absolute()
                    and ".." not in Path(artifact_path).parts
                    and isinstance(digest, str)
                    and re.fullmatch(r"[0-9a-f]{64}", digest)
                ):
                    attested_source_map_artifacts.add((artifact_path, digest))
    except Exception:
        journal_status = "UNAVAILABLE"
    for path in files:
        try:
            if path.stat().st_size > MAX_TRACE_BYTES:
                continue
            raw_payload = path.read_bytes()
            payload = json.loads(raw_payload.decode("utf-8"))
            payload_sha256 = _sha256(raw_payload)
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        for stream_path, owner, events in _find_trace_streams(payload):
            normalized = []
            try:
                for index, event in enumerate(events):
                    if not isinstance(event, dict):
                        raise ProtocolGraphError(f"event #{index} is not an object")
                    normalized.append(build_trace_event(
                        seq=event.get("seq"),
                        backend=event.get("backend"),
                        kind=event.get("kind"),
                        accessor=event.get("accessor"),
                        account=event.get("account"),
                        depth=event.get("depth"),
                        value=event.get("value"),
                        selector=event.get("selector"),
                        calldata=event.get("calldata"),
                        reverted=event.get("reverted"),
                        storage=event.get("storage"),
                        storage_support=event.get("storage_support"),
                    ))
                if any(event["seq"] != index for index, event in enumerate(normalized)):
                    raise ProtocolGraphError("event seq values are not contiguous and ordered")
            except (ProtocolGraphError, TypeError, ValueError) as exc:
                rejected.append({
                    "path": path.relative_to(base).as_posix(),
                    "stream": stream_path,
                    "reason": str(exc),
                })
                continue
            streams += 1
            run_id = owner.get("run_id") or owner.get("transaction_hash") or owner.get("tx_hash")
            frame_execution = owner.get("frame_execution")
            frame_mappings = owner.get("frame_source_mappings")
            artifact_relative_path = path.relative_to(base).as_posix()
            artifact_attested = (
                artifact_relative_path.startswith(".audit/runtime-traces/")
                and (artifact_relative_path, payload_sha256) in attested_source_map_artifacts
                and owner.get("project_root_sha256") == expected_project_hash
                and journal_status == "VALID_HASH_CHAIN"
            )
            if not isinstance(frame_execution, dict):
                frame_execution = {}
            if not isinstance(frame_mappings, dict) or not artifact_attested:
                frame_mappings = {}
            for event in normalized:
                if not event.get("accessor") or not event.get("account"):
                    continue
                edge = {
                    "kind": "runtime_call_observed",
                    "operation_kind": event["kind"],
                    "source": event["accessor"],
                    "target": event["account"],
                    "depth": event["depth"],
                    "selector": event["selector"],
                    "backend": event["backend"],
                    "reverted": event["reverted"],
                    "run_id": str(run_id) if run_id is not None else None,
                    "artifact": path.relative_to(base).as_posix(),
                    "stream": stream_path,
                    "seq": event["seq"],
                }
                frame = frame_execution.get(str(event["seq"]))
                mapping = frame_mappings.get(str(event["seq"]))
                if isinstance(frame, dict) and isinstance(mapping, dict):
                    identity = mapping.get("source_identity")
                    locations = mapping.get("locations")
                    code_address = str(frame.get("code_address") or "").lower()
                    verified_locations = []
                    if (
                        mapping.get("status") in {"SOURCE_LOCATIONS_RESOLVED", "SOURCE_LOCATIONS_PARTIAL"}
                        and mapping.get("evidence") == "SOLC_DEPLOYED_BYTECODE_SOURCE_MAP_PLUS_EXACT_RUNTIME_ARTIFACT_MATCH"
                        and isinstance(identity, dict)
                        and identity.get("runtime_verification") == "MATCHED"
                        and str(identity.get("deployed_address") or "").lower() == code_address
                        and isinstance(locations, list)
                    ):
                        source_name = identity.get("source")
                        source_hash = identity.get("source_sha256")
                        source_path = _inside(base, source_name) if isinstance(source_name, str) else None
                        try:
                            current_hash = _sha256(source_path.read_bytes()) if source_path and source_path.is_file() else None
                        except OSError:
                            current_hash = None
                        pcs = frame.get("program_counters")
                        pc_set = set(pcs) if isinstance(pcs, list) and all(type(pc) is int and pc >= 0 for pc in pcs) else set()
                        if current_hash == source_hash and pc_set:
                            for location in locations:
                                if (
                                    isinstance(location, dict)
                                    and location.get("source") == source_name
                                    and type(location.get("program_counter")) is int
                                    and location["program_counter"] in pc_set
                                    and type(location.get("line")) is int
                                    and location["line"] > 0
                                    and type(location.get("start")) is int
                                    and type(location.get("length")) is int
                                    and location["length"] > 0
                                ):
                                    verified_locations.append({
                                        "source": source_name,
                                        "line": location["line"],
                                        "column": location.get("column"),
                                        "start": location["start"],
                                        "length": location["length"],
                                        "program_counter": location["program_counter"],
                                        "snippet": str(location.get("snippet") or "")[:240],
                                    })
                    if verified_locations:
                        edge["source_mapping"] = {
                            "status": "SOURCE_MAPPING_VERIFIED",
                            "source": identity["source"],
                            "contract": identity.get("contract"),
                            "code_address": code_address,
                            "source_sha256": identity.get("source_sha256"),
                            "locations": verified_locations,
                            "evidence": "saved frame PCs + exact runtime/artifact match + current compiler source bytes",
                        }
                edges.append(edge)

    status = "RUNTIME_TRACE_OBSERVED" if streams else "RUNTIME_TRACE_UNAVAILABLE"
    return {
        "status": status,
        "streams": streams,
        "edges": edges,
        "rejected": rejected,
        "source_mapping_attestation": {
            "journal_status": journal_status,
            "attested_artifacts": len(attested_source_map_artifacts),
            "project_root_sha256": expected_project_hash,
        },
        "limitations": [
            "Runtime edges are observed only for the saved executions represented in these trace artifacts.",
            "Missing or null caller/target fields are not inferred.",
            "A trace-derived call graph is not a reachability proof for all protocol states.",
            "Runtime source links are surfaced only when the saved frame mapping carries an exact runtime match, current compiler-source hash, matching code address and observed frame PCs.",
        ],
    }


def build_full_protocol_graph(root: str | Path) -> dict[str, Any]:
    """Combine compiler AST, static source candidates and saved runtime traces."""
    base = Path(root).expanduser().resolve()
    ast_graph = compiler_ast_graph(base)
    runtime_graph = runtime_trace_graph(base)
    return {
        "schema_version": 1,
        "compiler_ast": ast_graph,
        "runtime_call_graph": runtime_graph,
        "state_dependency_graph": {
            "status": "AST_CANDIDATES" if ast_graph["status"] == "AST_OBSERVED" else "UNAVAILABLE",
            "edges": [
                edge for edge in ast_graph["edges"]
                if edge.get("kind") in {"reads_state_variable", "writes_state_variable", "state_dependency_candidate"}
            ],
            "limitations": ast_graph["limitations"],
        },
    }
