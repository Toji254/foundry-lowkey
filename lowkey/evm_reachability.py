"""Conservative EVM runtime control-flow and storage-to-call data-flow analysis.

This is static bytecode evidence, not symbolic execution of calldata or a proof
that every conditional branch is satisfiable. Unknown jumps/opcodes and analysis
budgets are reported as incompleteness rather than guessed away.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Word:
    constant: int | None = None
    origins: frozenset[str] = frozenset()


UNKNOWN = Word()


@dataclass(frozen=True)
class Instruction:
    pc: int
    opcode: int
    immediate: int | None = None
    size: int = 1


def _disassemble(code: bytes) -> tuple[list[Instruction], set[int], list[str]]:
    instructions: list[Instruction] = []
    jumpdests: set[int] = set()
    warnings: list[str] = []
    pc = 0
    while pc < len(code):
        start = pc
        opcode = code[pc]
        pc += 1
        immediate = None
        if opcode == 0x5F:  # PUSH0 (Shanghai)
            pass
        elif 0x60 <= opcode <= 0x7F:
            size = opcode - 0x5F
            available = code[pc:pc + size]
            if len(available) != size:
                warnings.append(f"Truncated PUSH{size} immediate at pc {start}.")
                available = available + b"\x00" * (size - len(available))
            immediate = int.from_bytes(available, "big")
            pc += size
        if opcode == 0x5B:
            jumpdests.add(start)
        instructions.append(Instruction(start, opcode, immediate, pc - start))
    return instructions, jumpdests, warnings


def _pop(stack: list[Word], count: int) -> list[Word] | None:
    if count < 0 or len(stack) < count:
        return None
    if count == 0:
        return []
    values = stack[-count:]
    del stack[-count:]
    return values


def _derived(values: list[Word], constant: int | None = None) -> Word:
    origins = frozenset(origin for value in values for origin in value.origins)
    return Word(constant, origins)


def _trace_hex_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        try:
            return int(value, 16) if value.lower().startswith("0x") else int(value)
        except ValueError:
            return None
    return None


def analyze_call_trace(
    trace: dict[str, Any],
    *,
    proxy: str,
    expected_implementation: str,
    calldata: str,
    caller: str,
    value: int = 0,
    block_number: int | None = None,
    block_hash: str | None = None,
    chain_id: int | None = None,
    trace_method: str = "debug_traceCall",
) -> dict[str, Any]:
    """Verify one selector's actual EVM callTracer path through a proxy.

    Only a delegatecall frame nested under the requested proxy root and targeting
    the expected implementation counts. The result is scoped to this exact
    calldata/caller/value/block context; it does not generalize to other selectors
    or branches.
    """
    proxy = str(proxy or "").lower()
    expected = str(expected_implementation or "").lower()
    calldata = str(calldata or "").lower()
    caller = str(caller or "").lower()
    valid_address = lambda item: len(item) == 42 and item.startswith("0x") and all(ch in "0123456789abcdef" for ch in item[2:])
    if not valid_address(proxy) or not valid_address(expected) or not valid_address(caller):
        return {"status": "INVALID_PROBE_CONTEXT", "runtime_routing_verified": False, "verification_type": "RUNTIME_TRACE_EVIDENCE"}
    if not (calldata.startswith("0x") and len(calldata) >= 10 and len(calldata[2:]) % 2 == 0 and all(ch in "0123456789abcdef" for ch in calldata[2:])):
        return {"status": "INVALID_CALLDATA", "runtime_routing_verified": False, "verification_type": "RUNTIME_TRACE_EVIDENCE"}
    selector = calldata[:10]
    calldata_hash = __import__("hashlib").sha256(bytes.fromhex(calldata[2:])).hexdigest()
    if not isinstance(trace, dict):
        return {"status": "INVALID_TRACE_RESPONSE", "runtime_routing_verified": False, "verification_type": "RUNTIME_TRACE_EVIDENCE"}

    root_to = str(trace.get("to") or "").lower()
    root_from = str(trace.get("from") or "").lower()
    root_input = str(trace.get("input") or trace.get("data") or "").lower()
    root_value = _trace_hex_int(trace.get("value")) or 0
    root_error = trace.get("error")
    root_matches = (
        root_to == proxy
        and root_from == caller
        and root_input == calldata
        and root_value == int(value)
    )
    delegate_frames: list[dict[str, Any]] = []
    all_frames: list[dict[str, Any]] = []

    def walk(frame: Any, path: tuple[dict[str, Any], ...] = ()) -> None:
        if not isinstance(frame, dict):
            return
        frame_type = str(frame.get("type") or frame.get("callType") or "").upper()
        row = {
            "type": frame_type,
            "from": str(frame.get("from") or "").lower() or None,
            "to": str(frame.get("to") or "").lower() or None,
            "input": str(frame.get("input") or frame.get("data") or "").lower() or None,
            "value": str(frame.get("value") or "0x0"),
            "error": frame.get("error"),
            "depth": len(path),
            "frame_path": [
                {"type": item.get("type"), "from": item.get("from"), "to": item.get("to")}
                for item in path
            ],
        }
        all_frames.append(row)
        if frame_type in {"DELEGATECALL", "CALLCODE"}:
            delegate_frames.append(row)
        children = frame.get("calls") or frame.get("frames") or []
        if isinstance(children, list):
            for child in children:
                walk(child, path + (row,))

    walk(trace)
    # DELEGATECALL preserves the caller's storage/address context. A proxy may
    # therefore delegate to a router implementation which itself delegates to
    # a second implementation: nested frames can still have `from == proxy`.
    # Do not restrict verification to depth 1; do require the proxy context.
    proxy_context_frames = [
        frame for frame in delegate_frames if frame.get("from") == proxy
    ]
    matched = [frame for frame in proxy_context_frames if frame.get("to") == expected]
    mismatched = [frame for frame in proxy_context_frames if frame.get("to") != expected]
    outcome = "REVERTED" if root_error else "COMPLETED"
    verified = bool(root_matches and matched)
    status = "RUNTIME_ROUTING_VERIFIED" if verified else (
        "ROOT_CONTEXT_MISMATCH" if not root_matches else
        "DIFFERENT_DELEGATECALL_TARGET_OBSERVED" if mismatched else
        "EXPECTED_DELEGATECALL_NOT_OBSERVED"
    )
    return {
        "status": status,
        "runtime_routing_verified": verified,
        "verification_type": "RUNTIME_TRACE_EVIDENCE",
        "trace_method": trace_method,
        "trace_kind": "CALL_TRACER",
        "scope": "ONE_SELECTOR_ONE_CALLER_ONE_VALUE_ONE_BLOCK_CONTEXT",
        "proxy": proxy,
        "expected_implementation": expected,
        "caller": caller,
        "selector": selector,
        "calldata_sha256": calldata_hash,
        "value_wei": str(int(value)),
        "chain_id": chain_id,
        "block_number": block_number,
        "block_hash": block_hash,
        "execution_outcome": outcome,
        "root_error": str(root_error) if root_error else None,
        "root_context_matches": root_matches,
        "delegatecall_frames": delegate_frames,
        "proxy_context_delegatecall_frames": proxy_context_frames,
        "matched_delegatecall_frames": matched,
        "observed_implementation_addresses": sorted({str(frame.get("to")) for frame in proxy_context_frames if frame.get("to")}),
        "other_proxy_delegatecall_frames": mismatched,
        "all_frames": all_frames,
        "frame_count": len(all_frames),
        "limitations": [
            "This evidence establishes routing only for the exact selector/calldata/caller/value/block context recorded here.",
            "It does not establish routing for other selectors, calldata-dependent branches, future state, or other callers.",
            "A trace may verify that delegation occurred even if the implementation later reverted; execution outcome is reported separately.",
            "The trace provider is trusted to report its execution trace accurately; cross-client trace parity is not established by one provider response.",
        ],
    }


def analyze_runtime(
    runtime: str | bytes,
    *,
    storage_slots: dict[str, str] | None = None,
    max_states: int = 12000,
    max_stack: int = 1024,
    max_path: int = 256,
) -> dict[str, Any]:
    """Find entry-reachable CALL/DELEGATECALL targets derived from known SLOADs.

    `storage_slots` maps evidence labels (for example `eip1967_implementation`)
    to 32-byte slot hex strings. The interpreter follows constant JUMP/JUMPI
    destinations, explores both conditional edges, and tracks DUP/SWAP and
    conservative arithmetic provenance through the EVM stack.
    """
    slots = {str(k): str(v).lower() for k, v in (storage_slots or {}).items()}
    slot_numbers: dict[int, str] = {}
    for label, value in slots.items():
        try:
            slot_numbers[int(value, 16)] = label
        except (TypeError, ValueError):
            continue

    if isinstance(runtime, bytes):
        code = runtime
    elif isinstance(runtime, str) and runtime.startswith("0x"):
        try:
            code = bytes.fromhex(runtime[2:])
        except ValueError:
            return {"status": "INVALID_BYTECODE", "reachable_delegatecalls": [], "warnings": ["Runtime code is not valid even-length hexadecimal bytecode."]}
    else:
        return {"status": "INVALID_BYTECODE", "reachable_delegatecalls": [], "warnings": ["Runtime code must be bytes or 0x-prefixed hexadecimal bytecode."]}

    instructions, jumpdests, warnings = _disassemble(code)
    by_pc = {item.pc: item for item in instructions}
    if not instructions:
        return {"status": "EMPTY_BYTECODE", "reachable_delegatecalls": [], "warnings": warnings}

    # A state is (program counter, EVM stack). Exact-state deduplication stops
    # ordinary loops; per-PC caps and global budgets bound hostile bytecode.
    queue = deque([(0, tuple(), tuple())])
    seen: set[tuple[int, tuple[Word, ...]]] = set()
    delegatecalls: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    unknown_jumps = 0
    unsupported = set()
    underflows = 0
    budget_exhausted = False
    pc_state_counts: dict[int, int] = {}

    # (pops, pushes) for stack operations whose exact result is not needed.
    fixed_effects: dict[int, tuple[int, int]] = {}
    for opcode in range(0x01, 0x08): fixed_effects[opcode] = (2, 1)
    fixed_effects.update({0x08: (3, 1), 0x09: (3, 1), 0x0A: (2, 1), 0x0B: (2, 1)})
    for opcode in range(0x10, 0x15): fixed_effects[opcode] = (2, 1)
    fixed_effects.update({0x15: (1, 1), 0x16: (2, 1), 0x17: (2, 1), 0x18: (2, 1), 0x19: (1, 1), 0x1A: (2, 1), 0x1B: (2, 1), 0x1C: (2, 1), 0x1D: (2, 1), 0x20: (2, 1)})
    for opcode in (0x31, 0x35, 0x3B, 0x3F, 0x40, 0x49): fixed_effects[opcode] = (1, 1)
    for opcode in (0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3A, 0x3D, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x4A, 0x58, 0x59, 0x5A): fixed_effects[opcode] = (0, 1)
    fixed_effects.update({0x37: (3, 0), 0x39: (3, 0), 0x3C: (4, 0), 0x3E: (3, 0), 0x50: (1, 0), 0x51: (1, 1), 0x52: (2, 0), 0x53: (2, 0), 0x54: (1, 1), 0x55: (2, 0), 0x5C: (1, 1), 0x5D: (2, 0), 0x5E: (3, 0), 0xF0: (3, 1), 0xF1: (7, 1), 0xF2: (7, 1), 0xF3: (2, 0), 0xF5: (4, 1), 0xFA: (6, 1), 0xFD: (2, 0), 0xFF: (1, 0)})

    while queue:
        pc, frozen_stack, path = queue.popleft()
        state_key = (pc, frozen_stack)
        if state_key in seen:
            continue
        seen.add(state_key)
        if len(seen) > max_states:
            budget_exhausted = True
            break
        pc_state_counts[pc] = pc_state_counts.get(pc, 0) + 1
        if pc_state_counts[pc] > 32:
            budget_exhausted = True
            warnings.append(f"More than 32 distinct abstract stack states reached pc {pc}; path exploration was bounded.")
            continue
        instruction = by_pc.get(pc)
        if instruction is None:
            continue
        opcode = instruction.opcode
        stack = list(frozen_stack)
        next_path = (path + (pc,))[-max_path:]
        next_pc = pc + instruction.size
        successors: list[tuple[int, tuple[Word, ...]]] = []

        if opcode == 0x00 or opcode in {0xF3, 0xFD, 0xFE, 0xFF}:
            if opcode in {0xF3, 0xFD, 0xFE}:
                _pop(stack, 2 if opcode in {0xF3, 0xFD} else 0)
            continue
        if opcode == 0x5F:
            stack.append(Word(0))
        elif 0x60 <= opcode <= 0x7F:
            stack.append(Word(instruction.immediate))
        elif 0x80 <= opcode <= 0x8F:
            depth = opcode - 0x7F
            if len(stack) < depth:
                underflows += 1
                continue
            stack.append(stack[-depth])
        elif 0x90 <= opcode <= 0x9F:
            depth = opcode - 0x8F
            if len(stack) <= depth:
                underflows += 1
                continue
            stack[-1], stack[-1 - depth] = stack[-1 - depth], stack[-1]
        elif opcode == 0x56 or opcode == 0x57:
            popped = _pop(stack, 1 if opcode == 0x56 else 2)
            if popped is None:
                underflows += 1
                continue
            destination = popped[-1].constant
            if destination is None or destination not in jumpdests:
                unknown_jumps += 1
                warnings.append(f"Dynamic or invalid JUMP destination at pc {pc}; that edge could not be followed.")
            else:
                successors.append((destination, tuple(stack)))
            if opcode == 0x56:
                for dest, state_stack in successors:
                    if len(state_stack) <= max_stack:
                        queue.append((dest, state_stack, next_path))
                continue
            # A JUMPI takes both edges. The branch condition is not solved.
        elif opcode == 0x5B:
            pass
        elif opcode == 0x54:
            popped = _pop(stack, 1)
            if popped is None:
                underflows += 1
                continue
            slot = popped[0].constant
            label = slot_numbers.get(slot) if slot is not None else None
            origins = frozenset({f"storage:{label}"}) if label else frozenset({"storage:unknown"})
            stack.append(Word(None, origins))
        elif opcode in {0xF4, 0xF1, 0xFA, 0xF2}:
            pop_count = 6 if opcode in {0xF4, 0xFA} else 7
            popped = _pop(stack, pop_count)
            if popped is None:
                underflows += 1
                continue
            # EVM CALL-family operands are popped gas, target, input offset,
            # input size, output offset, output size (then value for CALL).
            target_word = popped[-2]
            item = {
                "pc": pc,
                "opcode": {0xF4: "DELEGATECALL", 0xF1: "CALL", 0xFA: "STATICCALL", 0xF2: "CALLCODE"}[opcode],
                "target_origins": sorted(target_word.origins),
                "target_constant": hex(target_word.constant) if target_word.constant is not None else None,
                "path_pcs": list(next_path),
            }
            if opcode == 0xF4:
                delegatecalls.append(item)
            else:
                calls.append(item)
            stack.append(UNKNOWN)  # success flag
        elif opcode in fixed_effects:
            pop_count, push_count = fixed_effects[opcode]
            popped = _pop(stack, pop_count)
            if popped is None:
                underflows += 1
                continue
            if opcode == 0x51:  # MLOAD: memory provenance is not modeled yet.
                stack.append(UNKNOWN)
            elif opcode in {0x52, 0x53, 0x5D, 0x5E, 0x3C, 0x3E, 0x37, 0x39}:
                if any(value.origins for value in popped):
                    unsupported.add("memory_or_copy_operation_with_tainted_value")
                # These operations do not place a value back on the stack.
            elif push_count:
                # Preserve storage provenance conservatively through transforms.
                derived_constant = None
                if opcode == 0x15 and popped[0].constant is not None:
                    derived_constant = 1 if popped[0].constant == 0 else 0
                elif opcode == 0x19 and popped[0].constant is not None:
                    derived_constant = (~popped[0].constant) & ((1 << 256) - 1)
                elif opcode in {0x14, 0x16, 0x17, 0x18} and len(popped) == 2 and all(v.constant is not None for v in popped):
                    a, b = popped[0].constant, popped[1].constant
                    if opcode == 0x14: derived_constant = int(a == b)
                    elif opcode == 0x16: derived_constant = a & b
                    elif opcode == 0x17: derived_constant = a | b
                    elif opcode == 0x18: derived_constant = a ^ b
                stack.append(_derived(popped, derived_constant))
        elif 0xA0 <= opcode <= 0xA4:
            popped = _pop(stack, 2 + opcode - 0xA0)
            if popped is None:
                underflows += 1
                continue
            if any(value.origins for value in popped):
                unsupported.add("log_with_tainted_value")
        else:
            unsupported.add(f"opcode_0x{opcode:02x}")
            warnings.append(f"Unsupported opcode 0x{opcode:02x} at pc {pc}; this path was not followed beyond it.")
            continue

        if len(stack) > max_stack:
            budget_exhausted = True
            continue
        if opcode == 0x57:
            for dest, state_stack in successors:
                queue.append((dest, state_stack, next_path))
        if next_pc in by_pc:
            queue.append((next_pc, tuple(stack), next_path))

    slot_links = []
    for call in delegatecalls:
        matching = [origin for origin in call["target_origins"] if origin.startswith("storage:")]
        for origin in matching:
            slot_links.append({"slot_origin": origin, "delegatecall_pc": call["pc"], "path_pcs": call["path_pcs"]})

    impl_links = [item for item in slot_links if item["slot_origin"] == "storage:eip1967_implementation"]
    if impl_links:
        status = "IMPLEMENTATION_SLOT_REACHES_DELEGATECALL"
    elif budget_exhausted or unknown_jumps or unsupported or underflows:
        status = "ANALYSIS_INCOMPLETE"
    elif delegatecalls:
        status = "DELEGATECALL_REACHABLE_WITHOUT_IMPLEMENTATION_SLOT_LINK"
    else:
        status = "NO_REACHABLE_DELEGATECALL"

    if budget_exhausted or unknown_jumps or unsupported or underflows:
        routing_classification = "INCONCLUSIVE"
    elif impl_links or delegatecalls:
        routing_classification = "DELEGATION_EVIDENCE_FOUND"
    elif any(item.opcode == 0xF4 for item in instructions):
        routing_classification = "CANDIDATE"
    else:
        routing_classification = "ROUTING_NOT_ESTABLISHED"

    return {
        "status": status,
        "routing_classification": routing_classification,
        "runtime_routing_verified": False,
        "verification_type": "STATIC_BYTECODE_ANALYSIS",
        "analysis": "CONSERVATIVE_ENTRY_REACHABLE_BYTECODE_CFG_AND_STACK_PROVENANCE",
        "instruction_count": len(instructions),
        "states_explored": len(seen),
        "jumpdest_count": len(jumpdests),
        "delegatecall_opcode_present": any(item.opcode == 0xF4 for item in instructions),
        "reachable_delegatecalls": delegatecalls,
        "reachable_calls": calls,
        "storage_slot_to_delegatecall": slot_links,
        "eip1967_implementation_links": impl_links,
        "unknown_jump_edges": unknown_jumps,
        "stack_underflows": underflows,
        "budget_exhausted": budget_exhausted,
        "unsupported_operations": sorted(unsupported),
        "warnings": list(dict.fromkeys(warnings)),
        "limitations": [
            "Conditional branch feasibility is not solved; both JUMPI edges are explored as conservative candidates.",
            "Memory-derived delegatecall targets and dynamic jump tables are not fully modeled; affected paths are marked incomplete.",
            "Static CFG reachability is not an executed transaction trace and does not prove a particular selector reaches the delegatecall.",
        ],
    }
