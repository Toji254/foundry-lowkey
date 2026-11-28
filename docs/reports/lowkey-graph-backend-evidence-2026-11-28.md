# Graph backend intelligence — evidence and compatibility report

**Status:** Expanded source-backed candidate model; runtime observations remain separate. Not formal verification.

## Schema and compatibility

- protocol_intelligence.schema_version remains **1**.
- Parent source graph schema remains **2**.
- Source index cache version is **26**.
- No frontend schema migration was made in this continuation.

The protocol intelligence response contains the existing brief/workflows and additive collections for cross-contract call candidates, state dependencies, authority relationships, invariant candidates, asset flows, token permission candidates, branch conditions, callback pathways, reentrancy review candidates, runtime observations, candidate multi-transaction journeys, workflow review leads, evidence contract and coverage.

## Source-derived intelligence

The backend builds evidence-backed candidates for:

- Token transfer/transferFrom/approve operations and linked accounting writes.
- Native asset and token movement attempts where the source edge supports that classification.
- Cross-contract interface-call candidates and source-declared implementers.
- Branch/require/assert conditions with feasibility left NOT_ESTABLISHED.
- Callback and reentrancy review candidates with explicit non-runtime/non-verdict statuses.
- Explicit authorization checks, modifiers, roles and authority relationships.
- Shared-state producer/consumer dependencies and invariant review candidates.
- Workflow call paths, participating contracts, function signatures, conditions, state reads/writes, candidate asset flows, authority checks, failure points and exit candidates.

A transfer attempt is not a verified transfer. A callback candidate is not a runtime-observed callback. A shared state variable is not a formal invariant. A reentrancy review lead is not a verified vulnerability.

## Ordering and runtime correlation

Static workflows are explicitly labelled INTRA_TRANSACTION_EXECUTION_CANDIDATE and step_ordering is BREADTH_FIRST_REACHABILITY_ONLY_NOT_SEQUENTIAL_EXECUTION. Static terminal functions are candidates, not proven protocol exits.

Multi-entrypoint shared-state journeys remain MULTI_TRANSACTION_JOURNEY_CANDIDATE with ORDER_NOT_PROVEN and UNKNOWN transaction boundary. Lowkey does not invent chronology across user transactions.

Runtime observations are emitted only from explicit runtime trace edges. They retain trace reference, transaction, operation kind, selector, depth, backend, revert status and run/sequence metadata. Static edges are not overwritten. Source joins remain unavailable unless a verified deployment/network identity join exists.

## Cache and resource behavior

Cache version 26 includes dependency path inventory and build-info content in invalidation. Added/removed dependency Solidity files affect the cache fingerprint; incomplete dependency scans prevent cache reuse. Cache writes are atomic and bounded.

## Verification and remaining work

The dedicated graph-intelligence + cache suite passed **16 tests** across tests/test_protocol_intelligence.py, tests/test_protocol_intelligence_integration.py and tests/test_source_index_cache.py. The integration fixture is real Solidity source containing a vault, oracle interface/implementers, token interactions, roles, owner controls, timelock/multisig candidates and a callback entrypoint.

Still outstanding: component-level incremental rebuilds, benchmark of memory/runtime on a larger project under the 8 GB machine budget, a verified runtime-trace-to-source deployment join, complete formal invariant derivation, and complete path feasibility solving. No formal verification claim is made.
