# F-006 — Runtime proxy-routing verification

**Status:** Runtime verification implemented and verified for supported trace APIs and tested local fixture architectures. Not universal coverage.

## Runtime evidence capture

The live checkout contains selector-scoped runtime tracing in:

- lowkey/proxy_engine.py::verify_runtime_routing
- lowkey/proxy_engine.py::verify_runtime_transaction_routing
- lowkey/evm_reachability.py::analyze_call_trace

Supported provider methods:

- debug_traceCall with callTracer output.
- Parity/OpenEthereum trace_call fallback.
- debug_traceTransaction for an already-mined transaction.
- Parity/OpenEthereum trace_transaction fallback.

Provider method absence/rejection is explicitly surfaced as TRACE_UNSUPPORTED; other provider failures remain TRACE_ERROR or inconclusive. Static bytecode evidence is not substituted for missing runtime trace evidence.

## Exact-call verification

The route check is scoped to the call being traced. The implementation captures and validates the root proxy, caller, calldata/selector, value, expected implementation, observed DELEGATECALL destination, call depth/frame path, transaction or block context, trace backend and provenance.

Call traces are block-pinned where applicable, and the observed block hash is checked for consistency. A verified DELEGATECALL route is reported separately from execution outcome: a reverting implementation can still prove that the route reached that implementation.

A verified selector does not imply that another selector takes the same path. Conditional/dynamic dispatch remains scoped to the exact tested inputs and context.

## Tested local architectures and outcomes

The isolated Anvil Solidity fixtures and tests cover:

1. Correct proxy-to-implementation route.
2. Wrong implementation target.
3. Missing implementation code.
4. Unreachable DELEGATECALL.
5. Conditional/selector-dependent routing.
6. Beacon proxy routing.
7. Minimal clone routing.
8. Custom dispatcher cases.
9. Nested delegation.
10. Provider without trace support.
11. Reverting implementation with route evidence.
12. Already-mined transaction tracing.

Test result: tests/test_proxy_runtime_trace.py — **21 passed** on the installed local Anvil/solc toolchain in the dedicated run.

## Evidence semantics and limitations

Statuses remain distinct for runtime routing verified, wrong delegate target, root context mismatch, unsupported provider, trace error, and inconclusive evidence. Static storage/source/bytecode evidence remains separate from runtime trace proof.

Not established: universal parity across all clients, every custom proxy architecture, all transparent-admin branches, every dynamic selector condition, or every production provider's non-standard trace formatting. Runtime source-function joins are not asserted unless exact deployment/network identity permits them.
