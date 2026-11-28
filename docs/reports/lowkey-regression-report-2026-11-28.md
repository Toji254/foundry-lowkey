# Lowkey regression report — 2026-11-28

## Dedicated subsystem results

- Runtime proxy routing: **21 passed** — tests/test_proxy_runtime_trace.py.
- Graph intelligence and source-index cache: **16 passed** — tests/test_protocol_intelligence.py, tests/test_protocol_intelligence_integration.py, tests/test_source_index_cache.py.
- Audit session and untrusted project: **6 passed** — tests/test_audit_session_recovery.py, tests/test_untrusted_project_safety.py.
- Transaction intent pinning: **16 passed** — tests/test_transaction_intent_pinning.py.
- Operation-impact integration: **14 passed** — tests/test_operation_impact_integration.py.
- Cross-command reliability subset: **237 passed** — project detection, target scoping, shared context, deployment receipt/preflight, proxy inspection, ABI, actor context, RPC/network enforcement, lab scope, error context and untrusted-project tests.
- Network/operation-impact integration: **38 passed** — tests/test_operation_impact_integration.py and tests/test_network_manager.py.

These groups overlap and must not be added to create a total.

## Final full-suite result

**Command:** python -m pytest -q -ra

| Result | Count |
|---|---:|
| Passed | **2,895** |
| Failed | **0** |
| Skipped | **1** |
| Warnings | **1** |
| Runtime | **98.76 seconds** |

The single skip is tests/test_tier0.py:343 because OpenSSL is unavailable. The single warning is the existing PytestCollectionWarning for TestPlanError in lowkey/test_planner.py, which has an __init__ constructor.

The final full-suite run includes the signer-mode guard, central config-write impact record, filesystem/workspace/fixture impact instrumentation, managed actor/network registry records, the NetworkManager no-op actor selection optimization, and the red-team managed-session alias compatibility regression.

## Environment

Repository checkout is on Linux with Python 3.14.8. Local runtime proxy fixtures use installed Anvil 1.9.0 and solc 0.8.20. Shell syntax checks, Python compileall, JSON parse checks and git diff --check all passed before the final pytest run. No production-network transaction was broadcast.
