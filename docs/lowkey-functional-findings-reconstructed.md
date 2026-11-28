# RECONSTRUCTED FUNCTIONAL FINDINGS REGISTER

**Important:** This is a new reconstruction, not the original C4/F-001..F-038 tracker. The original source artifact was not recovered. The new `RCF-*` identifiers must not be represented as original finding IDs.

**Entries:** 16

## RCF-001 — Native Forge script/create commands had a bypass around the direct lk send external-broadcast confirmation path.

- **Severity:** Critical
- **Status:** Fixed and verified
- **Affected commands:** lk forge script --broadcast, lk forge script --resume, lk forge create
- **Affected backend:** lowkey/forge_tools.py, lowkey/operation_safety.py
- **Expected behaviour:** Unmanaged or unknown RPC broadcast is blocked before Forge starts; managed-local broadcast is separately approved against the exact local execution intent.
- **Actual behaviour:** The old backend dispatch called run_forge directly after checking only that the command existed. The current path blocks unmanaged/unknown RPC and requires a typed intent-bound local confirmation.
- **Implementation:** Managed process/network identity gate; bounded Solidity/config/env fingerprint; sender resolution; typed phrase; post-confirmation revalidation; --yes is not a bypass.
- **Regression tests:** tests/test_forge_tools.py
- **Evidence:** lowkey/forge_tools.py::_guard_forge_broadcast; tests/test_forge_tools.py::test_script_broadcast_to_unmanaged_rpc_is_blocked_before_forge; tests/test_forge_tools.py::test_yes_cannot_bypass_wrong_local_forge_confirmation; tests/test_forge_tools.py::test_local_forge_confirmation_is_invalidated_when_intent_changes
- **Remaining limitations:** The approval is for the whole script execution. Runtime-dependent multiple destinations/values/calldata are not fully precomputed; local Anvil only, and the user must inspect script imports and data reads.

**Reproduction steps:**
- Run lk forge script <script> --rpc-url <unmanaged-RPC> --broadcast.
- Run lk forge create <contract> --rpc-url <unmanaged-RPC>.
- Observe that the native Forge backend is reached through forge_tools.py, outside run_cast.

## RCF-002 — Generic ABI artifact deployment relied on earlier run_generic_lab preflight but did not independently recheck managed network identity immediately before the first planned transaction.

- **Severity:** Critical
- **Status:** Fixed and verified
- **Affected commands:** lk deploy, lk lab generic, supporting library/dependency deployment
- **Affected backend:** lowkey/lk.py::_deploy_artifact_locally, lowkey/lk.py::run_generic_lab
- **Expected behaviour:** Every deployment transaction must require a process-owned, identity-verified project Anvil session at the transaction boundary.
- **Actual behaviour:** The current run_generic_lab path refuses when reuse_permitted is not true before dependency/library/target transactions. Focused deployment tests pass.
- **Implementation:** Fail-closed reuse_permitted check immediately before dependency and primary deployment execution.
- **Regression tests:** tests/test_deployment_plan_preflight.py, tests/test_supporting_deployment_registration.py, tests/test_project_targeting.py
- **Evidence:** lowkey/lk.py::run_generic_lab network_identity gate; tests/test_deployment_plan_preflight.py; tests/test_supporting_deployment_registration.py; tests/test_project_targeting.py
- **Remaining limitations:** The private _deploy_artifact_locally helper is still reachable only through reviewed call paths; no separate per-helper managed-session integration test is present.

**Reproduction steps:**
- Use source/test fixture with a valid deployable artifact and an RPC that is not registered to the current project as a process-owned Lowkey Anvil session.
- Request generic deployment.
- Verify deployment plan aborts before any dependency/library/primary CREATE call.

## RCF-003 — Anvil impersonation detection alone was not sufficient to prove that the endpoint was owned by a Lowkey-managed session.

- **Severity:** High
- **Status:** Partially fixed
- **Affected commands:** lk impersonate, lk impersonate-actor
- **Affected backend:** lowkey/lk.py::run_impersonate, lowkey/network_manager.py
- **Expected behaviour:** Impersonation is allowed only on a process-owned identity-verified Lowkey-managed session.
- **Actual behaviour:** run_impersonate now checks managed_session_verified before RPC mutation; existing positive-path test covers managed impersonation.
- **Implementation:** Added managed-session identity gate and operation-impact record.
- **Regression tests:** tests/test_lk.py::LowkeyCastTests::test_impersonated_actor_configuration
- **Evidence:** lowkey/lk.py::run_impersonate; tests/test_lk.py::LowkeyCastTests::test_impersonated_actor_configuration
- **Remaining limitations:** A dedicated negative test proving arbitrary Anvil-compatible RPC is rejected before request still needs adding.

**Reproduction steps:**
- Select an arbitrary Anvil-compatible RPC that is not registered as a process-owned Lowkey network session.
- Call lk impersonate <address>.
- Verify no anvil_impersonateAccount RPC request is issued.

## RCF-004 — Fork state dump/load/stop previously relied on Anvil detection or PID liveness rather than proving the exact Lowkey-launched process and network identity.

- **Severity:** High
- **Status:** Partially fixed
- **Affected commands:** lk fork dump, lk fork load, lk fork stop, lk fork status
- **Affected backend:** lowkey/lk.py::run_fork, lowkey/lk.py::_managed_fork_identity
- **Expected behaviour:** Fork state mutation and shutdown require the recorded Anvil executable, PID start time, port, chain ID, genesis hash and session fingerprint to match.
- **Actual behaviour:** A process identity manifest and exact RPC identity checks are now required before dump/load/stop; fork status reports UNVERIFIED rather than trusting PID liveness.
- **Implementation:** Records process start time/executable/port, RPC chain/genesis and session fingerprint; redacts fork RPC credentials from process metadata.
- **Regression tests:** tests/test_lk.py::LowkeyCastTests::test_fork_state_dump_and_load
- **Evidence:** lowkey/lk.py::_fork_process_identity; lowkey/lk.py::_managed_fork_identity; tests/test_lk.py::LowkeyCastTests::test_fork_state_dump_and_load
- **Remaining limitations:** No live end-to-end test of PID reuse/process replacement against a real spawned Anvil fork was executed yet.

**Reproduction steps:**
- Use a stale fork state file containing a PID that has been reused by a non-Anvil process.
- Run lk fork stop or lk fork load.
- Verify Lowkey refuses without signalling the PID, calling anvil_loadState or deleting the state file.

## RCF-005 — RPC identity fingerprints did not distinguish endpoint query-credential/project variants when the provider routed them to different networks.

- **Severity:** High
- **Status:** Fixed and verified
- **Affected commands:** lk send, lk deploy, lk forge script, lk proxy trace, all explicit RPC commands
- **Affected backend:** lowkey/operation_safety.py
- **Expected behaviour:** Endpoint identity must bind route-affecting endpoint credentials/query parameters without exposing them.
- **Actual behaviour:** The endpoint fingerprint now hashes scheme, host, port, path, username, password and query. Only one-way digests are returned.
- **Implementation:** Credential/query-sensitive endpoint fingerprint; positive chain ID required for verified network identity.
- **Regression tests:** tests/test_operation_safety.py
- **Evidence:** lowkey/operation_safety.py::_normalized_rpc_identity; tests/test_operation_safety.py::OperationSafetyTests::test_rpc_identity_fingerprint_distinguishes_credentials_and_project_routes
- **Remaining limitations:** Provider-side routing changes not reflected in URL or chain/genesis remain undetectable without provider-specific identity metadata.

**Reproduction steps:**
- Create two RPC URLs on one host/path with different query credentials.
- Compute network identity for both at identical chain ID/genesis hash.
- Verify endpoint and network fingerprints differ while raw query strings are absent from returned evidence.

## RCF-006 — Managed-local native Forge broadcast had no operation-specific confirmation after the unmanaged network guard was introduced.

- **Severity:** High
- **Status:** Fixed and verified
- **Affected commands:** lk forge script --broadcast, lk forge script --resume, lk forge create
- **Affected backend:** lowkey/forge_tools.py
- **Expected behaviour:** Local broadcast confirmation binds the project execution inputs, sender, network session and command intent; any change invalidates it.
- **Actual behaviour:** A typed phrase binds source/config manifest, script hash, arguments, sender, managed session, environment hash and Forge version; full plan is recomputed after acknowledgement.
- **Implementation:** Local script/create guard, source/config/environment fingerprint, sender resolution, typed confirmation, strict non-interactive full-digest override.
- **Regression tests:** tests/test_forge_tools.py
- **Evidence:** lowkey/forge_tools.py::_forge_broadcast_plan; lowkey/forge_tools.py::_guard_forge_broadcast; tests/test_forge_tools.py::test_managed_script_broadcast_requires_typed_intent_bound_confirmation; tests/test_forge_tools.py::test_yes_cannot_bypass_wrong_local_forge_confirmation; tests/test_forge_tools.py::test_local_forge_confirmation_is_invalidated_when_intent_changes; tests/test_forge_tools.py::test_forge_local_intent_changes_when_any_project_solidity_input_changes
- **Remaining limitations:** A script may read non-Solidity external files or branch on runtime state and generate unknown transaction destinations/amounts; the consent binds the whole local script execution, not a static per-transaction list.

**Reproduction steps:**
- Use a process-owned managed local Anvil RPC and a project Forge script.
- Run lk forge script <script> --rpc-url <managed-RPC> --broadcast.
- Try --yes, wrong typed phrase, or changing a source file after the prompt.

## RCF-007 — Static DELEGATECALL reachability alone could not prove that a specific proxy selector reached an expected implementation.

- **Severity:** High
- **Status:** Fixed and verified
- **Affected commands:** lk proxy trace, lk proxy inspect --runtime-probe (programmatic API)
- **Affected backend:** lowkey/evm_reachability.py, lowkey/proxy_engine.py
- **Expected behaviour:** Runtime route claims are based on exact runtime call-frame evidence and remain scoped to the tested calldata/caller/value/block.
- **Actual behaviour:** debug_traceCall/callTracer and Parity trace_call are implemented, as are mined-transaction debug_traceTransaction and trace_transaction paths. Isolated Anvil tests exercise selector-specific dispatch, wrong target, no code, beacon, clone, nested and reverting implementation cases.
- **Implementation:** Runtime trace capture is pinned to block number/hash and rechecked; exact proxy, caller, calldata selector/hash and value are matched against observed DELEGATECALL frames; route verification is separate from execution success; unsupported/error/inconclusive outcomes never fall back to static proof.
- **Regression tests:** tests/test_proxy_runtime_trace.py — 21 passed on Anvil 1.9.0 and solc 0.8.20
- **Evidence:** lowkey/proxy_engine.py::verify_runtime_routing; lowkey/evm_reachability.py::analyze_call_trace; tests/test_proxy_runtime_trace.py
- **Remaining limitations:** Transparent admin branch, multiple client trace formats, dynamic custom routing edge cases and cross-client trace parity are not exhaustively covered.

**Reproduction steps:**
- Deploy proxy/implementation fixtures to isolated local Anvil.
- Run the trace action for a known selector/caller/value.
- Compare expected implementation, selector-specific branch, wrong slot, revert, beacon, minimal clone and nested delegatecall traces.

## RCF-008 — Static workflow step ordering could be mistaken for a real temporal execution sequence.

- **Severity:** Medium
- **Status:** Fixed and verified
- **Affected commands:** lk project --json, lk graph (backend response)
- **Affected backend:** lowkey/protocol_intelligence.py
- **Expected behaviour:** Static call-graph reachability must not be described as a proven execution trace or chronological sequence.
- **Actual behaviour:** Workflows now include entry_actor as unresolved, step_ordering=BREADTH_FIRST_REACHABILITY_ONLY_NOT_SEQUENTIAL_EXECUTION, and explicit limitations.
- **Implementation:** Added explicit actor and ordering semantics; attached typed external call candidates and per-workflow candidate links.
- **Regression tests:** tests/test_protocol_intelligence.py, tests/test_protocol_intelligence_integration.py
- **Evidence:** lowkey/protocol_intelligence.py::build_protocol_intelligence; tests/test_protocol_intelligence_integration.py
- **Remaining limitations:** No multi-transaction execution graph with verified ordering is currently derived.

**Reproduction steps:**
- Analyze a multi-function Solidity source graph.
- Inspect workflow step and ordering metadata.
- Confirm the response distinguishes breadth-first reachability from actual chronological order.

## RCF-009 — Typed interface calls were not linked to source-declared implementer candidates in workflow intelligence.

- **Severity:** Medium
- **Status:** Fixed and verified
- **Affected commands:** lk project --json, lk graph (backend response)
- **Affected backend:** lowkey/protocol_intelligence.py, lowkey/source_index.py
- **Expected behaviour:** Source interface relationships should include source-backed implementer candidates without asserting deployed runtime target identity.
- **Actual behaviour:** TYPED_EXTERNAL_CONTRACT_CALL_CANDIDATE includes interface edge, call source, explicit inheritor candidates, source lines, and runtime_verified=false.
- **Implementation:** Added additive typed cross-contract relationship candidates and implementation-resolution limitations.
- **Regression tests:** tests/test_protocol_intelligence_integration.py
- **Evidence:** lowkey/protocol_intelligence.py::_external_contract_call_candidates; tests/test_protocol_intelligence_integration.py
- **Remaining limitations:** Proxy implementations, dynamic receiver addresses, interface IDs and deployed target identity are not resolved by the source candidate.

**Reproduction steps:**
- Analyze source containing an interface call and two contracts explicitly inheriting that interface.
- Inspect cross_contract_call_candidates and the workflow external_interactions.
- Verify candidates remain unresolved runtime targets.

## RCF-010 — Dependency source additions/removals could alter import resolution without changing the existing indexed dependency file contents.

- **Severity:** High
- **Status:** Fixed and verified
- **Affected commands:** lk project, lk graph, lk link, lk fn --flow
- **Affected backend:** lowkey/source_index.py
- **Expected behaviour:** Cache keys must include dependency path inventory and build artifact content; incomplete inventories must not be reused.
- **Actual behaviour:** Cache v26 fingerprints bounded dependency path additions/removals and hashes build-info content; cache is disabled for incomplete dependency scans.
- **Implementation:** Added dependency roots manifest, 50,000-path bound, safe symlink pruning, build-info hash inclusion and cache-hit completeness gate.
- **Regression tests:** tests/test_source_index_cache.py, tests/test_source_index.py
- **Evidence:** lowkey/source_index.py::_dependency_path_inventory; tests/test_source_index_cache.py
- **Remaining limitations:** The index cache still rebuilds the full affected index; it is not a component-level incremental analyzer.

**Reproduction steps:**
- Build source index twice and confirm cache hit.
- Add a Solidity source file under lib/vendor.
- Build again and confirm cache miss; remove it and verify the fingerprint changes back.
- Modify a Foundry build-info file and verify invalidation.

## RCF-011 — The originally referenced C4 38-item functional findings tracker is not present in the accessible repository or retrieved artifacts.

- **Severity:** Medium
- **Status:** Blocked
- **Affected commands:** engineering documentation/reporting
- **Affected backend:** docs and prior engineering artifacts
- **Expected behaviour:** The original register should be recovered or replaced by an explicitly labelled reconstruction without pretending it is the original.
- **Actual behaviour:** No original F-001..F-038 register was recovered. A separate reconstructed register with evidence, permitted statuses and no fabricated original IDs is created in this continuation.
- **Implementation:** Created a separately labelled RCF register.
- **Regression tests:** Not yet available
- **Evidence:** repository search for F-001..F-038 and master addendum references; docs/lowkey-implementation-continuation.md historical 13-item register
- **Remaining limitations:** The original master addendum/source tracker is still required to reconcile the reconstruction with its original acceptance criteria.

**Reproduction steps:**
- Search repository/docs/reports/history for F-001..F-038, 38-functional-findings, master engineering addendum and C4.
- Search accessible Library artifacts for the same exact identifiers.
- Compare recovered source references with historic 13-item dossier.

## RCF-012 — The 187/187 help invocation matrix does not trace every command flag through parser, backend, filesystem, network and state effects.

- **Severity:** High
- **Status:** Partially fixed
- **Affected commands:** all public root and nested commands
- **Affected backend:** bin/lk, lowkey/lk.py, specialist backends, tests
- **Expected behaviour:** Every public invocation/flag should have an evidence-backed parser/launcher/backend/effects/compatibility/regression mapping.
- **Actual behaviour:** All assembled root help roots and nested help/options are inventoried with static route evidence and matching test file references, but not every backend read/write/network/state effect or flag combination was traced/executed.
- **Implementation:** Generated route/help/alias/flag/test inventory with explicit unverified side-effect fields.
- **Regression tests:** 187/187 help invocation matrix
- **Evidence:** docs/reports/lowkey-command-help-matrix-2026-11-28.json; docs/reports/lowkey-capability-preservation-matrix-2026-11-28.json
- **Remaining limitations:** Full capability-to-side-effect matrix and runtime matrix for all meaningful flags remains open.

**Reproduction steps:**
- Open the capability preservation matrix JSON.
- Compare each command/subcommand/options row with parser, launcher route, dispatcher, backend and test evidence.
- Inspect entries marked not exhaustively traced.

## RCF-013 — Graph cache invalidation is content-aware but does not yet provide component-level incremental rebuilds or a larger-project memory/runtime baseline.

- **Severity:** Medium
- **Status:** Open
- **Affected commands:** lk project, lk graph, lk link, lk fn --flow
- **Affected backend:** lowkey/source_index.py, lowkey/protocol_intelligence.py
- **Expected behaviour:** Changed components should be rebuilt incrementally where feasible and memory/runtime should be measured against the 8 GB workstation budget.
- **Actual behaviour:** Full cache hit/invalidation is content-aware; cache invalidates on additions, removals, source/config/build-info changes. No component-level partial rebuild or benchmark is included.
- **Implementation:** Content-aware whole-index cache and safe dependency manifest.
- **Regression tests:** tests/test_source_index_cache.py
- **Evidence:** lowkey/source_index.py::build_source_index; tests/test_source_index_cache.py
- **Remaining limitations:** No delta graph update algorithm and no reproducible large-project memory/runtime benchmark.

**Reproduction steps:**
- Run source index twice to measure cache hit.
- Modify one Solidity source file and measure full rebuild.
- Repeat on a larger dependency-heavy project and record peak memory/time.

## RCF-014 — Validated runtime graph observations remain detached from source declarations when deployment/network identity cannot be proven.

- **Severity:** Medium
- **Status:** Partially fixed
- **Affected commands:** lk project --json, lk graph, lk trace
- **Affected backend:** lowkey/protocol_graph.py, lowkey/source_explorer.py, lowkey/protocol_intelligence.py
- **Expected behaviour:** Runtime trace observations should be correlated to source only after exact address, chain, deployment and implementation identity join; otherwise remain detached.
- **Actual behaviour:** Runtime endpoints and edges are preserved as RUNTIME_TRACE observations, while source_join reports unavailable without verified deployment/network identity.
- **Implementation:** Static/runtime evidence remains separate; no forced source match was added.
- **Regression tests:** tests/test_protocol_intelligence.py, existing protocol graph tests
- **Evidence:** lowkey/source_explorer.py runtime_trace_graph integration (pre-existing protected frontend/backend joining code); lowkey/protocol_intelligence.py runtime_observations; docs/protocol-graph-evidence.md
- **Remaining limitations:** A complete verified deployment/proxy mapping join from transaction trace to source function identifiers is still missing.

**Reproduction steps:**
- Generate canonical runtime trace event stream for an address.
- Generate source graph with no matching verified deployment/network identity.
- Inspect whether the runtime event is preserved as detached runtime address nodes.

## RCF-015 — Audit-session interrupted-command/corrupt-state recovery and untrusted-project execution/write safety acceptance are not yet established.

- **Severity:** High
- **Status:** Partially fixed
- **Affected commands:** lk session, lk context, lk audit, lk build, lk test, lk hardhat prepare, lk deploy
- **Affected backend:** lowkey/audit_context.py, lowkey/forge_tools.py, lowkey/hardhat_tools.py, lowkey/hardhat_deployment.py
- **Expected behaviour:** Session recovery must preserve evidence and project identity; untrusted project inspection must not execute user code or contact networks automatically.
- **Actual behaviour:** Session tests cover restart/resume from the event journal, evidence tagging, interruption after the start event but before context persistence, duplicate-start idempotency, and corrupt-journal fail-closed behavior. Clone tests confirm that identifying a newly cloned untrusted project does not automatically build, test, audit, start Anvil, or synchronize security patterns. Hardhat deployment uses separate review/approval gates for executable configuration and deployment scripts.
- **Implementation:** Added isolated session-recovery and clone-safety regression suites. Session state is reconstructed from the append-only journal; corrupt journals block resume without modifying evidence. lk clone reports execution NOT STARTED and leaves execution workflows to separate user actions.
- **Regression tests:** tests/test_audit_session_recovery.py — 4 passed; tests/test_untrusted_project_safety.py — 2 passed
- **Evidence:** existing audit_context/session tests; lowkey/hardhat_deployment.py::run_deploy_cli; lowkey/forge_tools.py build/test adapters
- **Remaining limitations:** This is not a sandbox or complete untrusted-project security certification. All subprocess, environment, credential, network, Git hook/filter, dependency-install, cleanup and project-script paths still need a complete command-by-command acceptance matrix.

**Reproduction steps:**
- Use disposable project fixture to start session and append evidence.
- Simulate interruption/corrupt event/state files and attempt resume.
- Inspect build/test/dependency preparation subprocess and project script execution boundaries.
- Confirm basic project inspection does not run scripts or install dependencies.

## RCF-016 — Operation-impact instrumentation now covers direct send, Forge script/create, generic deployment, impersonation, wallet/actor/RPC/target/workspace changes, fork state and audit mutations, but not every state-changing specialist command.

- **Severity:** High
- **Status:** Partially fixed
- **Affected commands:** lk send, lk deploy, lk lab, lk forge, lk hardhat deploy, lk fork, lk actor, lk wallet, lk rpc, lk target, lk project, lk proxy campaign, specialist cleanup and state commands
- **Affected backend:** lowkey/operation_safety.py, lowkey/lk.py, lowkey/forge_tools.py, lowkey/hardhat_deployment.py
- **Expected behaviour:** Every material state-changing or remote operation should use the shared multidimensional classifier and precise confirmation where risk requires it.
- **Actual behaviour:** Direct send, Forge script/create, managed deployment, impersonation, generic mutating RPC, managed-network/fork lifecycle, wallet/actor/RPC/target/audit/project mutations now have shared impact or broadcast evidence. The latest file-mutation sweep also covers central config persistence, ABI materialization, storage snapshots, generated tests, Chisel prelude/helper files, PoC/audit generation, checklist/matrix/workspace files, workspace selection, managed-network actor registry changes, and project-owned fixture execution/local state materialization.
- **Implementation:** Independent execution boundary/mode/impact/risk dimensions; external transaction intent digest and post-ack rebuild; nonce/gas/fee/transaction-type pinning for legacy/EIP-1559; signer/private-key consistency and -f normalization; unresolved keystore/mnemonic/hardware/ambient signer modes fail closed; post-ack nonce/fee-cap revalidation; managed Forge broadcast intent; local RPC guards; pidfd fork stop; centralized config-write and targeted filesystem/registry impact instrumentation.
- **Regression tests:** tests/test_operation_safety.py; tests/test_operation_impact_integration.py; tests/test_forge_tools.py; tests/test_transaction_intent_pinning.py; tests/test_lk.py; tests/test_workspace_tools.py; tests/test_foundry_build.py; tests/test_network_manager.py.
- **Evidence:** lowkey/operation_safety.py::classify_operation; lowkey/lk.py::_record_operation_impact; tests/test_operation_impact_integration.py; tests/test_transaction_intent_pinning.py; tests/test_forge_tools.py.
- **Remaining limitations:** B18 remains partially complete. Proxy campaign, clone/package, every specialist administrative backend, all remaining filesystem cleanup paths, every RPC mutation method, and every state-changing command still need exhaustive side-effect tracing and confirmation-policy review. Blob/Tempo and unresolved signer modes remain blocked.

**Reproduction steps:**
- Compare the instrumented command list with the capability-preservation inventory.
- Search other handlers for direct subprocess writes, RPC mutation methods, config writes and file deletion.
- For each unclassified mutation, verify an impact record or explicitly blocked path.


 
### Superseding RCF-016 evidence — 2026-11-28

The latest B18 sweep extends beyond direct send and broadcast paths. The shared impact journal now records actual writes at the central save_config persistence boundary (wallet, actor, RPC, target, and status-driven actor reconciliation), ABI materialization, storage snapshots, generated tests, generated-test cleanup, temporary Chisel prelude/helper files, PoC/audit generation, checklist/matrix/workspace files, explicit/automatic workspace project selection, managed-session actor registry changes, and project-owned fixture execution/local EVM materialization.

The managed network CLI now records create/use/stop immediately before the corresponding manager mutation; invalid create --unknown is rejected without a mutation record. Managed-session actor registration/switching similarly records project-local registry writes; re-selecting the already-active session actor does not create a false registry-write event.

The external send guard additionally normalizes Cast -f to --from; blocks unresolved --account, --keystore, --mnemonic, Ledger/Trezor and interactive signer modes; blocks ambient signer environment variables; resolves/checks the actual signer address and pins it explicitly in the Cast command. These are fail-closed compatibility limits, not signer support.

RCF-016 remains **Partially fixed** because specialist admin/proxy campaign/package/clone paths, all cleanup commands, every mutating RPC method, every remaining stateful handler, and all flag effects have not been exhaustively audited.
