# B18 — Operation impact and transaction safety

**Repository:** /home/rogue/foundry-lowkey  
**Branch:** integration-test-drive  
**HEAD:** 717c1500d70fdd024283ce2c944328b992acf934  
**Status:** **Partially fixed — not complete**

## Operation-impact model

The shared classifier in lowkey/operation_safety.py keeps these dimensions independent:

- **Execution boundary:** local process, local filesystem, managed local EVM, external EVM, external service, unknown.
- **Execution mode:** read-only, simulation, local state change, external broadcast, administrative action, destructive action, unknown.
- **Impact:** filesystem, blockchain state, configuration, permissions, asset movement, remote service, unknown.
- **Risk attributes:** privileged, potentially irreversible, value transferring, authority/ownership/role changes, unknown impact.

The existing legacy risk/impact summary remains for compatibility.

## Transaction-intent-bound external send

For ordinary EVM legacy and EIP-1559 external/unknown RPC sends, Lowkey resolves material parameters before typed confirmation:

- Network identity, chain ID, RPC fingerprint and endpoint context.
- Actual signing address, destination, value, function signature, calldata hash and operation type.
- Pending nonce from eth_getTransactionCount(sender, pending).
- Read-only gas estimate, a bounded gas limit, and the selected gas-estimate multiplier.
- EIP-1559 base fee, priority fee and maximum fee, or explicit legacy transaction type and gas price.

Explicit sender, gas, fee and nonce inputs remain represented. The resolved sender is pinned into the actual Cast command. Short -f is normalized to --from. A private-key-derived address must match the explicit/selected sender.

The typed review displays sender, destination, value, gas, fee, nonce, transaction type and intent digest. After acknowledgement and immediately before Cast, Lowkey rebuilds the intent and rechecks network identity, pending nonce, EIP-1559 fee-cap viability and latest block gas limit. A mismatch or stale parameter blocks submission.

--yes skips ordinary preview/local confirmation only. It never bypasses external typed acknowledgement. Preview/capture cannot approve a broadcast.

### Unsupported signer and transaction modes

Keystore/account, mnemonic, Ledger, Trezor, interactive and ambient signer environment modes fail closed because the guard cannot safely bind their actual signing address. Blob transaction types and Tempo-specific fee/nonce modes fail closed pending dedicated intent handling. These are explicit limitations, not claimed support.

## Other mutation paths instrumented

The existing checkout plus this continuation records impact for direct send, Forge script/create, managed deployment, generic mutating RPC, managed-network lifecycle, impersonation, fork lifecycle, wallet/actor/RPC/target persistence, and audit session/workspace/finding/note/todo/matrix state.

The latest handler sweep additionally records:

- The atomic save_config persistence boundary (including wallet/actor/RPC/target changes and status-driven actor reconciliation).
- ABI materialization and storage snapshot writes.
- Exploit/test generation, generated-test cleanup, Chisel prelude/helper writes.
- PoC generation and external audit pipeline local effects.
- Workspace init/selection, project selection, checklist and matrix writes.
- Managed-network actor alias registration and active actor selection.
- Managed network create/use/stop.
- Project-owned fixture execution and local state materialization.

Fork stop uses pidfd signalling, a process identity recheck after pidfd acquisition, and waits for the original process to exit. Fork dump/load records are emitted after input/state validation.

## Verification

- tests/test_transaction_intent_pinning.py: **16 passed**.
- tests/test_operation_impact_integration.py: **14 passed**; the combined actor/network-impact/red-team compatibility run passed **40 tests**.
- tests/test_operation_safety.py and tests/test_forge_tools.py are included in the full suite.
- tests/test_lk.py includes fork-stop and external confirmation-order regressions; tests/test_redteam_hardening.py confirms managed session actor aliases continue to take precedence over legacy wallet name collisions.
- Cross-command reliability selection included a separate 237-test pass across project, deployment, ABI, actor, RPC and error-context test files.

Final full repository command: python -m pytest -q -ra — **2,895 passed, 1 skipped, 0 failed**, one existing collection warning, 98.76 seconds. The skip is tests/test_tier0.py:343 (OpenSSL unavailable); the warning is PytestCollectionWarning for TestPlanError in lowkey/test_planner.py. No production-network transaction was broadcast during this continuation.

## Remaining work

B18 remains **Partially fixed**. Proxy campaign, clone/package, specialist administrative paths, every cleanup operation, every mutating RPC method and every state-changing command/flag combination have not been exhaustively side-effect traced. This report does not certify every path. Blob/Tempo and unresolved signer modes remain blocked.
