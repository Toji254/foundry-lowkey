# Lowkey change summary — final live-checkout snapshot

**Repository:** /home/rogue/foundry-lowkey  
**Branch:** integration-test-drive  
**HEAD:** 717c1500d70fdd024283ce2c944328b992acf934  
**origin/integration-test-drive:** 717c1500d70fdd024283ce2c944328b992acf934

## Final working-tree state

- Modified/deleted tracked status entries: **42**
- Untracked status entries: **16**
- Individual untracked files: **46**
- Tracked diff stat: **12,299 insertions, 1,174 deletions across 42 tracked files** (does not include untracked file contents).
- No branch switch, reset, clean, stage, commit, push, pull or merge was performed.

The checkout was already dirty when this continuation began. Existing user/parallel-agent work was preserved.

## Parallel frontend ownership

The graph frontend work remains present in the dirty checkout:

- lowkey/source_explorer.py currently shows 5,494 insertions / 430 deletions.
- tests/test_source_explorer.py currently shows 774 insertions / 1 deletion.
- lowkey/protocol_graph_assets/ contains 20 untracked SVG assets.

These files/assets were not edited by this continuation. Their diff changed between earlier snapshots while the parallel work was live, so the counts above are the final observed snapshot only.

## Change areas in this continuation

- External Cast send nonce/gas/fee/type/sender pinning, post-ack revalidation, signer-mode fail-closed handling and confirmation display.
- pidfd-based process-instance-safe fork stop.
- Central persistent config-write impact record.
- Local filesystem impact records for ABI/snapshot/test/Chisel/PoC/audit/checklist/matrix/workspace operations.
- Workspace/project selection, Foundry workspace member selection, managed Anvil lifecycle and managed actor registry impact records.
- Local project fixture execution classification as managed-EVM plus filesystem mutation.
- Idempotent managed actor selection avoids unnecessary session registry rewrites while retaining the compatibility synchronization call.
- Reconstructed findings register, capability matrix and engineering reports.

## Engineering reports

- lowkey-b18-transaction-safety-2026-11-28.md / .json
- lowkey-f006-runtime-proxy-verification-2026-11-28.md
- lowkey-graph-backend-evidence-2026-11-28.md
- lowkey-cross-command-reliability-2026-11-28.md
- lowkey-session-untrusted-project-safety-2026-11-28.md
- lowkey-regression-report-2026-11-28.md
- lowkey-frontend-integration-notes-2026-11-28.md
- lowkey-capability-preservation-matrix-2026-11-28.json
- lowkey-reconstructed-functional-findings-2026-11-28.json
- lowkey-command-help-matrix-2026-11-28.json

## Verification

Final full suite: python -m pytest -q -ra — **2,895 passed, 1 skipped, 0 failed**, one warning, 98.76 seconds. The skip is OpenSSL-dependent; the warning is an existing pytest collection warning. See lowkey-regression-report-2026-11-28.md.

## Disposition

This is a substantial continuation, not mission completion. B18 is partially fixed; F-006 runtime tracing is verified for supported APIs and tested fixtures; graph intelligence remains source-backed candidate analysis with known limits; the original 38-finding tracker was not recovered; the current capability matrix is not exhaustive runtime effect coverage. All remaining limitations are recorded in the dedicated reports.
