# LOWKEY — FINAL FEATURE RECONCILIATION AND ENGINEERING CONSOLIDATION

**Repository:** `Toji254/foundry-lowkey`  
**Local path:** `/home/rogue/foundry-lowkey`  
**Authoritative branch:** `integration-test-drive`  
**Starting HEAD:** `b0a3b0539fffd06518bde7868d3030abe512393c`  
**Origin integration HEAD at fresh fetch:** `b0a3b0539fffd06518bde7868d3030abe512393c`  
**Generated:** `2026-11-29T02:51:43+03:00`

## Executive result

A feature-reconciliation pass was performed against the dirty local integration checkout. The existing code, tests, graph assets, untracked modules and report files were preserved. Relevant feature streams were inspected individually; whole historical branches were not blindly merged. High-value missing deltas from `origin/lk-test-drive` were ported selectively. The `origin/help-self-contained-native-options` feature was found already present in the user's dirty working tree and was tested rather than duplicated.

The reconciliation is **not equivalent to merging every Git ref**. The refreshed remote inventory contains 163 refs, 53 are ancestors of integration and 110 are not. A branch not being an ancestor is not a feature gap. The specific branch dispositions and the 166-command inventory are recorded in the companion JSON/Markdown matrices.

## Preservation and Git safety

Before editing, a complete backup was created at:

`/home/rogue/lowkey-reconciliation-backup-20261129-021613`

It contains the starting manifest, staged and unstaged binary patches, a Git bundle of refs, an archive of untracked files and SHA-256 checksums. Checksums were verified. The original `integration-test-drive` working tree was not reset, cleaned, or switched. The other registered worktrees (`foundry-lowkey-lk-test-drive`, `foundry-lowkey-help-test`, and the detached acceptance worktree) were left untouched.

## Selective ports and fixes

### Project-source symlink containment

Ported strict path resolution and project-root containment into `analysis_adapters`, the project-tools fallback walker, system-model source collection and test-generation contract lookup. The system-model read boundary revalidates and reads the resolved in-project target while retaining the in-project alias as its displayed source path. Tests cover external links and valid internal aliases.

### Deterministic P0 Anvil acceptance

Added `--block-time 1` to the P0 break acceptance Anvil CI fixture. The probe itself does not override timestamps; Anvil supports the selected block-time option. This stabilizes receipt/trace sequencing for the fixture without adding per-probe RPC time manipulation.

### AI help epilog

Ported the properly escaped multiline `lk ai` argparse epilog that explains independent `mode`, `recommendations` and `errors` AUTO settings.

### CLI help and deterministic tests

Composite verification help now documents all advertised options. The default-send test explicitly sets `effective_rpc=None` for the intended no-network/cancel scenario rather than inheriting ambient developer RPC settings. The `lk ask` test distinguishes canonical ABI identity from a runnable bare-name preview command.

### Protocol graph browser and relationship inspector

Fixed a JavaScript `.forEach` callback argument leak that passed the array index as a DOM parent to `addRelationship`, fixed relationship evidence rendering into the visible Details pane instead of a hidden pane, and aligned browser acceptance with the current Protocol Brief → Graph workspace, real bookmark/review labels, visible Filters popover, keyboard-accessible edge hit-area, source action and current focused-neighborhood large-project model. An inline empty favicon removes a spurious browser console 404.

### Native tool help

The installed-tool help feature from `origin/help-self-contained-native-options` was already present in the existing dirty checkout: `lk <command> --h` can render installed Forge/Cast/Anvil/Chisel/Slither option output in place, with cache, timeout, ANSI stripping and missing-tool fallback. Its associated tests are also present. No duplicate port was performed.

## Branch dispositions

See `LOWKEY-CAPABILITY-PRESERVATION-MATRIX.json` for the machine-readable register and `LOWKEY-REMOTE-BRANCH-INVENTORY.json` for all remote tip hashes and ancestry data.

In summary:

- `origin/lk-test-drive`: selected scanner hardening, P0 CI mining interval and AI help were ported; research scout material was not treated as implementation.
- `origin/help-self-contained-native-options`: implementation/tests already present in the dirty main tree; retained.
- P1 behavioral acceptance, proxy readiness, opcode intelligence, compiler AST inventory, source navigation and Hardhat help branches: current integration/worktree already carries later or superseding implementations; no branch snapshots were merged wholesale.
- Multiwave AI audit, attack research/synthesis, protocol graph, cgroup/seccomp sandbox, storage tracing, token economics and mutation-verdict hardening: corresponding implementations and test modules are present in the current worktree.
- Default send guard and actor context safety: current transaction/actor behavior and tests already contain these safeguards.
- Old AI/provider and coverage-help alternate histories were rejected as stale/incompatible with newer current TypeSafe/Jev integrations.
- Figma graph branch is design reference only.

The reconciliation did not deeply inspect every line of every remote ref. It enumerated all remote refs and concentrated implementation comparison on relevant active capability streams. No assertion is made that every historical branch deserves a merge.

## Existing work retained

The current dirty tree includes the substantial backend, test and graph frontend work already present before this session, including `composite_audit.py`, `evm_reachability.py`, `operation_safety.py`, `protocol_intelligence.py`, source-explorer assets and the new integration/regression test files. `install.sh` already stages and packages the new modules and SVG graph assets.

## Verification

The initial reconciled implementation run passed with 2,949 tests; after the final launcher/catalog fix, the authoritative final run passed with **2,951 passed, 1 skipped, 1 warning, 0 failures** in 114.54 seconds. The real Chromium E2E passed the small-project workflow and large 200-contract / 1,400-function inventory/search scenario. Static checks (`git diff --check`, `bash -n`, compileall, JSON parsing) also passed. Exact final evidence is in `LOWKEY-FINAL-REGRESSION-REPORT.md`.

## Delivery state

The implementation/test consolidation was committed as `97db6916` (`feat: consolidate Lowkey audit intelligence and safety workflows`), the reconciliation reports as `42e39455` (`docs: record Lowkey reconciliation and acceptance evidence`), and the final build-help/launcher fix as `bf206b8d` (`fix: route build help through Lowkey native options`). These three commits were pushed to `origin/integration-test-drive` using normal fast-forward pushes. Local and remote HEADs match at `bf206b8d1d499229a4bed747cf8baa54f2f49734`. The final `bash install.sh` succeeded; `/home/rogue/.foundry/bin/lk` reports `Runtime: OK - installed runtime bf206b8d1d49`, and installed build/link help smoke tests passed. The final delivery details are in `LOWKEY-GIT-INTEGRATION.md`.
