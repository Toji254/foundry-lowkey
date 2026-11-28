# Lowkey — remaining gaps after feature reconciliation

**Repository:** `Toji254/foundry-lowkey`  
**Branch:** `integration-test-drive`  
**Starting HEAD:** `b0a3b0539fffd06518bde7868d3030abe512393c`

This document deliberately separates implemented and tested capabilities from areas that still need broader evidence. It is not a claim that every possible workflow is complete.

## 1. Repository/branch coverage

- The remote inventory records 163 remote refs. 110 are not ancestors of `integration-test-drive`, but many are alternate histories, stale experiments, documentation-only or superseded. Relevant capability streams were compared and assigned dispositions.
- This pass does not claim that every source line and every commit in all 163 refs received a manual deep review. Remaining low-activity or ambiguous refs can be triaged in later focused passes.
- The original historical 38-finding Lowkey tracker was not located in the repository/context inspected by earlier engineering work. Do not invent its IDs or mark the missing tracker closed. The reconstructed findings register is not a substitute for the original.

## 2. Command effects and end-to-end coverage

- The preserved 166-command inventory documents help, route evidence, test references and candidate effects. It is not an exhaustive runtime matrix for every flag combination, native passthrough, command alias, administrative route or plugin/tool configuration.
- The full Python suite provides broad unit/integration coverage, but some commands still need explicit installed-binary acceptance with real local fixtures, particularly destructive/admin paths and less-used specialist commands.
- File-write, process, RPC and chain-state side effects still need a systematically generated command/flag/effect matrix and independent validation across all command families.

## 3. Transaction and operation safety

- Direct send and several Forge script/create paths have intent-bound confirmation and revalidation safeguards. Operation-impact classification is shared, but complete coverage of every deploy, upgrade, actor, network, workspace and filesystem mutation route has not been established.
- A whole-script approval cannot always precompute runtime-dependent multiple destinations, calldata or values. Users must still inspect the selected script and imports; local Anvil is the safe acceptance environment.
- Never interpret `--yes`, a chain ID, a private address or an endpoint label as proof that a destination is a local lab.

## 4. Proxy and runtime evidence

- Static bytecode reachability and storage-slot candidates are not proof of runtime routing or privileged authority.
- Runtime trace verification is implemented for supported interfaces and exercised fixtures, but dynamic/custom proxy routing, all selector/branch-feasibility paths, all architecture families and every authority-resolution pattern have not been exhaustively verified.
- Incomplete traces, unsupported opcodes, budget exhaustion and source-mapping uncertainty must remain explicit inconclusive states.

## 5. Protocol graph and frontend

- The real Chromium acceptance test passes the exercised workflows: small project navigation, relationship evidence, source drawer, bookmark/review state, global search, visible edge filters, slash shortcut, narrow viewport and large-project search/navigation.
- The large fixture indexes 200 contracts / 1,400 functions, but the application intentionally renders a focused neighborhood rather than dumping every declaration into a 1,400-node canvas. The test establishes searchable inventory and responsive focused navigation, not full-canvas rendering of all declarations.
- The generated fixture does not replace acceptance against multiple real-world project shapes, compiler versions, very large source files, missing/partial build-info and complex proxy-heavy repositories.

## 6. Sandbox and untrusted projects

- The implementation has fail-closed requirements for bubblewrap, seccomp and systemd/cgroup controls, with network disabled by default and explicit allowlisting. Automated tests cover the documented enforcement contracts.
- The sandbox's actual enforcement still depends on host kernel, systemd, cgroup and namespace support. A local environment where required controls are unavailable must refuse execution rather than silently downgrade.
- Project build/test commands can execute project scripts when explicitly requested. Static deployment review is not equivalent to sandboxing every package manager or project hook.

## 7. AI and external providers

- AI recommendations, Jev and third-party provider outputs remain advisory and should not be presented as confirmed vulnerability findings.
- Source/context sent to a configured provider may incur charges and expose selected project information subject to current redaction and provider configuration. Redaction should not be described as perfect.
- Local provider lifecycle, remote provider fallback, interrupted requests, quota failures and all provider-specific model variants are not exhaustively tested in this reconciliation.

## 8. Validation environment limitations

- The OpenSSL-dependent test at `tests/test_tier0.py:343` may be skipped on this host when OpenSSL is not available. This skip must not be counted as a pass.
- The suite emits an existing `PytestCollectionWarning` for `TestPlanError` in `lowkey/test_planner.py`; it is a warning, not a test failure.
- GitHub Actions workflows were inspected but not all CI jobs were executed locally. Local browser acceptance uses an existing Puppeteer Chromium binary with Playwright pointed at it; it is a real Chromium run, but the official isolated CI browser installation path was not independently reproduced here.

## 9. Delivery status

The report is updated as part of the reconciliation. The commit hash, remote push, installed `lk` path and local/remote equality must be completed and recorded in the final reconciliation report. Until that is verified, do not call the user's installed runtime synchronized.
