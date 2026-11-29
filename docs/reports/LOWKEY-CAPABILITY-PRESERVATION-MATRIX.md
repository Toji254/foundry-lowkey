# Lowkey capability preservation matrix

**Repository:** `Toji254/foundry-lowkey`  
**Authoritative branch:** `integration-test-drive`  
**Starting HEAD:** `b0a3b0539fffd06518bde7868d3030abe512393c`  
**Generated:** `2026-11-29T02:51:43+03:00`

This report preserves the existing 166-command static help/dispatch inventory from `lowkey-capability-preservation-matrix-2026-11-28.json` and adds a subsystem-level evidence matrix. The command inventory is not an exhaustive runtime effects matrix.

## Capability inventory

| Capability | Entry point | Status | Evidence boundary |
|---|---|---|---|
| Native Forge/Cast/Anvil/Chisel/Slither help rendered inside Lowkey | `lk <command> --h` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Reads help from installed native executable with timeout, cache, fallback and ANSI stripping. |
| Compiler-backed project and source inventory | `lk project; lk sources; lk fn` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Local source/compiler-derived metadata; declaration and effect completeness depends on compiler artifacts. |
| Source navigation and relationship graph | `lk link --serve; graph browser` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Source-backed static relationships; relationship evidence distinguishes candidates and runtime overlays. |
| Protocol intelligence candidates | `lk link; protocol graph` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Entry-point workflows, shared state and authority/invariant results are hypotheses unless independently runtime-verified. |
| Runtime trace overlay and source mapping | `lk trace; protocol graph` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Only validated trace sequences/evidence are overlaid; incomplete trace evidence remains incomplete. |
| Proxy architecture and authority inspection | `lk proxy` | `PARTIAL_RUNTIME_COVERAGE` | Static routing candidates are not proof of runtime path or authority; runtime trace proof only for supported and exercised paths. |
| Transaction intent and external-send safety | `lk send; lk forge script/create` | `PARTIAL_CROSS_COMMAND_COVERAGE` | Intent binds operation/network/target/signer and revalidates before broadcast; safety coverage varies by command family. |
| Composite verification provider | `lk verification composite` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Explicitly selected MIESC execution, report hash/provenance and resource limits; does not imply native campaigns run provider. |
| Audit session recovery and untrusted-project boundaries | `lk ai; audit workflows` | `PARTIAL` | Persistent local evidence/session records; subprocess execution remains explicit and command-dependent. |
| Fork-aware opcode intelligence | `lk opcodes` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Fork-aware instruction metadata and optional tracing; opcode output is evidence from selected trace/tool. |
| Token portfolio economics | `lk godmode economics workflows` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Conservative source-backed token valuation; unsupported proxies/oracles remain fail-closed. |
| Multiwave AI audit | `lk godmode` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | AI-assisted orchestration; review hypotheses require native or independent evidence. |
| Attack research and chain synthesis | `lk godmode; attack analysis` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Candidate attack chains are research hypotheses until reproduced through controlled execution. |
| Seccomp/cgroup sandbox | `lk sandbox` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Fail-closed when required bubblewrap/systemd/cgroup/seccomp controls are missing; network disabled by default. |
| Storage trace and P2 trace parity | `lk trace; lk godmode` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Trace schema and parity preserve sequence and evidence boundaries. |
| Mutation verdict hardening | `lk godmode mutation workflows` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Only scored killed/survived mutants contribute to score; invalid/setup/error/timeout remain unscored. |
| Hardhat/Foundry build and deployment review | `lk build; lk test; lk hardhat; lk deploy` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Local toolchain/preflight/review data; project JS/TS scripts may execute when explicitly invoked. |
| Folder/project scanning symlink containment | `lk project; lk sources; lk test-gen` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Strict path resolution rejects outside-project aliases, loops and inaccessible paths at scan/read boundaries. |
| AI setup, Jev lifecycle and learner guidance | `lk ai` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Optional AI output is advisory; provider requests may disclose configured/redacted source context as documented. |
| Audit evidence and transaction history continuity | `lk status; lk ai ledger; audit workflows` | `IMPLEMENTED_IN_CURRENT_WORKTREE` | Local append-only evidence and saved investigation context; evidence strength depends on acquisition path. |

## Branch disposition

| Branch | Disposition | Summary |
|---|---|---|
| `origin/lk-test-drive` | `SELECTIVE_PORTS_APPLIED` | Ported external-symlink containment into analysis adapters, project scanner, system model and test-generation source lookup. Ported regression tests for external links and valid internal aliases. Ported --block-time 1 to the P0 Anvil CI fixture; current control script already avoids per-probe timestamp overrides. Ported the escaped multiline lk ai AUTO help epilog. Excluded research scout documents from runtime code consolidation. |
| `origin/help-self-contained-native-options` | `ALREADY_PRESENT_IN_CURRENT_DIRTY_WORKTREE` | Native installed-tool option display exists in lowkey/lk.py and has matching regression tests in tests/test_command_help.py. Focused native-help and AI help suite passed. No duplicate port; existing dirty implementation retained. |
| `origin/feat/p1-behavioral-acceptance-20261107` | `SUPERSEDED_OR_PRESENT` | Godmode help completeness and cheat fingerprint routing are present in current Godmode/help/test surfaces. No whole-branch import performed. |
| `origin/fix/proxy-readiness-evidence-current-stack-20261125` | `SUPERSEDED_BY_NEWER_INTEGRATION_AND_WORKTREE` | Current integration has later evidence-aware proxy inspection; local tree also adds runtime tracing and source mappings. Older branch not merged wholesale. |
| `origin/feat/opcode-intelligence-phase1-20261125` | `SUPERSEDED_BY_NEWER_INTEGRATION` | Fork-aware opcode registry, CLI routing, PUSH0 handling, installation and tests already exist in later integration. |
| `origin/fix/function-ast-inventory-integration-20261125` | `SUPERSEDED_BY_NEWER_INTEGRATION` | Compiler-backed function inventory, AST coverage, type data and tests have newer integration commits. |
| `origin/feature/source-navigation-redesign` | `ANCESTOR_INTEGRATED` | Its tip is an ancestor of integration-test-drive; no extra port required. |
| `origin/fix/hardhat-build-auto-bootstrap-20261125` | `SUPERSEDED_OR_INTEGRATED` | Current Hardhat/Foundry readiness, help and build diagnostics are newer; no wholesale port. |
| `origin/integration/port-multiwave-ai-audit-20261124` | `PRESENT_IN_CURRENT_WORKTREE` | multiwave_audit.py and tests are present. |
| `origin/integration/port-compiler-graph-attack-research-20261124` | `PRESENT_IN_CURRENT_WORKTREE` | attack_research.py, attack_synthesis.py, protocol_graph.py and tests are present. |
| `origin/integration/port-cgroup-seccomp-sandbox-rebased-20261124` | `PRESENT_IN_CURRENT_WORKTREE` | Sandbox implementation documents and enforces bubblewrap/seccomp/cgroup prerequisites and fail-closed behavior; regression suite is present. |
| `origin/integration/port-anvil-structlog-20261124` | `PRESENT_IN_CURRENT_WORKTREE` | Storage trace, trace parity, schema and test coverage are present. |
| `origin/integration/token-portfolio-economics-20261124` | `PRESENT_IN_CURRENT_WORKTREE` | Token economics implementation, proof evidence integration and tests are present. |
| `origin/integration/port-mutation-verdict-hardening-20261124` | `PRESENT_IN_CURRENT_WORKTREE` | Unscored mutation outcomes are separated from killed/survived scoring. |
| `origin/feature/default-send-preview-guard-20261124` | `PRESENT_IN_CURRENT_WORKTREE` | Default send preview/approval, typed confirmation and intent pinning are represented in current code/tests. |
| `origin/feature/actor-context-safety-20261123` | `PRESENT_IN_CURRENT_WORKTREE` | Actor credential preservation and actor-context regression coverage are present. |
| `origin/port/native-ai-harness-to-master` | `OBSOLETE_ALTERNATE_HISTORY` | Large alternate history with older AI provider/runtime changes; current TypeSafe/AI runtime implementation is newer and feature-compatible at current integration. |
| `origin/feature/coverage-help-aliases-20261026` | `OBSOLETE_INCOMPATIBLE` | Older branch rewrites/removes newer Jev/TypeSafe integration; not imported. |
| `origin/design/figma-protocol-graph-9-2` | `DESIGN_REFERENCE_ONLY` | Design reference retained as separate branch; not a functional source of code changes. |
| `origin/review/lowkey-consolidation-20261127` | `SUPERSEDED` | Current integration is ahead; review branch was not selected as source of truth. |

## Validation scope and limitations

- The command catalogue includes 166 root help entries, 66 nested-help entries and 21 alias mappings, with route and regression references.
- It does **not** claim that every flag combination, hidden/native passthrough route, file/network effect or specialist administrative workflow was executed.
- Protocol and proxy relationships retain static/runtime evidence distinctions. Candidate authority, invariant and graph relationships are not automatically confirmed facts.
- The remote inventory has 163 refs: 53 are ancestors of the authoritative branch and 110 are not. Non-ancestry is not evidence that a branch should be merged.
- Commit, push and installed-device synchronization are reported separately from code/test reconciliation.

## Final publication and installation

- Published authoritative commit: `bf206b8d1d499229a4bed747cf8baa54f2f49734`.
- Local and remote `integration-test-drive` HEADs match exactly.
- `bash install.sh` completed; installed runtime reports `OK` with hash `bf206b8d1d49`.
- `lk build --h` and `lk link --help` installed smoke tests passed.
- Final suite: 2,951 passed, 1 skipped, 1 warning, 0 failed.
