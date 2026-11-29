# Lowkey capability ledger

**Ledger reconciled:** 2026-11-25.
**Integration head reviewed:** `4f3947d0072d0bf7659816aeb34ed7c6dc53ea43`.
**Forensic AST candidate:** `8498eaac731548001176e8cc56c0c0f378dc803f`; its 12/12 exact-head CI remains historical evidence. It is now diverged from integration: 4 commits ahead and 73 behind, with merge base `f01383b5cbdd6fb194eae067ee45a58cfc4a2cdb`; do not merge this branch wholesale.


This ledger separates implementation, isolated component coverage, installed-command acceptance, behavioural phase acceptance, and real-deployment proof. A command, generated string, compile-only harness, or green unrelated CI job is not evidence of a completed family.

**Integration branch:** `integration-test-drive`
**P0 baseline:** `0d13d33b91c1c2c7c82ad6f37fa7eb8f6d3f814c`
**P0 full integration CI:** [run 7442](https://github.com/Toji254/foundry-lowkey/actions/runs/42163749361), on `0d13d33b91c1c2c7c82ad6f37fa7eb8f6d3f814c`, completed with all 10 jobs successful.
**P0 latest installed-CLI acceptance:** [run 7485](https://github.com/Toji254/foundry-lowkey/actions/runs/42363585120), on the P1 feature branch before the renderer checksum fix; the dedicated P0 acceptance job passed. The full run remains separate from the P0 job result.
**P1 integration PR:** [PR 64](https://github.com/Toji254/foundry-lowkey/pull/64) merged into integration-test-drive on 2026-11-15. Its paired reentrancy, frozen-control, mutation, and funded Anvil reproof acceptance is retained in the integration branch; target authenticity remains fixture-scoped.

| Capability | Current status | Evidence and limits |
|---|---|---|
| ABI-aware setup values | ACCEPTED for P0 scope | Installed `lk target` + `lk break` executed `AddressArraySetupTarget.deposit(address[])` and returned `OBSERVED`. The P0 extension in merged [PR 68](https://github.com/Toji254/foundry-lowkey/pull/68) adds bounded recursive tuple/array ABI handling and reuses Cast-backed ABI encoding. Unsupported layouts and depth/sample safety-limit overflows still refuse rather than guess. |
| Payable/nonpayable setup | ACCEPTED for P0 scope | Installed-`lk` payable `address[]` setup executed and produced `SETUP_SUCCESS true`. Nonpayable setup uses zero value; payable setup uses the generated seed value. |
| ERC-20 decimal-aware funding | ACCEPTED for P0 compatibility scope | The installed-CLI Anvil acceptance exercises a six-decimal USDC-style vault and a token without `decimals()`. The fallback is explicitly recorded as `ASSET_DECIMALS_FALLBACK_18`, with the assumed amount visible in telemetry. An unverified fallback must not support stronger token-profit claims. |
| Optional-return ERC-20 approval | ACCEPTED for P0 scope | Installed-`lk` USDT-style payer case exercises empty-return approval with an existing nonzero allowance. Generated telemetry confirms reset-to-zero and retry. False, revert, and malformed return data fail closed. |
| ERC-777 receiver | ACCEPTED for P0 fixture scope | Fixture exercises the standard `tokensReceived` callback and ERC-1820 registration handshake. A real chain still needs its canonical ERC-1820 registry. |
| ERC-1155 receiver | ACCEPTED for P0 fixture scope | Fixture exercises both single and batch callbacks and ERC-165/ERC-1155 interface support. |
| ERC-721 receiver | ACCEPTED for P0 fixture scope | Fixture exercises the standard `onERC721Received` selector. |
| Machine-readable refusals | ACCEPTED for P0 scope | Python tests cover explicit refusal paths including `abi_discovery_failed`, `unsupported_abi`, `setup_call_reverted`, `asset_getter_unavailable`, `token_approval_failed`, `target_rejected_without_revert_evidence`, and `forge_no_lowkey_telemetry`. |
| P1 frozen control validation | ACCEPTED for the P1 fixture scope; full workflow verified on candidate SHA 8498eaac731548001176e8cc56c0c0f378dc803f (not yet merged) | PR 64 exercises the separate non-executing `lk control --validate` path. Valid freeze -> `PROPOSED`; tampered digest -> `REJECTED/digest_mismatch`; neither validation path executes the control or attack. |
| P1 paired Forge control + state diff | ACCEPTED for the P1 fixture scope; full workflow verified on candidate SHA 8498eaac731548001176e8cc56c0c0f378dc803f (not yet merged) | PR 64 runs the one-deployment sequential-control vs reentrancy-attack fixture, matched entry calldata, same prestate excluding the declared mode slot, chain/block/fork anchor checks, exact call-count expectations, and non-empty trace-derived storage accesses. Forge AccountAccess balances are gross structural observations only and remain capped at `SIMULATED_BREAK`; they are not net profit. |
| P1 funded Anvil reproof | Setup-cost accounting wired; ACCEPTED for the P1 fixture scope; full workflow verified on candidate SHA 8498eaac731548001176e8cc56c0c0f378dc803f (not yet merged) | The P1 E2E script independently reads receipts for actor deployment and deposit, includes deployment gas, deposit principal, and deposit transaction gas in `--prior-cost-wei`, and checks the reproof artifact reports the same measured total. The replay's actual receipt gas is charged separately, without double-subtracting when the gas payer is included in the measured portfolio. The exact-head P1 acceptance job passed; full workflow [run #45056235388](https://github.com/Toji254/foundry-lowkey/actions/runs/45056235388) passed on the forensic candidate; integration merge remains pending. Target authenticity remains `unknown` and proof status remains `OBSERVED` for this controlled fixture. |
| P1 mutation acceptance | ACCEPTED for the P1 fixture scope; full workflow verified on candidate SHA 8498eaac731548001176e8cc56c0c0f378dc803f (not yet merged) | The same paired test mutates the vulnerable vault to checks-effects-interactions and requires the verdict to flip to `REJECTED/control_passed`. A surviving exploit produces `BLOCKED/mutation_not_killed` and fails the gate. |
| P1 Step renderer | ACCEPTED for the P1 fixture scope; full workflow verified on candidate SHA 8498eaac731548001176e8cc56c0c0f378dc803f (not yet merged) | The installed `lk steps` renderer validates typed scalar/array values, generates hashed harnesses, records machine-readable refusals, and executes every generated harness against the deployed local fixture. Address arguments are emitted as `address(uint160(0x...))` to avoid Solidity checksum-literal errors. Generic callback steps remain explicitly unsupported. |
| Generic `flash_borrow` / `reenter` Step kinds | BLOCKED / unsupported by design | These require protocol-specific callback actors. The renderer must emit `backend_unsupported`; it must not fabricate an executable callback. |

## Family scope — no fake greens

The 15 strings in `STEP_FAMILIES` are accepted family labels for the generic Step renderer. They are **not** 15 independently implemented exploit generators. The generic renderer's common Step sequence proves that the plan schema can be rendered and executed, not that each family has a positive attack, paired control, rejection seed, mutation test, and family-specific evidence.

Until those acceptance cases exist in the same PR, the following remain **telemetry-only** and must not be placed in the evaluation table or promoted to a BREAK capability:

| Family label | Scope |
|---|---|
| reentrancy | P1 behavioural acceptance merged in PR 64; controlled fixture scope only |
| replay | telemetry-only |
| access | telemetry-only |
| accounting | telemetry-only |
| boundary | telemetry-only |
| time | telemetry-only |
| upgrade | telemetry-only |
| callback | telemetry-only |
| oracle | telemetry-only |
| economic | telemetry-only |
| erc20 | telemetry-only |
| proxy | telemetry-only |
| storage | telemetry-only |
| signature | telemetry-only |
| dos | telemetry-only |

This registry does not add these telemetry-only families to an evaluation or benchmark table. Each family needs acceptance cases 1–7 from the original plan in its own phase PR before promotion.

## P0 evidence and reproducibility

`scripts/p0-break-acceptance-e2e.py` deploys local Anvil fixtures and exercises four installed-`lk` cases: `address[]` setup, six-decimal USDC, USDT-style empty-return approval with allowance reset, and missing-decimals fallback. Every case must reach `OBSERVED` and assert its setup/funding/approval telemetry. The receiver-specific fixture under `tests/fixtures/acceptance/p0-compatibility/` separately exercises ERC-777, ERC-1155 single/batch, and ERC-721 callbacks.

P0 fixture acceptance is not a promise that every ABI, ERC-20 implementation, token extension, or production vault is supported. Unsupported ABI shapes must continue to produce machine-readable refusals.

## P1 gate and stop condition

PR 64 is merged; its acceptance criteria below describe the retained P1 gate. The dedicated P1 runtime job has passed on candidate head `9eb97460e780290f447280f1f4143453672bdb4a`; the following are the P1 acceptance requirements already exercised by that job:

1. Installed `lk steps` renders all 15 labels, validates template/harness hashes, records refusals, compiles, and **executes** every generated harness on the Anvil fixture.
2. One deployed vault and actor are reused for the sequential control and reentrant attack; the only scenario difference is the declared callback mode set outside each measured window.
3. The paired Forge evidence validates same entry call, matched prestate apart from the declared scenario parameter, same chain/block/fork anchor, expected control=1 vs attack=2 target calls, and non-empty trace-derived storage accesses.
4. The paired Forge result is `SIMULATED_BREAK`, never a profitability claim.
5. The frozen spec validates separately; tampering its digest yields `REJECTED/digest_mismatch` with no execution.
6. The CEI mutation kills the attack verdict and yields `REJECTED/control_passed`; otherwise the gate is `BLOCKED/mutation_not_killed`.
7. The separate funded Anvil replay has a successful mined receipt, trace-derived storage evidence, and positive net profit after both (a) the measured prior actor-deployment/deposit outlay supplied through `--prior-cost-wei` and (b) the replay transaction gas. The acceptance script asserts the recorded prior cost matches the independently measured setup outlay. Proof status remains `OBSERVED` because the target is a fixture.

If any item fails, P1 stays pending and the PR records the actual failing command/exit code and evidence. Do not start P2, do not claim `LOCAL_PROFITABLE` from Forge gross state deltas, and do not describe telemetry-only labels as executable family capabilities.

## Scope boundary

P0's installed compatibility gate and receiver fixture are implemented and covered by dedicated Anvil/Foundry acceptance. P0's result remains fixture-scoped.

P1 is accepted for its defined fixture scope and is merged through PR 64. No HUMAN_CONFIRMED or authentic-deployment claim is made by the fixture. P2 PR 69, **[Canonical trace parity and first verified fork](https://github.com/Toji254/foundry-lowkey/pull/69)**, was merged into `integration-test-drive` on 2026-11-16 (merge timestamp 04:31:48Z). Its exact-head PR workflow [run #43797580616](https://github.com/Toji254/foundry-lowkey/actions/runs/43797580616) passed, including `p2-first-fork-acceptance`; the accepted scope remains the validated canonical trace representation and one fixture-specific, read-only fork reproof. This does not establish universal client parity or a production exploit/profitability claim. PR [#70](https://github.com/Toji254/foundry-lowkey/pull/70) remains open as a draft and is not merged; do not infer acceptance of its changes from PR 69.

## Attack-family strategy engine and chain composition (feature branch)

**Implementation branch:** feat/attack-family-chain-engine-20261116
**Base:** P2 candidate PR 69 head 1425fdf4de92ddc93176b3f3651087ff2a03f36e; this branch does not modify integration-test-drive or master.

The new lowkey/attack_engine.py provides:
- a 15-family strategy contract registry with family-specific source signals, preconditions, expected property IDs, trace requirements, and impact-mode defaults;
- bounded source discovery that reports only CANDIDATE leads and pins the selected source file SHA-256 and entrypoint;
- strict experiment manifests that pin target address, runtime-code SHA-256, chain and fork block;
- target-specific attack/control Foundry test execution with role/run/evidence environment variables;
- canonical TraceEvent v2 validation, matched entry/prestate/setup anchors and family-specific precondition/property checks;
- mandatory independent source-verified fork reproof, including actual receipt, call trace, and changed-storage evidence where required;
- baseline-first mutation acceptance, requiring every declared mutant to be killed; and
- a chain schema/runner with explicit stage dependencies and artifacts, continuous pre/post-state hashes, attack/control stage predicates, failure injection, rollback verification, and mutation gates.

**Important status distinction:** this is an execution/evidence framework for protocol-specific family adapters, not 15 universal exploit generators. The existing reentrancy fixture remains the only family with a dedicated accepted behavioral fixture. The other 14 family contracts are explicitly adapter_required until target-specific attack/control adapters and their acceptance campaigns are added and pass. Do not promote their registry entries into BREAK capabilities.

Commands: lk attack engines, lk attack discover, lk attack verify, and lk attack chain validate|run. See [docs/attack-engine.md](attack-engine.md) for the strict manifest/evidence formats, impact-mode rules, chain-stage contract and remaining boundaries.

This feature branch's own CI, installed-runtime smoke, and acceptance status must be recorded against its exact head SHA before merge. A P2 green run does not validate this new engine.

## P3.1 — Deterministic protocol archetype discovery

**Status: MERGED / accepted for the bounded P3.1 scope.** [PR 72](https://github.com/Toji254/foundry-lowkey/pull/72) was merged into `integration-test-drive` on 2026-11-16 (04:51:41Z). The exact-head PR workflow [run #43805655753](https://github.com/Toji254/foundry-lowkey/actions/runs/43805655753) and push run [#43805650714](https://github.com/Toji254/foundry-lowkey/actions/runs/43805650714) completed successfully.

P3.1 adds ten data-driven ArchetypePack records, a bounded deterministic source classifier, a conservative import/typed-call-candidate graph, source-hash-pinned assumption citations, and capability negotiation with a generic-mode skip list. Acceptance fixtures cover vault4626, constant-product AMM and an unknown target.

**Acceptance boundary:** an archetype is not an attack-family adapter. An OBSERVED classification means only that source signals selected a pack; it does not authenticate a deployment, establish a reachable exploit path, or confirm a vulnerability. Assumptions remain unverified. Full compiler AST/Slither call-graph and path-sensitive data-flow extraction remain outstanding. Model-driven novel hypotheses remain P9; full attack-chain composition remains in the attack-engine phase.



## 2026-11-25 integration reconciliation

**Reviewed integration head:** \`4f3947d0072d0bf7659816aeb34ed7c6dc53ea43\`.
**Boundary:** merge history and source registration are not feature acceptance. Each acceptance statement remains limited to its named evidence and fixture.

### Verified integration merges since the 2026-11-22 snapshot

These changes are merged into \`integration-test-drive\` (verified from GitHub merge metadata). This is an integration record, not a blanket security certification:

| PR | Merged capability/change | Evidence boundary |
|---|---|---|
| [#84](https://github.com/Toji254/foundry-lowkey/pull/84), [#85](https://github.com/Toji254/foundry-lowkey/pull/85) | Source navigation and investigation UX | Navigation output does not prove runtime execution or exploitability. |
| [#87](https://github.com/Toji254/foundry-lowkey/pull/87) | Auditor-first source-link investigations | Source relationships remain static/compiler-derived candidates; runtime traces are separate evidence. |
| [#88](https://github.com/Toji254/foundry-lowkey/pull/88) | Actor reset preserves saved wallet credentials | Reset behavior is project/profile scoped; credentials must not be emitted in reports. |
| [#90](https://github.com/Toji254/foundry-lowkey/pull/90) | Compiler-backed state-variable inventory and safe scalar reads | Reads require sufficient compiler layout and RPC context; unsupported layouts must refuse rather than guess. |
| [#92](https://github.com/Toji254/foundry-lowkey/pull/92) | Installed Forge/Cast help integration | Native help is a documentation adapter, not a substitute for Lowkey's command contract. |
| [#93](https://github.com/Toji254/foundry-lowkey/pull/93) | Restored executable installer mode | \`install.sh\` remains executable and CI checks its mode. |
| [#94](https://github.com/Toji254/foundry-lowkey/pull/94) | Transaction preview/approval guard before \`lk send\` | Preview is a safety gate; never claim a transaction was sent unless native send reports success. |
| [#95](https://github.com/Toji254/foundry-lowkey/pull/95) | Frame-attributed Anvil storage traces | Local traces are backend observations; attribution and completeness checks bound claims. |
| [#96](https://github.com/Toji254/foundry-lowkey/pull/96) | Fail-closed mutation verdicts | Invalid, errored, timed-out or unscored mutants cannot be treated as killed. |
| [#98](https://github.com/Toji254/foundry-lowkey/pull/98) | Coverage-led multi-wave EVM source audit orchestration | AI hypotheses remain unverified; deterministic source/coverage evidence and human review remain authoritative. |
| [#100](https://github.com/Toji254/foundry-lowkey/pull/100) | Cgroup and seccomp sandbox isolation | Unsupported host isolation controls must be reported as unavailable, never silently downgraded. |
| [#101](https://github.com/Toji254/foundry-lowkey/pull/101) | Compiler-backed protocol graph and attack research | Graph edges and synthesized paths are hypotheses until validated against exact source and execution evidence. |
| [#102](https://github.com/Toji254/foundry-lowkey/pull/102) | Tier 0 evidence gates and fingerprints | Mutation scoring, LCOV target coverage, signed provenance and Solidity fingerprints retain separate integrity gates; not a universal vulnerability verdict. |
| [#104](https://github.com/Toji254/foundry-lowkey/pull/104) | Clean help routed to Lowkey before native adapter | Four help spellings route to Lowkey help; normal clean execution remains delegated to the selected backend. |

### Current open integration candidates

| PR | Current status | Handling |
|---|---|---|
| [#83](https://github.com/Toji254/foundry-lowkey/pull/83) | Draft documentation candidate based on the 2026-11-22 snapshot | This revision supersedes its stale head stamp; do not merge its old snapshot separately. |
| [#105](https://github.com/Toji254/foundry-lowkey/pull/105) | Open token-portfolio economics candidate; exact-head CI run #9239 passed 14/14 jobs before this maintenance patch | Re-review at the updated base. Keep local-only classification without independent source verification; never promote local fixtures to deployment profitability. |
| [#106](https://github.com/Toji254/foundry-lowkey/pull/106) | Open Hardhat readiness/help candidate; exact-head CI run #9289 passed 13/13 jobs, but it reports conflicts after #104 | Reconcile on a fresh integration base and rerun full CI; do not force-merge. |
| [#103](https://github.com/Toji254/foundry-lowkey/pull/103) | Draft alternate token-portfolio implementation | Do not merge alongside #105 without a documented design comparison; keep one canonical implementation and one acceptance gate. |

### Current gate statement

The integration head is \`4f3947d0072d0bf7659816aeb34ed7c6dc53ea43\`. The forensic AST branch is diverged (4 ahead / 73 behind) and should be ported by behavior, not merged wholesale. Historical feature-branch observations below retain their original SHAs and CI references; they do not prove those branches are part of the current integration tree.


## 2026-11-22 reconciliation snapshot

**Historical integration head reviewed on 2026-11-22:** `f01383b5cbdd6fb194eae067ee45a58cfc4a2cdb`.
**Ledger purpose:** distinguish merged capabilities, branch-only evidence, open integration candidates, and remaining limitations. Historical statements above that conflict with this snapshot are superseded by the status updates below.

### AST declaration and storage-reference acceptance

**Candidate status: PASS; integration status: NOT YET MERGED.** The forensic branch [`forensic/ast-investigation-current`](https://github.com/Toji254/foundry-lowkey/tree/forensic/ast-investigation-current) is at `8498eaac731548001176e8cc56c0c0f378dc803f`, four commits ahead of the reviewed integration head and zero commits behind it. Exact-head workflow [run #45056235388](https://github.com/Toji254/foundry-lowkey/actions/runs/45056235388) completed with 12/12 jobs successful. The Python job ran 2,066 tests with 3 skipped; all passed. The focused compiler-AST suite passed 7/7, and the three individually reproduced AST acceptance cases passed.

This verifies the AST repair candidate, not an already-merged integration branch. The code and test changes remain on the forensic branch until their PR is merged; rerun exact-head CI after integration.

### P3 source-coverage integrity — PR 81

**Merged; bounded source-inventory integrity scope accepted.** [PR 81](https://github.com/Toji254/foundry-lowkey/pull/81), “Fail closed on incomplete Godmode source coverage,” was merged on 2026-11-22 at 08:51:20Z. The post-merge integration workflow [run #45004743287](https://github.com/Toji254/foundry-lowkey/actions/runs/45004743287) completed successfully.

The change builds one source inventory for mandatory Godmode scanners, records file stat/read failures, oversized files, skipped symlinks and unreadable subtrees, reuses the inspected snapshot across mandatory scanners, marks partial coverage as review and zero usable coverage as blocked, and returns non-zero for either integrity failure. Optional Slither failure remains visible without failing a source-only run when Slither was not requested.

This is a source-coverage integrity gate, **not** proof that every analysis is complete, that every scanner is sound, or that a candidate finding is exploitable.

### Outstanding integration PR reconciliation

The PRs below are assessed against the reviewed integration head, not their stale historical base commits.

| PR | Current finding | Recommended handling |
|---|---|---|
| [#73](https://github.com/Toji254/foundry-lowkey/pull/73) | Its complete 10-commit history is an ancestor of #76. It is not an independent feature stack. | Do not merge separately. Close as superseded after the useful #76 slices have been selected or ported. |
| [#76](https://github.com/Toji254/foundry-lowkey/pull/76) | Superset of #73, but its head is 442 commits behind the reviewed integration head, overlaps 13 current integration paths, and exact-head Python CI failed (2 failures, 1 import error; 1,949 tests ran, 3 skipped). | Keep temporarily as a source archive. Decompose into small ports against a fresh current base; do not merge wholesale. Fix the Python failures before any extracted slice can be accepted. |
| [#77](https://github.com/Toji254/foundry-lowkey/pull/77) | Exact-head run [#43815913397](https://github.com/Toji254/foundry-lowkey/actions/runs/43815913397) passed on its old base. Its opcode adapter overlaps #76 but is narrower: it drops transient TLOAD/TSTORE handling and some frame/code/access metadata, and relaxes ambiguous child-frame matching. | Do not merge as a second storage stack or replace the richer adapter wholesale. Port its proven empty-trace refusal, unmapped-access accounting and RPC/script-path acceptance fixes into the selected adapter. Preserve transient-storage evidence and fail-closed ambiguity handling; add repeated-same-target call-frame tests. |
| [#79](https://github.com/Toji254/foundry-lowkey/pull/79) | Project-scoped actor selection is safety-relevant. Its isolation/ephemeral-override tests passed, but its dispatch test failed because the test expected return code 0 while the version dispatch returned None; its remaining Python failures were Godmode help-label assertions. It also changes installer mode from 100644 to 100755. | Port onto the current base, correct the dispatch test oracle without weakening the actor assertion, and preserve executable installer mode. Run full exact-head CI. |
| [#80](https://github.com/Toji254/foundry-lowkey/pull/80) | Reset mode 2 removes only Anvil default/impersonated profiles and preserves private-key/env profiles and internal lab-deployer; its core reset test passed. Python CI remained red on four help assertions: two AI-help expectations for a missing recommendations-auto entry and two stale wizard/top-level help expectations for the obsolete `lk actor 0 Alice` example. These are help/test-contract issues, not evidence that reset-mode wallet preservation failed. One native-help description still says account 0 where the example correctly uses account 1. | Port together with #79, correct the help text, and add regression coverage for reset mode 2 when a project context still points to a profile being removed. Run full exact-head CI. |

**Shared guardrail:** these PR heads are based on old ancestors of `integration-test-drive`. Do not merge or cherry-pick their old stacks wholesale. Port by behavior and tests onto the current branch, preserving the executable bit on `install.sh`. No PR has been closed or retargeted as part of this ledger update.

### Phase 1 gate

**Opcode Intelligence Phase 1: NOT AUTHORIZED.** The AST-specific candidate gate is green, but the integration architecture is not reconciled. The #73/#76 feature stack must be decomposed, #77's adapter fixes must be evaluated against the richer storage implementation, and #79/#80 must be ported and jointly validated. Freeze the Phase 1 base only after those decisions are implemented on a current branch and its exact-head full CI passes.

## 2026-11-29 measured Godmode execution baseline

Measured on integration-test-drive at 56cb811d7511326ad1209d30499627d5d26c0e8e. Earlier ledger sections are historical snapshots, not current evidence.

### Executed baseline

| Check | Result |
|---|---|
| CI Python compile list | PASS (exit 0) |
| Full Python suite | PASS: 2,867 tests, 97.325s, 1 skipped |
| P0-focused Python suite | PASS: 134 tests |
| P0 receiver fixture | PASS: 5 Foundry tests, 0 failed/skipped |
| Foundry / Anvil | 1.9.0 |
| Exact-SHA CI run 10047 | FAIL: P0, Vyper, Foundry integration |
| CI URL | https://github.com/Toji254/foundry-lowkey/actions/runs/46206931787 |
| Branch protection read | UNRESOLVED: GitHub integration HTTP 403 |

Pre-existing user changes lowkey/source_explorer.py and tests/test_source_explorer.py remain untouched. User-owned Anvil PID 59595 on 127.0.0.1:8545 must not be stopped, reset, adopted or used.

### Registered capabilities (44 rows)

| ID | Capability | State | Module locations | Gap / refusal |
|---|---|---|---|---|
| CAP-01 | cheat-fingerprint | partial | lowkey/break_engine.py; lowkey/godmode.py | Static fingerprints are leads, not exploit proof. |
| CAP-02 | control | partial | lowkey/godmode.py; lowkey/break_engine.py | Freeze/validate exists; all seven cases not verified for every family. |
| CAP-03 | mutation-score | partial | lowkey/lk.py; lowkey/godmode.py | General mutation route exists; P0 decimal/approval mutants not killed. |
| CAP-04 | target-coverage | partial | lowkey/lk.py; lowkey/godmode.py | Coverage exists; full exact-SHA end-to-end gate not re-run. |
| CAP-05 | provenance | partial | lowkey/proof_evidence.py; lowkey/godmode.py | Provenance exists; full artifact digest binding not proved. |
| CAP-06 | sandbox | partial | lowkey/lk.py; lowkey/operation_safety.py | Sandbox exists; supported environment acceptance incomplete. |
| CAP-07 | decompile | adapter_required | lowkey/clone_tools.py; lowkey/lk.py | External decompiler adapter remains required. |
| CAP-08 | storage-infer | partial | lowkey/storage_trace.py; lowkey/token_economics.py | Inference exists; exactness limited to observed storage evidence. |
| CAP-09 | proxy-resolve | partial | lowkey/proxy_engine.py; lowkey/token_economics.py | Proxy paths exist; full identity taxonomy acceptance incomplete. |
| CAP-10 | selectors-full | partial | lowkey/clone_tools.py; lowkey/proxy_engine.py | Selector recovery exists; provenance/confidence acceptance incomplete. |
| CAP-11 | cfg | partial | lowkey/source_graph.py; lowkey/source_ast.py | Control flow is not a complete execution CFG. |
| CAP-12 | reentrancy-graph | partial | lowkey/source_graph.py; lowkey/break_engine.py | Source relationships exist; dynamic proof incomplete. |
| CAP-13 | fallback-map | partial | lowkey/break_engine.py; lowkey/source_graph.py | Static callback map exists; family acceptance incomplete. |
| CAP-14 | calldata-mine | partial | lowkey/lk.py; lowkey/clone_tools.py | Calldata tools exist; historical archive corpus not integrated. |
| CAP-15 | attack-forge | partial | lowkey/break_engine.py; lowkey/templates | Harness generator exists; not all families pass seven cases. |
| CAP-16 | invariant-forge | partial | lowkey/test_generation.py; lowkey/generation_plugins.py | Invariant generation exists; archetype models/campaigns incomplete. |
| CAP-17 | archetype | partial | lowkey/archetypes; lowkey/archetype* | Ten data packs exist; full P3 acceptance incomplete. |
| CAP-18 | token-weird | partial | lowkey/break_engine.py; tests/fixtures/acceptance/p0-compatibility | Some non-standard token fixtures exist; token matrix incomplete. |
| CAP-19 | oracle-map | partial | lowkey/break_engine.py; lowkey/token_economics.py | Oracle signals exist; manipulation/unwind execution incomplete. |
| CAP-20 | flashmax | adapter_required | lowkey/adapters absent; lowkey/break_engine.py | Aave V3, Balancer V2, Uniswap V3 adapters incomplete. |
| CAP-21 | time | partial | lowkey/break_engine.py; lowkey/godmode.py | Time probes exist; complete boundary campaigns incomplete. |
| CAP-22 | sig-matrix | partial | lowkey/break_engine.py; lowkey/token_economics.py | Signature checks exist; full replay grid incomplete. |
| CAP-23 | init-frontrun | partial | lowkey/proxy_engine.py; lowkey/break_engine.py | Initializer checks exist; complete semantic fixture/fork gate incomplete. |
| CAP-24 | path | adapter_required | lowkey/lk.py | Symbolic execution adapter not verified. |
| CAP-25 | compose | partial | lowkey/attack_synthesis.py; lowkey/protocol_graph.py | Attack synthesis exists; full bounded multi-family execution incomplete. |
| CAP-26 | fidelity | partial | lowkey/proof_evidence.py; lowkey/trace_schema.py | Fidelity evidence exists; dual-axis promotion not proven across routes. |
| CAP-27 | reprove | partial | lowkey/token_economics.py; lowkey/proof_evidence.py | Some cheatcode-free reproof exists; broad acceptance incomplete. |
| CAP-28 | economic | partial | lowkey/token_economics.py; lowkey/break_engine.py | Valuation exists; generic all-assets cost model incomplete. |
| CAP-29 | gas-ladder | partial | lowkey/break_engine.py; lowkey/lk.py | Gas/DoS checks partial; acceptance incomplete. |
| CAP-30 | state-diff | partial | lowkey/forge_state_diff.py; lowkey/storage_trace.py | Forge diff exists; independent backend parity incomplete. |
| CAP-31 | watch | partial | lowkey/lk.py; lowkey/network_manager.py | Monitoring exists; persistent watcher acceptance incomplete. |
| CAP-32 | godmode | partial | lowkey/godmode.py; lowkey/capability_registry.py | Source-led orchestrator exists; full pipeline incomplete. |
| CAP-33 | custody | partial | lowkey/godmode.py; lowkey/protocol_graph.py | Authority map exists; runtime reconciliation incomplete. |
| CAP-34 | questions | partial | lowkey/godmode.py; lowkey/ai_harness.py | Question-driven review exists; full evidence gate incomplete. |
| CAP-35 | agent-split | partial | lowkey/agent_runtime.py; lowkey/multiwave_audit.py | Role-based analysis exists; offline authority tests incomplete. |
| CAP-36 | verify-hack | adapter_required | lowkey/attack_research.py; lowkey/attack_synthesis.py | Historical replay adapter/pipeline incomplete. |
| CAP-37 | unravel | partial | lowkey/trace_evidence.py; lowkey/lk.py | Call tree exists; arbitrary trace provider support incomplete. |
| CAP-38 | bundle | adapter_required | lowkey/adapters absent; lowkey/lk.py | Private bundle simulator not available; never submit bundles. |
| CAP-39 | sandwich | adapter_required | lowkey/adapters absent; lowkey/lk.py | Local mempool/pool simulator not available; defensive simulation only. |
| CAP-40 | fork-cache | partial | lowkey/network_manager.py; lowkey/lk.py | Managed fork identity exists; reusable cache gate incomplete. |
| CAP-41 | upgrade-diff | partial | lowkey/proxy_engine.py; lowkey/source_graph.py | Upgrade comparison exists; verified storage layout diff incomplete. |
| CAP-42 | cross-vm | partial | lowkey/analysis_adapters.py; lowkey/verification_adapters.py | Language routes exist; distinct VM schemas/acceptance incomplete. |
| CAP-43 | learn | partial | lowkey/experience_memory.py; lowkey/evidence_ledger.py | Learning interface exists; validate-only incident ingestion incomplete. |
| CAP-44 | report | partial | lowkey/godmode.py; lowkey/evidence_ledger.py | Report rendering exists; frozen-artifact-only gate incomplete. |

No registry label is promoted to fully_implemented without all applicable seven acceptance cases on this SHA.

### Discovered attack families (15)

| Family | Kind (provisional) | State | Seven-case gate |
|---|---|---|---|
| reentrancy | economic | partial | AC-1 through AC-7 not all verified |
| replay | economic | partial | AC-1 through AC-7 not all verified |
| access | semantic | partial | AC-1 through AC-7 not all verified |
| accounting | economic | partial | AC-1 through AC-7 not all verified |
| boundary | semantic | partial | AC-1 through AC-7 not all verified |
| time | semantic | partial | AC-1 through AC-7 not all verified |
| upgrade | semantic | partial | AC-1 through AC-7 not all verified |
| callback | economic | partial | AC-1 through AC-7 not all verified |
| oracle | economic | partial | AC-1 through AC-7 not all verified |
| economic | economic | partial | AC-1 through AC-7 not all verified |
| erc20 | economic | partial | AC-1 through AC-7 not all verified |
| proxy | economic | partial | AC-1 through AC-7 not all verified |
| storage | economic | partial | AC-1 through AC-7 not all verified |
| signature | semantic | partial | AC-1 through AC-7 not all verified |
| dos | semantic | partial | AC-1 through AC-7 not all verified |

### Archetype packs (10)

| Archetype | File present | State |
|---|---|---|
| vault4626 | yes | partial: pack exists; seven-case invariant acceptance not verified |
| lending | yes | partial: pack exists; seven-case invariant acceptance not verified |
| amm_cp | yes | partial: pack exists; seven-case invariant acceptance not verified |
| amm_concentrated | yes | partial: pack exists; seven-case invariant acceptance not verified |
| staking | yes | partial: pack exists; seven-case invariant acceptance not verified |
| bridge | yes | partial: pack exists; seven-case invariant acceptance not verified |
| governance | yes | partial: pack exists; seven-case invariant acceptance not verified |
| nft | yes | partial: pack exists; seven-case invariant acceptance not verified |
| escrow | yes | partial: pack exists; seven-case invariant acceptance not verified |
| proxy | yes | partial: pack exists; seven-case invariant acceptance not verified |

Proposed and not yet supported: oracle_dependent, restaking, intent_solver, erc4337.

### P0 acceptance cases

| Case | Existing evidence | State |
|---|---|---|
| Dynamic address[] with attacker recipient | scripts/p0-break-acceptance-e2e.py | E2E route exists; CI blocked by unmanaged-Anvil refusal |
| Fixed-size array exact length | tests/test_abi_support.py and tests/test_break_engine.py | Unit-only; E2E absent |
| Six-decimal funding | P0 script and renderer tests | E2E not yet completed |
| USDT no-return/reset approval | P0 script and Foundry helper fixture | E2E not yet completed |
| ERC-777 ERC1820 registration and callback | P0Compatibility.t.sol | PASS, executed |
| ERC-1155 single/batch callback and ERC165 | P0Compatibility.t.sol | PASS, executed |
| ERC-721 callback | P0Compatibility.t.sol | PASS, executed |
| Unsupported tuple refusal | ABI tests | Partial; schema-valid CLI refusal not proven |
| Missing/malformed decimals | missing metadata test exists; malformed fixture absent | Partial |
| Decimal scaling mutation killed | no P0 E2E mutation gate found | Missing |
| Boolean-only approval mutation killed | no P0 E2E mutation gate found | Missing |

### Filesystem and CI findings

- Core existing modules: break_engine.py, godmode.py, ai_harness.py, trace_schema.py, trace_evidence.py, trace_parity.py, forge_state_diff.py, storage_trace.py, token_economics.py, abi_support.py, network_manager.py.
- Ten archetype packs exist. lowkey/templates exists but was empty when inspected. lowkey/adapters, lowkey/trace and lowkey/refs do not exist; map equivalent existing modules before adding modules to avoid duplication.
- P0/Vyper CI failures show direct backgrounded Anvil does not satisfy Lowkey's process-owned managed-session gate. Keep that runtime security check strict.
- Installed normal ~/.lowkey reports stale source_explorer.py; use isolated HOME for install testing.

### Current phase

P0 IN PROGRESS. Correct the disposable E2E network lifecycle, preserve fixture deployer reproducibility without persisting keys, then add fixed-array E2E, malformed decimals and two executable mutation-kill cases.

## P0 implementation checkpoint — local acceptance complete, exact-SHA CI pending

Measured at commit `75e5d79251798057df7141b56608626e816f048e` on 2026-11-29. This section records the current implementation, not an overall Godmode completion claim.

| P0 capability | State | Executed evidence |
|---|---|---|
| Managed local E2E network ownership | `partial` | `scripts/_managed_test_lab.py`; P0 report verifies the created session ID, dynamic RPC, chain 31337, process ownership, RPC health and genesis match; teardown verifies the matching session ID |
| ABI-driven dynamic `address[]` setup | `partial` | P0 report case `AddressArraySetupTarget`; compiled generated harness, canonical selector and dynamic offset/length checked; attacker actor patched into setup calldata; positive entitlement before withdrawal |
| ABI-driven fixed `address[2]` setup | `partial` | P0 report case `FixedArraySetupTarget`; generated calldata has exactly two words and attacker recipient is patched |
| Decimal-aware token funding and metadata provenance | `partial` | USDC six-decimal positive; missing and 31-byte malformed metadata explicitly identified as unverified `fallback_18_unverified`; source and scale emitted |
| Optional-return approval compatibility | `partial` | USDT-like no-return token and zero-reset path executed; positive true return plus false, malformed and reverted negative tests |
| ERC-777 receiving actor | `partial` | ERC-1820 registration and actual `tokensReceived` callback fixture |
| ERC-1155 receiving actor | `partial` | Actual single and batch callback plus ERC-165 fixture |
| ERC-721 receiving actor | `partial` | Actual `onERC721Received` fixture |
| Unsupported ABI refusal | `partial` | Deployed 12-level nested tuple target rejected; schema-valid six-field refusal, `unsupported_abi`, campaign `BLOCKED`, command exit 2 |
| Decimal scaling mutation resistance | `partial` | Real generated harness mutated from `10 ** assetDecimals` to `1e18`; compile succeeded and USDC fixture killed it with `SCALE_MISMATCH` |
| Safe approval mutation resistance | `partial` | Real generated harness changed to boolean-only return decoding; compile succeeded and no-return fixture killed it at setup |

**Local gate:** PASS. P0 E2E report: `.audit/p0-break-acceptance/local-f15099a41f3a4ecaa57be8db6e65f747/report.json` (working-tree SHA-256 `eb274f4c5d9ce8b5790a0bde1f5a156ec6df06e8570948ac9e1d887b3f39436a`, `6 generated harness hashes). Full Python suite: `Ran 2869 tests in 79.363s`, `OK (skipped=1)`. Exact branch-head GitHub Actions has not yet run for this candidate, so P0 remains `partial` until CI and integration checks pass. See `docs/execution-journal.md`.


## Superseding execution checkpoint — 2026-11-29 17:00 EAT

This checkpoint supersedes the stale P0-in-progress / candidate-SHA notes above. It
records verified branch and CI facts as of this time; it does **not** claim overall
Godmode completion.

### Branch and P0

- Working branch and upstream: `integration-test-drive` / `origin/integration-test-drive`.
- Published P0 commit: `2fdca3ee10c2706e0979ff929c92ecf36202b61b`.
- GitHub run [#10049](https://github.com/Toji254/foundry-lowkey/actions/runs/46250955799) is tied to that exact SHA. The dedicated `p0-break-acceptance` job (ID `141308973704`) passed. Python, Vyper, Foundry toolchain, protocol graph, P2/P3 jobs and test-generation jobs also passed in that run.
- The overall run was **failure**, not green: `p1-step-acceptance` (ID `141308973694`) still ran the older key-scraping implementation and failed to find a private key in the P0 script; `foundry-integration` (ID `141308973706`) asserted `status == OBSERVED` even though its fixture expected the separate local-profitability axis. The current P1 working-tree runner removes the key dependency; the workflow's P1 reproof assertion is being aligned to `LOCAL_PROFITABLE` while authenticity remains `unknown` and deployment confirmation remains ineligible.
- P0 local E2E report `.audit/p0-break-acceptance/local-b09ba71e1269482e8afca27897de39c7/report.json`: seven scenarios, explicit `unsupported_abi` refusal, decimal-scaling and boolean-only-approval mutations killed. The dedicated P0 CI job is the exact published-SHA evidence.

### P1 implementation and local evidence

P1 is implemented in the current checkout but is not yet committed or pushed. Its local acceptance evidence is:

- Step renderer report: `.audit/p1-step-acceptance/local-final-20261129-134105/report.json`; `PASS`, 15/15 family renderers compiled and executed, four explicit refusals. Lowkey-managed Anvil session `e5a82bf1-b6d0-4aa5-a7bd-017f129b26d7`, chain 31337, process ownership/RPC health/genesis verified.
- Paired reentrancy report: `.audit/p1-reentrancy-acceptance/local-final-20261129-134105/report.json`; `PASS`. Session `255fd4fd-831a-464d-9f1b-87d9ad25f4b2`, chain 31337, process ownership/RPC health/genesis verified. It exercises paired control/attack, freeze/tamper rejection, inadequate-control rejection, empty-trace rejection, and CEI mutation rejection.
- Local reproof: `LOCAL_PROFITABLE`, net profit `999410675415396877 wei`, target authenticity `unknown`, confirmation eligibility `false`. This proves only the measured local execution and does not claim a forked deployment finding.
- Those reports were generated from a clean source archive without `.git`; their `source_sha` and `installed_git_sha` are null. They are local acceptance evidence, not exact-candidate-SHA evidence. GitHub Actions must verify the committed candidate SHA.
- The P1 scripts no longer use or extract private keys. They request a Lowkey-managed disposable test network and unlocked test actors; the P1 CI job no longer starts unmanaged Anvil.

### P1 gate and next work

Current phase: **P1 — local gate passed; exact-SHA CI pending**. The earlier full working-tree Python run passed 2,874 tests with one skipped; a refreshed regression run is currently underway and its result must be recorded before commit. The next exact-SHA workflow must pass P1, Foundry integration, Python, Vyper, install/smoke and all required downstream jobs. Fix failures without weakening assertions. `p2-first-fork-acceptance` must wait for P1; `p3-genericity-acceptance` must wait for P2.

### Preservation boundary

Only the following P1/Godmode files may enter the next commit: `lowkey/godmode.py`, `lowkey/proof_evidence.py`, the two P1 acceptance runners, `tests/test_proof_evidence.py`, the Godmode-owned hunks of `.github/workflows/ci.yml`, this ledger, the execution journal, the Godmode state JSON, and the two explicitly named P1 evidence folders. Do not stage `lowkey/lk.py`, `tests/test_command_help.py`, README, install/network/source-explorer/protocol-reconnaissance changes, or any lab/cross-chain files. The workflow's separate CLI-import smoke hunk is also excluded. Never use broad staging, cleanup, reset or stash commands.


## P1 local gate verification update — 2026-11-29 17:15 EAT

Fresh live-checkout acceptance was executed after the previous source-archive run:

- `python3 scripts/p1-step-acceptance-e2e.py` — PASS; 15/15 family renderers compiled and executed. Four explicit refusals: malformed JSON (`unsupported_abi`), absent manifest (`out_of_scope`), generic `flash_borrow` (`backend_unsupported`), and generic `reenter` (`backend_unsupported`). Evidence: `.audit/p1-step-acceptance/local-44c56d50cd584246b296df0ac982972c/report.json`; managed session `170f8b31-6b11-4c09-82a2-e4041495eeef`, chain 31337, process ownership, RPC health and genesis all verified.
- `python3 scripts/p1-reentrancy-acceptance-e2e.py` — PASS. Evidence: `.audit/p1-reentrancy-acceptance/local-b445ce7f50304fad81e99c79ab888da3/report.json`; managed session `67f7116c-be2a-4be6-ad13-3def7af86117`, chain 31337, process ownership, RPC health and genesis all verified. Local reproof status `LOCAL_PROFITABLE`, net profit `999410675415396877 wei`, authenticity `unknown`. Paired Forge state-diff evidence was `SIMULATED_BREAK` and remains distinct from the separate mined economic reproof. Freeze tamper rejected as `digest_mismatch`; weak control rejected as `control_passed`; empty trace rejected as `empty_trace`; CEI mutation rejected as `control_passed`.
- Fresh P1-focused regression — 128 tests passed, zero failures/errors/skips: `python3 -m unittest tests.test_proof_evidence tests.test_p1_reentrancy_acceptance tests.test_godmode tests.test_godmode_help -v`.

### Full dirty-working-tree regression failure and attribution

`python3 -m unittest discover -s tests -v` ran 2,911 tests in 162.994 seconds and exited 1: one failure, zero errors, one skip. The sole failure is `tests.test_command_help.CommandHelpTests.test_recommendation_footer_renders_for_successful_commands` at `tests/test_command_help.py:1683`; the footer contains two `  lk ` lines where its assertion expects one. This tests the separate uncommitted `lowkey/lk.py` CLI/footer work, which is outside the Godmode patch and has explicitly been excluded from staging.

Attribution was checked on a detached, read-only test worktree of the exact base HEAD `2fdca3ee10c2706e0979ff929c92ecf36202b61b`: the same single test passed (`Ran 1 test ... OK`, exit 0). Main worktree still remained on `integration-test-drive` at the same SHA. This confirms a working-tree-only regression in the separate CLI diff, not a baseline or P1-owned failure. The CLI change is preserved; it must be resolved by its owner/workstream before claiming the *combined dirty working tree* regression suite is green.

The fresh P1 reports have `source_sha: null` because no candidate commit SHA exists yet. `installed_git_sha=2fdca3ee...` is only the base commit identifier; it is not asserted as the identity of modified source. Exact candidate SHA acceptance must come from GitHub Actions after the P1 commit/push. The temporary `forge-std` checkout used installed tag v1.17.0 (`f3dae6e6ee381f25eb6a246f7da9b85c91a68219`); only its verified `Vm.sol` signatures were used.

**Gate interpretation:** P1 local E2E and P1-owned unit suites pass. The complete dirty-working-tree suite is not green due to the independently attributable CLI footer regression. Exact candidate-SHA CI remains pending. Do not mark P1 phase complete or start P2 until the required P1 exact-SHA CI is green; independent P2 inspection can continue without claiming a phase transition.
