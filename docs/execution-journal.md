# Lowkey Godmode execution journal

## Current checkpoint

Date 2026-11-29. Repository /home/rogue/foundry-lowkey. Remote Toji254/foundry-lowkey. Required branch integration-test-drive. Baseline HEAD and upstream SHA: 56cb811d7511326ad1209d30499627d5d26c0e8e. Phase P0 is IN PROGRESS. Never check out or modify master.

## Preservation boundary

Two pre-existing user-owned edits were present before task changes: lowkey/source_explorer.py and tests/test_source_explorer.py. They contain source-graph/navigation work; leave them untouched and unstaged. Do not use git reset, git clean, broad git add or destructive checkout commands.

A user-managed Anvil PID 59595 was already listening at 127.0.0.1:8545. Never stop, reset, adopt or use it. The normal /home/rogue/.lowkey install reports stale source_explorer.py; any installer test must use isolated HOME.

## Tools and permissions

Remote Desktop Commander authenticated to Lowkey device 81ad42c2-9775-4a5b-913a-a52f6eaaf77e. Linux, Python 3.14.8, Node 24.22.1, Foundry/Anvil 1.9.0. GitHub repo connection reports push/admin permission. Branch-protection read returned HTTP 403 through integration and remains UNRESOLVED. Existing PR #44 targets master; it is unrelated, do not modify or merge. No task process remains running.

## Baseline commands and evidence

- CI Python py_compile file list from .github/workflows/ci.yml: PASS, exit 0.
- python3 -m unittest discover -s tests -v: PASS, 2,867 tests, 97.325s, OK (skipped=1), exit 0. Log /tmp/lowkey-godmode-baseline-unittest.log.
- python3 -m unittest tests.test_abi_support tests.test_break_engine tests.test_token_economics -v: PASS, 134 tests, exit 0. Log /tmp/lowkey-godmode-p0-focused-baseline.log.
- cd tests/fixtures/acceptance/p0-compatibility && forge test -vv: PASS, 5 passed, 0 failed, 0 skipped. Executed real ERC-777 registration/callback, ERC-1155 single and batch callbacks with ERC165, ERC-721 callback, 6-decimal funding helper, optional no-return/reset approval.
- forge --version and anvil --version: 1.9.0.
- Current SHA GitHub Actions run 10047 FAILED at https://github.com/Toji254/foundry-lowkey/actions/runs/46206931787 (SHA 56cb811d7511326ad1209d30499627d5d26c0e8e). P0 failed because lk break refused unmanaged RPC; Vyper failed because impersonation RPC was not process-owned/identity-verified; Foundry integration failed in step 17 and requires log-level diagnosis. P1, P2, P3, Python and selected other jobs passed. Verification-live-foundry was skipped.
- Branch-protection read unresolved (HTTP 403).

## Inventory discovered

44 rows in lowkey/capability_registry.py; existing maturity labels are descriptive and are not current seven-case proof. 15 family IDs in lowkey/break_engine.py: reentrancy, replay, access, accounting, boundary, time, upgrade, callback, oracle, economic, erc20, proxy, storage, signature, dos. Ten archetype packs exist: vault4626, lending, amm_cp, amm_concentrated, staking, bridge, governance, nft, escrow, proxy.

Existing core modules: lowkey/break_engine.py, godmode.py, ai_harness.py, trace_schema.py, trace_evidence.py, trace_parity.py, forge_state_diff.py, storage_trace.py, token_economics.py, abi_support.py, network_manager.py. lowkey/adapters, lowkey/trace and lowkey/refs were absent; lowkey/templates exists but was empty. Do not create parallel modules until existing equivalents are mapped. Existing .audit/godmode/latest.json is historic.

## P0 acceptance plan and current evidence

1. Correct test lifecycle: every disposable E2E project must run lk lab network create, parse the dynamic RPC, confirm lk lab network status reports process-owned=yes, RPC healthy=yes and genesis match=yes, and send exactly that endpoint to Lowkey/Forge/Cast. Stop only the session created in that same root before deleting its temporary project. Never weaken identity checks or use port 8545.
2. Provide deterministic test deployment identity safely. Inspect exact Forge/Cast help. Any fixture-only mnemonic must be explicitly gated to chain ID 31337 and non-fork sessions and must never be written to registry/logs. Prefer verified unlocked-account support if available.
3. Add runtime E2E for address[2] with exact array length and attacker-selected recipients.
4. Add malformed decimals() ABI-return fixture. Treat malformed metadata as unverified fallback/refusal and cap economic claims.
5. Add explicit source/scale/amount provenance to token funding evidence.
6. Add executable mutation kills: decimal scaling replaced by 1e18 must fail the six-decimal case; optional-return low-level approval replaced with bool-only decoding must fail the no-return token case. Compile/run real mutants; source string assertions are insufficient.
7. Migrate all P0 proxy E2E scripts plus Vyper/Foundry integration CI to per-project managed networks.
8. Run the complete P0 fixture and E2E scripts, focused and full Python suites, exact CI compile/shell checks, fresh install and CLI smoke under isolated HOME, then push/CI only on integration-test-drive.

P0 cases: dynamic address[] existing but runtime blocked; fixed array only unit tests; six-decimal and USDT E2E scripts exist but blocked; three receiver families passed; tuple refusal is unit-level only; no malformed decimals fixture; both P0 mutation kills missing.

## Resume commands

cd /home/rogue/foundry-lowkey
test "$(git branch --show-current)" = "integration-test-drive"
git rev-parse HEAD
git status --short --branch
cat .audit/godmode-state.json
sed -n '1,260p' docs/execution-journal.md

Resume at P0-E2E-NETWORK after verifying actual SHA and dirty files. Do not restart discovery if Git state agrees. No task-owned process is left running.
