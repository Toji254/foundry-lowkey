# Lowkey final regression and acceptance report

**Repository:** `Toji254/foundry-lowkey`  
**Branch:** `integration-test-drive`  
**Starting HEAD:** `b0a3b0539fffd06518bde7868d3030abe512393c`  
**Validated implementation commit:** `97db6916e1800372192b32526f1ad68db5c773ff`  
**Validation environment:** Linux / Fedora host, Python 3.14.8, Node/NPM available, Foundry installed  
**Validation date:** 2026-11-29

## Full Python test suite

**Command:**

```bash
python -m pytest -q -ra
```

**Initial reconciliation result:** 2,949 passed, 1 skipped, 1 warning.

**Final post-launcher/catalog result:**

| Result | Count |
|---|---:|
| Passed | **2,951** |
| Failed | **0** |
| Skipped | **1** |
| Warnings | **1** |
| Runtime | **114.54 seconds** |

The skipped case is `tests/test_tier0.py:343`, which requires OpenSSL unavailable in this host environment. The warning is the existing `PytestCollectionWarning` for `TestPlanError` in `lowkey/test_planner.py:24` (pytest does not collect a class with an `__init__` constructor). The skip and warning are not counted as passed tests.

## Static validation

The following checks completed successfully on the same working tree:

```bash
git diff --check
bash -n bin/lk install.sh
python -m compileall -q lowkey scripts/protocol-graph-browser-e2e.py
find docs/reports -type f -name '*.json' -print0 | xargs -0 -r -n1 python -m json.tool
```

`anvil --help` confirmed that `--block-time <SECONDS>` is supported by the installed Foundry toolchain.

## Focused branch-port validation

- Native installed-tool help and AI help: **194 passed** (`tests/test_command_help.py tests/test_ai_harness.py`).
- Source scanner symlink containment: **100 passed** across analysis adapters, project tools, system model and test generation.
- Source-explorer relationship detail fix and AI help focus: **77 passed**.
- Default `lk send` preview/cancel contract: focused test and complete `tests/test_cli_consistency.py` suite passed (64 tests). The fixture was pinned to no effective RPC for the intended cancellation scenario; production send confirmation checks were not weakened.

These focused groups overlap with the full suite and must not be summed into a separate total.

## Real Chromium browser acceptance

**Script:** `scripts/protocol-graph-browser-e2e.py`  
**Browser:** local Chromium 158.0.8127.88, driven through Playwright 1.65.2.

**Result:** passed.

The browser flow exercised:

- Protocol Brief to Graph workspace navigation.
- Rendering of a focused source-backed graph.
- Entrypoint selection and relationship evidence.
- Keyboard activation of the accessible relationship hit area.
- Opening the exact call site in the source drawer.
- Bookmark and reviewed-state interactions, including reload persistence.
- Global search and selected-function inspector rendering.
- Visible Graph Filters popover and Calls-layer toggle.
- `/` search shortcut.
- Narrow 768px layout.
- A large generated inventory of 200 contract declarations / 1,400 indexed functions, including searching and opening `Vault199.withdraw` as a focused graph.

The large-project test intentionally validates searchable full inventory and focused neighborhood navigation; it does not require all 1,400 declarations/functions to be drawn simultaneously on the canvas. The UI's focused-neighborhood model is deliberate.

## Security posture exercised

The full suite includes regression tests for transaction intent pinning, external-send approval, Forge broadcast gating, RPC identity, source symlink containment, sandbox control prerequisites, proxy evidence, incomplete traces and untrusted-project handling. Automated blockchain execution acceptance is restricted to controlled local fixtures; no production/external transaction was broadcast during this reconciliation.

## Important limitations

- The original historical 38-finding Lowkey tracker was not recovered; the reconstructed findings register is not a replacement.
- Operation-impact wiring is not proven exhaustive across every deploy/upgrade/admin/network/filesystem command family.
- Runtime proxy routing and authority are covered for supported APIs/fixtures, not every custom/dynamic architecture or selector path.
- The 166-command capability inventory documents help and route evidence but is not an exhaustive runtime side-effect matrix.
- Not all GitHub Actions jobs were run locally. The real browser script passed locally with Chromium, but the official isolated CI browser-installation path was not independently reproduced on this host.
- The OpenSSL-dependent Tier-0 case remains skipped on this machine.

## Delivery status

This report validates the pre-commit working tree. Commit, push and installed `~/.foundry/bin/lk` synchronization are tracked separately in `LOWKEY-FINAL-RECONCILIATION.md`; do not infer that installation or publication occurred from the test result alone.

## Published launcher and installed-runtime acceptance

**Published branch HEAD:** `bf206b8d1d499229a4bed747cf8baa54f2f49734` (local and origin refs match).

After the final launcher/help patch, the complete suite passed with **2,951 passed, 1 skipped, 1 warning, 0 failures** in **114.54 seconds**. The skip and warning are described above.

The final installed-runtime smoke checks passed after `bash install.sh`:

- `lk --version` reported `LowkeyCast 2.1` and `Runtime: OK - installed runtime bf206b8d1d49`.
- `lk build --h` displayed Lowkey's own `--scope`, `--target`, `--low-memory`, `--plan`, `--guide`, and `--lazy` controls together with the installed Forge `forge build` options, including `--via-ir`.
- `lk link --help` continued to use its dedicated source-navigation help and exposed `--depth <N>` and `--only <FILTER>`.
- `bin/lk` matches `/home/rogue/.foundry/bin/lk`; `lowkey/lk.py` matches `/home/rogue/.lowkey/lk.py`. The installed manifest contains 123 runtime files and includes the protocol intelligence, EVM reachability, operation safety, composite audit and source explorer modules.

The native `forge debug --help` bridge was also checked; the installed Forge binary reports `debug` as an unrecognized subcommand. That is a tool-version capability boundary, not a Lowkey help-routing failure.
