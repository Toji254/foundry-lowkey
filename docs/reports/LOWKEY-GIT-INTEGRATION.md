# Lowkey Git integration and device delivery record

**Repository:** `Toji254/foundry-lowkey`
**Local path:** `/home/rogue/foundry-lowkey`
**Authoritative branch:** `integration-test-drive`
**Starting HEAD:** `b0a3b0539fffd06518bde7868d3030abe512393c`
**Current published HEAD:** `bf206b8d1d499229a4bed747cf8baa54f2f49734`
**Remote:** `origin` (`https://github.com/Toji254/foundry-lowkey.git`)

## Commits published on integration-test-drive

1. `97db6916` — `feat: consolidate Lowkey audit intelligence and safety workflows`
2. `42e39455` — `docs: record Lowkey reconciliation and acceptance evidence`
3. `bf206b8d1d499229a4bed747cf8baa54f2f49734` — `fix: route build help through Lowkey native options`

All three commits were pushed with a normal fast-forward update. No force-push or history rewrite was used. A post-push fetch confirmed that local `HEAD` and `origin/integration-test-drive` both equal `bf206b8d1d499229a4bed747cf8baa54f2f49734`.

## Installed device runtime

- Installer: `bash install.sh` — completed successfully after publication.
- Installed executable: `/home/rogue/.foundry/bin/lk`.
- Runtime source directory: `/home/rogue/.lowkey`.
- `lk --version`: `LowkeyCast 2.1`, `Runtime: OK - installed runtime bf206b8d1d49`.
- Launcher source comparison: `bin/lk` equals `/home/rogue/.foundry/bin/lk`.
- Python CLI source comparison: `lowkey/lk.py` equals `/home/rogue/.lowkey/lk.py`.
- Installed manifest: 123 files; new protocol intelligence, EVM reachability, operation safety, composite audit and source explorer modules are present.
- `lk build --h`: passed; shows Lowkey planner flags and installed Forge build options (including `--via-ir`).
- `lk link --help`: passed; specialist source-navigation help retained, including `--depth <N>` and `--only <FILTER>`.

## Validation

Final full Python suite: **2,951 passed, 1 skipped, 1 warning, 0 failures** in 114.54 seconds. Real Chromium protocol graph browser E2E passed separately. See `LOWKEY-FINAL-REGRESSION-REPORT.md`.

The one skip is the OpenSSL-dependent Tier-0 case. The warning is the existing `PytestCollectionWarning` for `TestPlanError`.
