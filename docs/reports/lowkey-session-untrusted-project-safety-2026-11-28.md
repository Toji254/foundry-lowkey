# Audit-session recovery and untrusted-project safety

## Audit-session recovery

tests/test_audit_session_recovery.py passed **4 tests** covering journal-backed restart/resume, recovery after interruption between a start event and context persistence, duplicate-start idempotency, and corrupt event-journal fail-closed behavior without modifying damaged evidence.

The recovered session remains project-scoped. Recovery does not silently merge unrelated project contexts or silently treat corrupt evidence as valid.

## Untrusted-project behavior

tests/test_untrusted_project_safety.py passed **2 tests**. The clone workflow identifies the project without automatically building, testing, auditing, starting Anvil or synchronizing security patterns. When project identification fails, the clone path does not fall through into project execution.

Hardhat deployment code has separate review/approval gates for executable configuration and deployment scripts. Native build/test operations remain explicit user actions.

## Boundaries and limitations

These tests are not a sandbox certification. Git hooks/filters, credential helpers, environment inheritance, arbitrary subprocess paths, project scripts, dependency installation, network access, generated files and every cleanup branch have not been exhaustively audited. Basic inspection should remain non-executing; any workflow that runs user-controlled code must be treated as a separate risk boundary.
