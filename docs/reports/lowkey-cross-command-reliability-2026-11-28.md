# Cross-command reliability — project, deployment, ABI, actor and error context

## Areas directly exercised

A focused cross-command reliability run passed **237 tests** covering:

- Project detection and workspace member selection.
- Project-scoped target resolution and same-address artifact separation.
- Shared project context activation/restoration for target, RPC and actor state.
- Deployment receipt recovery and pre-broadcast managed-session/network-change guards.
- Proxy pattern identification and RPC evidence classification.
- ABI support.
- Project-scoped error context, bounded histories and secret/path redaction.
- Project actor context and project isolation.
- Deployment plan preflight.
- Managed network manager and RPC enforcement.
- Lab target scope.
- Untrusted-project inspection defaults.

## Current invariants supported by tests/code

- Project and target identity are scoped so reused addresses/global aliases do not silently select another project's ABI.
- Managed deployments revalidate session/network identity at the actual CREATE/broadcast boundary.
- Deployment receipt recovery requires the correct successful creation receipt and address evidence.
- Proxy inspection distinguishes direct contracts, ERC-1967 patterns, beacon proxies and minimal clones; RPC failures remain unverified rather than being described as empty code.
- Actor persistence is project-scoped; active managed-network actors are held in the session registry, while global wallet configuration uses atomic save_config.
- save_config now emits a filesystem/configuration impact record at the persistent write boundary; ephemeral contexts do not write.
- Workspace selection from direct commands, build member selection and automatic lab/audit project selection is instrumented.
- Error context preserves distinct input/prerequisite/RPC/operation outcomes in existing command-specific flows; this report does not claim that every command now has a unified outcome enum.

## Still open

The 237-test subset is not an end-to-end proof of all command combinations. ABI overload/tuple/array/event/custom-error consistency across every read/send/probe/trace path needs more exhaustive cross-path acceptance. Actor discovery, switching, restart recovery, signer propagation and impersonation need all-session permutations. Deployment identity should continue to be checked against artifact/compiler metadata and runtime code hashes for each specialized path. The unified result taxonomy must not equate command exit status with security outcome.
