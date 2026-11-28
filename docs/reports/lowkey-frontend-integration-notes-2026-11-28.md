# Frontend integration notes — graph backend

## Ownership boundary preserved

The parallel frontend agent owns the graph UI redesign. This continuation did not edit:

- source_explorer.py frontend components/rendering/layout/interactions.
- tests/test_source_explorer.py frontend-owned changes.
- lowkey/protocol_graph_assets.

Those files remain modified in the dirty checkout as pre-existing parallel-agent work.

## Backend contract

- protocol_intelligence.schema_version remains 1.
- Parent source graph schema remains 2.
- Source index cache version remains 26.
- New/expanded backend collections retain additive evidence metadata for workflows, cross-contract candidates, asset flows, token permissions, callbacks, branches, authority, invariants, runtime observations, candidate multi-transaction journeys and review leads.
- Static workflows use BREADTH_FIRST_REACHABILITY_ONLY_NOT_SEQUENTIAL_EXECUTION.
- Candidate asset/callback/authorization/invariant relationships are not promoted to runtime-verified claims.
- Runtime observations retain trace provenance and do not overwrite static edges.
- Source joins remain unavailable unless a verified deployment/network identity join is established.

No API/schema version bump or frontend migration is required by this continuation. The frontend should continue to present static relationships and runtime observations as separate evidence categories.
