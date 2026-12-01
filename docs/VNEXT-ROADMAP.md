# Implementation roadmap — vNext

Phase 0: completed by #113; #112 closed unmerged. [Implementation baseline](IMPLEMENTATION-BASELINE.md) records the repository-specific sequence. Start with signing-focused Explorer redesign and exact seed target metadata, then real eligible CA inventory and resolver. Preserve legacy security contracts; no code deletion or live deployment in the first web PR. Supersede earlier planning; legacy documents remain implementation references.

| Phase | Deliverables | Gate |
|---|---|---|
| 1 / v0.3 | Confirm six CA targets' exact bytes, official provenance and rights; import permitted DER; inventory validation; start CA CRL/ARL source research early | Real public inventory, verified edges, no private files |
| 2 / v0.3 | Reuse resolver/graph/index; RSA/ECC/SM2 edge checks, historical and multi-path/partial diagnostics; structured missing issuer result; CLI/SDK compatibility | Three real chain families locally, synthetic adversarial and offline tests |
| 3 / v0.4 | Separate discovery manifest/install state, deterministic static shards, Explorer and read API, releases, independent client, deployment checks | Authenticated distribution and rollback tests, no implicit trust, actual smoke tests |
| 4 / v0.5 | Source schema and adapters, conditional downloads, private checkpoints, data-only Git automation and bounded scheduled/local runs | Repeat runs no unnecessary commits, isolated credentials, source rights gates |
| 4b / v0.5 | Missing-issuer reporter, private preview/opt-in, Worker issue gateway and dedup/abuse controls | Mock GitHub tests + explicitly authorized live deployment, independent report failures |
| 5 / v0.6 | CRL/ARL signed originals, scope/delta/history/gap query, external trust lists, evidence bundles | Synthetic history/compromise/coverage tests; no unsupported GOOD claim |
| 6 / v0.7 | SigLens signer/maker/TSA integration, client evidence export, third-party sample | Offline actual sample validation with explicit trust/time/evidence limitations |
| 7 / v1.0 | Operational measurement, backups/restore, optional scheduled missing-issuer Action, stable API and schema | Measured maintenance cost/coverage, recovery and privacy tests |

Early SigLens trial after phase 2; capture eligible historical evidence now rather than wait for phase 5. No hard date promise. Measure defined-test-set issuer/path resolution, offline rate, source and provenance coverage, evidence continuity, collector failure, repo/dataset size and human effort. Research targets SHECA/NRCAC first, then BJCA/CFCA/GDCA/SATL; CCADB/AATL/EU lists only signing-relevant coverage. No volume target. Stop expansion if value/cost not justified.

## Migration
Keep current inventory, crypto parser, provenance, graph, resolver, SDK and source tooling where suitable. Freeze old dossiers, scoped trust engine, multi-role review and submission envelopes as legacy research; not required for new discovery mode. Existing strict TUF and release approval paths remain unchanged. New discovery namespace and client install state before removing any obsolete code. PR #112 is closed unmerged; #113 establishes the new baseline. No change to existing deployed preview or PR checks in this phase.
