# Implementation baseline after #113

Inspected main at 21640751437a333fb8d090e5c254232d6dabbc86. #113 merged, #112 closed unmerged. Phase 0 done; implementation starts with public website and seed research metadata, then actual inventory. No changes to old strict trust release channels.

| Order | Existing code / gap | Next implementation / acceptance |
|---|---|---|
| 1 | web/scripts/build.mjs, projection.mjs, src/app.js/graph.js: dependency-free Node static projection of 4 CA research catalogs and SATL leads, not inventory | Reframe site around signing chain materials; separate exact seed targets from unverified research catalog; preserve palette, logo, CLI links and CSP; no DER or fake trust claims |
| 2 | registry/README.md only; pkg/registry/store.go, certificate.go, certificate_bundle.go, provenance.go: existing DER inventory; HTTPS-only asserted provenance, no reviewed rights | Six seed originals, official corroboration/redistribution and explicit HTTP provenance migration; public Git import only eligible material; validate bytes and references; source-specific acquisition tests |
| 3 | pkg/registry/discovery.go, graph.go, index.go, path_validation.go: existing direct issuer matching/path graph; 2048 nodes/256 paths; distinguish full path validation | Reuse; test actual RSA/SM2 edges and unsupported/critical extension cases; explicit gap diagnostics; preserve historical/multi-path candidates; benchmark bounds before expanding |
| 4 | pkg/snapshot/consumer.go CandidateBundle deliberately excludes self-issued CA; existing strict TUF/approval | New discovery-only bundle including root candidates (no implicit anchor), static indexes, manifest and separate install state. Do not widen old API semantics or bypass approval. Go SDK/CLI and independent consumer tests |
| 5 | pkg/sources monitor/acquisition/archive and scripts local maintenance | Reuse bounded collection, config source registry, conditional updates, data-only Git commits; no old #112 envelope/cloud management |
| 6 | Missing issuer feedback design only | CLI/SDK opt-in gap reporter then issues-only Worker gateway with abuse tests; later scheduled Action; static reads unchanged |
| 7 | pkg/revocation/{crl,ocsp,store}.go, pkg/validation/revocation_path.go: existing bounded local evidence primitives | Start collecting permitted CA-level CRLs early; public original/evidence archive and scope/history/coverage query; no blanket status GOOD, private OCSP remains local |
| 8 | SigLens independent consumer, existing integration issue #23 | Trial after inventory + resolver; offline real samples locally; third-party example, measured coverage/maintenance and recovery |

Current site is plain JS/CSS and Node >=20, no dependency-based front-end rebuild needed. Existing CSP connect-src none remains for this static phase; future read/report routes require deliberate CSP/privacy review. Current runtime and release behavior preserved. No CI workflow changes. Node web tests and build gate; Go 1.26 locked validation before release. Current seed metadata is not a publication gate bypass.

## Public discovery inventory increment

Five SHECA-listed CA originals are now stored in registry/discovery/certificates with a content-addressed source-rule manifest; NRCAC ROOTCA 2012 remains pending. See [intake record](research/SIGNING-SEED-PUBLICATION.md). The default static build validates DER hashes, CA property and source metadata, then generates details, DER/PEM downloads and an unsigned index. Old Store/provenance and strict release contracts unchanged. New Go discovery loader/SDK and actual path graph are next; do not treat unsigned preview as authenticated update. Legacy static build: node web/scripts/build.mjs --legacy-preview. No live deployment in this PR.

## National root and local Go consumer increment

NRCAC ROOTCA 2012 added from user-supplied BJCA public bundle, independent GDCA identity corroboration and owner-approved exact-root public-copy rule. All six seed targets now present; manifest v2 supports two explicit source rules. CLI discovery-inventory and Go DiscoveryInventory use existing graph/paths locally, not strict Store or trust release. No network or implicit anchors. Critical extension or algorithm rejection must remain visible; direct signature evidence is not full validation. Browser reads unsigned static index v2, distinct from authenticated dataset. See registry/discovery/README.md. Next: native Go acceptance and versioned signed distribution; missing-issuer reporting remains later.

## Static issuer relationship increment

Build exact DER Name SHA-256 and SKI indexes from public CA originals; derive candidate relationships by exact DN or AKI/SKI, preserve identifier conflicts and selected RSA/ECDSA raw signature checks. Node intentionally does not check SM2; never equate a candidate, a raw signature match or a missing identifier with Go direct-issuer policy, full path validation or trust. Static /v1/relationships/index.json and /v1/issuers/index.json are unsigned previews; legacy build emits neither. Web shows actual inventory relationships separate from research leads. Next: authenticated discovery distribution and SDK integration; Go remains independent path engine.

## Authenticated discovery dataset increment

New separate Go Ed25519 signed dataset envelope binds exact public CA DER and source manifest, revision assertion, bounded sequence and UTC validity. Explicit independently pinned key and caller checkpoint; bootstrap has no rollback check, no auto-install or key rotation. Successful verification returns validated candidate inventory (including roots), DatasetAuthenticated true, NOT_ESTABLISHED and legacy ReleaseAuthenticated false. CLI build/verify and synthetic tests; native Go acceptance still required. Static Explorer remains unsigned; no deployment or CI change. Next: protected install state and signed static publication with independent key provisioning, then SigLens SDK integration. See [format and operating instructions](DISCOVERY-DATASET.md).

## Persistent discovery dataset installation increment

Separate local discovery state with explicit bootstrap, pinned key, immutable signed dataset/checkpoint records, cooperative lock, file sync + hard-link commit, directory sync status, bounded retention and fail-closed latest record loading. Old expired acceptance is rechecked at original acceptance time before a forward update. CLI discovery-dataset install/load/paths and Go consumer APIs; no remote fetch or production pin yet. Native Go acceptance required. Next: bounded signed dataset distribution and client fetch, then SigLens integration. See [operator instructions](DISCOVERY-DATASET.md).

## Static distribution increment

Fixed HTTPS GET for signed dataset, bounded transport and no redirect, post-download current-time verification and existing atomic install. Explicit CLI fetch and local stage against clean Git HEAD and exact local inventory/normal dist DER. No production keys, actual release or deployment; normal build drops staged file, so coordinate manual release before enabling automatic deployment. Next: native acceptance, first signed production dataset with independent pin, SigLens consumption, then source automation and missing issuer feedback. See [distribution instructions](DISCOVERY-DATASET.md).

## Git-native discovery publication increment

Normal Node builds load a committed publication policy (initially disabled), exact public Ed25519 PEM and signed envelope after enrollment. Verify signature, key ID, sequence floor, validity, canonical shape and exact manifest/DER match before clearing dist. Required production env guard rejects disabled or legacy build. Signed source revision may precede artifact-only commits; no need to re-sign unchanged inventory for web-only changes. Emit one static signed file and build-validated website metadata. No live production key, artifact or deployment yet. Native Go acceptance and real enrollment remain next; then SigLens and collector/feedback. See DISCOVERY-DATASET.md.

## Local first-release preparation increment

Operator command scripts/prepare-discovery-release.mjs uses a protected external key and output directory, clean Git revision, native targeted Go tests and CLI build, Web/helper tests, authenticated previous sequence and existing Go/Node validators. Emits only public publication files; no production key or remote mutation. Native Go acceptance and first real enrollment remain operator steps. Future source-rule compatibility migration must preserve authenticated old sequence; no reset. Next: SigLens consumer integration and collection/feedback.
