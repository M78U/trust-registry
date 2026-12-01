# Product requirements — signing trust materials vNext

Status: target architecture, not deployed functionality. Supersedes previous expansion plans; existing release security contracts continue for existing channels until explicit migration.

## Mission
Trust Registry, trust.m78u.com, remains an independent M78U Labs project with its existing brand and repository. SigLens is the first consumer, not its parent. Discover, preserve and distribute public certificate chains and historical validation evidence for digitally signed documents, seals (signer/maker) and timestamp authorities. Open to arbitrary consumers. A certificate inventory is not a trust store. No global TLS root program, issuance, TSA, file storage, personal leaf archive, legal adjudication or custom maintenance platform. Revoked/expired CA certificates remain discoverable. Final signature, path, trusted time, revocation and legal assessment are consumer responsibilities; incomplete evidence must remain indeterminate.

## Requirements
| ID | Requirement | Priority |
|---|---|---|
| INV-01 | Exact public CA DER, SHA-256 content identity, Git storage, historic/cross-signed versions | P0 |
| INV-02 | DER/PEM/bounded bundles; RSA/ECC/SM2; no private keys, personal leaves or documents | P0 |
| INV-03 | Multiple provenance records, source authenticity and redistribution basis, correction/withdrawal | P0 |
| RES-01 | Issuer discovery by AKI/SKI, issuer/subject DER, authority issuer+serial, SPKI/fingerprint | P0 |
| RES-02 | Cryptographic edge checks, bounded multiple paths, partial results, cycle/depth limits | P0 |
| RES-03 | Historical paths and time hints, distinguish unsupported from absent; no implicit anchors | P0 |
| RES-04 | Structured missing-issuer diagnostic independent of reporting | P0 |
| DIST-01 | Deterministic versioned static indexes, DER/PEM, Explorer and open HTTP protocol | P0 |
| DIST-02 | Compact offline discovery dataset, signed manifests, separate state, rollback/freeze checks and explicit history mode | P0 |
| SDK-01 | CLI/Go SDK local/offline/hybrid resolution, consumer-supplied material, local leaf edge validation | P0 |
| SRC-01 | Versioned source rules, bounded adapters for URL/repository/bundle, conditional requests and checkpoints | P0 |
| SRC-02 | Normal updates via data-only Git commit/PR, automatic validation; human maintains rules/anomalies | P1 |
| SRC-03 | Standalone local collector and optional scheduled Actions; no coordinator or inbound node | P1 |
| HIST-01 | Begin collecting allowed signed CA CRL/ARL and external trust-list originals early | P0 research |
| HIST-02 | Signature, issuer, scope, full/delta, timing and coverage verification; retain explicit gaps | P1 |
| HIST-03 | Historical evidence query/bundles; private OCSP/time proof remains client-side | P1 |
| GAP-01 | Opt-in CLI/SDK submits minimized CA discovery hints to trust.m78u.com | P1 |
| GAP-02 | Automatically create/reuse GitHub issue; response receipt, abuse controls, no cloud DB | P1 |
| GAP-03 | Later scheduled Action reads validated issues and proposes permitted data-only PR | P2 |

## Acceptance
First research targets: NRCAC ROOTCA, SHECA SM2, UCA Rapid Root, SHECA Rapid, UCA Root G2, SHECA G2. Confirm exact DER, public provenance and redistribution before public import. No private test files in Git. Demonstrate three real chain families locally and independent consumer; synthetic PKI for expiry/revocation, cross-signing, unsupported algorithms, missing parent, evidence gaps, tamper, rollback and offline/privacy. No universal coverage claims. Historical validation requires trusted proof of existence and applicable trust/status evidence, not merely certs. See [feedback](MISSING-ISSUER-FEEDBACK.md).

Nonfunctional: deterministic builds, recoverable independent backups, schema/API versioning, bounded collector, static-first costs, cross-platform Go, language-neutral data. No D1/KV/R2/DO/Queues initially. Target core compressed <=20 MB, index shard <=1 MB; measure growth and check actual deployment limits. Git is the canonical inventory and archive index, not proof of source authority or time.
