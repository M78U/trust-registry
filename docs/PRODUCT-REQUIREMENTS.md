# Product requirements — source-driven CA registry

This is the owner-approved direction for subsequent development. It supersedes
the review-task-driven product roadmap, not the active security checks of
already implemented snapshot/publication modes. No new production trust
anchors or automatic release mode are authorized by this document.

## Goal

Open CA certificate registry and trust store aggregator. Discover trust.
Verify independently. Collect public CA certificate material and accurately
represent external trust programs. Do not operate a new root trust program.
Certificate discovery is not trust, and TLS trust is not document-signing
trust. SigLens remains the document/signature verifier.

## Functional requirements

| ID | Priority | Requirement |
| --- | --- | --- |
| SRC-01 | P0 | Versioned source directory, stable source IDs, official URLs, data format, adapter and schedule. |
| SRC-02 | P0 | Source classification: issuer catalog, authoritative trust program, discovery-only source. |
| SRC-03 | P0 | Explicit authenticity/integrity, completeness, freshness, permitted-purpose and redistribution rules per source. Unknown rules fail closed for trust assertions and redistribution. |
| SRC-04 | P0 | Enable/disable sources, preserve configuration history and evidence; independently review new/changed rules rather than every certificate. |
| CERT-01 | P0 | Exact DER/PEM X.509 public CA material, RSA/ECC/SM2, SHA-256 identity, SHA-1/SM3 auxiliary hashes. |
| CERT-02 | P0 | Parse subject, issuer, serial, SKI/AKI, SPKI, validity, CA constraints and relevant extensions; distinguish self-issued, cross-signed and intermediate candidates. |
| CERT-03 | P0 | Content-addressed originals/DER, deduplicate certificate identity, associate multiple provenance observations without overwrite. |
| CERT-04 | P0 | Preserve expired, removed and historical certificates; distinguish source removal from revocation/distrust. |
| TRUST-01 | P0 | Represent external trust statements with source, exact certificate or applicable service identity, role, purpose, scope, constraints, status, effective time and observation/evidence reference. |
| TRUST-02 | P0 | Authenticate authoritative lists according to source-specific rules, preserve source semantics/history; reconcile updates and explicit distrust without manufacturing statements. |
| TRUST-03 | P0 | Profiles select explicit sources/purposes and preserve all required constraints; no universal union of roots or cross-purpose inheritance. Unknown/stale/unsupported semantics do not establish trust. |
| RES-01 | P0 | Search by fingerprint, subject/issuer, SKI/AKI and issuer+serial; derive candidate issuer relationships and verify signatures. |
| RES-02 | P0 | Resolve candidate chains and trust material by explicit profile with diagnostics, offline by default; consumers validate the full path and intended use. |
| RES-03 | P1 | Optional bounded AIA discovery, historical resolution and relationship views. AIA does not authorize an anchor. |
| AUTO-01 | P0 | Autonomous locally scheduled collection, downloads, parsing, source validation and incremental data changes; no inbound service or remote task dispatch. |
| AUTO-02 | P0 | Data-first submission of originals, provenance, source observations and later verified external statements; idempotency, bounded retries, durable receipts and checkpoints. |
| AUTO-03 | P0 | Isolate failed sources, preserve last valid data, detect unexpected changes, reconcile freshness; bounded storage/log retention after durable receipt. |
| AUTO-04 | P1 | Exception notifications and local operating health; normal updates require no review task. |
| PUB-01 | P0 | Cloud-managed deterministic snapshot generation and semantic/integrity validation; authorized automatic TUF distribution, version/expiry/rollback and recovery checks. |
| PUB-02 | P0 | Separate source rules, ingress credentials, publication signing and deployment authority; offline TUF root and restricted online roles with rotation/recovery. |
| PUB-03 | P1 | Historical bundles, incremental updates/cache reuse, scoped trust exports and emergency update operations. |
| CON-01 | P0 | Public Explorer: search, certificate details, source/profile/constraint information, permitted certificate and snapshot downloads, release freshness and SDK docs. |
| CON-02 | P0 | Go SDK and consumer CLI: authenticated offline data, lookup, provenance, trust assertion/profile retrieval, issuer/material resolution, explicit update. |
| CON-03 | P0 | SigLens integration using scoped registry material, no implicit anchor or file-verification claims. Preserve explicit user trust inputs. |
| OPS-01 | P1 | Minimal protected cloud controls for source configuration, sync status, exception handling, pause/resume and release status; reuse existing access/identity provider. |
| OPS-02 | P1 | Additional source adapters, international programs and more deployment platforms as justified by actual coverage and usage. |

## Automatic acceptance boundaries

- A successfully parsed CA certificate is a candidate discovery record, not
  a global anchor. Admit legitimate public source material automatically
  under configured collection/redistribution rules.
- For a trust-program source, verify the upstream authenticity, membership
  semantics and restrictions. An authenticated submitting node or an exact
  hash alone cannot establish these. Record only the actual external claims.
  Unknown or conflicting constraints remain research-only.
- On incomplete fetch, parser/schema change, source authentication failure,
  fingerprint mismatch or anomalous mass change, do not replace a previously
  verified source state with partial data. Flag the affected source and apply
  the explicit freshness policy. Do not equate removal with revocation.
- Human intervention is limited to initial/changed source rules, exceptions,
  high-risk key operations and optional custom research. No per-certificate
  approvals, mandatory review batches or routine manual release thresholds in
  the target automatic source mode. Retain existing manual modes for special
  research and backwards compatibility.

## Scope and infrastructure

One source repository with separate build/deployment units. Public Explorer
and authenticated data distribution remain static-first. Local Runner has no
inbound listener, heartbeat, node registry, coordinator or synchronization
service. Cloud owns intake and release; minimal Access-protected management,
with D1/R2 only as justified. No custom IAM, enterprise PKI governance,
certificate issuance, generic signing platform, complex evidence library,
review workflow or independent CA accreditation program. No private CA keys,
personal certificates or user documents in the public data.

## MVP acceptance

1. Real automatic CA acquisition, including standard X.509 and SM2 material.
2. At least one authoritative trust source with correctly verified/mapped
   assertions and documented redistribution rules. Unknown scope remains
   discovery-only.
3. Exact deduplication, provenance, source history and scoped offline lookup.
4. Automatic snapshot validation and authenticated publication; consumer
   installation verifies signature, freshness and rollback, and failed
   updates preserve the last valid state subject to expiry.
5. SigLens resolves actual issuer candidates from the dataset without
   treating arbitrary inventory as trusted; no routine per-cert human review.

The existing reviewed/TUF strict release mode still requires its current
approval credentials. A separately specified and tested source-rule-based
mode, schema/consumer migration and explicit root/key authorization are
required before normal automatic publication can replace manual gates.
No bypass, implicit downgrade or production data release in PR #112.
