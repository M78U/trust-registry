# Cloud Registry management and repository boundary

Owner decisions: autonomous local maintainer jobs never serve inbound
requests or receive remote tasks; authoritative human maintenance, review
and release management belong in the cloud. Reuse existing deployment
identity, cryptographic review and TUF mechanisms. Do not build a separate
IAM, PKI, scheduler, central node coordinator or proprietary update protocol.

## Deployment units, not new repositories

Keep M78U/trust-registry as the monorepo for the present milestone. Preserve
the existing Go core/SDK, default consumer CLI, maintainer-tagged CLI and
Python scripts, isolated tools/tuf-client module and public web/ Explorer.
Plan a separate management/ Worker application and contracts/ boundary
within this repository when their implementation starts. Separate deployment
credentials, storage bindings, domains, dependency sets and artifact builds.
Do not add maintainer scripts or cloud runtime dependencies to the consumer
package. Keep private evidence, reviewer decisions, secrets, and actual
publication state out of source Git. Existing audit and Homebrew repositories
remain independently scoped.

Split only when a stable independently versioned interface, genuinely
independent maintainers, access restrictions or reuse outside this project
justifies the cost. A separate repository does not establish runtime or key
isolation. Public source does not imply public evidence or credentials.
Do not create a separate repository now.

## Planned architecture

- Runner: locally scheduled source monitoring, bounded acquisition, technical
  analysis and candidate change generation. Local private workspace and
  durable retryable outbound submission outbox. No listener, heartbeat,
  task leasing, cloud scheduling, tunnel or central synchronization.
- Management: separate protected Worker/Console, proposed
  maintainer.trust.m78u.com (not provisioned). Reuse Cloudflare Access
  for humans and narrowly scoped service credentials for outbound submissions.
  Verify issuer, audience, expiry, stable principal and operation/source
  scope server-side; do not trust a sender-supplied identity. Roles are
  application permissions. Authentication is not a formal review signature.
- D1: authoritative inventory metadata, provenance associations, ingestion
  state, review assignments, signed decision references and release history.
  Private R2: immutable content-addressed originals and evidence where
  permitted, no public bucket or user-document upload. Avoid raw payloads
  in D1. Use indexed exact lookups, bounded batches, deduplication,
  pagination and retention policies. No DO, Queues or Workflows assumed.
- Ingestion: treat uploads as untrusted quarantine. Verify exact bytes,
  schema, source scope, bounds and replay before promotion to candidate
  inventory; do not infer authenticity from a digest. A future Worker
  implementation must use equivalent deterministic validation or a
  separately controlled verifier; Python/Go execution in Workers is not
  assumed. Canonical contract test vectors are needed before cross-language
  acceptance. Require durable idempotent receipts only after verified object
  and metadata commit. D1/R2 are separate commit boundaries: recover exact
  pending uploads, reject conflicts and do not acknowledge partial commits.
- Human review and release: cloud Console coordinates evidence, scope,
  rights, decisions and exact release candidates. Reuse existing independent
  role-key review signatures, threshold approval and TUF release credential.
  Separate key custody from Access, application permissions and deployment
  credentials. Keep TUF Root offline, Targets and review/approval keys
  independently controlled; consider restricted online Snapshot/Timestamp
  signing only after threat review. Never put private keys in D1/R2 or
  source repositories; no automatic trust grants. Build/sign in an explicitly
  reviewed compatible execution environment, not an assumed Go runtime in
  Workers. Cloud management may orchestrate signing; design the actual
  key-custody and execution integration before production.
- Public trust.m78u.com: retain existing static Explorer and independently
  verified TUF distribution. No per-consumer DB reads. Only approved
  redistributable content. Public CA certs do not need a second per-cert
  signature; authenticated metadata binds the entire approved dataset and
  policy, including lifecycle restrictions. No production release until
  independent approvals, live update and rollback/expiry gates pass.

## Development sequence

P0 real CA research continues in parallel: obtain exact official originals
for initial SHECA targets, reconcile SM2/R3 differences, validate source,
purpose and redistribution and record unresolved blockers. Then extend
CFCA/BJCA/GDCA/SATL. Do not publish unreviewed roots or manufacture approvals.

1. Standalone Runner: stage 19 merged (#111); local source claim pipeline.
2. Submission contract: first source-claim review batch package, strict
   offline replay and reference implementation. Next add schema/versioned
   cross-language fixtures and certificate original/provenance package kind.
3. Complete bounded automatic acquisition of exact independently pinned
   leads and technical analysis; unpinned/ambiguous claims stay research
   tasks. Produce candidate changes and durable local outbox with retry,
   receipt reconciliation and reviewed retention/archival.
4. Management ingress: separate protected Worker, principal and source
   scopes, bounded quarantine, D1/R2 persistence, idempotent commit and
   receipts, local development tests. No actual cloud provisioning until
   storage/authorization design and operator deployment review.
5. Cloud review workspace: candidate inventory, evidence links, scope/rights
   decisions, optimistic concurrency, append-only audit and policy history.
6. Human Console: inbox, inventory, evidence, review, policy, release,
   access management and audit. Reuse current Access identity, independent
   reviewer authorization and existing signing contracts.
7. Cloud release management: deterministic snapshot and exact dossier,
   existing approval signatures and TUF, approved release history,
   controlled publisher and static deployment; real recovery and
   expiry/rollback tests. No publication on ordinary source PR merge.
8. End-to-end acceptance: clean locked validation, live Runner capture and
   schedule, ingress failures/retries, rights and independent reviewers,
   key custody/rotation, authenticated live distribution, SigLens/SDK and
   Homebrew acceptance. Only then production dataset.
9. Lifecycle operations and expanded trust-plan research: expiry/revocation,
   emergency release, historical policy, international sources.

Steps 2 and 3 may proceed in parallel. No new cloud resources, credentials,
domain changes, repo split, trust decision or deployment follows from this
design. See [submission contract](MAINTAINER-SUBMISSION.md) for the first
implemented portable package.
