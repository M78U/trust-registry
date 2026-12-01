# Cloud Registry management — lightweight deployment

The project follows [product requirements](PRODUCT-REQUIREMENTS.md). This
document supersedes the earlier proposed review-center and approval-platform
design. Cloud intake and release management remain the intended deployment
boundary, not a cloud task coordinator.

## Keep one repository

Preserve Go registry/SDK, consumer CLI, maintainer-tagged tools, local
Python automation, independent TUF client/publisher module and public web/
Explorer. Separate build artifacts and runtime credentials, not source
repositories. Future management Worker can be a small independent deployable
within this repo. Existing Homebrew and audit repositories retain their
scope. Private artifacts and keys never enter source Git. Split only if a
stable independent interface, team or reuse case warrants it.

## Intended operation

1. Standalone local Runner periodically collects from configured sources,
   validates and packages original data. No inbound listener, registration,
   heartbeat, remote scheduling, leasing, coordinator or tunnel.
2. Cloud intake receives data with a scoped machine credential if needed,
   validates package and actual source-specific rules, deduplicates and
   atomically exposes accepted data. It does not rely on sender-asserted
   trust. Acknowledge durable acceptance only after all required commits.
3. Registry tracks certificates, provenance, source state and external
   trust statements. Routine updates are automatic; exceptions are isolated.
4. Cloud release management constructs and validates deterministic snapshots,
   signs and publishes through existing TUF infrastructure after a separately
   specified source-rule mode is implemented. Never bypass legacy strict gates.
5. Public trust.m78u.com remains static-first with independent client
   verification; no per-lookup database cost.

Reuse Cloudflare Access for a future minimal management console. No custom
IAM, per-certificate approval flow, multi-level review center or node
control plane. Management initially needs source config, freshness/health,
exceptions, pause/resume and release status. D1 for indexed metadata and
private R2 for deduplicated originals may be useful if justified; no mandatory
database, queue, DO or Workflows. Keep source and publication credentials
separate, TUF Root offline, online signing scoped. Select a compatible
cloud execution/key-custody environment before deployment; Workers is not
assumed to run the existing Go/Python executables.

## Delivery

- Establish source-driven data and trust assertion contracts and connect real
  CA originals / a verified upstream trust program.
- Complete automatic acquisition and source state reconciliation, including
  bounded outbox, retry, receipt recovery and retention.
- Add minimal protected cloud intake and deterministic registry writes.
- Implement source-rule publication mode, explicit consumer migration,
  authenticated distribution and acceptance; preserve legacy manual research.
- Integrate Explorer/CLI/SDK/SigLens and only then add useful operational UI.

PR #112 implements the first offline data envelope, not cloud deployment.
No D1/R2 resources, credentials, new repository or production release.
