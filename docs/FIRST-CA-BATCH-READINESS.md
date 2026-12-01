# First CA batch review readiness (maintainer only)

This is the private v0.2 first-data acceptance diagnostic, not a release gate.
It always includes the three exact SHA-256-backed SHECA targets from the
existing acceptance plan, even if the candidate snapshot is empty. It also
reports every CA in the supplied snapshot (including non-target candidates).

Use an initialized private inventory, the actual candidate snapshot, an
existing exact review dossier and private evidence directory. Retain the
independent snapshot pin and canonical dossier SHA-256 (reported by
`review workspace`, not the hash of the pretty-printed dossier file). Update
the independently retained dossier pin only after reviewing intended changes.

```sh
GOWORK=off go build -tags maintainer -o /tmp/trust-registry-maintainer ./cmd/trust-registry
/tmp/trust-registry-maintainer sources monitor-batch-readiness \
  --snapshot-sha256 SNAPSHOT_PIN --dossier dossier.json \
  --dossier-sha256 CANONICAL_DOSSIER_PIN --evidence PRIVATE \
  --at CURRENT_RFC3339 candidate.json
```

Use the existing explicit archive flags `--archive DIR --archive-pin ID=PIN`
(up to 32), and/or `--bundle-pin PIN=DIR` (up to four). An invalid explicitly
selected archive fails rather than silently appearing absent. The fixed first
SHECA target rows require the exact catalog DER fingerprint and a matched
provenance ID from that listing's verified endpoint archive; a matching name,
unrelated archive or a source URL alone does not count.

Optional `--purpose-pin MANIFEST_PIN=private-purpose.json` (up to 32, at
most one per exact POLICY_SCOPE task) rechecks the original document
artifacts using the same bounded cache as the dossier. Include one optional
sample using `--summary FILE --summary-sha256 PIN --document FILE
--document-sha256 PIN --sample-manifest-sha256 MANIFEST_PIN --role SIGNER
--entry-index 1` (and `--document-index 1`, the default). The manifest must
also be supplied via --purpose-pin. See
[seal sample scope check](SEAL-SAMPLE-SCOPE-CHECK.md). All other applicable
sample tasks remain NOT_CHECKED. This command does not authenticate the
summary, independently verify a document or prove the reported path.

The report distinguishes missing inventory, uninspected archive, mismatched
provenance, and exact archive association. It groups existing identity,
redistribution and policy scope tasks by exact CA fingerprint, preserves
policy disclosure as a separate global checklist, and retains each task's
evidence slot status and findings. A graph derived from the snapshot DER
(not the original source archive) adds verified self-signature and direct
issuer counts using the existing research graph. Missing direct issuer
evidence is not proof that no issuer exists. No complete path validation
or trust authorization follows.

Purpose evidence is reported separately by manifest digest, document kind,
artifact digest and byte-check status. The optional sample report remains
only a fingerprint/role consistency check. Missing research items are
advisory, not additional mandatory release requirements. An asserted
approval still requires authentication and human conclusions. A snapshot
with all recorded items must never be treated as approved or production
ready. Every result remains HUMAN_REVIEW_REQUIRED, releaseAuthorized=false,
releaseAuthenticated=false and trustStatus=NOT_ESTABLISHED. Continue using
the existing actual review, independent signatures and publication gates.

The existing workspace and purpose checks share one invocation-local
artifact cache (1024 distinct digests, 4 MiB each, 64 MiB combined read
budget, including failed reads). Explicit manifests are bounded to 256 KiB
each and 32 per run; one sample uses the existing 128 MiB document / 4 MiB
summary caps. The graph uses existing node/DER/edge budgets. No directory
discovery, persistent cache, network, new cloud resources, automatic
publication or new approval store. Protect the private workspace and keep
all output outside Git/public assets. Run again after any evidence or
dossier changes; no historical result inherits approval.

Synthetic tests cover an empty inventory, exact target archive association,
a shared dossier/purpose/sample artifact read, tampered evidence and invalid
manifest/dossier selections. Native locked acceptance and real first batch
acquisition are still required.
