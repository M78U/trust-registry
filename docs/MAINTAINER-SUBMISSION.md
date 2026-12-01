# Maintainer data submission v1

A portable, offline data-first envelope for one already collected source
observation or certificate acquisition archive. It replaces the unreleased
review-batch package proposed earlier in PR #112. No Python review task,
dossier, human approval, registered node or workspace is required.

Build the source-only Go maintainer binary:

```sh
go build -tags maintainer -mod=readonly -o /tmp/trust-registry-maintainer ./cmd/trust-registry
umask 077
mkdir -m 700 /private/path/outbox
/tmp/trust-registry-maintainer sources monitor-submission-export \
  --kind SOURCE_OBSERVATION --sha256 OBSERVATION_PIN \
  --out /private/path/outbox/observation.json /private/path/observation.json
/tmp/trust-registry-maintainer sources monitor-submission-export \
  --kind CERTIFICATE_ACQUISITION --sha256 ARCHIVE_PIN \
  --out /private/path/outbox/certificate.json /private/path/uca-global-g2.json
/tmp/trust-registry-maintainer sources monitor-submission-inspect \
  --sha256 SUBMISSION_PIN /private/path/outbox/certificate.json
```

Use actual locally retained SHA-256 digests, not the placeholders. The
digest is an integrity identifier, not a human approval. Existing monitor
and acquisition commands produce the exact input artifacts. No extraction
of a sender-asserted certificate summary instead of originals.

## Contract

Canonical Go JSON in the declared struct field order, compact encoding,
one trailing LF; standard base64 for artifact bytes.

| Field | Meaning |
| --- | --- |
| schemaVersion | "1" |
| kind | "SOURCE_OBSERVATION" or "CERTIFICATE_ACQUISITION" |
| sourceId | Derived from verified artifact and configured source, never a free claim |
| artifactSHA256 | Exact input file hash |
| artifact | Exact existing observation/archive bytes (base64) |

The package hash is the stable submission ID. Maximum envelope size 5 MiB;
original observation 3 MiB, certificate archive 2 MiB. One artifact per
package keeps retry and deduplication simple. The CLI reads regular private
files and creates a new output in an existing private directory, never
overwriting a previous package. This is a local handoff, not a durable
cloud ingestion receipt.

SOURCE_OBSERVATION accepts all current configured monitor IDs and retains
both HTTPS_RESPONSE and LOCAL_INPUT modes without upgrading the latter.
The existing Go observation replay validates the exact source definition,
mode, time, body and digest; neither a local observation nor a claimed
HTTPS response is independently authenticated by the package.

CERTIFICATE_ACQUISITION uses the existing SHECA archive verifier and exact
current catalog/endpoint SHA-256 evidence; original DER/PEM, technical
metadata and provenance are rederived and checked. Legacy-only acquisitions
are refused. Both network-asserted archives and LOCAL_ORIGINAL retain their
original provenance and mode. Other CA adapters will extend this kind only
as actual acquisition formats are implemented.

Inspection reconstructs the entire canonical envelope from its artifact,
rejects wrong pins, changed source identity, unknown fields, noncanonical
encoding and inconsistent metadata. Results are CONTENT_VERIFIED_CANDIDATE_ONLY,
sourceAuthentication=NOT_ESTABLISHED, trustStatus=NOT_ESTABLISHED and
releaseAuthorized=false. No new trust grant, registry write or publication.

External trust statements will be derived from authenticated upstream
artifacts using reviewed source-specific rules. No arbitrary TRUST_ASSERTION
kind or sender-selected trust flags are accepted in v1. Do not publish
unreviewed raw HTML, private data or material without redistribution rights.
Transport, durable receipts, actual cloud ingestion and source-based
publication remain subsequent work. Three tagged synthetic test methods
cover deterministic replay, tampering and certificate archive replay.
