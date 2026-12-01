# Private CA purpose evidence (maintainer only)

This is an offline research diagnostic for a single existing POLICY_SCOPE task,
not a new approval system. Keep source documents, manifests and output outside
Git and public assets. Use the existing `review evidence-add` to store original
bytes in the private evidence directory; no second store or new dependency.

1. Run `trust-registry review plan candidate.json` and select the exact
   POLICY_SCOPE requirement ID for the intended certificate, policy version,
   purpose and role. Do not select a certificate by name alone.
2. Obtain the actual authoritative documents manually and retain exact original
   bytes. Record the source URL, title, version (or explicit "not-stated"),
   observed UTC time, section/page locator and a human-authored scope note.
   Keep CA claims and third-party program policy/listing evidence separate.
   Do not include credentials or tokens in URLs.
3. Stage each original with `review evidence-add --evidence PRIVATE FILE`.
   Use the returned original-file SHA-256 in the manifest. CP and CPS can
   reference the same bytes; this does not make them independent evidence.
4. Prepare a private JSON manifest (placeholders below are not real evidence).
   Independently retain the exact snapshot and manifest file SHA-256 pins.

```json
{
  "schemaVersion": "1",
  "snapshotSHA256": "SNAPSHOT_PIN",
  "requirementId": "EXACT_POLICY_SCOPE_ID_FROM_REVIEW_PLAN",
  "documents": [
    {
      "kind": "CP_CPS",
      "sha256": "ORIGINAL_DOCUMENT_PIN",
      "sourceURL": "https://example.org/cp-cps",
      "title": "Certificate policy and certification practice statement",
      "version": "not-stated",
      "observedAt": "2026-01-01T00:00:00Z",
      "locator": "Section and page as observed",
      "scopeNote": "Human note describing the claimed scope and limitations"
    }
  ]
}
```

Allowed kinds: CP, CPS, CP_CPS, ISSUER_PURPOSE_STATEMENT, TRUST_PROGRAM_POLICY,
TRUST_PROGRAM_LISTING. All fields required, including locator and note. These
are classifications of material, not a mandatory list or a legal conclusion.
The manifest is capped at 256 KiB and 32 entries. Exact keys only, no duplicate
fields, unknown fields, nulls or trailing JSON. Duplicate kind/digest entries
are refused; cross-kind references to identical bytes remain distinct claims
but are read once. No source retrieval or interpretation is performed.

Build the source-only maintainer CLI and check:

```sh
GOWORK=off go build -tags maintainer -o /tmp/trust-registry-maintainer ./cmd/trust-registry
/tmp/trust-registry-maintainer sources monitor-purpose-evidence \
  --snapshot-sha256 SNAPSHOT_PIN --manifest private-purpose.json \
  --manifest-sha256 MANIFEST_PIN --evidence PRIVATE \
  --at CURRENT_RFC3339 candidate.json
```

The check independently verifies both exact file pins, validates the research
snapshot and derives the requirement rather than trusting duplicated scope
metadata. It requires a current snapshot and refuses future observation times.
Evidence inspection reuses the private workspace bounded regular-file and
content-address checks, including caching missing/tampered files. Report
contains exact task details, each asserted document and artifact status, and
actual read counts. Matching bytes returns
ARTIFACT_BYTES_MATCHED_HUMAN_REVIEW_REQUIRED; missing or invalid files return
ARTIFACTS_INCOMPLETE_HUMAN_REVIEW_REQUIRED. Both are diagnostics (exit success
if report emitted); invalid manifest/task/pins or budget failure is an error.
No file writes or directory scans.

## Human review and existing release gate

Verify official origin and applicability of the version and effective dates,
CA certificate identity and actual issuing path, certificate policy OIDs, CP/CPS
restrictions and program-specific scope independently. Review any contradictions
and historical changes. A source URL is only an operator assertion; the
reported digest proves byte identity only. No inference of membership,
purpose authorization, redistribution, full path validity or trust follows.

The existing dossier still requires a human-reviewed PURPOSE_AUTHORIZATION
artifact and attestation. The manifest/check report is supporting context only.
Do not use a manifest or generated report alone to satisfy the gate:
`review check` does **not** recursively validate its referenced documents.
Retain all underlying originals and the independent pins; use existing
review/signing procedures for the actual evidence conclusion. No approval
or dossier update is automated, and no release gate semantics changed.

Tests (supported Go toolchain):

```sh
GOWORK=off go test -tags maintainer ./pkg/review ./cmd/trust-registry
node scripts/validate-release.mjs --mode=locked
```
