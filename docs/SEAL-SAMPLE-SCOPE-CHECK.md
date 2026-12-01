# Private seal sample scope cross-check (maintainer only)

The Registry is not a document verifier. Run SigLens locally against a private
PDF or OFD electronic-seal sample using independently obtained role-specific
CA inputs. Export the unified `siglens-document-summary-v1` JSON using the
existing SDK `siglens.DocumentSummaryV1(result)` after explicit verification
(`RunDocumentContext` / `RunDocumentFileContext` with role-specific options).
Inspect the full native result first. Automatic CLI verification does not
accept explicit trust material; a summary without path evidence is incomplete
for this check. No SigLens dependency or code change is required here.

Retain the original document and summary bytes privately and retain independent
SHA-256 pins for both. A hash of an arbitrary or forged report is not proof that
SigLens produced it. The sample check never invokes SigLens or parses a
document, and does not independently authenticate a signature or path.

Prepare the snapshot and private purpose evidence manifest described in
[CA purpose evidence](CA-PURPOSE-DOCUMENT-EVIDENCE.md). The manifest must select
the exact POLICY_SCOPE task: electronic-seal-signing for SIGNER, seal-maker for
MAKER. No cross-role fallback; generic document signing and TSA are not covered.

```sh
GOWORK=off go build -tags maintainer -o /tmp/trust-registry-maintainer ./cmd/trust-registry
/tmp/trust-registry-maintainer sources monitor-seal-sample \
  --snapshot-sha256 SNAPSHOT_PIN \
  --manifest private-purpose.json --manifest-sha256 MANIFEST_PIN \
  --summary private-summary.json --summary-sha256 SUMMARY_PIN \
  --document sample.pdf --document-sha256 DOCUMENT_PIN \
  --evidence PRIVATE --role SIGNER --document-index 1 --entry-index 1 \
  --at CURRENT_RFC3339 candidate.json
```

Selections are one-based positions, not report entry IDs. PDF requires document
position 1, with verify/verify-history and a selected electronic-seal entry.
OFD requires verify-ofd; select the actual DocBody and signature position.
Only explicit SES V1/V4 profile evidence is accepted. The selected entry
must report CORE_CHECKS_PASS (PDF) or CORE_CHECKS_PASS_WITH_LIMITATIONS (OFD)
before path fingerprints are used. Other entry results in the document do
not become successful by association. Summary input is bounded to 4 MiB and
nesting to 32; original file to 128 MiB, selected document to 128 entries,
reported path to 32 fingerprints. Unknown additive DTO fields are ignored;
duplicate case-insensitive keys are refused. Outer and inner summary
operation, exit code, size and SHA-256 must agree with one another and the
actual document bytes. Summary contents remain untrusted assertions.

The selected path must claim PATH_VALID_AT_EVALUATION_TIME, contain an exact
leaf claim for the selected role, and start with that leaf fingerprint. The
required CA must appear at the final position for TRUST_ANCHOR, or strictly
between leaf and final position for INTERMEDIATE_CANDIDATE. Same name or
SPKI, opposite role, or an anchor appearing as an intermediate is not a match.
This is only reported fingerprint/position consistency; not proof of path
validity, effective policy authorization, or signing time. The review time
is for the snapshot and purpose artifacts, not the sample's signing time.
Revocation and document semantic integrity are not evaluated by this check.

Report codes include REPORTED_ANCHOR_FINGERPRINT_MATCH,
REPORTED_INTERMEDIATE_FINGERPRINT_MATCH,
REPORTED_SCOPE_CERTIFICATE_NOT_IN_REQUIRED_ROLE,
REPORTED_PATH_NOT_ESTABLISHED and REPORTED_CORE_NOT_PASSED. Purpose artifact
status is separate and can be incomplete even when a fingerprint matches.
All emitted results are HUMAN_REVIEW_REQUIRED, with document/path verification
NOT_PERFORMED and authorization/trust NOT_ESTABLISHED. Invalid pins, malformed
selected path or mismatched role/purpose are errors. This is not a review gate,
does not modify any dossier or policy, and does not imply actual use is
authorized by CP/CPS. Review original SigLens result, underlying CA documents,
source authenticity, technical path and applicable effective dates separately.

Keep all input and output private, outside Git and public assets. Do not commit
real sample documents, embedded identity details or private hashes. The report
does not emit names, seal contents, source document contents or certificate
DER. No network, telemetry, new dependency, cloud resource or release change.

Synthetic tests exercise the handoff only (not real signed samples).
```sh
GOWORK=off go test -tags maintainer ./pkg/review ./cmd/trust-registry
node scripts/validate-release.mjs --mode=locked
```
