# Maintainer source-claim submission v1

This is the initial offline contract between autonomous Runner and future
cloud Registry Management. It exports a locally committed source-review
batch plus the two exact original SHECA HTTPS observation files. No HTTP
client/server, authentication, actual upload, certificate bytes, trust
decision, review signature or publication is included in v1.

Use the pair pins and batch pin from pipeline-run (or explicit local enqueue).
Select the original observation paths under the private workspace. Retain the
pins outside the exported package. Use a new output path in an existing
private directory:

```sh
umask 077
python3 -B scripts/trust_maintainer.py --workspace "$HOME/trust-maintainer" \
  submission-export --previous-sha256 PREVIOUS_PIN --current-sha256 CURRENT_PIN \
  --batch-sha256 BATCH_PIN --out /private/outbox/submission.json \
  /private/previous.json /private/current.json
python3 -B scripts/trust_maintainer.py submission-inspect \
  --sha256 SUBMISSION_PIN /private/outbox/submission.json
```

Export requires exact committed batch replay under the existing workspace
lock, no replacement of output and no queue mutation. Inspection works
independently of a workspace. Use the exported exact-file submissionSHA256
as the integrity pin; it does not authenticate the sender or source. Output
and originals must be regular private files, not symlinks. Protect the
directory and original bytes; no transport or permission grant is implied.

## Wire format

Canonical ASCII JSON as produced by existing Python canonical(): sorted keys,
compact separators, ensure_ascii=True, no nonfinite numbers, one trailing LF.
No timestamps or sender-supplied authorization in the outer object.

| Field | Meaning |
| --- | --- |
| schemaVersion | "1" |
| kind | "SOURCE_CLAIM_REVIEW" |
| sourceId | "sheca-repository" |
| previous, current | {sha256, bytes, base64}: exact observation file, not its decoded HTML |
| batch | exact deterministic pending source-claim review batch derived from the pair |
| batchSHA256 | SHA-256 of canonical batch bytes |

Each original is bounded to 3 MiB and canonical standard base64. The complete
package is bounded to 12 MiB, the batch must have 1–512 tasks, and both
observations must be ordered HTTPS_RESPONSE from the same supported source.
LOCAL_INPUT and empty batches are rejected. Observed HTML is untrusted and
must never be executed/rendered directly. The package contains original HTML
and may include source material not authorized for redistribution. Private
review only; do not upload personal documents, secrets, user data or keys.

Inspection checks the exact external package pin, unique JSON fields,
strict base64 and lengths, original hashes and parser profile, reconstructs
all task membership and statuses from originals and requires byte-for-byte
canonical package equality. A new sender-controlled digest alone cannot
make altered task statuses valid. No authenticated provenance, independent
review or trust authorization follows. All results remain NOT_ESTABLISHED,
releaseAuthorized=false. Identical input produces identical package digest;
future ingestion can use this content ID for deduplication, but a separate
authenticated principal and source-scope binding is needed.

A future production receiver needs equivalent validation with shared
cross-language fixtures and bounded request/resource handling. It must
quarantine before validation, enforce data rights and retention, and commit
durable verified object/metadata state before acknowledging. This contract
does not choose a cloud transfer mechanism or assume Python is available
inside Workers. A 12 MiB inline JSON package is a bounded first reference
format, not a decision to store all future originals in JSON or D1.

Next: certificate original/provenance submissions, versioned schema and
cross-language vectors, bounded acquisition/technical analysis, durable
outbox/receipts and retention. See [cloud management](CLOUD-REGISTRY-MANAGEMENT.md).
Four synthetic regression methods cover deterministic exact export/replay,
wrong/mutated pins and tasks, local-input/no-task refusal, CLI and symlink
refusal. Native checkout and real-source acceptance still required.
