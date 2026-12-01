# Authenticated discovery dataset v1

Experimental local producer/consumer, separate from the legacy strict snapshot/TUF authorization channel and unsigned web preview. No production key, live release, deployment, scheduled automatic update or key rotation yet. Explicit HTTPS fetch, local staging and Git-native static build publication are supported. A verified package authenticates public CA material under an independently pinned publisher key; it does not authenticate CA trust, source legal permission, historical revocation status or full signature paths.

## Format
A single JSON envelope (max 40 MiB) has schemaVersion "1", kind SIGNED_DISCOVERY_CA_DATASET, keyId (SHA-256 of raw 32-byte Ed25519 public key), payloadSHA256, payload (standard padded base64 of exact canonical payload JSON bytes), signature (base64 64-byte Ed25519). Signature message is ASCII "M78U Trust Registry discovery dataset v1" followed by NUL and lowercase hex SHA-256 of the payload bytes. No public key in envelope. Canonical encoding is Go json.MarshalIndent(v,"","  ") plus LF, fixed struct field order and standard Go JSON escaping. Payload schemaVersion "1", kind DISCOVERY_CA_DATASET, sequence (1..2^53-1), sourceRevision (40 lowercase hex), createdAt/expiresAt (UTC seconds), trustStatus NOT_ESTABLISHED, inventory (exact schema v2 source manifest), certificates (same sorted SHA-256 order, exact DER as base64). Payload max 30 MiB, DER max 20 MiB total, 256 certs. Validity <=31 days; expiry exclusive. No timestamps asserted as trusted proof of signature existence. Source revision is operator assertion; ensure clean checkout before signing. An identical input and key produce identical bytes.

## Local commands
Use a clean checkout, protected local signing key, monotonic release sequence and a reliable clock. Example commands below use illustrative sequence/time; substitute actual UTC creation/expiry. Never commit keys or generated checkpoints.

```sh
# One-time local operator key generation (not a production recommendation).
umask 077
# Choose an existing private directory outside the repository.
KEY_DIR="$HOME/.local/share/m78u-discovery-test"
mkdir -p "$KEY_DIR"
# Do not overwrite an existing key; generate only in an empty test directory.
test ! -e "$KEY_DIR/discovery-private.pem" && \
  openssl genpkey -algorithm ED25519 -out "$KEY_DIR/discovery-private.pem"
openssl pkey -in "$KEY_DIR/discovery-private.pem" -pubout -out "$KEY_DIR/discovery-public.pem"

go run ./cmd/trust-registry discovery-dataset build \
  --sequence 1 --source-revision "$(git rev-parse HEAD)" \
  --created-at 2026-12-01T00:00:00Z --expires-at 2026-12-08T00:00:00Z \
  --key "$KEY_DIR/discovery-private.pem" --out discovery-1.json

go run ./cmd/trust-registry discovery-dataset verify \
  --public-key "$KEY_DIR/discovery-public.pem" --bootstrap \
  --checkpoint-out checkpoint-1.json discovery-1.json

# Subsequent package (with newer sequence), after protecting checkpoint-1:
go run ./cmd/trust-registry discovery-dataset verify \
  --public-key "$KEY_DIR/discovery-public.pem" --checkpoint checkpoint-1.json \
  --checkpoint-out checkpoint-2.json discovery-2.json
```

Use a public key received by a trusted independent channel, never one downloaded alongside the package as its own trust basis. Output files must not exist; write temp + sync + hard-link, requires local filesystem support. Keep key files outside repository. --at is an explicit testing/evaluation override; normal clients use reliable current clock. Checkpoints must be protected from rollback or deletion and saved only after successful verification; the low-level build/verify commands do not manage durable installation; use install/load for persistent state. Repeated bootstrap is not an update strategy. Same key and exact same sequence/payload are idempotent; different content at same sequence, lower sequence, older verification clock, expired/future package or key mismatch fail. First bootstrap has no rollback protection. A compromised key, clock or checkpoint cannot be detected by this protocol alone. No historic replay mode yet.

## Go consumer
registry.AuthenticateDiscoveryDataset(raw, pinnedKey, atUTCSeconds, previous, bootstrap) returns a validated DiscoveryInventory plus DiscoveryDatasetReport. Only success returns inventory; call DER/Graph on it to obtain candidates including root CAs. DatasetAuthenticated true means publisher signature and checks passed; ReleaseAuthenticated remains false for old strict-channel semantics, TrustStatus remains NOT_ESTABLISHED. Never place candidate roots into an authorized trust store automatically. Source rules are currently fixed by the inventory validator; adding sources may require compatible consumer updates. The authenticated payload binds the source records and DER but is not an endorsement of their asserted purposes or evidence claims. Caller controls state and keys. No network download or remote calls. Existing TUF state and keys must not be reused. Next increment: first production release and pin provisioning, SDK integration and rotation design. Existing Web /v1/certificates index remains unsigned. A future static publish must enforce its actual per-asset limit separately; the local 40 MiB bound is not a Cloudflare deployment limit.

## Persistent local installation

Use a private operator-controlled parent directory, a local filesystem supporting hard links and an independently pinned public key. The state directory must not already exist for bootstrap. Use a currently valid signed dataset; the following command uses the local test key from the earlier example.

```sh
STATE="$HOME/.local/share/m78u-discovery-test/state"
go run ./cmd/trust-registry discovery-dataset install \
  --state "$STATE" --public-key "$KEY_DIR/discovery-public.pem" \
  --bootstrap discovery-1.json
go run ./cmd/trust-registry discovery-dataset load \
  --state "$STATE" --public-key "$KEY_DIR/discovery-public.pem"
go run ./cmd/trust-registry discovery-dataset install \
  --state "$STATE" --public-key "$KEY_DIR/discovery-public.pem" discovery-2.json
go run ./cmd/trust-registry discovery-dataset paths \
  --state "$STATE" --public-key "$KEY_DIR/discovery-public.pem" \
  --fingerprint a799d523843f9bc76b962fe6b0af634b17753a31ea9b28ec4f6862137a65577e
```

Paths also accepts --certificate with a local DER/PEM file. No uploads or implicit unsigned fallback. The Go API is registry.InstallDiscoveryDataset(root, raw, DiscoveryInstallOptions{Key, At, Bootstrap}) and registry.LoadInstalledDiscoveryDataset(root,key,at). Loaded inventory is the same candidate-only type used by Graph/Paths. Each load verifies current validity and signature; a previously accepted but now expired package is only reauthenticated at its original acceptance time for forward update validation. The current load never bypasses expiration. --at is a test/evaluation override; ordinary consumers use a reliable current clock.

State consists of an exclusive cooperative .lock directory and immutable sequence/payload-hash named records containing the exact signed dataset and matching checkpoint in one canonical JSON document. A fully written, file-synced temporary record is linked into place as the commit point. Concurrent calls fail rather than wait. No active-pointer/checkpoint split. Successful install reports directory sync status; normally retains only newest two records after directory sync. If directory sync or cleanup fails, report cleanupPending and retain old records where necessary; retry on a successful install/idempotent install. DIRECTORY_SYNCED describes the sync call, not a guarantee against all hardware or filesystem failures. A newly created state directory's parent durability is not independently guaranteed. On platforms lacking directory sync or hard-link support, cleanup can remain pending or installation can fail. Bound: 128 records, 56 MiB each. No automatic fallback if newest is corrupt; older copies are for diagnosis, not rollback. A successful read or idempotent install does not advance the persisted acceptance clock; the clock floor is the last new installation time, not every read.

Recovery: a crash may leave .lock (and a temporary record within it). Stop all clients and confirm no active process before manually inspecting/removing the stale lock and its temporary files; never remove committed records to bypass a checkpoint. If bootstrap fails after directory creation but before first commit, inspect the empty directory and explicitly remove it before retry. If newest committed record is damaged, restore that exact record from a protected backup; do not silently select an older record. Protect state against deletion, replacement and rollback by a local attacker; this protocol cannot detect wholesale replacement of protected state with an earlier copy. Pin changes are rejected; no key rotation or historical replay mode. CLI output failure after commit does not imply installation was undone; inspect with load. Installation and load remain offline; the explicit fetch command below adds network access. No trust-anchor authorization.

## Static distribution and HTTPS fetch

The only network endpoint for the v1 signed dataset is https://trust.m78u.com/v1/datasets/latest.json. It serves the exact signed envelope, not a redirect, unsigned index or a manifest referencing another URL. One GET, no cookie, authorization, client certificate or leaf data; ordinary infrastructure logs and caller-configured HTTPS proxy may exist. The client requires HTTPS with standard certificate verification (TLS >=1.2), no redirects, HTTP 200 and application/json, identity content encoding, 25 MiB maximum, 30-second total timeout and bounded response headers. It samples the current time after download and uses the same pinned key, installation lock, sequence and expiry checks. No automatic bootstrap, fallback, retries, scheduling or reset. Transport and verification failures leave prior state unchanged; existing expiry checks still apply. Cancellation is checked before installation starts; an installation already committing is not interruptible.

```sh
trust-registry discovery-dataset fetch \
  --state "$STATE" --public-key "$KEY_DIR/discovery-public.pem" --bootstrap
# Future updates (no bootstrap):
trust-registry discovery-dataset fetch \
  --state "$STATE" --public-key "$KEY_DIR/discovery-public.pem"
```

Use a trusted independently provisioned production publisher public key, not the sample key from earlier test commands. SDK entry point registry.FetchDiscoveryDataset(ctx,state,DiscoveryInstallOptions{Key, Bootstrap}); At must be zero, no URL/time override. The endpoint is not live until an actual signed package is published; 404 is an expected pre-release failure. No live fetch in tests.

### Operator staging (manual first release)

1. On a clean source checkout at the intended commit, run native tests and build a current signed dataset with the separately managed publisher key. Choose the next monotonically increasing sequence, never reuse a sequence for altered content, and keep a protected publisher release log. The build command's revision is still a caller assertion.
2. Store key, dataset and checkpoints outside Git. Run `cd web && npm test && npm run build` (normal build, not legacy). Return to the repo root.
3. Run `go run ./cmd/trust-registry discovery-dataset stage --public-key /secure/publisher-public.pem /secure/discovery-N.json`. It checks clean Git status and HEAD, pinned signature/current validity, exact signed manifest and DER membership against registry/discovery, and every expected DER against the normal web build. It rechecks clean HEAD before creating web/dist/v1/datasets/latest.json without replacement. This assumes a trusted operator-controlled checkout, no concurrent modification, and a freshly built dist; it is not a full web artifact integrity audit. Public key is never staged alongside the package. Staging does not contact Cloudflare or publish. The staged file limit is 25 MiB.
4. Manually inspect the staged output and deploy that exact dist using the existing web/wrangler.jsonc, e.g. run `npx wrangler deploy` from web with authorized operator credentials. Publish an independently pinned key by a trusted distribution channel first. Verify the live endpoint and client fetch before claiming availability. Archive the signed package outside the mutable latest path (e.g. a GitHub Release asset) and preserve its source revision and sequence in the release log. No release asset is created by this command.
5. A normal build clears dist. Use the Git-native publication enrollment below before enabling automatic builds over this channel; an uncommitted manually staged file is not preserved. Renew before expiry; each changed envelope requires an increased sequence. This increment deliberately does not modify CI, production key management, automatic deployment or key rotation.

The ordinary static headers already require revalidation; no new Worker code, D1, KV or R2. The legacy strict release build remains unchanged. Static publication is separate from /v1/certificates/index.json and relationship previews, which are unsigned. The site shows build-validated package metadata only when the artifact is included; this is not proof of live deployment or client acceptance.

## Git-native publication enrollment and renewal

The ordinary Node build now reads registry/discovery-publication/policy.json. Initially DISABLED, with no key or package; no production signing performed by the build. To enroll, obtain a separately managed production Ed25519 key, provision the public key independently to consumers, and run the native Go acceptance suite. Sign from a clean checkout with the existing build command, using a new monotonic sequence and a current UTC validity window. Keep the private key and local state outside Git. Use the earlier stage command to verify the source revision and inventory before enrollment.

Commit only the following public artifacts in a dedicated PR, together with the reviewed policy:
- publisher.pem: exact Ed25519 SPKI public PEM (openssl pkey -pubout output).
- latest.json: exact signed envelope, unchanged from Go build (not prettified or re-encoded).
- policy.json: canonical two-space JSON plus LF, schemaVersion "1", mode "REQUIRED", keyId SHA-256 of the raw 32-byte public key, minimumSequence the new signed sequence. Obtain keyId from successful Go verification's nextCheckpoint.keyId; do not derive it from an unverified download.

Example policy shape (placeholder key ID, not production configuration):
```json
{
  "schemaVersion": "1",
  "mode": "REQUIRED",
  "keyId": "<64 lowercase hex>",
  "minimumSequence": 1
}
```

The signed source revision is the clean commit used to build the envelope, not necessarily the later publication commit. Web-only commits do not require re-signing; the build compares the complete canonical signed inventory manifest and all exact DER with current Git inventory, validates the fixed key ID, Ed25519 signature, sequence floor, UTC validity, schema, canonical encoding and file budget before replacing dist. A new certificate/source update requires a matching new envelope. Increment sequence and floor together with each renewal; preserve old signed envelopes in Git history and optionally Release assets, not as current downloads. Never reset the floor or replace the publisher pin as an ordinary renewal. Build policy does not by itself detect Git history rollback or a malicious change to trusted build code; protect main, review publication changes, protect keys and independently pin client public keys and installation checkpoints.

In Cloudflare production build settings set DISCOVERY_PUBLICATION_REQUIRED=1 **after** first enrollment is merged. Build command stays npm run build, root web as previously configured; required mode rejects disabled or incomplete publication and prevents accidental preview/legacy deployment. No private signing key or secret in Cloudflare. Both policy and environment guard must be preserved. A successful build carries the exact latest.json to /v1/datasets/latest.json and exposes build-verified metadata/download on the website. No key published in the web artifact; Git public key is not a substitute for independent consumer pin provisioning. On expiry or mismatch the new build fails, but an existing deployment is not automatically removed; clients check expiry on each load, and operators must renew before expiry. Do not deploy the legacy TUF staging stream to the same live hostname without an explicit combined deployment migration. The ordinary Git build does not carry legacy TUF state.

Before first deployment run npm test, npm run build with required mode, verify artifact SHA-256, then verify the deployed HTTPS endpoint and CLI fetch against the independently pinned production key. No current production artifact exists in this PR. This workflow deliberately uses the public Git repository as source of truth, without a DB or storage service.

## Local release preparation command (recommended)

Run this from an up-to-date clean checkout on your Mac with the repository's required Go and Node runtimes. Use a production key managed outside Git and not shared with Cloudflare. The tool never generates a key or pushes a commit. For first enrollment, generate the key locally only if you have not already created a dedicated publisher key; choose a new protected directory:

```sh
umask 077
KEY_DIR="$HOME/.local/share/m78u-discovery-publisher"
mkdir -m 700 "$KEY_DIR"  # must not already exist
openssl genpkey -algorithm ED25519 -out "$KEY_DIR/publisher-private.pem"
openssl pkey -in "$KEY_DIR/publisher-private.pem" -pubout -out "$KEY_DIR/publisher.pem"
```

Do not run the key generation again for renewal. Back up the private key securely outside the checkout. Verify public key identity via an independent channel for consumers. In an existing protected output parent directory, choose a new output directory name for each preparation:

```sh
node scripts/prepare-discovery-release.mjs \
  --key="$KEY_DIR/publisher-private.pem" \
  --public-key="$KEY_DIR/publisher.pem" \
  --out="$KEY_DIR/release-1" --days=30
```

The tool requires key paths and output outside the checkout, private-key permissions excluding group/other on Unix, a new output directory, and a clean Git HEAD. It runs targeted native Go Discovery tests, compiles the CLI, runs the Web and release helper tests, and checks HEAD and cleanliness again. It uses the Go CLI to sign, verifies the new package with the independently supplied public key and (on renewal) a checkpoint obtained by verifying the previous committed package at its claimed creation time. That time is an evaluation input, not trusted historical evidence. Previous package validity at present is not required for renewal; previous signature and source schema must still validate. The old package need not match the new inventory, allowing normal CA additions under the same schema. If source-rule/schema changes make old packages incompatible, a reviewed migration is needed; this tool fails closed rather than resetting the sequence. The initial sequence is 1; later versions increment the last authenticated committed sequence. This is not an independent publisher release log: use a protected log and never sign competing packages for the same sequence.

The existing Node validator independently compares the new Go-signed envelope with the current inventory and publication policy before writing only three public files (publisher.pem, latest.json, policy.json) to the requested new directory. No private key or checkpoint in that output. On a normal handled failure temporary files are removed; an interrupted process may leave a private scratch directory, which must not be submitted. No live fetch, push, PR, Cloudflare deploy or automatic renewal is performed. Output status LOCAL_DISCOVERY_RELEASE_PREPARED is not release success. The full locked validation suite remains separately required before first production release.

After inspecting the successful output, copy those three public files into registry/discovery-publication/ on a new release branch, run `cd web && DISCOVERY_PUBLICATION_REQUIRED=1 npm run build`, check the exact artifact hash, and create a non-draft PR. Do not commit the key, scratch directory, test data or local checkpoints. For renewal choose a new output directory, reuse the same key pair, and repeat; the sequence is calculated rather than typed. After merging first enrollment, set DISCOVERY_PUBLICATION_REQUIRED=1 in the Cloudflare build settings and verify live fetch using an independently pinned production key. No production key or package is included in this change.
