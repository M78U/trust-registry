# Authenticated discovery dataset v1

Experimental local producer/consumer, separate from the legacy strict snapshot/TUF authorization channel and unsigned web preview. No production key, release, deployment, scheduled automatic update or key rotation in this increment. Explicit HTTPS fetch and local static staging are supported. A verified package authenticates public CA material under an independently pinned publisher key; it does not authenticate CA trust, source legal permission, historical revocation status or full signature paths.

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
5. A normal build clears dist and omits latest.json. Do not enable automatic rebuild/deploy over this manually staged publication until the deployment workflow explicitly carries the authenticated artifact forward and tests its freshness. Renew before expiry; each changed envelope requires an increased sequence. This increment deliberately does not modify CI, production key management, automatic deployment or key rotation.

The ordinary static headers already require revalidation; no new Worker code, D1, KV or R2. The legacy strict release build remains unchanged. Static publication is separate from /v1/certificates/index.json and relationship previews, which are unsigned. The site does not advertise an available authenticated package until the actual deployment is verified.
