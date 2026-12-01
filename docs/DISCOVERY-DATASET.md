# Authenticated discovery dataset v1

Experimental local producer/consumer, separate from the legacy strict snapshot/TUF authorization channel and unsigned web preview. No production key, release, deployment, automatic update, key rotation or persistent installation in this increment. A verified package authenticates public CA material under an independently pinned publisher key; it does not authenticate CA trust, source legal permission, historical revocation status or full signature paths.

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

Use a public key received by a trusted independent channel, never one downloaded alongside the package as its own trust basis. Output files must not exist; write temp + sync + hard-link, requires local filesystem support. Keep key files outside repository. --at is an explicit testing/evaluation override; normal clients use reliable current clock. Checkpoints must be protected from rollback or deletion and saved only after successful verification; these commands do not manage durable installation or automatically select the latest file. Repeated bootstrap is not an update strategy. Same key and exact same sequence/payload are idempotent; different content at same sequence, lower sequence, older verification clock, expired/future package or key mismatch fail. First bootstrap has no rollback protection. A compromised key, clock or checkpoint cannot be detected by this protocol alone. No historic replay mode yet.

## Go consumer
registry.AuthenticateDiscoveryDataset(raw, pinnedKey, atUTCSeconds, previous, bootstrap) returns a validated DiscoveryInventory plus DiscoveryDatasetReport. Only success returns inventory; call DER/Graph on it to obtain candidates including root CAs. DatasetAuthenticated true means publisher signature and checks passed; ReleaseAuthenticated remains false for old strict-channel semantics, TrustStatus remains NOT_ESTABLISHED. Never place candidate roots into an authorized trust store automatically. Source rules are currently fixed by the inventory validator; adding sources may require compatible consumer updates. The authenticated payload binds the source records and DER but is not an endorsement of their asserted purposes or evidence claims. Caller controls state and keys. No network download or remote calls. Existing TUF state and keys must not be reused. Next increment: protected persistent install, actual clean-revision release, signed distribution on a separate path, client SDK updates and pin provisioning/rotation. Existing Web /v1/certificates index remains unsigned. A future static publish must enforce its actual per-asset limit separately; the local 40 MiB bound is not a Cloudflare deployment limit.
