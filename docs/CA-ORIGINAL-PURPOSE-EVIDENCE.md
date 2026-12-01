# CA original purpose evidence (maintainer only)

Phase 3 / v0.2 source research. The existing source-built maintainer command
`sources monitor-compare-certificates` adds a `purposeEvidence` object to each
independently pinned CA original. The default consumer and Homebrew CLI remain
unchanged.

The report preserves certificate extension order, OID, critical flag and SHA-256
of each extension's inner encoded value. This is **not** the DER certificate
fingerprint or a digest of the entire Extension SEQUENCE.

- Key Usage (2.5.29.15): zero-based ASN.1 bit indices (0 digitalSignature,
  1 contentCommitment/nonRepudiation, 2 keyEncipherment, 3 dataEncipherment,
  4 keyAgreement, 5 keyCertSign, 6 cRLSign, 7 encipherOnly, 8 decipherOnly).
- EKU (2.5.29.37): OIDs as encoded, including unrecognized OIDs.
- Certificate Policies (2.5.29.32): policy OIDs; qualifiers are not interpreted.
- Other extensions: record OID, criticality and digest only; no support or
  semantics inferred.

Presence is separate from decoding: ABSENT, PRESENT or DUPLICATE. Per-extension
status reports DECODED, DECODE_FAILED, OIDS_EXTRACTED_QUALIFIERS_NOT_INTERPRETED
or NOT_INTERPRETED. Neither absence nor successful extraction means unrestricted
use. Duplicate/failed assertions, unknown critical extensions, and policy
qualifiers require human review; the report does not establish RFC 5280 path
validity or perform policy processing. The surrounding CA parser may reject
malformed certificates before any report can be produced.

## Review workflow

1. Independently retain SHA-256 of each exact original and run the comparison
   with the existing explicit pins.
2. Compare DER identity separately from usage evidence. Review CA constraints,
   permitted issuing roles, EKU, policy OIDs and issuer CP/CPS. For a cross-sign,
   review each actual variant and its issuer path independently.
3. Obtain authoritative program scope, effective dates and redistribution
   evidence; verify an actual signer certificate and document signature in the
   intended scope. Document signing, electronic seal signing, seal-making and
   timestamping are distinct roles.
4. Record the independent evidence in the existing private review workflow.
   The report always returns NOT_ESTABLISHED for purpose authorization; it does
   not create a Registry record, grant trust, infer SATL membership, or publish
   certificate material.

Keep original certificates and any private evidence outside the repository.
No network, scheduler, cloud binding, additional dependency or release action
is added. Run tagged tests with the supported Go toolchain:

```sh
GOWORK=off go test -tags maintainer ./pkg/sources
GOWORK=off go test -tags maintainer ./cmd/trust-registry
node scripts/validate-release.mjs --mode=locked
```

## Original-to-original issuer relationships

The same command now adds an `issuerGraph` from only the 1–4 independently
pinned originals. It reuses the Registry's existing offline research graph
and direct issuer checks; no system roots, network or inventory mutation.

- File observations remain in input order, including PEM/DER representations
  of the same certificate. Graph nodes are unique by DER SHA-256 and sorted
  by fingerprint; all nodes have `inInventory: false`.
- Each pair's `variantStatus` distinguishes identical DER, identical encoded
  subject and SPKI with different issuer DN, same encoded subject/SPKI/issuer
  DN but different DER, same subject with different SPKI, same SPKI with a
  different subject, and distinct subject/SPKI encodings.
- Different issuer DN with the same subject/SPKI is a cross-signing research
  lead, not a conclusion. Exact encoding equality is not a general semantic
  public-key or DN comparison.
- Directed graph edges use exact issuer DN or nonempty AKI/SKI as candidate
  selection. The shared engine checks signature, name, identifier conflicts,
  CA constraints, certificate signing usage and unhandled critical extensions.
  Rejected candidates remain visible. Self-signatures are node properties;
  duplicate DER does not produce an edge.
- A matched edge is direct issuer evidence only, not a complete path or a
  determination of trusted root, validity, revocation, document-signing
  authorization or policy. Missing candidate edges mean no match was
  discovered from the supplied set, not proof of absence of an issuer.

For a suspected cross-signed variant, supply the self-issued original,
the suspected variant and its claimed issuer as distinct pinned originals.
Compare their DER fingerprints, pair classification and directed edges,
then review each certificate's independently collected source and purpose
evidence. No automatic CA grouping or trust grant follows. Existing SATL
matching embeds the enriched comparison without changing its decision rules.
