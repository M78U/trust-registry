# Initial public discovery CA intake (2026-12-01)

The six original research targets remain historical context. Five local exact DER objects have SHA-1 fingerprints matching the current SHECA public repository, as checked 2026-12-01. SHA-256 remains identity, and direct official DER byte retrieval/strong fingerprint corroboration remains pending. The source rule is based on UniTrust CPS v3.8.2 section 9.17 (effective 2026-01-12; Chinese PDF page 146 of this PDF; English PDF page 127): public-directory certificates may be completely reproduced/distributed nonexclusively without fee, subject to stated exceptions/other agreements. See [inventory source record](../../registry/discovery/README.md) for URLs and limits. This source-specific intake is for public discovery only, not authorized roots or a production authenticated release.

| Local candidate | Official repository SHA-1 matches | Public inventory |
|---|---|---|
| SHECA SM2 | yes, ROOTCA - SHECA SM2 | included, parent missing |
| UCA Rapid Root | yes | included |
| SHECA Rapid | yes, UCA Rapid Root - SHECA Rapid | included |
| UCA Root G2 | yes | included |
| SHECA G2 | yes, UCA Root G2 - SHECA G2 | included |
| NRCAC ROOTCA 2012 | no exact listing match; current ROOTCA has a different SHA-1 | pending, no raw bytes committed |

Local OpenSSL verification of the two RSA CA pairs against explicitly supplied root candidates passed. That does not authorize trust or establish historical validity. No fresh direct official DER downloads due to environment DNS limitation. No claims about SM2 edge from this public inventory without its missing parent. No private leaf/PDF or private key included. Existing strict release channels are unchanged; web preview is unsigned discovery material with exact hashes, not authenticated dataset update. Review root rights and official bytes next. 

## Follow-up: national root

The table above records the initial five-object intake, not the current inventory. The root was subsequently extracted from the user-supplied public BJCA chain ZIP, exactly matched to previously held DER and independently corroborated by GDCA CPS v4.5 appendix 2. Owner approved intact redistribution of this exact object; see the current [inventory source rule](../../registry/discovery/README.md). No general permission inferred. All six initial targets are now included.
