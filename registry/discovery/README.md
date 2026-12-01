# Public discovery CA inventory

Canonical public certificate objects: certificates/<DER SHA-256>.der. manifest.json binds each exact object to its observed publisher listing fingerprint, initial origin and source rule. This namespace is intentionally separate from the legacy candidate Store and strict authorized release channel. No trust anchors or signed dataset are established here. Certificate labels and signing purpose/algorithm hints are research context, not authenticated authorization. Derived metadata and PEM are build outputs.

Source rule: SHECA public CA repository https://www.sheca.com/repository and UniTrust CPS v3.8.2 (effective 2026-01-12), section 9.17, https://assets-cdn.sheca.com/documents/UniTrust%20%E8%AF%81%E4%B9%A6%E8%AE%A4%E8%AF%81%E4%B8%9A%E5%8A%A1%E8%A7%84%E5%88%99%20v3.8.2-revised.pdf. The Chinese clause allows complete nonexclusive no-fee copies/distribution of certificates except those not allowed in a directory without express permission, unless otherwise agreed. Apply only to these five objects actually listed by SHECA and matched to locally held DER by publisher SHA-1; retain exact original bytes and SHA-256 identity. Copyright remains with applicable holders; repository MIT license covers software, not third-party certificate rights. No assertion of legal advice or broader CRL/CPS redistribution permission. This is a source-rule basis, not a trust decision. No direct HTTPS download was completed in the current environment; SHA-1 is a legacy corroboration, not strong authentication. Independent SHA-256/byte comparison remains desirable before authenticated production distribution. AIA_HTTP records user-reported download origin; EMBEDDED_CA means an already extracted public CA object, not an observed URL download. No private document or leaf is retained.


## National root (NRCAC ROOTCA 2012)
The owner explicitly approved intact redistribution of this exact public root as a project policy decision on 2026-12-01. Public availability is not a blanket legal permission or trust authorization. Source: BJCA public national-trust-source chain listing https://www.bjca.cn/service/down_198.html, published 2013-01-16; user-supplied ZIP https://www.bjca.cn/u4d/SM2%E7%AE%97%E6%B3%95/files/BJCASM2CA.zip, SHA-256 ffdd631602b703f143b8e398a6ad97f9689a9ae8357d0beeda731db68bd06f2a. Extracted root DER SHA-256 9c28d3847414bfff1a5749e7e2381146f82842083e8c592e16a612d04a5ba8cd; GDCA CPS v4.5 appendix 2 printed p.172 confirms serial 69e2fec0170ac67b, dates and SHA-1 0605b626168a7a785d37b978b2d7210585d88fd9: https://www.gdca.com.cn/export/sites/default/customer_service/.content/attachments/GDCA-CPS-V4.5.pdf. GDCA labels this category non-publicly trusted; do not conflate public distribution with trust. No independent remote ZIP download claimed. Only the root is included under this narrow rule; Beijing SM2 CA intermediate requires separate intake. Manifest v2 separates sources and references them by sourceId; old strict release remains unchanged.

## Local Go consumer

From a source checkout with Go 1.26:

```sh
go run ./cmd/trust-registry discovery-inventory list
go run ./cmd/trust-registry discovery-inventory graph
go run ./cmd/trust-registry discovery-inventory paths --fingerprint d03f82e2dcfb65f883d9b549bd57989656a127246c1582979ce6bcb1f9aa1181
go run ./cmd/trust-registry discovery-inventory paths --certificate /path/to/local-signer.der
```

The library entry point is registry.LoadDiscoveryInventory; Records, DER, and Graph provide detached candidate material and bounded local path discovery. The input leaf stays local and never enters Git. All results have no trust authorization. Full path validation, time and revocation are separate; a raw signature match may still be rejected by the existing direct-issuer check (e.g. unhandled critical extensions). Current smoke verification: OpenSSL SM2/SM3 with explicit ID 1234567812345678 verifies the exact national root self-signature and SHECA SM2 child signature; no full-path/authorization claim. Node inventory tests 3/3 pass on identical manifest/module/test Git blobs. Go tests added but not executed here (Go 1.23.2 installed, module requires 1.26; GitHub DNS unavailable). The public static index is schemaVersion 2; no compatibility claim for v1 preview parsers. Legacy strict release channels remain unchanged.
