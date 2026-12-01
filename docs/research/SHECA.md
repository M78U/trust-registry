# SHECA source research — 2026-11-27

Authority: Shanghai Electronic Certification Authority (上海市数字证书认证中心有限公司), research identifier cn.sheca.

Primary listing: https://www.sheca.com/repository (CA Certificates section; root, intermediate and disuse tables). This PR records 17 selected rows in pkg/sources/sheca.json, normalized to lowercase unseparated SHA-1 and ISO dates. Not a full mirror. The listing was read on 2026-11-27; dates and status are publisher claims, not cryptographic findings. LISTED means present in root/intermediate table, not confirmed active. DISUSE means listed in the disuse table, not automatically revoked. A date is the displayed expiration date, not a verified DER date. Historical entries are retained separately by listing identifier. No DER, PEM, downloaded policy PDF or personal certificate is committed.

## Evidence sources and next review

- SHECA policy repository (same page): electronic-signature authentication CPS v1.0, e-government CPS v2.1, event certificate CP/CPS v2.0, remote signing RSP v1.0.0, UniTrust CP v1.6, and historical CPS v3.8.2 are linked. These are document leads, not conclusions about permitted certificate policy OIDs. Consult the relevant version and effective date before assigning any purpose.
- SHECA's UniTrust brand catalog: https://www.imtrust.cn/jishuwendang/dmqmwd/96.html — secondary issuer-controlled catalog, not independent confirmation.
- SATL listing: https://satl.ofd.cn/list — independent-program discovery lead; confirm specific fingerprints, effective dates and document/seal scope. Current retrieval did not expose complete rows/links, so no membership is asserted here.
- Mozilla/CCADB included certificate report: https://ccadb.my.salesforce-sites.com/mozilla/includedcacertificatereport — TLS-specific comparison source, not evidence of document signing or seal authorization.
- SHECA PKI contact is policy@sheca.com, as listed in the repository. Clarify certificate redistribution rights and policy OIDs, particularly historical electronic seal, document signing and seal-maker chains.

## Manual intake

1. Open primary listing directly, locate the named row and use its displayed PEM download action. The primary page did not expose stable direct URLs in the retrieved text; the secondary official UniTrust catalog now provides observed links for 11 selected roots. Do not guess links or use unverified mirrors. Save original bytes outside Git.
2. Record exact download URL, retrieval timestamp, original file SHA-256, publisher listing evidence and any independent SHA-256 evidence in a review note. Explicit sources fetch is available only for embedded observed URLs; the explicit research batch is limited to embedded observed URLs; no arbitrary URLs or archive extraction. Do not use actual user signing certificates.
3. Run sources preview with the row ID and downloaded DER/PEM. It computes DER SHA-256 and compares the legacy published SHA-1. An optional independently obtained SHA-256 can be supplied for comparison; the command cannot verify the independence or authenticity of the supplied value. Mismatch rejects the preview. Preview does not persist.
4. Verify CA classification, subject/issuer, validity, exact DER fingerprint, cryptographic relationships and relevant CP/CPS/OIDs. A same-name or cross-signed certificate must be individually identified. SHA-1 matching is a weak historical cross-check only; it cannot authorize trust.
5. If local research storage is required, use the existing import command with exact public source URL in a local inventory outside Git. Keep status CANDIDATE, redistribution NOT_REVIEWED. Commit only permitted reviewed data through PR after independent evidence review. No anchors are added by this catalog.
6. Record source permission, historical lifecycle and scope-specific decision separately. If permission is unclear, keep only source metadata and fingerprints, not redistributed bytes.

## Open work

- Obtain exact downloadable source bytes and independently corroborate SHA-256, including SM2 and historical certificate variants.
- Determine electronic-signature and seal-maker certificate-policy OIDs and scope from official CPS and relevant program evidence.
- Confirm redistribution permission; no publication of certificate bytes before approval.
- Add SATL and other CA catalogs after this intake pattern is reviewed.

## Acquisition endpoints and independent fingerprint leads

On 2026-11-27 the UniTrust auxiliary catalog exposed 11 download links for existing root listings; these are recorded in pkg/sources/sheca-endpoints.json. All point to the same OSS hostname. The page was the source of the links; the object bytes could not be retrieved in the research environment (binary content unsupported and local DNS unavailable). No actual certificate bytes or verified DER findings are committed.

Third-party SHA-256 claims are recorded for UCA Global G2 Root (Mozilla bug 2088275: https://bugzilla.mozilla.org/show_bug.cgi?id=2088275) and UCA Root SM2 / UniTrust Global Root CA R3 (Huawei SM root list dated 2026-10-30: https://www.huawei.com/en/root-certification-program/root-store/huawei-trusted-sm-root-certificate-20261030). Matching these values does not establish source authenticity or document signing authority. Mozilla's issue records a TLS-only transition and removal of the email trust bit; do not infer document or seal authorization from this hierarchy. Huawei's list scope is SM root store, not electronic seal policy. These are name-matched fingerprint leads until local bytes are checked against both hashes.

```sh
go run ./cmd/trust-registry sources endpoints
mkdir -p "$HOME/sheca-research"
go run ./cmd/trust-registry sources fetch --id uca-sm2 --out "$HOME/sheca-research/uca-sm2.cer" > "$HOME/sheca-research/uca-sm2.json"
go run ./cmd/trust-registry sources audit --id uca-sm2 "$HOME/sheca-research/uca-sm2.cer"
```

Fetch is explicit and HTTPS-only, fixed embedded URLs, no redirects, no environment proxy, bounded 1 MiB response and 30-second request timeout, no compressed responses, no overwrite. It checks published SHA-1 and, if available, the pinned external SHA-256 before saving original bytes locally. For the other eight endpoints an explicit --allow-legacy-only is required. A SHA-1-only match is weak evidence and must remain unreviewed. Output is a JSON report; save it separately. Audit accepts local bytes and never claims retrieval. Download transport uses normal system TLS verification, not a registry trust fallback. Reports retain source hash, actual DER fingerprint, source reference and CA extension/self-signature diagnostics; policy identifiers are the library's legacy ASN.1 OID view, not a complete policy engine. No path validation, revocation or trust authorization. No automatic registry import, no publication or upload. Keep original bytes and report outside Git until redistribution permission and independent review are completed. Crash during local file write can leave an incomplete file; delete and retry after checking.

## Manual GitHub Actions research

After this workflow is merged to the default branch, open Actions → Certificate Research → Run workflow. Default sha256-only attempts only the three endpoints with third-party SHA-256 leads; include-legacy attempts all eleven observed endpoints, with weaker SHA-1-only matches clearly labeled. The CLI equivalent is `trust-registry sources research [--include-legacy]`. The batch uses downloaded bytes only in memory; output is JSON diagnostics, never raw DER/PEM, automatic registry imports, commits, or trust grants. A failed request/hash comparison does not abort the remaining endpoints; partial failure returns nonzero and the report still uploads for seven days. Only explicitly initiated runs make requests; normal CI tests use a synthetic transport. This is not proof of redistribution rights. No actual workflow results are claimed until a completed run is inspected.


## Direct official repository leads — 2026-12-01

A web research retrieval of https://www.sheca.com/repository (cached/indexed view, not an independently pinned live HTML capture) exposed direct links for the three initial root listing IDs. Following these links returned an unsupported octet-stream response for UCA Global G2 Root, and cache misses for the other two; no original bytes obtained. The observed targets are:

| Listing ID | Official repository link |
| --- | --- |
| uca-global-g2 | https://www.sheca.com/repository/certs/uca-global-g2-root.cer |
| uca-sm2 | https://www.sheca.com/repository/certs/uca-root-sm2.cer |
| unitrust-global-r3 | https://www.sheca.com/repository/certs/rcar3.cer |

The same indexed repository distinguishes current and previous policy documents, with listed general CP v1.6 and CPS v3.8.2, event CP/CPS v2.0, electronic government CPS v2.1, TLS CP/CPS v1.4, and subscriber agreement leads. These are observed document labels, not verified current versions or reviewed legal/purpose conclusions. Obtain exact relevant files and independently retain their original bytes/digests and context for human review. TLS, code-signing, S/MIME, electronic-government and electronic-seal usage must not be conflated.

New source-only offline plan checks a separately retained pinned SHECA observation for an unambiguous matching ROOT claim, exact baseline label/date and official link. All three explicit IDs are checked against the actual existing selected baseline and external SHA-256 lead catalog. Unmatched/missing/ambiguous or unexpected links suppress the route. No automatic URL fetching, certificate import, trust approval or update to the existing auxiliary archive endpoint bindings. Keep old archives replayable.

From a clean source checkout on the maintenance Mac, first build tagged monitor CLI, make a fresh private observation, inspect and independently retain its SHA-256, then run:

```sh
python3 -B scripts/sheca_source_acquisition_plan.py \
  --sha256 REVIEWED_OBSERVATION_PIN /private/path/observation.json
```

If the plan returns MANUAL_ACQUISITION_LEAD, independently review the route and download the original manually, then use the existing archive-local workflow in [ACQUISITION-ARCHIVE](../ACQUISITION-ARCHIVE.md#local-original-fallback-no-automatic-network-receipt). The archive verifies the existing external SHA-256 and published SHA-1; no weakening of pins. Retain source receipt/context separately. The plan does not accept live parser compatibility, actual certificate identity, freshness, redistribution or purpose. Synthetic regression tests use the real committed baseline and fake HTML, not a live DOM. Real acquisition remains outstanding. No new dependency, cloud binding or network request from the script.


## First local certificate byte observation — 2026-12-01

Official CER retrieval remains unavailable in this implementation environment (DNS failed; public web retrieval does not expose binary bytes). A separate offline route yielded actual UCA Global G2 Root DER from the installed Debian ca-certificates 20250419 single-file PEM and certifi 2026.05.20 bundle. These two locally installed copies may share the same upstream NSS source; they are NOT independent source identity approvals.

| Item | Observed local result |
| --- | --- |
| DER bytes | 1354 |
| SHA-256 | 9bea11c976fe014764c1be56a6f914b5a560317abd9988393382e5161aa0493c |
| SHA-1 | 28f97816197aff182518aa44fec1a0ce5cb64c8a |
| Subject and issuer | C=CN, O=UniTrust, CN=UCA Global G2 Root |
| Serial | 5DDFB1DA5AA3ED5DBE5A6520650390EF |
| Validity (UTC) | 2016-03-11 00:00:00 — 2040-12-31 00:00:00 |
| Key and signature | RSA 4096, sha256WithRSAEncryption |
| Basic constraints | Critical CA:TRUE |
| Key usage | Critical certificate sign, CRL sign |
| SKI | 81c48cccf5e430ffa50c085f8c1567217401dfdf |
| Self-signature check | OpenSSL verify -check_ss_sig with only the selected certificate explicitly trusted for this diagnostic: OK |

Single PEM bytes 1891, SHA-256 de2e7b1bc7a2aed4e5866d3655d1041206c27caf376ee81bfc4012e8225e0e7c. Certifi bundle bytes 236095, SHA-256 7cef540c6af3bf0a3c7d0070bd3fd7aae34f8aa805b408d1c27a01c8aeb305df, selected member 57 of 119. The new helper produced byte-identical DER from both. The DER double-fingerprint matches the existing catalog and Mozilla fingerprint lead. Observed technical results are local diagnostics, not a signed receipt, official CA original acquisition, source independence, path/purpose authorization or redistribution clearance. No CA bytes or local bundles committed; no candidate inventory import yet. UCA Root SM2 and UniTrust Global Root CA R3 did not match in the inspected local bundles. No claim they are unavailable elsewhere.

Policy research update: the official repository indexed Chinese UniTrust CP v1.6 and CPS v3.8.2 PDFs. Text retrieval succeeded but page screenshots failed with cache misses, and the electronic-government CPS v2.1 file retrieval also failed. CPS section 1.4.1 addresses subscriber certificate applications, including electronic signatures; CP section 7.1.6 refers to the policy identifiers in its appendix. These statements cannot assign document-signing authority to the observed G2 root. In particular, Mozilla's TLS-only transition record (https://bugzilla.mozilla.org/show_bug.cgi?id=2088275) is a distinct scope claim. Obtain and review complete authoritative documents, exact policy identifiers and certificate-specific relationships before proposing any scoped decision. Source links: https://www.sheca.com/repository and its Chinese CP/CPS links; no PDF bytes, quotations or automatic policy mapping committed.


## Cross-source fingerprint review — 2026-12-01

The retrieved text of [SHECA's historical WebTrust CA assurance report](https://www.cpacanada.ca/api/getPDFWebTrust?attachmentId=483a45bb-f3fa-4829-9a11-61ca3087c086) states a report date of 2023-04-27 and coverage 2022-04-01 through 2023-03-31. The source's index date is not the report date. PDF text retrieval succeeded; page screenshot attempts failed with cache misses. The original report bytes/digest, visual table verification and publisher identity still require operator review. Selected appendix rows are transcribed in the source-only sheca_fingerprint_claims.py module as historical claims, not additional acceptable acquisition pins. The [Huawei 2025-12-30 SM root list](https://www.huawei.com/en/root-certification-program/root-store/huawei-trusted-sm-root-certificate-20251230) indexed text repeats the existing two SM root fingerprints; full-page retrieval failed. The [2025-07-16 list](https://www.huawei.com/en/root-certification-program/root-store/huawei-trusted-sm-root-certificate-20250716) indexed text also repeats them. No independent original acquisition asserted.

| Selected root listing | Existing acquisition SHA-256 (abbreviated) | Historical audit appendix SHA-256 (abbreviated) | Finding |
| --- | --- | --- | --- |
| UCA Global G2 Root | 9bea11c9…0493c | #13 9bea11c9…0493c; #14 c1afc65b…a0d9c | Existing pin matches #13; #14 names a different issuer (Certum Trusted Network CA) |
| UCA Root SM2 | d066fbe2…1e38 | #4 307c7756…1362 | Same published name, different SHA-256 |
| UniTrust Global Root CA R3 | d8dafd3d…9c7b | #53 6a19bcc7…718f | Same published name, different SHA-256 |

Different hashes cannot be reconciled by name, key identifiers or algorithm assumptions. This may represent distinct certificates or a source/hash-reporting discrepancy; do not assume cause, same key, certificate rotation, cross-signature for either SM root or invalid certificate. Obtain both candidate originals, compare DER SHA-256/SHA-1, subject/issuer, serial, SPKI and signature independently, and obtain exact official evidence before proposing a catalog amendment. The existing archive pin requirements remain unchanged. A manually acquired file matching only a historical audit value remains outside this first-batch archive route until reviewed; preserve it privately and investigate rather than weakening checks. The local G2 DER was rehashed and matches #13.

The [Qi-Anxin commercial cryptography trusted certificate list](https://www.qianxin.com/ctp/certificatelist.html) also names UCA Root SM2 and UniTrust Global Root CA R3, and displays certificate-view controls; no direct binary links or fingerprints were extracted. It is a manual secondary acquisition lead, not document-signing authorization. No raw certificate bytes for either SM root were obtained this turn. Official original retrieval and native Go archive-local replay remain blocked by current container network/DNS and Go 1.23.2, respectively.

The existing pinned SHECA acquisition plan now displays crossSourceFingerprintReview on each of the three selected rows and counts audit-name/different-hash findings separately. Manual download eligibility remains based on the existing pinned source observation and exact fixed link; it is not an identity approval. No automatic fetch or new acceptance path. Three isolated claim-comparison tests passed locally on the exact module and test source; added plan integration assertions require full-checkout validation. No new dependency, release, Homebrew or deployment change.


## Original identity comparison follow-up — 2026-12-01

Rechecked the [SHECA repository](https://www.sheca.com/repository) indexed HTML: the two SM root SHA-1 claims still match the existing selected baseline, and the Certum-issued G2 listing has published SHA-1 b60541e1ebb10d5154477bbb6c4f6269902b1f57, listed expiry 2025-02-21, with the observed link https://www.sheca.com/repository/certs/7411875de6f849859ff453a10f73fe3e. This is a historical research lead, not a current trust anchor. Following that link and the R3 link returned cache misses; a direct CLI request to the SM2 endpoint failed DNS. No new original bytes obtained.

The [Huawei 2025-07-16 root list](https://www.huawei.com/en/root-certification-program/root-store/huawei-trusted-sm-root-certificate-20250716) labels its values SHA-256, and the [2025-12-30 list](https://www.huawei.com/br/root-certification-program/huawei-trusted-sm-root-certificate-20251230) repeats both existing SM-root values. The [2024–2025 WebTrust materials](https://www.cpacanada.ca/api/getPDFWebTrust?attachmentId=08330740-61ae-46bb-9343-b6f4e76ca394) text reports the prior R3 audit value and provides an SM2 key identifier, but repeated text representations of the UCA Root SM2 row disagree in the middle of the purported thumbprint (including B0 versus 0C transcription). Screenshot retrieval failed. Treat that text as a lead only and retain prior claims as unconfirmed, not independent corroboration or a pin amendment. The older [English CP v1.4.5](https://assets-cdn.sheca.com/documents/unitrust-certificate-policy-en-v1.4.5.pdf) retrieved text describes separate SSL and identity-related subordinate CAs under UCA Root SM2; screenshot retrieval failed. It is not a certificate-specific present-day authorization. No policy mapping created from that text.

For the previously observed local UCA Global G2 Root, independently reran OpenSSL 3.5.5 against the installed Debian PEM and its decoded DER:

| Hash domain | Observed value |
| --- | --- |
| DER SHA-256 | 9bea11c976fe014764c1be56a6f914b5a560317abd9988393382e5161aa0493c |
| DER SM3 | ac39b9c145a58edac564f4821e81cd79d50ffd8cbfc06df39e2562e240460148 |
| Original PEM SHA-256 | de2e7b1bc7a2aed4e5866d3655d1041206c27caf376ee81bfc4012e8225e0e7c |
| Original PEM SM3 | 163d9322c6559ac924617b917a9a6bc36d69b15a6d17ae60c7d732f5ba1d3cdf |

These are distinct hash domains for the same local certificate representation, not a finding that explains either unresolved SM2 discrepancy. The new source-built offline comparison command distinguishes these domains and exact SPKI/TBS/DER encodings without accepting new acquisition hashes. See [original comparison](../ACQUISITION-ARCHIVE.md#compare-separately-pinned-certificate-originals). No raw certificates committed, new data authorization, or production release. Native tagged Go acceptance and original SM2 acquisition still pending.
