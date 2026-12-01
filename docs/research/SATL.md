# SATL document-signing research — 2026-11-27

Primary program pages: https://satl.ofd.cn/list and https://satl.ofd.cn/strategy. The program is the Suwell Approved Trust List, a document-signing trust-list initiative, not a government-wide mandatory trust store or TLS root program.

Access limitation: direct retrieval returned a JavaScript-only shell. Search-indexed copies of the official listing and strategy pages supplied selected names and policy context (index crawled approximately two weeks before observation). Therefore the embedded catalog records only seven selected name-level leads from SHECA and GDCA; it is not a live or complete snapshot. No fingerprint, downloaded certificate, membership effective date or current membership is verified.

## Research boundaries

The indexed strategy describes CA qualification evidence, CP/CPS, audit material, a document signature sample with certificate chain, and key-use/extended-key-use requirements. It also describes time-stamping conditions and removal of members. Verify the current policy version, effective dates and exact wording on the program site before using these as policy evidence.

- UCA Root G2 has the same displayed name as the SHECA listing, so record a name-only candidate reference. It is not an identity match.
- UCA Rapid Root must not be conflated with UCA Rapid SM2 Root.
- SHECA SM2 is ambiguous and is not mapped to UCA Root SM2 without exact DER SHA-256.
- GDCA names are follow-up leads for the GDCA issuer catalog; no corresponding DER fingerprints have been established.

Use `trust-registry sources satl` to view these leads offline. Obtain actual program certificates and compare exact DER SHA-256 with issuer bytes, independently review program scope, CP/CPS and redistribution, then record a distinct scoped decision if approved. Program membership, if eventually verified, is only evidence in the Registry's own governance process; no automatic import, trust authorization, seal-maker or timestamping scope inheritance.


## Original evidence acquisition priorities — 2026-12-01

Rechecked the public [listing](https://satl.ofd.cn/list) and [strategy](https://satl.ofd.cn/strategy). Direct retrieval still returns only a JavaScript shell; search-indexed text (crawled about three weeks earlier) displays the existing selected SHECA/GDCA names plus other authorities. Container curl failed DNS. No live rendered page, certificate downloads, complete list or authenticated membership was obtained. The [2024-05-15 WoTrus announcement](https://www.wotrus.com/news/wotrus/news_2024051501.html) reports three roots approved for the reader program, but the article text does not bind each approval to exact DER. Keep this as a later research lead, not a new trusted CA or a current membership assertion.

The indexed strategy's sections 1, 6, 7 and 10 describe qualification/documentary evidence, revocation/policy constraints, distinction between eligible issuing CAs and an entire root hierarchy, and member removal. In particular, an entire root hierarchy is not the appropriate scope when only some subordinate CAs satisfy the program conditions. Confirm exact live policy text, version and effective dates; collect the relevant CP/CPS, sample chain, intended usage, restrictions and historical evidence before proposing a Registry decision. No automatic electronic-seal, timestamp or seal-maker authorization.

The source-only maintainer acquisition plan joins four existing names to explicit issuer catalog leads (no fuzzy matching). Two have external SHA-256 claims, one legacy SHA-1 only, one no accepted exact digest. Three remain unresolved. Existing consumer catalog and Explorer counts are unchanged.

| SATL lead | Issuer catalog lead | Prior claim |
| --- | --- | --- |
| gdca-gm-sm2 | gdca-gm-sm2-root | SHA-256, Huawei SM root list |
| gdca-r5 | gdca-trustauth-r5-root | SHA-256, Huawei root list |
| gdca-e1 | gdca-trustauth-e1-ca | no accepted digest |
| sheca-g2 | uca-root-g2 | SHA-1 only |
| sheca-rapid, sheca-sm2, gdca-root-ca1 | unresolved | no identity mapping |

Prioritize the two SHA-256 leads, not the previously obtained UCA Global G2 Root (different name from UCA Root G2). No change to pinned archive endpoints. Build on the operator Mac with Go 1.26, from clean reviewed source:

```sh
umask 077
work="$(mktemp -d "$HOME/trust-satl.XXXXXXXX")"
go build -tags maintainer -mod=readonly -o "$work/maintainer" ./cmd/trust-registry &&
"$work/maintainer" sources monitor-satl-plan > "$work/plan.json"
```

Open the SATL listing in a normal browser, inspect the named certificate and save the exact downloadable certificate if available. A view control does not prove a download is available; if no file can be obtained, document the blocker instead. Independently obtain the issuer's certificate from the relevant CA repository. Retain the rendered listing, policy and download context privately (a rendered page saved as local input is not an authenticated HTTPS response). Keep both originals even if their DER is identical. Independently record file SHA-256 pins, not just the certificate fingerprints shown in the UI. For example for gdca-gm-sm2:

```sh
shasum -a 256 "$work/program.cer" "$work/issuer.cer"
"$work/maintainer" sources monitor-satl-match --id gdca-gm-sm2 \
  --program-sha256 REVIEWED_PROGRAM_FILE_PIN --issuer-sha256 REVIEWED_ISSUER_FILE_PIN \
  "$work/program.cer" "$work/issuer.cer" > "$work/comparison.json"
```

The comparison reuses the exact pinned original diagnostic: original pins are verified before parsing, both must be CA certificates, DER equality is separate from display-name comparison and published fingerprint match. A matching name, same DER or a matching published digest never proves program membership or authorization; file roles are operator assertions, not authenticated origins. A mismatch is an advisory report, not an import or a new acceptable fingerprint. Program eligibility/decision/evidence review remain separate. No network operation, archive mutation, new dependencies, deployment or Homebrew changes. Three tagged Go tests added, not executed here (Go 1.23.2 and DNS failure). Real SATL originals and native tagged acceptance remain open.
