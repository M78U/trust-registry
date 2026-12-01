"""Selected named fingerprint claims, not certificate identity or trust."""
import re

AUDIT = "https://www.cpacanada.ca/api/getPDFWebTrust?attachmentId=483a45bb-f3fa-4829-9a11-61ca3087c086"
HUAWEI = "https://www.huawei.com/en/root-certification-program/root-store/huawei-trusted-sm-root-certificate-20251230"
# The audit date comes from the report body, not the search index date.
# The extracted appendix text is a research transcription; page image and
# original document digest were unavailable. No source is privileged here.
AUDIT_ROWS = {
    "uca-global-g2": ("UCA Global G2 Root", (
        (13, "9bea11c976fe014764c1be56a6f914b5a560317abd9988393382e5161aa0493c", "UCA Global G2 Root"),
        (14, "c1afc65b1e813b0e6146e6aa5341681272abe9a38d59f7bd1b27b729834a0d9c", "Certum Trusted Network CA"),
    )),
    "uca-sm2": ("UCA Root SM2", (
        (4, "307c77562b1532ae5fa6e63ed597cd54a0cbcc111f3598a7ccb2e19dd1351362", "UCA Root SM2"),
    )),
    "unitrust-global-r3": ("UniTrust Global Root CA R3", (
        (53, "6a19bcc7fad2a5664f779bf143a72a2b079ac476e56facba48c352635cb4718f", "UniTrust Global Root CA R3"),
    )),
}
HUAWEI_ROWS = {
    "uca-sm2": "d066fbe23ac1e58ae5b829cc3656df11eb39a409f5206115a7f9618999381e38",
    "unitrust-global-r3": "d8dafd3daa4a3ac9eb8d09733bae918cd11f95e179b0cc7e1d13dbf6c9609c7b",
}


def compare_claims(listing_id, label, published):
    expected_label, rows = AUDIT_ROWS[listing_id]
    pin = published["fingerprint"]
    if label != expected_label or not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("research claim binding changed; inspect sources")
    claims = [{"sourceURL": AUDIT, "documentDate": "2023-04-27",
               "coverageFrom": "2022-04-01", "coverageTo": "2023-03-31",
               "appendixRow": number, "publishedSHA256": value,
               "reportedIssuerName": issuer, "scope": "HISTORICAL_WEBTRUST_CA_AUDIT",
               "evidenceMode": "RETRIEVED_TEXT_ONLY"}
              for number, value, issuer in rows]
    if listing_id in HUAWEI_ROWS:
        claims.append({"sourceURL": HUAWEI, "documentDate": "2025-12-30",
                       "publishedSHA256": HUAWEI_ROWS[listing_id],
                       "scope": "SM_ROOT_STORE", "evidenceMode": "INDEXED_TEXT_ONLY"})
    audit_pins = {value for _, value, _ in rows}
    if pin not in audit_pins:
        status = "AUDIT_NAME_MATCH_DIFFERENT_SHA256"
    elif len(audit_pins) > 1:
        status = "AUDIT_MATCH_AND_ADDITIONAL_NAME_VARIANT"
    else:
        status = "AUDIT_NAME_AND_SHA256_MATCH"
    return {"status": status, "existingAcquisitionSHA256": pin,
            "claims": claims, "reviewRequired": True,
            "identityBinding": "NAME_LEAD_ONLY", "sourceAuthentication": "NOT_ESTABLISHED",
            "trustStatus": "NOT_ESTABLISHED"}
