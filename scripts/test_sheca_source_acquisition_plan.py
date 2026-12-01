import datetime as dt
from html import escape
import json
import unittest

from sheca_source_acquisition_plan import DIRECT, ENDPOINTS, plan
from sheca_source_acceptance import DEFAULT_BASELINE
from sheca_source_adapter import HEADER, SECTIONS, MONTHS
from test_sheca_source_adapter import wrap, table


class OfficialAcquisitionPlanTest(unittest.TestCase):
    def setUp(self):
        self.baseline = DEFAULT_BASELINE.read_bytes()
        self.endpoints = ENDPOINTS.read_bytes()
        self.entries = {e["id"]: e for e in json.loads(self.baseline)["entries"]}

    def page(self, omit=None, altered=None, duplicate=None):
        h = list(SECTIONS)
        def row(e, href, suffix=""):
            d = dt.date.fromisoformat(e["publishedValidUntil"])
            month = next(name for name, n in MONTHS.items() if n == d.month)
            fields = (e["label"]+suffix, e["publishedSHA1"], f"{month} {d.day}, {d.year}")
            return "<tr>"+"".join("<td>"+escape(v)+"</td>" for v in fields)+'<td><a href="'+escape(href, quote=True)+'">PEM</a></td></tr>'
        root = "<h3>"+h[0]+"</h3><table><tr>"+"".join("<th>"+v+"</th>" for v in HEADER)+"</tr>"
        for key, url in DIRECT.items():
            if key != omit:
                root += row(self.entries[key], altered if key == "uca-sm2" and altered is not None else url)
                if key == duplicate:
                    root += row(self.entries[key], url, " alias")
        return root+"</table>"+table(h[1], [("Synthetic CA", "a"*40)])+table(h[2], [("Synthetic old", "b"*40)])

    def check(self, html):
        return plan(*wrap(html), self.baseline, self.endpoints)

    def test_exact_official_leads_use_actual_baseline(self):
        r = self.check(self.page())
        self.assertEqual(r["manualLeadCount"], 3)
        self.assertEqual({x["listingId"]: x["officialDownloadURL"] for x in r["rows"]}, DIRECT)
        self.assertEqual(r["fetchOperations"], 0)
        self.assertEqual(r["trustStatus"], "NOT_ESTABLISHED")
        self.assertFalse(r["liveProfileAccepted"])
        self.assertEqual(r["auditNameDifferentSHA256Count"], 2)
        self.assertEqual({x["listingId"]: x["crossSourceFingerprintReview"]["status"] for x in r["rows"]}, {
            "uca-global-g2": "AUDIT_MATCH_AND_ADDITIONAL_NAME_VARIANT",
            "uca-sm2": "AUDIT_NAME_MATCH_DIFFERENT_SHA256",
            "unitrust-global-r3": "AUDIT_NAME_MATCH_DIFFERENT_SHA256"})
        for row in r["rows"]:
            self.assertEqual(row["crossSourceFingerprintReview"]["existingAcquisitionSHA256"], row["externalPublishedSHA256"]["fingerprint"])
            self.assertTrue(row["crossSourceFingerprintReview"]["reviewRequired"])

    def test_missing_ambiguous_and_changed_fields(self):
        r = self.check(self.page(omit="uca-global-g2", duplicate="unitrust-global-r3"))
        self.assertEqual(r["manualLeadCount"], 1)
        self.assertEqual({x["listingId"]: x["status"] for x in r["rows"]}, {
            "uca-global-g2": "PUBLISHED_CLAIM_NOT_OBSERVED", "uca-sm2": "MANUAL_ACQUISITION_LEAD",
            "unitrust-global-r3": "AMBIGUOUS_PUBLISHED_SHA1"})
        r = self.check(self.page().replace("UCA Root SM2", "Changed label"))
        self.assertEqual(r["manualLeadCount"], 2)
        self.assertIsNone(next(x for x in r["rows"] if x["listingId"] == "uca-sm2")["officialDownloadURL"])

    def test_wrong_hrefs_do_not_become_download_routes(self):
        for href in ("https://example.invalid/uca-root-sm2.cer", "https://www.sheca.com/repository/certs/uca-root-sm2.cer?x=1", "javascript:alert(1)"):
            r = self.check(self.page(altered=href))
            sm2 = next(x for x in r["rows"] if x["listingId"] == "uca-sm2")
            self.assertEqual(sm2["status"], "OFFICIAL_LINK_NOT_EXACT_MATCH")
            self.assertIsNone(sm2["officialDownloadURL"])
        self.assertEqual(self.check(self.page(altered="/repository/certs/uca-root-sm2.cer"))["manualLeadCount"], 3)

    def test_wrong_pin_rejected(self):
        data, _ = wrap(self.page())
        with self.assertRaises(ValueError):
            plan(data, "0"*64, self.baseline, self.endpoints)


if __name__ == "__main__":
    unittest.main()
