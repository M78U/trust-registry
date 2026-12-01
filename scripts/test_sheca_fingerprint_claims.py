import unittest
from sheca_fingerprint_claims import compare_claims, AUDIT_ROWS, HUAWEI_ROWS


class ClaimsTest(unittest.TestCase):
    def test_sm_name_matches_are_not_identity(self):
        for listing_id, pin in HUAWEI_ROWS.items():
            r = compare_claims(listing_id, AUDIT_ROWS[listing_id][0], {"fingerprint": pin})
            self.assertEqual(r["status"], "AUDIT_NAME_MATCH_DIFFERENT_SHA256")
            self.assertEqual(r["existingAcquisitionSHA256"], pin)
            self.assertEqual(len({c["publishedSHA256"] for c in r["claims"]}), 2)
            self.assertTrue(r["reviewRequired"])
            self.assertEqual(r["trustStatus"], "NOT_ESTABLISHED")

    def test_g2_variants_not_collapsed(self):
        label, rows = AUDIT_ROWS["uca-global-g2"]
        r = compare_claims("uca-global-g2", label, {"fingerprint": rows[0][1]})
        self.assertEqual(r["status"], "AUDIT_MATCH_AND_ADDITIONAL_NAME_VARIANT")
        self.assertNotEqual(r["claims"][0]["reportedIssuerName"], r["claims"][1]["reportedIssuerName"])
        self.assertEqual(r["identityBinding"], "NAME_LEAD_ONLY")

    def test_changed_binding_refused(self):
        with self.assertRaises(ValueError):
            compare_claims("uca-sm2", "Changed", {"fingerprint": HUAWEI_ROWS["uca-sm2"]})
        with self.assertRaises(ValueError):
            compare_claims("uca-sm2", "UCA Root SM2", {"fingerprint": "invalid"})


if __name__ == "__main__":
    unittest.main()
