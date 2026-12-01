//go:build maintainer

package sources

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"reflect"
	"testing"
)

func TestCAPurposeEvidencePreservesAssertionsAndUnknownExtensions(t *testing.T) {
	marshal := func(v any) []byte {
		t.Helper()
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	eku := asn1.ObjectIdentifier{1, 2, 3, 4, 5}
	policy := asn1.ObjectIdentifier{1, 2, 3, 4, 6}
	extensions := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: marshal(asn1.BitString{Bytes: []byte{0x86}, BitLength: 7})},
		{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: marshal([]asn1.ObjectIdentifier{eku})},
		{Id: asn1.ObjectIdentifier{2, 5, 29, 32}, Value: marshal([]struct{ ID asn1.ObjectIdentifier }{{policy}})},
		{Id: asn1.ObjectIdentifier{1, 2, 3, 9}, Critical: true, Value: []byte{5, 0}},
	}
	r := ExtractCAPurposeEvidence(extensions)
	if r.PurposeAuthorization != "NOT_ESTABLISHED" || r.KeyUsagePresence != "PRESENT" || r.ExtendedKeyUsagePresence != "PRESENT" || r.CertificatePoliciesPresence != "PRESENT" || len(r.Extensions) != 4 {
		t.Fatal(r)
	}
	if e := r.Extensions[0]; e.Status != "DECODED" || !e.Critical || !reflect.DeepEqual(e.KeyUsageBits, []int{0, 5, 6}) {
		t.Fatal(e)
	}
	if e := r.Extensions[1]; e.Status != "DECODED" || !reflect.DeepEqual(e.AssertedOIDs, []string{eku.String()}) {
		t.Fatal(e)
	}
	if e := r.Extensions[2]; e.Status != "OIDS_EXTRACTED_QUALIFIERS_NOT_INTERPRETED" || !reflect.DeepEqual(e.AssertedOIDs, []string{policy.String()}) {
		t.Fatal(e)
	}
	if e := r.Extensions[3]; e.Status != "NOT_INTERPRETED" || !e.Critical || e.ValueSHA256 != intakeHash(extensions[3].Value) {
		t.Fatal(e)
	}
}

func TestCAPurposeEvidenceAbsenceMalformedAndDuplicate(t *testing.T) {
	r := ExtractCAPurposeEvidence(nil)
	if r.KeyUsagePresence != "ABSENT" || r.ExtendedKeyUsagePresence != "ABSENT" || r.CertificatePoliciesPresence != "ABSENT" {
		t.Fatal(r)
	}
	bad := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x00}}
	r = ExtractCAPurposeEvidence([]pkix.Extension{bad, bad})
	if r.ExtendedKeyUsagePresence != "DUPLICATE" || r.PurposeAuthorization != "NOT_ESTABLISHED" || r.Extensions[0].Status != "DECODE_FAILED" || r.Extensions[1].Status != "DECODE_FAILED" {
		t.Fatal(r)
	}
}

func TestComparisonIncludesCAPurposeEvidence(t *testing.T) {
	der := comparisonFixture(t, comparisonKey(t), 42, true)
	r, err := CompareCertificateOriginals([]CertificateComparisonInput{comparisonInput(der)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := r.Members[0].PurposeEvidence
	if e.KeyUsagePresence != "PRESENT" || e.ExtendedKeyUsagePresence != "ABSENT" || e.PurposeAuthorization != "NOT_ESTABLISHED" {
		t.Fatal(e)
	}
	found := false
	for _, ext := range e.Extensions {
		if ext.OID == "2.5.29.15" && ext.Status == "DECODED" && reflect.DeepEqual(ext.KeyUsageBits, []int{5}) {
			found = true
		}
	}
	if !found {
		t.Fatal(e)
	}
}
