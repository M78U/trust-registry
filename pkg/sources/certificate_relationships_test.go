//go:build maintainer

package sources

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func issueComparisonCA(t *testing.T, name string, serial int64, key *ecdsa.PrivateKey, parentDER []byte, parentKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: at, NotAfter: at.AddDate(1, 0, 0),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	parent := template
	if parentDER != nil {
		var err error
		parent, err = x509.ParseCertificate(parentDER)
		if err != nil {
			t.Fatal(err)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPinnedComparisonCrossSignedCA(t *testing.T) {
	aKey, bKey, wrongKey := comparisonKey(t), comparisonKey(t), comparisonKey(t)
	a := issueComparisonCA(t, "CA A", 1, aKey, nil, aKey)
	b := issueComparisonCA(t, "CA B", 2, bKey, nil, bKey)
	cross := issueComparisonCA(t, "CA A", 3, aKey, b, bKey)
	wrong := issueComparisonCA(t, "CA B", 4, wrongKey, nil, wrongKey)
	r, err := CompareCertificateOriginals([]CertificateComparisonInput{
		comparisonInput(a), comparisonInput(b), comparisonInput(cross), comparisonInput(wrong),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.TrustStatus != "NOT_ESTABLISHED" || r.IssuerGraph.TrustStatus != "NOT_ESTABLISHED" || len(r.IssuerGraph.Nodes) != 4 {
		t.Fatal(r.IssuerGraph)
	}
	var variant, matched, rejected, selfA, crossNotSelf bool
	for _, pair := range r.Pairs {
		if pair.First == 1 && pair.Second == 3 {
			variant = pair.VariantStatus == "SAME_SUBJECT_SPKI_DIFFERENT_ISSUER_DN" && !pair.SameDER
		}
	}
	for _, edge := range r.IssuerGraph.Edges {
		if edge.ChildSHA256 != intakeHash(cross) {
			continue
		}
		switch edge.IssuerSHA256 {
		case intakeHash(b):
			matched = edge.DirectIssuerStatus == "MATCHED" && edge.SignatureStatus == "VERIFIED"
		case intakeHash(wrong):
			rejected = edge.IssuerDNMatch && edge.DirectIssuerStatus == "NOT_ESTABLISHED" && edge.SignatureStatus == "NOT_VERIFIED"
		}
	}
	for _, node := range r.IssuerGraph.Nodes {
		if node.InInventory {
			t.Fatal("private original marked as stored inventory")
		}
		switch node.Certificate.FingerprintSHA256 {
		case intakeHash(a):
			selfA = node.SelfIssued && node.SelfSignatureStatus == "VERIFIED"
		case intakeHash(cross):
			crossNotSelf = !node.SelfIssued && node.MatchedIssuerCount == 1
		}
	}
	if !variant || !matched || !rejected || !selfA || !crossNotSelf {
		t.Fatal("missing variant or issuer evidence", r.Pairs, r.IssuerGraph)
	}
}

func TestPinnedComparisonDeduplicatesOnlyGraphDER(t *testing.T) {
	key := comparisonKey(t)
	der := issueComparisonCA(t, "CA A", 1, key, nil, key)
	wrapped := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	r, err := CompareCertificateOriginals([]CertificateComparisonInput{comparisonInput(der), comparisonInput(wrapped)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Members) != 2 || len(r.Pairs) != 1 || r.Pairs[0].VariantStatus != "IDENTICAL_DER" || r.Pairs[0].SameOriginal ||
		len(r.IssuerGraph.Nodes) != 1 || len(r.IssuerGraph.Edges) != 0 {
		t.Fatal(r)
	}
}

func TestComparisonVariantLabels(t *testing.T) {
	for _, tt := range []struct {
		pair ComparisonPair
		want string
	}{
		{ComparisonPair{SameSubjectEncoding: true, SameSPKIEncoding: true, SameIssuerEncoding: true}, "SAME_SUBJECT_SPKI_SAME_ISSUER_DN_DIFFERENT_DER"},
		{ComparisonPair{SameSubjectEncoding: true}, "SAME_SUBJECT_DIFFERENT_SPKI_ENCODING"},
		{ComparisonPair{SameSPKIEncoding: true}, "SAME_SPKI_DIFFERENT_SUBJECT_ENCODING"},
		{ComparisonPair{}, "DISTINCT_SUBJECT_AND_SPKI_ENCODING"},
	} {
		if got := comparisonVariant(tt.pair); got != tt.want {
			t.Fatalf("got %s; want %s", got, tt.want)
		}
	}
}
