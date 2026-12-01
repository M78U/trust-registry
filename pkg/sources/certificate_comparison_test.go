//go:build maintainer

package sources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func comparisonFixture(t *testing.T, key *ecdsa.PrivateKey, serial int64, ca bool) []byte {
	t.Helper()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Synthetic comparison CA"},
		NotBefore: at, NotAfter: at.AddDate(1,0,0), BasicConstraintsValid: true,
		IsCA: ca, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func comparisonKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func comparisonInput(b []byte) CertificateComparisonInput {
	return CertificateComparisonInput{Original: b, OriginalSHA256: intakeHash(b)}
}

func TestComparisonSeparatesContainersAndCertificateVariants(t *testing.T) {
	key := comparisonKey(t)
	a := comparisonFixture(t,key,1,true)
	p := pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE", Bytes:a})
	b := comparisonFixture(t,key,2,true)
	c := comparisonFixture(t,comparisonKey(t),3,true)
	r,err := CompareCertificateOriginals([]CertificateComparisonInput{comparisonInput(a),comparisonInput(p),comparisonInput(b),comparisonInput(c)}, []string{intakeHash(a),comparisonSM3(a),intakeHash(p)})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Pairs)!=6 || len(r.Members)!=4 || r.TrustStatus!="NOT_ESTABLISHED" {
		t.Fatal(r)
	}
	pair := r.Pairs[0]
	if pair.SameOriginal || !pair.SameDER || !pair.SameSPKIEncoding || !pair.SameTBS || !pair.SameSerial {
		t.Fatal(pair)
	}
	pair = r.Pairs[1]
	if pair.SameDER || !pair.SameSPKIEncoding || pair.SameTBS || !pair.SameSubjectEncoding || pair.SameSerial {
		t.Fatal(pair)
	}
	pair = r.Pairs[3]
	if pair.SameDER || pair.SameSPKIEncoding || !pair.SameSubjectEncoding {
		t.Fatal(pair)
	}
	if got := strings.Join(r.Members[1].ClaimMatches[0].Fields,","); got!="derSHA256" {
		t.Fatal(got)
	}
	if got := strings.Join(r.Members[1].ClaimMatches[1].Fields,","); got!="derSM3" {
		t.Fatal(got)
	}
	if got := strings.Join(r.Members[1].ClaimMatches[2].Fields,","); got!="originalSHA256" {
		t.Fatal(got)
	}
	if r.Members[0].Analysis.SelfSignatureStatus!="VERIFIED" {
		t.Fatal(r.Members[0].Analysis)
	}
}

func TestComparisonRejectsWrongPinsAndNonCA(t *testing.T) {
	key := comparisonKey(t)
	a := comparisonFixture(t,key,1,true)
	input := comparisonInput(a)
	bad := input
	bad.OriginalSHA256 = strings.Repeat("0",64)
	for _, inputs := range [][]CertificateComparisonInput{
		nil, {input,bad}, {comparisonInput([]byte("invalid"))},
		{comparisonInput(comparisonFixture(t,key,2,false))},
		{input,input,input,input,input},
	} {
		if _,err:=CompareCertificateOriginals(inputs,nil);err==nil {
			t.Fatal("invalid input accepted")
		}
	}
	for _, claims:=range [][]string{{"invalid"},{input.OriginalSHA256,input.OriginalSHA256}} {
		if _,err:=CompareCertificateOriginals([]CertificateComparisonInput{input},claims);err==nil {
			t.Fatal("invalid claims accepted")
		}
	}
}

func TestComparisonSM3KnownVector(t *testing.T) {
	if got:=comparisonSM3([]byte("abc"));got!="66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0" {
		t.Fatal(got)
	}
}
