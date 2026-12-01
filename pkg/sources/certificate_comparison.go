//go:build maintainer

package sources

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"errors"

	"github.com/M78U/trust-registry/pkg/registry"
	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/smx509"
)

// CertificateComparisonInput is a local file observation, not a source identity.
type CertificateComparisonInput struct {
	Original []byte
	OriginalSHA256 string
}

type ComparisonDigestMatch struct {
	Claim string `json:"claim"`
	Fields []string `json:"fields"`
}

type ComparisonMember struct {
	Index int `json:"index"`
	OriginalBytes int `json:"originalBytes"`
	DERBytes int `json:"derBytes"`
	OriginalSHA256 string `json:"originalSHA256"`
	OriginalSM3 string `json:"originalSM3"`
	DERSHA1 string `json:"derSHA1"`
	DERSHA256 string `json:"derSHA256"`
	DERSM3 string `json:"derSM3"`
	SPKISHA256 string `json:"spkiSHA256"`
	TBSSHA256 string `json:"tbsSHA256"`
	Certificate registry.CertificateRecord `json:"certificate"`
	Analysis CertificateAnalysis `json:"analysis"`
	PurposeEvidence CAPurposeEvidence `json:"purposeEvidence"`
	ClaimMatches []ComparisonDigestMatch `json:"claimMatches"`
}

type ComparisonPair struct {
	First int `json:"first"`
	Second int `json:"second"`
	SameOriginal bool `json:"sameOriginal"`
	SameDER bool `json:"sameDER"`
	SameSPKIEncoding bool `json:"sameSPKIEncoding"`
	SameTBS bool `json:"sameTBS"`
	SameSubjectEncoding bool `json:"sameSubjectEncoding"`
	SameIssuerEncoding bool `json:"sameIssuerEncoding"`
	SameSerial bool `json:"sameSerial"`
	VariantStatus string `json:"variantStatus"`
}

type CertificateComparison struct {
	SchemaVersion string `json:"schemaVersion"`
	Status string `json:"status"`
	Members []ComparisonMember `json:"members"`
	Pairs []ComparisonPair `json:"pairs"`
	IssuerGraph registry.RelationshipGraph `json:"issuerGraph"`
	SourceAuthentication string `json:"sourceAuthentication"`
	PurposeAuthorization string `json:"purposeAuthorization"`
	TrustStatus string `json:"trustStatus"`
}

// comparisonVariant describes encoded identity only. Different issuer names
// are a research lead, not proof of cross-signing.
func comparisonVariant(p ComparisonPair) string {
	switch {
	case p.SameDER:
		return "IDENTICAL_DER"
	case p.SameSubjectEncoding && p.SameSPKIEncoding && !p.SameIssuerEncoding:
		return "SAME_SUBJECT_SPKI_DIFFERENT_ISSUER_DN"
	case p.SameSubjectEncoding && p.SameSPKIEncoding:
		return "SAME_SUBJECT_SPKI_SAME_ISSUER_DN_DIFFERENT_DER"
	case p.SameSubjectEncoding:
		return "SAME_SUBJECT_DIFFERENT_SPKI_ENCODING"
	case p.SameSPKIEncoding:
		return "SAME_SPKI_DIFFERENT_SUBJECT_ENCODING"
	default:
		return "DISTINCT_SUBJECT_AND_SPKI_ENCODING"
	}
}

func comparisonSM3(b []byte) string {
	h := sm3.New()
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// CompareCertificateOriginals compares 1–4 explicitly pinned CA files and
// up to eight distinct 256-bit digest claims. Claim matches are diagnostic
// only, including when a value matches a different hash domain or algorithm.
func CompareCertificateOriginals(inputs []CertificateComparisonInput, claims []string) (CertificateComparison, error) {
	if len(inputs) < 1 || len(inputs) > 4 || len(claims) > 8 {
		return CertificateComparison{}, errors.New("one to four pinned CA originals and at most eight claims required")
	}
	seen := map[string]bool{}
	for _, claim := range claims {
		if !sha256Pattern.MatchString(claim) || seen[claim] {
			return CertificateComparison{}, errors.New("distinct lowercase 64-hex digest claims required")
		}
		seen[claim] = true
	}
	for _, in := range inputs {
		if len(in.Original) == 0 || len(in.Original) > registry.MaxCertificateInput ||
			!sha256Pattern.MatchString(in.OriginalSHA256) || intakeHash(in.Original) != in.OriginalSHA256 {
			return CertificateComparison{}, errors.New("original size or independent SHA-256 pin mismatch")
		}
	}
	result := CertificateComparison{
		SchemaVersion: "1", Status: "LOCAL_COMPARISON_REVIEW_REQUIRED",
		Members: []ComparisonMember{}, Pairs: []ComparisonPair{},
		SourceAuthentication: "NOT_ESTABLISHED", PurposeAuthorization: "NOT_ESTABLISHED",
		TrustStatus: "NOT_ESTABLISHED",
	}
	type parsed struct {
		der, spki, tbs, subject, issuer []byte
		serial string
	}
	parsedInputs := make([]parsed, 0, len(inputs))
	for i, in := range inputs {
		record, der, err := registry.ParseCertificate(in.Original)
		if err != nil || !record.IsCA {
			return CertificateComparison{}, errors.New("valid CA certificate required for comparison")
		}
		cert, err := smx509.ParseCertificate(der)
		if err != nil {
			return CertificateComparison{}, err
		}
		analysis, err := analyze(der)
		if err != nil {
			return CertificateComparison{}, err
		}
		legacy := sha1.Sum(der)
		m := ComparisonMember{
			Index: i+1, OriginalBytes: len(in.Original), DERBytes: len(der),
			OriginalSHA256: in.OriginalSHA256, OriginalSM3: comparisonSM3(in.Original),
			DERSHA1: hex.EncodeToString(legacy[:]), DERSHA256: record.FingerprintSHA256,
			DERSM3: comparisonSM3(der), SPKISHA256: intakeHash(cert.RawSubjectPublicKeyInfo),
			TBSSHA256: intakeHash(cert.RawTBSCertificate), Certificate: record, Analysis: analysis,
			PurposeEvidence: ExtractCAPurposeEvidence(cert.Extensions),
			ClaimMatches: []ComparisonDigestMatch{},
		}
		fields := []struct{name, value string}{
			{"originalSHA256", m.OriginalSHA256}, {"originalSM3", m.OriginalSM3},
			{"derSHA256", m.DERSHA256}, {"derSM3", m.DERSM3},
			{"spkiSHA256", m.SPKISHA256}, {"tbsSHA256", m.TBSSHA256},
		}
		for _, claim := range claims {
			match := ComparisonDigestMatch{Claim: claim, Fields: []string{}}
			for _, field := range fields {
				if claim == field.value {
					match.Fields = append(match.Fields, field.name)
				}
			}
			m.ClaimMatches = append(m.ClaimMatches, match)
		}
		for j, prior := range parsedInputs {
			pair := ComparisonPair{
				First: j+1, Second: i+1,
				SameOriginal: bytes.Equal(inputs[j].Original, in.Original),
				SameDER: bytes.Equal(prior.der, der),
				SameSPKIEncoding: bytes.Equal(prior.spki, cert.RawSubjectPublicKeyInfo),
				SameTBS: bytes.Equal(prior.tbs, cert.RawTBSCertificate),
				SameSubjectEncoding: bytes.Equal(prior.subject, cert.RawSubject),
				SameIssuerEncoding: bytes.Equal(prior.issuer, cert.RawIssuer),
				SameSerial: prior.serial == record.SerialNumber,
			}
			pair.VariantStatus = comparisonVariant(pair)
			result.Pairs = append(result.Pairs, pair)
		}
		parsedInputs = append(parsedInputs, parsed{der, cert.RawSubjectPublicKeyInfo,
			cert.RawTBSCertificate, cert.RawSubject, cert.RawIssuer, record.SerialNumber})
		result.Members = append(result.Members, m)
	}
	// Reuse the same direct issuer evidence engine as registry discovery.
	// All originals have passed their independent file pins and CA parsing.
	originals := make([][]byte, 0, len(inputs))
	for _, in := range inputs {
		originals = append(originals, in.Original)
	}
	graph, err := registry.ResearchGraph(originals)
	if err != nil {
		return CertificateComparison{}, err
	}
	result.IssuerGraph = graph
	return result, nil
}
