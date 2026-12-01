//go:build maintainer

package sources

import (
	"crypto/x509/pkix"
	"encoding/asn1"
)

// CAPurposeExtension is an observation of the original encoded extension,
// not a statement about the CA's authorized use.
type CAPurposeExtension struct {
	OID string `json:"oid"`
	Critical bool `json:"critical"`
	ValueSHA256 string `json:"valueSHA256"`
	Status string `json:"status"`
	AssertedOIDs []string `json:"assertedOids"`
	KeyUsageBits []int `json:"keyUsageBits"`
}

type CAPurposeEvidence struct {
	Extensions []CAPurposeExtension `json:"extensions"`
	KeyUsagePresence string `json:"keyUsagePresence"`
	ExtendedKeyUsagePresence string `json:"extendedKeyUsagePresence"`
	CertificatePoliciesPresence string `json:"certificatePoliciesPresence"`
	PurposeAuthorization string `json:"purposeAuthorization"`
}

// ExtractCAPurposeEvidence records all extension OIDs and criticality and
// decodes selected usage assertions. Absence, an unknown OID, or a parsed
// assertion is never a policy decision. Policy qualifiers are not interpreted.
func ExtractCAPurposeEvidence(extensions []pkix.Extension) CAPurposeEvidence {
	r := CAPurposeEvidence{
		Extensions: []CAPurposeExtension{},
		KeyUsagePresence: "ABSENT", ExtendedKeyUsagePresence: "ABSENT",
		CertificatePoliciesPresence: "ABSENT", PurposeAuthorization: "NOT_ESTABLISHED",
	}
	for _, ext := range extensions {
		e := CAPurposeExtension{
			OID: ext.Id.String(), Critical: ext.Critical,
			ValueSHA256: intakeHash(ext.Value), Status: "NOT_INTERPRETED",
			AssertedOIDs: []string{}, KeyUsageBits: []int{},
		}
		var presence *string
		switch e.OID {
		case "2.5.29.15":
			presence = &r.KeyUsagePresence
			e.Status = "DECODE_FAILED"
			var bits asn1.BitString
			if rest, err := asn1.Unmarshal(ext.Value, &bits); err == nil && len(rest) == 0 && bits.BitLength > 0 && bits.BitLength <= 9 {
				for i := 0; i < bits.BitLength; i++ {
					if bits.At(i) == 1 {
						e.KeyUsageBits = append(e.KeyUsageBits, i)
					}
				}
				if len(e.KeyUsageBits) > 0 {
					e.Status = "DECODED"
				}
			}
		case "2.5.29.37":
			presence = &r.ExtendedKeyUsagePresence
			e.Status = "DECODE_FAILED"
			var oids []asn1.ObjectIdentifier
			if rest, err := asn1.Unmarshal(ext.Value, &oids); err == nil && len(rest) == 0 && len(oids) > 0 {
				for _, oid := range oids {
					e.AssertedOIDs = append(e.AssertedOIDs, oid.String())
				}
				e.Status = "DECODED"
			}
		case "2.5.29.32":
			presence = &r.CertificatePoliciesPresence
			e.Status = "DECODE_FAILED"
			var policies []struct {
				ID asn1.ObjectIdentifier
				Qualifiers asn1.RawValue `asn1:"optional"`
			}
			if rest, err := asn1.Unmarshal(ext.Value, &policies); err == nil && len(rest) == 0 && len(policies) > 0 {
				for _, policy := range policies {
					e.AssertedOIDs = append(e.AssertedOIDs, policy.ID.String())
				}
				e.Status = "OIDS_EXTRACTED_QUALIFIERS_NOT_INTERPRETED"
			}
		}
		if presence != nil {
			if *presence == "ABSENT" {
				*presence = "PRESENT"
			} else {
				*presence = "DUPLICATE"
			}
		}
		r.Extensions = append(r.Extensions, e)
	}
	return r
}
