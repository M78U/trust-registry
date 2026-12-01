//go:build maintainer

package sources

import (
	"errors"

	"github.com/emmansun/gmsm/smx509"
	"github.com/M78U/trust-registry/pkg/registry"
)

// SATL acquisition leads deliberately do not infer certificate identity from
// program display names. The two original-file roles are operator assertions.
type SATLOriginalLead struct {
	ProgramLead ProgramLead `json:"programLead"`
	IssuerListingID string `json:"issuerListingId,omitempty"`
	IssuerListingURL string `json:"issuerListingURL,omitempty"`
	IssuerLabel string `json:"issuerLabel,omitempty"`
	PublishedSHA1 string `json:"publishedSHA1,omitempty"`
	PublishedSHA256 *FingerprintEvidence `json:"publishedSHA256,omitempty"`
	Route string `json:"route"`
}

type SATLOriginalPlan struct {
	SchemaVersion string `json:"schemaVersion"`
	ProgramListingURL string `json:"programListingURL"`
	ProgramStrategyURL string `json:"programStrategyURL"`
	CatalogObservedOn string `json:"catalogObservedOn"`
	Rows []SATLOriginalLead `json:"rows"`
	ExactNameLeadCount int `json:"exactNameLeadCount"`
	SHA256LeadCount int `json:"sha256LeadCount"`
	ProgramMembership string `json:"programMembership"`
	TrustStatus string `json:"trustStatus"`
}

// PlanSATLOriginals uses only fixed name associations with the existing
// validated research catalogs, never fuzzy names or cross-authority matching.
func PlanSATLOriginals() (SATLOriginalPlan, error) {
	p, err := SATL()
	if err != nil { return SATLOriginalPlan{}, err }
	s, err := SHECA()
	if err != nil { return SATLOriginalPlan{}, err }
	m, err := MultiCA()
	if err != nil { return SATLOriginalPlan{}, err }
	r := SATLOriginalPlan{SchemaVersion:"1", ProgramListingURL:p.ListingURL,
		ProgramStrategyURL:p.StrategyURL, CatalogObservedOn:p.ObservedOn,
		Rows:[]SATLOriginalLead{}, ProgramMembership:"NOT_ESTABLISHED", TrustStatus:"NOT_ESTABLISHED"}
	gdca := map[string]string{
		"gdca-r5":"gdca-trustauth-r5-root",
		"gdca-gm-sm2":"gdca-gm-sm2-root",
		"gdca-e1":"gdca-trustauth-e1-ca",
	}
	for _, e := range p.Entries {
		row := SATLOriginalLead{ProgramLead:e, Route:"RESEARCH_EXACT_ISSUER_IDENTITY"}
		switch {
		case e.ID=="sheca-g2":
			if e.Authority!="上海数字证书认证中心有限公司" || e.CandidateListingID!="uca-root-g2" {
				return SATLOriginalPlan{}, errors.New("SHECA name lead changed; review mapping")
			}
			c, err := s.Find(e.CandidateListingID)
			if err != nil || c.Label != e.Label {
				return SATLOriginalPlan{}, errors.New("SHECA issuer name lead changed")
			}
			row.IssuerListingID, row.IssuerListingURL, row.IssuerLabel = c.ID, s.RepositoryURL, c.Label
			row.PublishedSHA1 = c.PublishedSHA1
			row.Route = "MANUAL_DUAL_ORIGINALS_LEGACY_CLAIM_ONLY"
		case gdca[e.ID]!="":
			c, err := m.Find(gdca[e.ID])
			if err != nil || e.Authority!="数安时代科技股份有限公司" || c.Authority!="GDCA" || c.Label!=e.Label || c.Kind!="CERTIFICATE_NAME_LEAD" {
				return SATLOriginalPlan{}, errors.New("GDCA issuer name lead changed")
			}
			row.IssuerListingID, row.IssuerListingURL, row.IssuerLabel = c.ID, c.SourceURL, c.Label
			row.PublishedSHA256 = c.PublishedSHA256
			row.Route = "MANUAL_DUAL_ORIGINALS_NO_PUBLISHED_DIGEST"
			if row.PublishedSHA256!=nil {
				row.Route = "MANUAL_DUAL_ORIGINALS_SHA256_LEAD"
			}
		}
		if row.IssuerListingID!="" { r.ExactNameLeadCount++ }
		if row.PublishedSHA256!=nil { r.SHA256LeadCount++ }
		r.Rows=append(r.Rows,row)
	}
	return r,nil
}

type SATLOriginalMatch struct {
	SchemaVersion string `json:"schemaVersion"`
	Status string `json:"status"`
	Lead SATLOriginalLead `json:"lead"`
	Comparison CertificateComparison `json:"comparison"`
	ProgramCommonName string `json:"programCommonName"`
	IssuerCommonName string `json:"issuerCommonName"`
	DisplayNameStatus string `json:"displayNameStatus"`
	CatalogDigestStatus string `json:"catalogDigestStatus"`
	SourceRoles string `json:"sourceRoles"`
	ProgramMembership string `json:"programMembership"`
	PurposeAuthorization string `json:"purposeAuthorization"`
	RedistributionStatus string `json:"redistributionStatus"`
	TrustStatus string `json:"trustStatus"`
}

// MatchSATLOriginals requires two independently retained file pins and an
// explicit program lead. Neither file's download source is authenticated.
func MatchSATLOriginals(id string, program, issuer CertificateComparisonInput) (SATLOriginalMatch,error) {
	p,err:=PlanSATLOriginals()
	if err!=nil { return SATLOriginalMatch{},err }
	for _,lead:=range p.Rows {
		if lead.ProgramLead.ID==id { return matchSATLOriginals(lead,program,issuer) }
	}
	return SATLOriginalMatch{},errors.New("unknown SATL research lead")
}

func matchSATLOriginals(lead SATLOriginalLead, program, issuer CertificateComparisonInput) (SATLOriginalMatch,error) {
	claims:=[]string{}
	if lead.PublishedSHA256!=nil { claims=append(claims,lead.PublishedSHA256.Fingerprint) }
	c,err:=CompareCertificateOriginals([]CertificateComparisonInput{program,issuer},claims)
	if err!=nil { return SATLOriginalMatch{},err }
	r:=SATLOriginalMatch{SchemaVersion:"1",Status:"DER_DIFFERENT", Lead:lead,Comparison:c,
		DisplayNameStatus:"NAME_NOT_EXACT_MATCH",CatalogDigestStatus:"NO_PUBLISHED_DIGEST_LEAD",
		SourceRoles:"OPERATOR_ASSERTED_NOT_AUTHENTICATED",ProgramMembership:"NOT_ESTABLISHED",
		PurposeAuthorization:"NOT_ESTABLISHED",RedistributionStatus:"NOT_REVIEWED",TrustStatus:"NOT_ESTABLISHED"}
	if c.Pairs[0].SameDER { r.Status="EXACT_DER_MATCH" }
	for i,in:=range []CertificateComparisonInput{program,issuer} {
		_,der,err:=registry.ParseCertificate(in.Original)
		if err!=nil { return SATLOriginalMatch{},err }
		cert,err:=smx509.ParseCertificate(der)
		if err!=nil { return SATLOriginalMatch{},err }
		if i==0 { r.ProgramCommonName=cert.Subject.CommonName } else { r.IssuerCommonName=cert.Subject.CommonName }
	}
	if r.ProgramCommonName==lead.ProgramLead.Label && r.IssuerCommonName==lead.ProgramLead.Label {
		r.DisplayNameStatus="BOTH_COMMON_NAMES_MATCH_DISPLAY_NAME"
	}
	if lead.PublishedSHA256!=nil {
		r.CatalogDigestStatus="AT_LEAST_ONE_DER_SHA256_DIFFERS"
		if c.Members[0].DERSHA256==lead.PublishedSHA256.Fingerprint && c.Members[1].DERSHA256==lead.PublishedSHA256.Fingerprint {
			r.CatalogDigestStatus="BOTH_DER_SHA256_MATCH_PUBLISHED_LEAD"
		}
	} else if lead.PublishedSHA1!="" {
		r.CatalogDigestStatus="AT_LEAST_ONE_DER_SHA1_DIFFERS"
		if c.Members[0].DERSHA1==lead.PublishedSHA1 && c.Members[1].DERSHA1==lead.PublishedSHA1 {
			r.CatalogDigestStatus="BOTH_DER_SHA1_MATCH_LEGACY_LEAD_ONLY"
		}
	}
	return r,nil
}
