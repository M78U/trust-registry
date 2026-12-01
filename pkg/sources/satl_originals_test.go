//go:build maintainer

package sources

import (
	"encoding/pem"
	"strings"
	"testing"
)

func TestSATLOriginalPlanSelectedMappings(t *testing.T) {
	p,err:=PlanSATLOriginals()
	if err!=nil { t.Fatal(err) }
	if len(p.Rows)!=7 || p.ExactNameLeadCount!=4 || p.SHA256LeadCount!=2 || p.ProgramMembership!="NOT_ESTABLISHED" || p.TrustStatus!="NOT_ESTABLISHED" { t.Fatal(p) }
	for _,r:=range p.Rows {
		switch r.ProgramLead.ID {
		case "sheca-g2":
			if r.IssuerListingID!="uca-root-g2" || r.PublishedSHA1=="" || r.PublishedSHA256!=nil { t.Fatal(r) }
		case "gdca-r5","gdca-gm-sm2":
			if r.PublishedSHA256==nil || r.IssuerLabel!=r.ProgramLead.Label { t.Fatal(r) }
		case "gdca-e1":
			if r.IssuerListingID!="gdca-trustauth-e1-ca" || r.PublishedSHA256!=nil { t.Fatal(r) }
		default:
			if r.IssuerListingID!="" || r.PublishedSHA256!=nil || r.PublishedSHA1!="" { t.Fatal(r) }
		}
	}
}

func TestSATLOriginalMatchKeepsIdentityAndScopeSeparate(t *testing.T) {
	key:=comparisonKey(t)
	der:=comparisonFixture(t,key,1,true)
	p:=pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der})
	r,err:=MatchSATLOriginals("gdca-r5",comparisonInput(p),comparisonInput(der))
	if err!=nil { t.Fatal(err) }
	if r.Status!="EXACT_DER_MATCH" || r.DisplayNameStatus!="NAME_NOT_EXACT_MATCH" || r.CatalogDigestStatus!="AT_LEAST_ONE_DER_SHA256_DIFFERS" || r.ProgramMembership!="NOT_ESTABLISHED" || r.TrustStatus!="NOT_ESTABLISHED" { t.Fatal(r) }
	lead:=SATLOriginalLead{ProgramLead:ProgramLead{Label:"Synthetic comparison CA"},PublishedSHA256:&FingerprintEvidence{Fingerprint:intakeHash(der)}}
	r,err=matchSATLOriginals(lead,comparisonInput(p),comparisonInput(der))
	if err!=nil { t.Fatal(err) }
	if r.DisplayNameStatus!="BOTH_COMMON_NAMES_MATCH_DISPLAY_NAME" || r.CatalogDigestStatus!="BOTH_DER_SHA256_MATCH_PUBLISHED_LEAD" || r.PurposeAuthorization!="NOT_ESTABLISHED" { t.Fatal(r) }
	other:=comparisonFixture(t,key,2,true)
	r,err=matchSATLOriginals(lead,comparisonInput(der),comparisonInput(other))
	if err!=nil || r.Status!="DER_DIFFERENT" || r.CatalogDigestStatus!="AT_LEAST_ONE_DER_SHA256_DIFFERS" { t.Fatal(r,err) }
}

func TestSATLOriginalMatchRejectsWrongPins(t *testing.T) {
	der:=comparisonFixture(t,comparisonKey(t),1,true)
	in:=comparisonInput(der)
	bad:=in
	bad.OriginalSHA256=strings.Repeat("0",64)
	if _,err:=MatchSATLOriginals("gdca-r5",in,bad);err==nil { t.Fatal("wrong pin accepted") }
	if _,err:=MatchSATLOriginals("not-a-lead",in,in);err==nil { t.Fatal("unknown lead accepted") }
}
