//go:build maintainer

package review

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func purposeFixture(t *testing.T) ([]byte, PurposeManifest, string, time.Time) {
	t.Helper()
	raw, at := reviewFixture(t)
	d, err := Plan(raw)
	if err != nil { t.Fatal(err) }
	m := PurposeManifest{SchemaVersion:"1", SnapshotSHA256:digest(raw)}
	for _, row := range d.Reviews {
		if row.Requirement.Kind == "POLICY_SCOPE" { m.RequirementID = row.Requirement.ID; break }
	}
	if m.RequirementID == "" { t.Fatal("no scope task") }
	dir := t.TempDir()
	h, err := EvidenceArtifact(dir, []byte("synthetic combined CP and CPS"))
	if err != nil { t.Fatal(err) }
	m.Documents = []PurposeDocument{
		{Kind:"CP", SHA256:h, SourceURL:"https://example.org/cp-cps", Title:"Synthetic CP/CPS", Version:"1", ObservedAt:at.Add(-time.Hour), Locator:"Section 1", ScopeNote:"Synthetic policy claim"},
		{Kind:"CPS", SHA256:h, SourceURL:"https://example.org/cp-cps", Title:"Synthetic CP/CPS", Version:"1", ObservedAt:at.Add(-time.Hour), Locator:"Section 2", ScopeNote:"Synthetic practice claim"},
	}
	return raw, m, dir, at
}

func checkPurposeFixture(t *testing.T, raw []byte, m PurposeManifest, dir string, at time.Time) (PurposeEvidenceReport,error) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil { t.Fatal(err) }
	return CheckPurposeEvidence(raw,b,digest(raw),digest(b),dir,at)
}

func TestPurposeEvidenceExactTaskAndCachedArtifacts(t *testing.T) {
	raw,m,dir,at := purposeFixture(t)
	r,err := checkPurposeFixture(t,raw,m,dir,at)
	if err != nil { t.Fatal(err) }
	if r.Requirement.ID != m.RequirementID || r.Requirement.Kind != "POLICY_SCOPE" ||
		r.Requirement.CertificateSHA256 == "" || r.Requirement.PolicySHA256 == "" ||
		r.MatchedDocuments != 2 || r.ArtifactFilesRead != 1 || r.DistinctArtifactDigests != 1 ||
		r.Status != "ARTIFACT_BYTES_MATCHED_HUMAN_REVIEW_REQUIRED" || r.PurposeAuthorization != "NOT_ESTABLISHED" ||
		r.ProgramMembership != "NOT_ESTABLISHED" || r.SourceAuthentication != "NOT_ESTABLISHED" || r.ReleaseAuthorized || r.TrustStatus != "NOT_ESTABLISHED" {
		t.Fatal(r)
	}
	if err := os.WriteFile(filepath.Join(dir,m.Documents[0].SHA256+".evidence"),[]byte("tampered"),0600); err != nil { t.Fatal(err) }
	r,err = checkPurposeFixture(t,raw,m,dir,at)
	if err != nil || r.Status != "ARTIFACTS_INCOMPLETE_HUMAN_REVIEW_REQUIRED" ||
		r.ArtifactFilesRead != 1 || r.MatchedDocuments != 0 || r.Documents[0].ArtifactStatus != "HASH_MISMATCH" || r.Documents[1].ArtifactStatus != "HASH_MISMATCH" {
		t.Fatal(r,err)
	}
	if err := os.Remove(filepath.Join(dir,m.Documents[0].SHA256+".evidence")); err != nil { t.Fatal(err) }
	r,err = checkPurposeFixture(t,raw,m,dir,at)
	if err != nil || r.ArtifactFilesRead != 0 || r.Documents[0].ArtifactStatus != "FILE_MISSING" { t.Fatal(r,err) }
}

func TestPurposeEvidenceRejectsWrongPinsTaskAndMetadata(t *testing.T) {
	raw,m,dir,at := purposeFixture(t)
	b,err := json.Marshal(m)
	if err != nil { t.Fatal(err) }
	bad := strings.Repeat("0",64)
	if _,err:=CheckPurposeEvidence(raw,b,bad,digest(b),dir,at);err==nil { t.Fatal("wrong snapshot pin") }
	if _,err:=CheckPurposeEvidence(raw,b,digest(raw),bad,dir,at);err==nil { t.Fatal("wrong manifest pin") }
	d,err := Plan(raw)
	if err != nil { t.Fatal(err) }
	other := ""
	for _,v:=range d.Reviews { if v.Requirement.Kind=="SOURCE_IDENTITY" { other=v.Requirement.ID;break } }
	for _,mutate := range []func(*PurposeManifest){
		func(v *PurposeManifest){v.SnapshotSHA256=bad},
		func(v *PurposeManifest){v.RequirementID=other},
		func(v *PurposeManifest){v.Documents[0].Kind="UNKNOWN"},
		func(v *PurposeManifest){v.Documents[0].ObservedAt=at.Add(time.Second)},
		func(v *PurposeManifest){v.Documents[0].SourceURL="https://user:secret@example.org/"},
		func(v *PurposeManifest){v.Documents[0].SourceURL="file:///private"},
		func(v *PurposeManifest){v.Documents[0].Version=""},
		func(v *PurposeManifest){v.Documents=append(v.Documents,v.Documents[0])},
	} {
		var v PurposeManifest
		if err:=json.Unmarshal(b,&v);err!=nil{t.Fatal(err)}
		mutate(&v)
		if _,err:=checkPurposeFixture(t,raw,v,dir,at);err==nil{t.Fatal("invalid purpose evidence accepted",v)}
	}
	if _,err:=checkPurposeFixture(t,raw,m,dir,at.Add(time.Hour));err==nil { t.Fatal("expired snapshot") }
}

func TestPurposeEvidenceStrictManifestShape(t *testing.T) {
	_,m,_,_ := purposeFixture(t)
	b,err := json.Marshal(m)
	if err != nil { t.Fatal(err) }
	s:=string(b)
	for _,v:=range []string{
		strings.Replace(s,"\"schemaVersion\":\"1\"","\"schemaVersion\":\"1\",\"schemaVersion\":\"1\"",1),
		strings.Replace(s,"\"kind\":\"CP\"","\"kind\":\"CP\",\"kind\":\"CP\"",1),
		strings.Replace(s,"\"kind\":\"CP\"","\"Kind\":\"CP\"",1),
		strings.Replace(s,"\"version\":\"1\"","\"version\":null",1),
		strings.Replace(s,"\"version\":\"1\"","\"unexpected\":\"1\"",1),
		s+" {}",
	} {
		if _,err:=decodePurposeManifest([]byte(v));err==nil { t.Fatal("invalid manifest accepted",v) }
	}
}
