//go:build maintainer

package review

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/M78U/trust-registry/pkg/policy"
	"github.com/M78U/trust-registry/pkg/registry"
	"github.com/M78U/trust-registry/pkg/snapshot"
)

func sealSampleFixture(t *testing.T, purpose string) ([]byte, []byte, []byte, SealSampleOptions, string) {
	t.Helper()
	at := time.Date(2026,1,1,0,0,0,0,time.UTC)
	store,err := registry.OpenStore(t.TempDir())
	if err != nil { t.Fatal(err) }
	key,err := ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	if err != nil { t.Fatal(err) }
	c := &x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"Synthetic CA"},
		NotBefore:at,NotAfter:at.AddDate(1,0,0),BasicConstraintsValid:true,IsCA:true,KeyUsage:x509.KeyUsageCertSign}
	der,err := x509.CreateCertificate(rand.Reader,c,c,&key.PublicKey,key)
	if err != nil { t.Fatal(err) }
	row,err := store.Import(der,"https://example.org/ca",at)
	if err != nil { t.Fatal(err) }
	var p policy.Document
	found := false
	for _,v := range policy.Defaults() {
		if v.Purpose == purpose { p=policy.Document{Policy:v,Reviews:[]policy.Review{},Decisions:[]policy.Decision{}}; found=true;break }
	}
	if !found { t.Fatal("missing policy",purpose) }
	root := row.Certificate.FingerprintSHA256
	p.Policy.TrustAnchors=[]string{root}
	raw,_,err := snapshot.Build(store,[]policy.Document{p},snapshot.Options{Sequence:1,SourceRevision:strings.Repeat("a",40),CreatedAt:at,ExpiresAt:at.Add(time.Hour)})
	if err != nil { t.Fatal(err) }
	d,err := Plan(raw)
	if err != nil { t.Fatal(err) }
	id := ""
	for _,v:=range d.Reviews { if v.Requirement.Kind=="POLICY_SCOPE" { id=v.Requirement.ID;break } }
	if id=="" { t.Fatal("missing scope task") }
	dir:=t.TempDir()
	h,err:=EvidenceArtifact(dir,[]byte("synthetic CP evidence"))
	if err!=nil { t.Fatal(err) }
	m:=PurposeManifest{SchemaVersion:"1",SnapshotSHA256:digest(raw),RequirementID:id,Documents:[]PurposeDocument{
		{Kind:"CP",SHA256:h,SourceURL:"https://example.org/cp",Title:"Synthetic CP",Version:"1",ObservedAt:at,Locator:"Section 1",ScopeNote:"Synthetic fixture only"},
	}}
	mb,err:=json.Marshal(m)
	if err!=nil {t.Fatal(err)}
	// Intentionally not a valid PDF/OFD: the Registry only checks bytes and
	// the asserted summary. Real signature verification belongs to SigLens.
	doc:=[]byte("synthetic sample bytes")
	o:=SealSampleOptions{SnapshotSHA256:digest(raw),ManifestSHA256:digest(mb),DocumentSHA256:digest(doc),EvidenceDir:dir,At:at,DocumentIndex:1,EntryIndex:1,Role:"SIGNER"}
	return raw,mb,doc,o,root
}

func sampleSummaryFixture(o SealSampleOptions, size int, root, format string) sampleSummary {
	exit:=2
	leaf:=strings.Repeat("b",64)
	path:=samplePath{Role:o.Role,SHA256:leaf,Status:"PATH_VALID_AT_EVALUATION_TIME",Chain:[]string{leaf,root}}
	entry:=sampleEntry{Kind:"ELECTRONIC_SEAL_SIGNATURE",CoreStatus:"CORE_CHECKS_PASS",SESVersion:1,Claims:[]sampleClaim{{Role:o.Role,SHA256:leaf}},Certificates:[]samplePath{path}}
	s:=sampleSummary{SchemaVersion:"siglens-document-summary-v1",Format:format,ExitCode:&exit,Scope:"SCOPED_EVIDENCE_ONLY_NO_FINAL_TRUST_OR_LEGAL_VERDICT",SHA256:o.DocumentSHA256,SizeBytes:int64(size)}
	if format=="PDF" {
		s.Operation="verify-history"
		s.PDF=&samplePDF{SchemaVersion:"siglens-summary-v1",Operation:s.Operation,ExitCode:&exit,Entries:[]sampleEntry{entry}}
		s.PDF.Document.SHA256=s.SHA256
		s.PDF.Document.SizeBytes=s.SizeBytes
	} else {
		s.Operation="verify-ofd"
		entry.CoreStatus="CORE_CHECKS_PASS_WITH_LIMITATIONS"
		entry.Certificates=nil
		if o.Role=="SIGNER" {entry.SignerPath=&path} else {entry.MakerPath=&path}
		s.OFD=&sampleOFD{SchemaVersion:"siglens-ofd-desktop-summary-v1",Operation:s.Operation,ExitCode:&exit,PackageSHA256:s.SHA256,PackageBytes:s.SizeBytes}
		s.OFD.Documents=append(s.OFD.Documents,struct{Entries []sampleEntry `json:"entries"`}{Entries:[]sampleEntry{entry}})
	}
	return s
}

func runSampleFixture(t *testing.T, raw, mb, doc []byte, s sampleSummary,o SealSampleOptions)(SealSampleReport,error) {
	t.Helper()
	b,err:=json.Marshal(s)
	if err!=nil { t.Fatal(err) }
	o.SummarySHA256=digest(b)
	return CheckSealSample(raw,mb,b,doc,o)
}

func TestSealSamplePDFAndOFDRoleBinding(t *testing.T) {
	for _,v:=range []struct{format,purpose,role string}{{"PDF","electronic-seal-signing","SIGNER"},{"OFD","seal-maker","MAKER"}} {
		raw,m,doc,o,root:=sealSampleFixture(t,v.purpose)
		o.Role=v.role
		s:=sampleSummaryFixture(o,len(doc),root,v.format)
		r,err:=runSampleFixture(t,raw,m,doc,s,o)
		if err!=nil || r.ScopeMatch!="REPORTED_ANCHOR_FINGERPRINT_MATCH" || r.Requirement.Purpose!=v.purpose ||
			r.MatchedPurposeDocuments!=1 || r.DocumentVerification!="NOT_PERFORMED" || r.PathVerification!="NOT_PERFORMED" ||
			r.ReportAuthentication!="NOT_ESTABLISHED" || r.TrustStatus!="NOT_ESTABLISHED" || r.ReleaseAuthorized {
			t.Fatal(r,err)
		}
	}
}

func TestSealSampleNegativeAndMalformedAssertions(t *testing.T) {
	raw,m,doc,o,root:=sealSampleFixture(t,"electronic-seal-signing")
	s:=sampleSummaryFixture(o,len(doc),root,"PDF")
	e:=&s.PDF.Entries[0]
	e.Certificates[0].Chain[1]=strings.Repeat("c",64)
	r,err:=runSampleFixture(t,raw,m,doc,s,o)
	if err!=nil||r.ScopeMatch!="REPORTED_SCOPE_CERTIFICATE_NOT_IN_REQUIRED_ROLE" {t.Fatal(r,err)}
	e.Certificates[0].Chain[0]=strings.Repeat("d",64)
	if _,err:=runSampleFixture(t,raw,m,doc,s,o);err==nil{t.Fatal("wrong leaf accepted")}
	e.CoreStatus="FAIL"
	r,err=runSampleFixture(t,raw,m,doc,s,o)
	if err!=nil||r.ScopeMatch!="REPORTED_CORE_NOT_PASSED"||len(r.ReportedChain)!=0{t.Fatal(r,err)}
	o.Role="MAKER"
	if _,err:=runSampleFixture(t,raw,m,doc,s,o);err==nil{t.Fatal("role mismatch")}
	o.Role="SIGNER"
	s.PDF.Document.SHA256=strings.Repeat("0",64)
	if _,err:=runSampleFixture(t,raw,m,doc,s,o);err==nil{t.Fatal("inner document mismatch")}
}

func TestSealSamplePinsAndDuplicateFields(t *testing.T) {
	raw,m,doc,o,root:=sealSampleFixture(t,"electronic-seal-signing")
	s:=sampleSummaryFixture(o,len(doc),root,"PDF")
	b,err:=json.Marshal(s)
	if err!=nil{t.Fatal(err)}
	o.SummarySHA256=digest(b)
	if _,err:=CheckSealSample(raw,m,b,[]byte("different bytes"),o);err==nil{t.Fatal("wrong document bytes")}
	o.SummarySHA256=strings.Repeat("0",64)
	if _,err:=CheckSealSample(raw,m,b,doc,o);err==nil{t.Fatal("wrong summary pin")}
	dup:=[]byte(strings.Replace(string(b),"\"format\":\"PDF\"","\"format\":\"PDF\",\"Format\":\"OFD\"",1))
	o.SummarySHA256=digest(dup)
	if _,err:=CheckSealSample(raw,m,dup,doc,o);err==nil{t.Fatal("duplicate field accepted")}
}

func TestSampleIntermediatePosition(t *testing.T) {
	leaf,intermediate,anchor:=strings.Repeat("a",64),strings.Repeat("b",64),strings.Repeat("c",64)
	path:=&samplePath{Status:"PATH_VALID_AT_EVALUATION_TIME",Chain:[]string{leaf,intermediate,anchor}}
	for _,v:=range []struct{role,fp,want string}{
		{"INTERMEDIATE_CANDIDATE",intermediate,"REPORTED_INTERMEDIATE_FINGERPRINT_MATCH"},
		{"INTERMEDIATE_CANDIDATE",anchor,"REPORTED_SCOPE_CERTIFICATE_NOT_IN_REQUIRED_ROLE"},
		{"TRUST_ANCHOR",intermediate,"REPORTED_SCOPE_CERTIFICATE_NOT_IN_REQUIRED_ROLE"},
	} {
		got,err:=sampleScopeMatch(leaf,path,Requirement{Role:v.role,CertificateSHA256:v.fp})
		if err!=nil||got!=v.want{t.Fatal(got,err)}
	}
}
