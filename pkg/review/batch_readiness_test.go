//go:build maintainer

package review

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/M78U/trust-registry/pkg/registry"
	"github.com/M78U/trust-registry/pkg/snapshot"
	"github.com/M78U/trust-registry/pkg/sources"
)

func batchOptionsFixture(t *testing.T, raw []byte, d Dossier, dir string, at time.Time) BatchReadinessOptions {
	t.Helper()
	b,err:=DossierBytes(d);if err!=nil{t.Fatal(err)}
	return BatchReadinessOptions{Workspace:WorkspaceOptions{SnapshotSHA256:digest(raw),EvidenceDir:dir,At:at},DossierSHA256:digest(b)}
}

func TestBatchReadinessEmptyInventory(t *testing.T) {
	at:=time.Date(2026,1,1,0,0,0,0,time.UTC)
	s,err:=registry.OpenStore(t.TempDir());if err!=nil{t.Fatal(err)}
	raw,_,err:=snapshot.Build(s,nil,snapshot.Options{Sequence:1,SourceRevision:strings.Repeat("a",40),CreatedAt:at,ExpiresAt:at.Add(time.Hour)})
	if err!=nil{t.Fatal(err)}
	d,err:=Plan(raw);if err!=nil{t.Fatal(err)}
	o:=batchOptionsFixture(t,raw,d,t.TempDir(),at)
	r,err:=BatchReadiness(raw,d,o);if err!=nil{t.Fatal(err)}
	if len(r.FirstSHECATargets)!=3||len(r.Certificates)!=0||r.Status!="HUMAN_REVIEW_REQUIRED"||r.ReleaseAuthorized||r.ReleaseAuthenticated||r.TrustStatus!="NOT_ESTABLISHED"{t.Fatal(r)}
	for _,row:=range r.FirstSHECATargets{if row.InventoryStatus!="EXACT_FINGERPRINT_NOT_IN_SNAPSHOT"||row.ArchiveStatus!="NOT_CHECKED"||row.NextAction!="ACQUIRE_AND_IMPORT_PINNED_ORIGINAL"{t.Fatal(row)}}
	o.DossierSHA256=strings.Repeat("0",64)
	if _,err:=BatchReadiness(raw,d,o);err==nil{t.Fatal("wrong dossier pin accepted")}
}

func TestBatchReadinessPurposeAndSampleShareArtifactCache(t *testing.T) {
	raw,manifest,doc,sampleOpts,root:=sealSampleFixture(t,"electronic-seal-signing")
	m,err:=decodePurposeManifest(manifest);if err!=nil{t.Fatal(err)}
	d,err:=Plan(raw);if err!=nil{t.Fatal(err)}
	for i:=range d.Reviews{if d.Reviews[i].Requirement.ID==m.RequirementID{
		d.Reviews[i].Evidence=[]Artifact{{Kind:"PURPOSE_AUTHORIZATION",SHA256:m.Documents[0].SHA256,Reference:"synthetic evidence"}}
	}}
	o:=batchOptionsFixture(t,raw,d,sampleOpts.EvidenceDir,sampleOpts.At)
	o.PurposeManifests=[]PinnedPurposeManifest{{Bytes:manifest,SHA256:digest(manifest)}}
	s,err:=json.Marshal(sampleSummaryFixture(sampleOpts,len(doc),root,"PDF"));if err!=nil{t.Fatal(err)}
	o.Sample=&BatchSealSample{Summary:s,Document:doc,SummarySHA256:digest(s),DocumentSHA256:digest(doc),ManifestSHA256:digest(manifest),Role:"SIGNER",DocumentIndex:1,EntryIndex:1}
	r,err:=BatchReadiness(raw,d,o);if err!=nil{t.Fatal(err)}
	if len(r.Certificates)!=1||len(r.PolicyDisclosureTasks)!=1||r.ArtifactFilesRead!=1||r.DistinctArtifactDigests!=1||
		r.Sample==nil||r.Sample.ScopeMatch!="REPORTED_ANCHOR_FINGERPRINT_MATCH"||r.Sample.DocumentVerification!="NOT_PERFORMED"||r.ReleaseAuthorized{t.Fatal(r)}
	c:=r.Certificates[0]
	if c.PinnedProvenanceCount!=0||c.SelfSignatureStatus!="VERIFIED"||c.Status!="RESEARCH_ITEMS_REQUIRE_ACTION"{t.Fatal(c)}
	found:=false
	for _,row:=range c.Tasks{if row.Requirement.ID==m.RequirementID{
		found=true
		if row.ReviewStatus!="PENDING_HUMAN_REVIEW"||row.MatchedPurposeDocuments!=1||len(row.PurposeDocuments)!=1||
			row.SealSampleStatus!="REPORTED_ANCHOR_FINGERPRINT_MATCH"||row.PurposeDocumentStatus!="ARTIFACT_BYTES_MATCHED_HUMAN_REVIEW_REQUIRED"{t.Fatal(row)}
	}}
	if !found{t.Fatal("missing policy scope task")}
	if err:=os.WriteFile(filepath.Join(sampleOpts.EvidenceDir,m.Documents[0].SHA256+".evidence"),[]byte("tampered"),0600);err!=nil{t.Fatal(err)}
	r,err=BatchReadiness(raw,d,o);if err!=nil{t.Fatal(err)}
	if r.ArtifactFilesRead!=1||r.Sample.PurposeEvidenceStatus!="ARTIFACTS_INCOMPLETE_HUMAN_REVIEW_REQUIRED"||r.Sample.ScopeMatch!="REPORTED_ANCHOR_FINGERPRINT_MATCH"{t.Fatal(r)}
	for _,row:=range r.Certificates[0].Tasks{if row.Requirement.ID==m.RequirementID&&row.PurposeDocuments[0].ArtifactStatus!="HASH_MISMATCH"{t.Fatal(row)}}
	o.PurposeManifests=nil
	if _,err:=BatchReadiness(raw,d,o);err==nil{t.Fatal("sample without selected manifest accepted")}
	o.Sample=nil
	o.PurposeManifests=[]PinnedPurposeManifest{{Bytes:manifest,SHA256:digest(manifest)},{Bytes:manifest,SHA256:digest(manifest)}}
	if _,err:=BatchReadiness(raw,d,o);err==nil{t.Fatal("duplicate purpose manifest accepted")}
}

func TestFirstSHECATargetRequiresExactArchiveProvenance(t *testing.T) {
	endpoints,err:=sources.Endpoints();if err!=nil{t.Fatal(err)}
	fp:=""
	for _,e:=range endpoints{if e.ListingID=="uca-global-g2"&&e.PublishedSHA256!=nil{fp=e.PublishedSHA256.Fingerprint}}
	if fp==""{t.Fatal("first target missing")}
	w:=WorkspaceReport{Certificates:[]WorkspaceCertificate{{Certificate:registry.CertificateRecord{FingerprintSHA256:fp}}},
		Provenance:[]WorkspaceProvenance{{ID:"right",Record:registry.ProvenanceRecord{CertificateSHA256:fp}},{ID:"wrong",Record:registry.ProvenanceRecord{CertificateSHA256:strings.Repeat("f",64)}}},
		Archives:[]WorkspaceArchive{{Reference:ArchiveReference{ListingID:"uca-global-g2"},MatchedProvenanceIDs:[]string{"wrong"}}}}
	rows,err:=firstSHECATargets(w);if err!=nil{t.Fatal(err)}
	if rows[0].InventoryStatus!="EXACT_FINGERPRINT_PRESENT"||rows[0].ArchiveStatus!="PINNED_ARCHIVE_NOT_MATCHED_TO_TARGET_PROVENANCE"{t.Fatal(rows)}
	w.Archives[0].MatchedProvenanceIDs=[]string{"right"}
	rows,err=firstSHECATargets(w);if err!=nil{t.Fatal(err)}
	if rows[0].ArchiveStatus!="PINNED_ARCHIVE_MATCHED_TARGET_PROVENANCE"||rows[0].NextAction!="COMPLETE_CERTIFICATE_REVIEW"{t.Fatal(rows)}
}
