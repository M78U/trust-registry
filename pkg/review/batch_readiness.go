//go:build maintainer

package review

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/M78U/trust-registry/pkg/registry"
	"github.com/M78U/trust-registry/pkg/snapshot"
	"github.com/M78U/trust-registry/pkg/sources"
)

const MaxBatchPurposeManifests = 32

type PinnedPurposeManifest struct {
	Bytes []byte
	SHA256 string
}

type BatchSealSample struct {
	Summary, Document []byte
	SummarySHA256, DocumentSHA256, ManifestSHA256 string
	DocumentIndex, EntryIndex int
	Role string
}

type BatchReadinessOptions struct {
	Workspace WorkspaceOptions
	DossierSHA256 string // canonical DossierBytes digest
	PurposeManifests []PinnedPurposeManifest
	Sample *BatchSealSample // at most one explicit sample per invocation
}

type BatchTarget struct {
	ListingID string `json:"listingId"`
	ExpectedDERSHA256 string `json:"expectedDerSHA256"`
	InventoryStatus string `json:"inventoryStatus"`
	ArchiveStatus string `json:"archiveStatus"`
	NextAction string `json:"nextAction"`
}

type BatchPurposeDocument struct {
	Kind string `json:"kind"`
	SHA256 string `json:"sha256"`
	ArtifactStatus string `json:"artifactStatus"`
}

type BatchTask struct {
	Requirement Requirement `json:"requirement"`
	DossierStatus string `json:"dossierStatus"`
	Slots []WorkspaceSlot `json:"slots"`
	Findings []string `json:"findings"`
	ReviewStatus string `json:"reviewStatus"`
	PurposeDocumentStatus string `json:"purposeDocumentStatus,omitempty"`
	PurposeManifestSHA256 string `json:"purposeManifestSHA256,omitempty"`
	MatchedPurposeDocuments int `json:"matchedPurposeDocuments"`
	PurposeDocuments []BatchPurposeDocument `json:"purposeDocuments,omitempty"`
	SealSampleStatus string `json:"sealSampleStatus,omitempty"`
}

type BatchCertificate struct {
	Certificate WorkspaceCertificate `json:"certificate"`
	ProvenanceCount int `json:"provenanceCount"`
	PinnedProvenanceCount int `json:"pinnedProvenanceCount"`
	SelfSignatureStatus string `json:"selfSignatureStatus"`
	MatchedIssuerCount int `json:"matchedIssuerCount"`
	Tasks []BatchTask `json:"tasks"`
	Findings []string `json:"findings"`
	Status string `json:"status"`
}

type BatchReadinessReport struct {
	SchemaVersion string `json:"schemaVersion"`
	SnapshotSHA256 string `json:"snapshotSHA256"`
	DossierSHA256 string `json:"dossierSHA256"`
	EvaluationTime time.Time `json:"evaluationTime"`
	FirstSHECATargets []BatchTarget `json:"firstShecaTargets"`
	Certificates []BatchCertificate `json:"certificates"`
	PolicyDisclosureTasks []BatchTask `json:"policyDisclosureTasks"`
	Progress WorkspaceProgress `json:"progress"`
	Sample *SealSampleReport `json:"sample,omitempty"`
	ArtifactFilesRead int `json:"artifactFilesRead"`
	ArtifactBytesRead int64 `json:"artifactBytesRead"`
	DistinctArtifactDigests int `json:"distinctArtifactDigests"`
	Status string `json:"status"`
	ReleaseAuthorized bool `json:"releaseAuthorized"`
	ReleaseAuthenticated bool `json:"releaseAuthenticated"`
	TrustStatus string `json:"trustStatus"`
}

func firstSHECATargets(w WorkspaceReport) ([]BatchTarget,error) {
	endpoints,err:=sources.Endpoints()
	if err!=nil{return nil,err}
	byID:=map[string]sources.Endpoint{}
	for _,e:=range endpoints{if _,ok:=byID[e.ListingID];ok{return nil,errors.New("duplicate endpoint")};byID[e.ListingID]=e}
	present:=map[string]bool{}
	for _,c:=range w.Certificates{present[c.Certificate.FingerprintSHA256]=true}
	provenance:=map[string]string{}
	for _,p:=range w.Provenance{provenance[p.ID]=p.Record.CertificateSHA256}
	archives:=map[string]WorkspaceArchive{}
	for _,a:=range w.Archives{archives[a.Reference.ListingID]=a}
	out:=[]BatchTarget{}
	for _,id:=range []string{"uca-global-g2","uca-sm2","unitrust-global-r3"}{
		e,ok:=byID[id]
		if !ok||e.PublishedSHA256==nil||!hashPattern.MatchString(e.PublishedSHA256.Fingerprint){return nil,errors.New("first SHECA target lost exact fingerprint lead")}
		fp:=e.PublishedSHA256.Fingerprint
		t:=BatchTarget{ListingID:id,ExpectedDERSHA256:fp,InventoryStatus:"EXACT_FINGERPRINT_NOT_IN_SNAPSHOT",ArchiveStatus:"NOT_CHECKED",NextAction:"ACQUIRE_AND_IMPORT_PINNED_ORIGINAL"}
		if present[fp]{t.InventoryStatus="EXACT_FINGERPRINT_PRESENT";t.NextAction="VERIFY_PINNED_ORIGINAL_PROVENANCE"}
		if a,ok:=archives[id];ok{
			t.ArchiveStatus="PINNED_ARCHIVE_NOT_MATCHED_TO_TARGET_PROVENANCE"
			if !present[fp]{t.NextAction="IMPORT_CHECKED_PINNED_ORIGINAL_IF_ELIGIBLE"}
			for _,pid:=range a.MatchedProvenanceIDs{
				if provenance[pid]==fp{t.ArchiveStatus="PINNED_ARCHIVE_MATCHED_TARGET_PROVENANCE";break}
			}
			if t.ArchiveStatus=="PINNED_ARCHIVE_MATCHED_TARGET_PROVENANCE"&&present[fp]{t.NextAction="COMPLETE_CERTIFICATE_REVIEW"}
		}
		out=append(out,t)
	}
	return out,nil
}

func batchTask(t WorkspaceTask) BatchTask {
	row:=BatchTask{Requirement:t.Requirement,DossierStatus:t.DossierStatus,Slots:t.Slots,Findings:t.Findings,ReviewStatus:"ASSERTED_APPROVAL_REQUIRES_AUTHENTICATION"}
	switch t.DossierStatus{
	case "PENDING":row.ReviewStatus="PENDING_HUMAN_REVIEW"
	case "REJECTED":row.ReviewStatus="REJECTED_REQUIRES_RESOLUTION"
	case "APPROVED":
		if len(t.Findings)>0{row.ReviewStatus="ASSERTED_APPROVAL_HAS_FINDINGS"}
	}
	for _,s:=range t.Slots{if s.Status!="BYTES_MATCHED_HUMAN_REVIEW_REQUIRED"&&t.DossierStatus=="APPROVED"{row.ReviewStatus="ASSERTED_APPROVAL_HAS_FINDINGS"}}
	if t.Requirement.Kind=="POLICY_SCOPE"{
		row.PurposeDocumentStatus="NOT_CHECKED"
		row.SealSampleStatus="NOT_APPLICABLE_TO_SEAL_SAMPLE_PROFILE"
		if t.Requirement.Purpose=="electronic-seal-signing"||t.Requirement.Purpose=="seal-maker"{row.SealSampleStatus="NOT_CHECKED"}
	}
	return row
}

func batchCertificateFindings(row *BatchCertificate) {
	f:=[]string{}
	if row.ProvenanceCount==0{f=append(f,"NO_PROVENANCE")}
	if row.PinnedProvenanceCount==0{f=append(f,"NO_MATCHED_PINNED_ORIGINAL")}
	if row.PinnedProvenanceCount<row.ProvenanceCount{f=append(f,"PROVENANCE_WITHOUT_MATCHED_ARCHIVE")}
	if row.Certificate.ValidityStatus!="WITHIN_VALIDITY"{f=append(f,"CERTIFICATE_VALIDITY_REQUIRES_REVIEW")}
	if !row.Certificate.BasicConstraintsValid||!row.Certificate.Certificate.IsCA||len(row.Certificate.UnhandledCriticalExtensionOIDs)>0||
		(row.Certificate.KeyUsageBits!=0&&row.Certificate.KeyUsageBits&(1<<5)==0){f=append(f,"CA_CONSTRAINTS_REQUIRE_REVIEW")}
	if row.SelfSignatureStatus!="VERIFIED"&&row.MatchedIssuerCount==0{f=append(f,"NO_VERIFIED_SELF_SIGNATURE_OR_MATCHED_DIRECT_ISSUER")}
	scopes:=0
	for _,t:=range row.Tasks{
		if t.ReviewStatus!="ASSERTED_APPROVAL_REQUIRES_AUTHENTICATION"{f=append(f,"REVIEW_TASKS_REQUIRE_ACTION");break}
	}
	for _,t:=range row.Tasks{if t.Requirement.Kind=="POLICY_SCOPE"{scopes++}}
	if scopes==0{f=append(f,"NO_DECLARED_POLICY_SCOPE")}
	for _,t:=range row.Tasks{if t.Requirement.Kind=="POLICY_SCOPE"&&t.PurposeDocumentStatus!="ARTIFACT_BYTES_MATCHED_HUMAN_REVIEW_REQUIRED"{f=append(f,"PURPOSE_DOCUMENTS_NOT_CHECKED_OR_INCOMPLETE");break}}
	for _,t:=range row.Tasks{if t.SealSampleStatus!="NOT_APPLICABLE_TO_SEAL_SAMPLE_PROFILE"&&t.Requirement.Kind=="POLICY_SCOPE"&&t.SealSampleStatus!="REPORTED_ANCHOR_FINGERPRINT_MATCH"&&t.SealSampleStatus!="REPORTED_INTERMEDIATE_FINGERPRINT_MATCH"{f=append(f,"SEAL_SAMPLE_NOT_CHECKED_OR_SCOPE_NOT_MATCHED");break}}
	row.Findings=f
	row.Status="DIAGNOSTIC_ITEMS_RECORDED_HUMAN_REVIEW_REQUIRED"
	if len(f)>0{row.Status="RESEARCH_ITEMS_REQUIRE_ACTION"}
}

// BatchReadiness recomputes the diagnostics from exact local inputs. It
// neither accepts cached report assertions nor authenticates human approvals.
func BatchReadiness(raw []byte,d Dossier,o BatchReadinessOptions)(BatchReadinessReport,error){
	if len(o.PurposeManifests)>MaxBatchPurposeManifests{return BatchReadinessReport{},errors.New("batch purpose manifest count limit")}
	db,err:=DossierBytes(d)
	if err!=nil{return BatchReadinessReport{},err}
	if !hashPattern.MatchString(o.DossierSHA256)||digest(db)!=o.DossierSHA256{return BatchReadinessReport{},errors.New("independent canonical dossier pin required")}
	av:=&workspaceArtifacts{dir:o.Workspace.EvidenceDir,statuses:map[string]string{}}
	w,err:=workspaceWithArtifacts(raw,d,o.Workspace,sources.InspectArchived,av)
	if err!=nil{return BatchReadinessReport{},err}
	r:=BatchReadinessReport{SchemaVersion:"1",SnapshotSHA256:w.SnapshotSHA256,DossierSHA256:w.DossierSHA256,EvaluationTime:w.EvaluationTime,
		Certificates:[]BatchCertificate{},PolicyDisclosureTasks:[]BatchTask{},Progress:w.Progress,Status:"HUMAN_REVIEW_REQUIRED",TrustStatus:"NOT_ESTABLISHED"}
	r.FirstSHECATargets,err=firstSHECATargets(w)
	if err!=nil{return BatchReadinessReport{},err}
	reqs:=map[string]Requirement{}
	for _,t:=range w.Tasks{reqs[t.Requirement.ID]=t.Requirement}
	purposeByTask:=map[string]PurposeEvidenceReport{}
	purposeByPin:=map[string]PurposeEvidenceReport{}
	for _,v:=range o.PurposeManifests{
		if len(v.Bytes)==0||len(v.Bytes)>MaxPurposeManifestBytes||!hashPattern.MatchString(v.SHA256)||digest(v.Bytes)!=v.SHA256{return BatchReadinessReport{},errors.New("invalid independent purpose manifest pin")}
		m,err:=decodePurposeManifest(v.Bytes)
		if err!=nil{return BatchReadinessReport{},err}
		if _,ok:=purposeByTask[m.RequirementID];ok{return BatchReadinessReport{},errors.New("duplicate purpose manifest for task")}
		p,err:=inspectPurposeManifest(m,reqs[m.RequirementID],v.SHA256,w.SnapshotSHA256,o.Workspace.At,av)
		if err!=nil{return BatchReadinessReport{},err}
		purposeByTask[m.RequirementID]=p
		purposeByPin[v.SHA256]=p
	}
	if v:=o.Sample;v!=nil{
		p,ok:=purposeByPin[v.ManifestSHA256]
		if !ok{return BatchReadinessReport{},errors.New("sample requires an explicitly supplied purpose manifest pin")}
		opts:=SealSampleOptions{SnapshotSHA256:w.SnapshotSHA256,ManifestSHA256:v.ManifestSHA256,SummarySHA256:v.SummarySHA256,DocumentSHA256:v.DocumentSHA256,At:o.Workspace.At,DocumentIndex:v.DocumentIndex,EntryIndex:v.EntryIndex,Role:v.Role}
		if len(v.Document)==0||len(v.Document)>MaxSampleDocumentBytes||!hashPattern.MatchString(v.DocumentSHA256)||digest(v.Document)!=v.DocumentSHA256{return BatchReadinessReport{},errors.New("invalid sample document pin")}
		s,e,err:=selectSealSample(v.Summary,v.DocumentSHA256,int64(len(v.Document)),opts)
		if err!=nil{return BatchReadinessReport{},err}
		sample,err:=inspectSealSample(s,e,p,opts)
		if err!=nil{return BatchReadinessReport{},err}
		r.Sample=&sample
	}
	// One graph over the snapshot CA bytes; not a graph of original-file
	// provenance, not a complete path and not an authorization decision.
	var env snapshot.Envelope
	if err:=json.Unmarshal(raw,&env);err!=nil{return BatchReadinessReport{},err}
	var inputs [][]byte
	for _,f:=range env.Payload{if strings.HasPrefix(f.Path,"certificates/")&&strings.HasSuffix(f.Path,".der"){inputs=append(inputs,f.Data)}}
	nodes:=map[string]registry.GraphNode{}
	if len(inputs)>0{
		g,err:=registry.ResearchGraph(inputs)
		if err!=nil{return BatchReadinessReport{},err}
		for _,n:=range g.Nodes{nodes[n.Certificate.FingerprintSHA256]=n}
	}
	byCert:=map[string]int{}
	for _,c:=range w.Certificates{
		fp:=c.Certificate.FingerprintSHA256
		n,ok:=nodes[fp];if !ok{return BatchReadinessReport{},errors.New("snapshot graph certificate missing")}
		byCert[fp]=len(r.Certificates)
		r.Certificates=append(r.Certificates,BatchCertificate{Certificate:c,SelfSignatureStatus:n.SelfSignatureStatus,MatchedIssuerCount:n.MatchedIssuerCount,Tasks:[]BatchTask{}})
	}
	for _,p:=range w.Provenance{
		i,ok:=byCert[p.Record.CertificateSHA256];if !ok{return BatchReadinessReport{},errors.New("provenance certificate missing")}
		c:=&r.Certificates[i];c.ProvenanceCount++
		if p.ArchiveStatus=="PINNED_OBSERVATION_BYTES_MATCHED"{c.PinnedProvenanceCount++}
	}
	for _,t:=range w.Tasks{
		row:=batchTask(t)
		if p,ok:=purposeByTask[t.Requirement.ID];ok{row.PurposeDocumentStatus=p.Status;row.PurposeManifestSHA256=p.ManifestSHA256;row.MatchedPurposeDocuments=p.MatchedDocuments;for _,doc:=range p.Documents{row.PurposeDocuments=append(row.PurposeDocuments,BatchPurposeDocument{Kind:doc.Document.Kind,SHA256:doc.Document.SHA256,ArtifactStatus:doc.ArtifactStatus})}}
		if r.Sample!=nil&&r.Sample.Requirement.ID==t.Requirement.ID{row.SealSampleStatus=r.Sample.ScopeMatch}
		if t.Requirement.Kind=="POLICY_DISCLOSURE"{r.PolicyDisclosureTasks=append(r.PolicyDisclosureTasks,row);continue}
		i,ok:=byCert[t.Requirement.CertificateSHA256];if !ok{return BatchReadinessReport{},errors.New("review task certificate missing")}
		r.Certificates[i].Tasks=append(r.Certificates[i].Tasks,row)
	}
	for i:=range r.Certificates{batchCertificateFindings(&r.Certificates[i])}
	sort.Slice(r.Certificates,func(i,j int)bool{return r.Certificates[i].Certificate.Certificate.FingerprintSHA256<r.Certificates[j].Certificate.Certificate.FingerprintSHA256})
	r.ArtifactFilesRead=av.reads;r.ArtifactBytesRead=av.total;r.DistinctArtifactDigests=len(av.statuses)
	return r,nil
}
