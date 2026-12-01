//go:build maintainer

package sources

import (
	"bytes"
	"encoding/json"
	"errors"
)

const MaxSubmissionBytes = 5 << 20
const SubmissionObservation = "SOURCE_OBSERVATION"
const SubmissionCertificate = "CERTIFICATE_ACQUISITION"

// Submission transports observed data, never decisions, reviewer approvals,
// authorization or trust grants. Identity is the exact canonical package hash.
type Submission struct {
	SchemaVersion string `json:"schemaVersion"`
	Kind string `json:"kind"`
	SourceID string `json:"sourceId"`
	ArtifactSHA256 string `json:"artifactSHA256"`
	Artifact []byte `json:"artifact"`
}

type SubmissionReceipt struct {
	Status string `json:"status"`
	SubmissionSHA256 string `json:"submissionSHA256"`
	Kind string `json:"kind"`
	SourceID string `json:"sourceId"`
	ArtifactSHA256 string `json:"artifactSHA256"`
	ArtifactBytes int `json:"artifactBytes"`
	Observation *SourceObservationReceipt `json:"observation,omitempty"`
	Certificate *ArchiveReceipt `json:"certificate,omitempty"`
	SourceAuthentication string `json:"sourceAuthentication"`
	TrustStatus string `json:"trustStatus"`
	ReleaseAuthorized bool `json:"releaseAuthorized"`
}

// BuildSubmission replays a single existing observation or acquisition archive.
// The supplied digest is an integrity check, not an independent human approval.
func BuildSubmission(kind string, raw []byte, pin string) ([]byte, SubmissionReceipt, error) {
	var c Catalog
	var endpoints []Endpoint
	if kind == SubmissionCertificate {
		var err error
		c,err = SHECA(); if err != nil { return nil,SubmissionReceipt{},err }
		endpoints,err = Endpoints(); if err != nil { return nil,SubmissionReceipt{},err }
	}
	return buildSubmission(kind,raw,pin,c,endpoints)
}

func buildSubmission(kind string, raw []byte, pin string, c Catalog, endpoints []Endpoint) ([]byte, SubmissionReceipt, error) {
	var r SubmissionReceipt
	if !sha256Pattern.MatchString(pin) || len(raw)==0 || len(raw)>MaxSourceObservationBytes || intakeHash(raw)!=pin {
		return nil,r,errors.New("submission artifact size or digest mismatch")
	}
	r = SubmissionReceipt{Status:"CONTENT_VERIFIED_CANDIDATE_ONLY",Kind:kind,ArtifactSHA256:pin,
		ArtifactBytes:len(raw),SourceAuthentication:"NOT_ESTABLISHED",TrustStatus:"NOT_ESTABLISHED"}
	switch kind {
	case SubmissionObservation:
		o,err:=verifySourceObservation(raw,pin); if err!=nil{return nil,SubmissionReceipt{},err}
		r.SourceID=o.Source.ID
		r.Observation=&o
	case SubmissionCertificate:
		if len(raw)>MaxAcquisitionArchiveBytes{return nil,SubmissionReceipt{},errors.New("archive size limit")}
		var a AcquisitionArchive
		if err:=json.Unmarshal(raw,&a);err!=nil{return nil,SubmissionReceipt{},err}
		verified,err:=decodeArchive(c,endpoints,a.ListingID,raw,pin);if err!=nil{return nil,SubmissionReceipt{},err}
		e,err:=archiveEndpoint(endpoints,verified.ListingID);if err!=nil{return nil,SubmissionReceipt{},err}
		if verified.LegacyOnlyAllowed || e.PublishedSHA256==nil {
			return nil,SubmissionReceipt{},errors.New("certificate acquisition requires configured SHA-256 evidence")
		}
		r.SourceID="sheca-repository"
		receipt:=makeArchiveReceipt(verified,raw,"PINNED_LOCAL_OBSERVATION_VERIFIED",0,true)
		r.Certificate=&receipt
	default:
		return nil,SubmissionReceipt{},errors.New("unsupported submission kind")
	}
	p:=Submission{SchemaVersion:"1",Kind:kind,SourceID:r.SourceID,ArtifactSHA256:pin,Artifact:bytes.Clone(raw)}
	b,err:=json.Marshal(p);if err!=nil{return nil,SubmissionReceipt{},err}
	b=append(b,'\n')
	if len(b)>MaxSubmissionBytes{return nil,SubmissionReceipt{},errors.New("submission size limit")}
	r.SubmissionSHA256=intakeHash(b)
	return b,r,nil
}

// InspectSubmission independently reconstructs the canonical package and all
// derived metadata. A sender-selected digest does not authenticate the sender,
// source, or trust-list membership. No registry or publication writes.
func InspectSubmission(raw []byte, pin string) (SubmissionReceipt,error) {
	if len(raw)==0 || len(raw)>MaxSubmissionBytes || !sha256Pattern.MatchString(pin) || intakeHash(raw)!=pin {
		return SubmissionReceipt{},errors.New("submission size or digest mismatch")
	}
	var p Submission
	if err:=json.Unmarshal(raw,&p);err!=nil{return SubmissionReceipt{},err}
	expected,r,err:=BuildSubmission(p.Kind,p.Artifact,p.ArtifactSHA256)
	if err!=nil{return SubmissionReceipt{},err}
	if !bytes.Equal(expected,raw){return SubmissionReceipt{},errors.New("noncanonical submission or inconsistent metadata")}
	return r,nil
}
