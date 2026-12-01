//go:build maintainer

package review

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/M78U/trust-registry/pkg/snapshot"
)

const MaxPurposeManifestBytes = 256 << 10
const MaxPurposeDocuments = 32

// PurposeDocument records operator assertions, not authenticated source
// information. The digest refers to original bytes in the existing evidence
// directory, not to this metadata or to a certificate fingerprint.
type PurposeDocument struct {
	Kind string `json:"kind"`
	SHA256 string `json:"sha256"`
	SourceURL string `json:"sourceURL"`
	Title string `json:"title"`
	Version string `json:"version"`
	ObservedAt time.Time `json:"observedAt"`
	Locator string `json:"locator"`
	ScopeNote string `json:"scopeNote"`
}

type PurposeManifest struct {
	SchemaVersion string `json:"schemaVersion"`
	SnapshotSHA256 string `json:"snapshotSHA256"`
	RequirementID string `json:"requirementId"`
	Documents []PurposeDocument `json:"documents"`
}

type PurposeDocumentReport struct {
	Document PurposeDocument `json:"document"`
	ArtifactStatus string `json:"artifactStatus"`
}

type PurposeEvidenceReport struct {
	SchemaVersion string `json:"schemaVersion"`
	ManifestSHA256 string `json:"manifestSHA256"`
	SnapshotSHA256 string `json:"snapshotSHA256"`
	Requirement Requirement `json:"requirement"`
	EvaluationTime time.Time `json:"evaluationTime"`
	Documents []PurposeDocumentReport `json:"documents"`
	ArtifactFilesRead int `json:"artifactFilesRead"`
	ArtifactBytesRead int64 `json:"artifactBytesRead"`
	DistinctArtifactDigests int `json:"distinctArtifactDigests"`
	MatchedDocuments int `json:"matchedDocuments"`
	Status string `json:"status"`
	SourceAuthentication string `json:"sourceAuthentication"`
	PurposeAuthorization string `json:"purposeAuthorization"`
	ProgramMembership string `json:"programMembership"`
	ReleaseAuthorized bool `json:"releaseAuthorized"`
	TrustStatus string `json:"trustStatus"`
}

// exactPurposeObject rejects duplicate, missing, unknown and case-variant
// fields before typed decoding. All manifest and document fields are required.
func exactPurposeObject(raw []byte, fields ...string) error {
	allowed := make(map[string]bool, len(fields))
	for _, key := range fields {
		allowed[key] = true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("purpose evidence object required")
	}
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] {
			return errors.New("unknown or duplicate purpose evidence field")
		}
		delete(allowed, key)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("invalid or null purpose evidence value")
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || len(allowed) != 0 {
		return errors.New("incomplete purpose evidence object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing purpose evidence data")
	}
	return nil
}

func decodePurposeManifest(raw []byte) (PurposeManifest, error) {
	var m PurposeManifest
	if len(raw) == 0 || len(raw) > MaxPurposeManifestBytes {
		return m, errors.New("purpose manifest size limit")
	}
	if err := exactPurposeObject(raw, "schemaVersion", "snapshotSHA256", "requirementId", "documents"); err != nil {
		return m, err
	}
	var shape struct {
		Documents []json.RawMessage `json:"documents"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return m, err
	}
	if len(shape.Documents) == 0 || len(shape.Documents) > MaxPurposeDocuments {
		return m, errors.New("purpose document count limit")
	}
	for _, doc := range shape.Documents {
		if err := exactPurposeObject(doc, "kind", "sha256", "sourceURL", "title", "version", "observedAt", "locator", "scopeNote"); err != nil {
			return m, err
		}
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, err
	}
	if m.SchemaVersion != "1" || !hashPattern.MatchString(m.SnapshotSHA256) || !validText(m.RequirementID, 512) {
		return m, errors.New("invalid purpose manifest identity")
	}
	return m, nil
}

func validatePurposeDocument(d PurposeDocument, at time.Time) error {
	switch d.Kind {
	case "CP", "CPS", "CP_CPS", "ISSUER_PURPOSE_STATEMENT", "TRUST_PROGRAM_POLICY", "TRUST_PROGRAM_LISTING":
	default:
		return errors.New("unknown purpose evidence document kind")
	}
	if !hashPattern.MatchString(d.SHA256) || !validTime(d.ObservedAt) || d.ObservedAt.After(at) ||
		!validText(d.SourceURL, 2048) || !validText(d.Title, 512) || !validText(d.Version, 128) ||
		!validText(d.Locator, 1024) || !validText(d.ScopeNote, 2048) {
		return errors.New("invalid purpose evidence document metadata")
	}
	u, err := url.Parse(d.SourceURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Opaque != "" || strings.TrimSpace(d.SourceURL) != d.SourceURL {
		return errors.New("absolute HTTP(S) source URL without credentials required")
	}
	return nil
}

// CheckPurposeEvidence is a read-only diagnostic for one exact POLICY_SCOPE
// requirement derived from a pinned snapshot. It reuses private evidence
// inspection, does not edit a dossier or satisfy any release gate.
func CheckPurposeEvidence(raw, manifest []byte, snapshotPin, manifestPin, evidenceDir string, at time.Time) (PurposeEvidenceReport, error) {
	if !validTime(at) || !hashPattern.MatchString(snapshotPin) || !hashPattern.MatchString(manifestPin) ||
		len(raw) == 0 || len(raw) > snapshot.MaxEnvelopeBytes || digest(raw) != snapshotPin ||
		len(manifest) == 0 || len(manifest) > MaxPurposeManifestBytes || digest(manifest) != manifestPin {
		return PurposeEvidenceReport{}, errors.New("independent snapshot and manifest pins and UTC evaluation time required")
	}
	m, err := decodePurposeManifest(manifest)
	if err != nil {
		return PurposeEvidenceReport{}, err
	}
	if m.SnapshotSHA256 != snapshotPin {
		return PurposeEvidenceReport{}, errors.New("purpose manifest snapshot mismatch")
	}
	tasks, verified, err := requirements(raw)
	if err != nil {
		return PurposeEvidenceReport{}, err
	}
	if at.Before(verified.Manifest.CreatedAt) || !at.Before(verified.Manifest.ExpiresAt) {
		return PurposeEvidenceReport{}, errors.New("snapshot outside declared validity window")
	}
	var selected Requirement
	for _, task := range tasks {
		if task.ID == m.RequirementID && task.Kind == "POLICY_SCOPE" {
			selected = task
			break
		}
	}
	if selected.ID == "" {
		return PurposeEvidenceReport{}, errors.New("exact POLICY_SCOPE requirement not found")
	}
	if err := workspaceDir(evidenceDir); err != nil {
		return PurposeEvidenceReport{}, err
	}
	av := &workspaceArtifacts{dir:evidenceDir, statuses:map[string]string{}}
	return inspectPurposeManifest(m, selected, manifestPin, snapshotPin, at, av)
}

// The manifest must already be independently pinned and the requirement
// derived from the validated snapshot at the requested evaluation time.
func inspectPurposeManifest(m PurposeManifest, selected Requirement, manifestPin, snapshotPin string, at time.Time, av *workspaceArtifacts) (PurposeEvidenceReport, error) {
	if m.SnapshotSHA256 != snapshotPin || m.RequirementID != selected.ID || selected.Kind != "POLICY_SCOPE" {
		return PurposeEvidenceReport{}, errors.New("purpose manifest requirement mismatch")
	}
	seen := map[string]bool{}
	for _, d := range m.Documents {
		if err := validatePurposeDocument(d, at); err != nil {
			return PurposeEvidenceReport{}, err
		}
		key := d.Kind + ":" + d.SHA256
		if seen[key] {
			return PurposeEvidenceReport{}, errors.New("duplicate purpose document kind and digest")
		}
		seen[key] = true
	}
	report := PurposeEvidenceReport{
		SchemaVersion:"1", ManifestSHA256:manifestPin, SnapshotSHA256:snapshotPin,
		Requirement:selected, EvaluationTime:at, Documents:[]PurposeDocumentReport{},
		Status:"ARTIFACT_BYTES_MATCHED_HUMAN_REVIEW_REQUIRED", SourceAuthentication:"NOT_ESTABLISHED",
		PurposeAuthorization:"NOT_ESTABLISHED", ProgramMembership:"NOT_ESTABLISHED", TrustStatus:"NOT_ESTABLISHED",
	}
	for _, d := range m.Documents {
		status, err := av.inspect(d.SHA256)
		if err != nil {
			return PurposeEvidenceReport{}, fmt.Errorf("purpose artifact: %w", err)
		}
		if status == "BYTES_MATCHED_HUMAN_REVIEW_REQUIRED" {
			report.MatchedDocuments++
		} else {
			report.Status = "ARTIFACTS_INCOMPLETE_HUMAN_REVIEW_REQUIRED"
		}
		report.Documents = append(report.Documents, PurposeDocumentReport{Document:d, ArtifactStatus:status})
	}
	report.ArtifactFilesRead = av.reads
	report.ArtifactBytesRead = av.total
	report.DistinctArtifactDigests = len(av.statuses)
	return report, nil
}
