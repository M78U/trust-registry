//go:build maintainer

package review

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxSampleSummaryBytes = 4 << 20
const MaxSampleDocumentBytes = 128 << 20

// Narrow projection of SigLens DocumentSummaryV1. Unknown additive fields
// are ignored; all claims are assertions from the pinned report, not verified
// by the Registry. No SigLens dependency or document parser is introduced.
type sampleClaim struct {
	Role string `json:"role"`
	SHA256 string `json:"sha256"`
}
type samplePath struct {
	Role string `json:"role"`
	SHA256 string `json:"sha256"`
	Status string `json:"status"`
	Chain []string `json:"chainSHA256"`
}
type sampleEntry struct {
	Kind string `json:"kind"`
	CoreStatus string `json:"coreStatus"`
	SESVersion int `json:"sesVersion"`
	Claims []sampleClaim `json:"certificateClaims"`
	Certificates []samplePath `json:"certificates"`
	SignerPath *samplePath `json:"signerPath"`
	MakerPath *samplePath `json:"makerPath"`
}
type samplePDF struct {
	SchemaVersion string `json:"schemaVersion"`
	Operation string `json:"operation"`
	ExitCode *int `json:"exitCode"`
	Document struct {
		SHA256 string `json:"sha256"`
		SizeBytes int64 `json:"sizeBytes"`
	} `json:"document"`
	Entries []sampleEntry `json:"entries"`
}
type sampleOFD struct {
	SchemaVersion string `json:"schemaVersion"`
	Operation string `json:"operation"`
	ExitCode *int `json:"exitCode"`
	PackageSHA256 string `json:"packageSHA256"`
	PackageBytes int64 `json:"packageBytes"`
	Documents []struct {
		Entries []sampleEntry `json:"entries"`
	} `json:"documents"`
}
type sampleSummary struct {
	SchemaVersion string `json:"schemaVersion"`
	Format string `json:"format"`
	Operation string `json:"operation"`
	ExitCode *int `json:"exitCode"`
	Scope string `json:"scope"`
	SHA256 string `json:"sha256"`
	SizeBytes int64 `json:"sizeBytes"`
	PDF *samplePDF `json:"pdf"`
	OFD *sampleOFD `json:"ofd"`
}

type SealSampleOptions struct {
	SnapshotSHA256 string
	ManifestSHA256 string
	SummarySHA256 string
	DocumentSHA256 string
	EvidenceDir string
	At time.Time
	DocumentIndex int // one-based; PDF requires 1
	EntryIndex int // one-based within selected document
	Role string // SIGNER or MAKER
}

type SealSampleReport struct {
	SchemaVersion string `json:"schemaVersion"`
	SnapshotSHA256 string `json:"snapshotSHA256"`
	ManifestSHA256 string `json:"manifestSHA256"`
	SummarySHA256 string `json:"summarySHA256"`
	DocumentSHA256 string `json:"documentSHA256"`
	DocumentSize int64 `json:"documentSize"`
	Format string `json:"format"`
	Operation string `json:"operation"`
	DocumentIndex int `json:"documentIndex"`
	EntryIndex int `json:"entryIndex"`
	Role string `json:"role"`
	Requirement Requirement `json:"requirement"`
	EvaluationTime time.Time `json:"evaluationTime"`
	ReportedCoreStatus string `json:"reportedCoreStatus"`
	ReportedPathStatus string `json:"reportedPathStatus"`
	ReportedLeafSHA256 string `json:"reportedLeafSHA256,omitempty"`
	ReportedChain []string `json:"reportedChainSHA256"`
	ScopeMatch string `json:"scopeMatch"`
	PurposeEvidenceStatus string `json:"purposeEvidenceStatus"`
	MatchedPurposeDocuments int `json:"matchedPurposeDocuments"`
	Status string `json:"status"`
	ReportAuthentication string `json:"reportAuthentication"`
	DocumentVerification string `json:"documentVerification"`
	PathVerification string `json:"pathVerification"`
	PurposeAuthorization string `json:"purposeAuthorization"`
	ReleaseAuthorized bool `json:"releaseAuthorized"`
	TrustStatus string `json:"trustStatus"`
}

// Check every object for duplicate or case-fold-equivalent keys, including
// ignored fields. Depth and byte limits bound traversal. This is not a
// validator for all SigLens report fields.
func scanSampleValue(dec *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("summary JSON nesting limit")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			s, ok := key.(string)
			if err != nil || !ok {
				return errors.New("invalid summary object key")
			}
			fold := strings.ToLower(s)
			if seen[fold] {
				return errors.New("duplicate summary object key")
			}
			seen[fold] = true
			if err := scanSampleValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid summary object")
		}
	case json.Delim('['):
		for dec.More() {
			if err := scanSampleValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid summary array")
		}
	}
	return nil
}

func selectSealSample(summary []byte, documentSHA256 string, size int64, o SealSampleOptions) (sampleSummary, sampleEntry, error) {
	var s sampleSummary
	if len(summary) == 0 || len(summary) > MaxSampleSummaryBytes || !utf8.Valid(summary) ||
		!hashPattern.MatchString(o.SummarySHA256) || digest(summary) != o.SummarySHA256 {
		return s, sampleEntry{}, errors.New("independent bounded summary pin required")
	}
	dec := json.NewDecoder(bytes.NewReader(summary))
	dec.UseNumber()
	if err := scanSampleValue(dec, 0); err != nil {
		return s, sampleEntry{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return s, sampleEntry{}, errors.New("trailing summary data")
	}
	if err := json.Unmarshal(summary, &s); err != nil {
		return s, sampleEntry{}, err
	}
	if s.SchemaVersion != "siglens-document-summary-v1" ||
		s.Scope != "SCOPED_EVIDENCE_ONLY_NO_FINAL_TRUST_OR_LEGAL_VERDICT" ||
		s.SHA256 != documentSHA256 || s.SizeBytes != size || s.ExitCode == nil ||
		(*s.ExitCode != 1 && *s.ExitCode != 2 && *s.ExitCode != 4 && *s.ExitCode != 5) ||
		o.DocumentIndex < 1 || o.EntryIndex < 1 || (o.Role != "SIGNER" && o.Role != "MAKER") {
		return s, sampleEntry{}, errors.New("invalid summary binding or sample selection")
	}
	var entries []sampleEntry
	switch s.Format {
	case "PDF":
		p := s.PDF
		if p == nil || s.OFD != nil || o.DocumentIndex != 1 || p.SchemaVersion != "siglens-summary-v1" ||
			(s.Operation != "verify" && s.Operation != "verify-history") ||
			p.Operation != s.Operation || p.ExitCode == nil || *p.ExitCode != *s.ExitCode ||
			p.Document.SHA256 != documentSHA256 || p.Document.SizeBytes != size {
			return s, sampleEntry{}, errors.New("inconsistent PDF verification summary")
		}
		entries = p.Entries
	case "OFD":
		p := s.OFD
		if p == nil || s.PDF != nil || p.SchemaVersion != "siglens-ofd-desktop-summary-v1" ||
			s.Operation != "verify-ofd" || p.Operation != s.Operation || p.ExitCode == nil ||
			*p.ExitCode != *s.ExitCode || p.PackageSHA256 != documentSHA256 ||
			p.PackageBytes != size || o.DocumentIndex > len(p.Documents) || len(p.Documents) > 16 {
			return s, sampleEntry{}, errors.New("inconsistent OFD verification summary")
		}
		entries = p.Documents[o.DocumentIndex-1].Entries
	default:
		return s, sampleEntry{}, errors.New("unsupported sample format")
	}
	if len(entries) > 128 || o.EntryIndex > len(entries) {
		return s, sampleEntry{}, errors.New("sample entry selection or count limit")
	}
	e := entries[o.EntryIndex-1]
	if s.Format == "PDF" && e.Kind != "ELECTRONIC_SEAL_SIGNATURE" {
		return s, sampleEntry{}, errors.New("electronic seal signature entry required")
	}
	if e.SESVersion != 1 && e.SESVersion != 4 {
		return s, sampleEntry{}, errors.New("supported SES profile required")
	}
	return s, e, nil
}

func sampleRole(e sampleEntry, format, role string) (string, *samplePath, error) {
	leaf := ""
	for _, c := range e.Claims {
		if c.Role == role {
			if leaf != "" || !hashPattern.MatchString(c.SHA256) {
				return "", nil, errors.New("invalid or duplicate selected certificate claim")
			}
			leaf = c.SHA256
		}
	}
	var path *samplePath
	if format == "PDF" {
		for i := range e.Certificates {
			if e.Certificates[i].Role == role {
				if path != nil {
					return "", nil, errors.New("duplicate selected certificate path")
				}
				path = &e.Certificates[i]
			}
		}
	} else if role == "SIGNER" {
		path = e.SignerPath
	} else {
		path = e.MakerPath
	}
	return leaf, path, nil
}

func sampleScopeMatch(leaf string, path *samplePath, requirement Requirement) (string, error) {
	if path == nil || path.Status != "PATH_VALID_AT_EVALUATION_TIME" {
		return "REPORTED_PATH_NOT_ESTABLISHED", nil
	}
	if !hashPattern.MatchString(leaf) || (path.SHA256 != "" && path.SHA256 != leaf) ||
		len(path.Chain) < 2 || len(path.Chain) > 32 || path.Chain[0] != leaf {
		return "", errors.New("reported path not bound to selected certificate claim")
	}
	seen := map[string]bool{}
	for _, fp := range path.Chain {
		if !hashPattern.MatchString(fp) || seen[fp] {
			return "", errors.New("invalid reported chain fingerprint")
		}
		seen[fp] = true
	}
	last := len(path.Chain)-1
	if requirement.Role == "TRUST_ANCHOR" && path.Chain[last] == requirement.CertificateSHA256 {
		return "REPORTED_ANCHOR_FINGERPRINT_MATCH", nil
	}
	if requirement.Role == "INTERMEDIATE_CANDIDATE" {
		for _, fp := range path.Chain[1:last] {
			if fp == requirement.CertificateSHA256 {
				return "REPORTED_INTERMEDIATE_FINGERPRINT_MATCH", nil
			}
		}
	}
	return "REPORTED_SCOPE_CERTIFICATE_NOT_IN_REQUIRED_ROLE", nil
}

// CheckSealSample compares a local document's bytes and an independently
// pinned SigLens summary to one existing purpose-evidence task. It never
// verifies the document, a certificate path, source, or purpose authorization.
func CheckSealSample(raw, manifest, summary, document []byte, o SealSampleOptions) (SealSampleReport, error) {
	if len(document) == 0 || len(document) > MaxSampleDocumentBytes ||
		!hashPattern.MatchString(o.DocumentSHA256) || digest(document) != o.DocumentSHA256 {
		return SealSampleReport{}, errors.New("independent bounded document pin required")
	}
	s, e, err := selectSealSample(summary, o.DocumentSHA256, int64(len(document)), o)
	if err != nil {
		return SealSampleReport{}, err
	}
	p, err := CheckPurposeEvidence(raw, manifest, o.SnapshotSHA256, o.ManifestSHA256, o.EvidenceDir, o.At)
	if err != nil {
		return SealSampleReport{}, err
	}
	return inspectSealSample(s, e, p, o)
}

// Reuse the already validated purpose evidence for the same snapshot and time.
// The selected summary must have passed selectSealSample and document pin checks.
func inspectSealSample(s sampleSummary, e sampleEntry, p PurposeEvidenceReport, o SealSampleOptions) (SealSampleReport, error) {
	if p.SnapshotSHA256 != o.SnapshotSHA256 || p.ManifestSHA256 != o.ManifestSHA256 || !p.EvaluationTime.Equal(o.At) {
		return SealSampleReport{}, errors.New("sample purpose evidence binding mismatch")
	}
	if (o.Role == "SIGNER" && p.Requirement.Purpose != "electronic-seal-signing") ||
		(o.Role == "MAKER" && p.Requirement.Purpose != "seal-maker") {
		return SealSampleReport{}, errors.New("selected sample role must match the exact policy purpose")
	}
	r := SealSampleReport{
		SchemaVersion:"1", SnapshotSHA256:o.SnapshotSHA256, ManifestSHA256:o.ManifestSHA256,
		SummarySHA256:o.SummarySHA256, DocumentSHA256:o.DocumentSHA256, DocumentSize:s.SizeBytes,
		Format:s.Format, Operation:s.Operation, DocumentIndex:o.DocumentIndex, EntryIndex:o.EntryIndex, Role:o.Role,
		Requirement:p.Requirement, EvaluationTime:o.At, ReportedCoreStatus:e.CoreStatus,
		ReportedPathStatus:"NOT_CHECKED", ReportedChain:[]string{}, ScopeMatch:"REPORTED_CORE_NOT_PASSED",
		PurposeEvidenceStatus:p.Status, MatchedPurposeDocuments:p.MatchedDocuments,
		Status:"HUMAN_REVIEW_REQUIRED", ReportAuthentication:"NOT_ESTABLISHED", DocumentVerification:"NOT_PERFORMED",
		PathVerification:"NOT_PERFORMED", PurposeAuthorization:"NOT_ESTABLISHED", TrustStatus:"NOT_ESTABLISHED",
	}
	if (s.Format == "PDF" && e.CoreStatus != "CORE_CHECKS_PASS") ||
		(s.Format == "OFD" && e.CoreStatus != "CORE_CHECKS_PASS_WITH_LIMITATIONS") {
		return r, nil
	}
	leaf, path, err := sampleRole(e, s.Format, o.Role)
	if err != nil {
		return SealSampleReport{}, err
	}
	r.ReportedLeafSHA256 = leaf
	if path != nil {
		r.ReportedPathStatus = path.Status
		if len(path.Chain) > 32 {
			return SealSampleReport{}, errors.New("reported chain depth limit")
		}
	}
	r.ScopeMatch, err = sampleScopeMatch(leaf, path, p.Requirement)
	if err != nil {
		return SealSampleReport{}, err
	}
	if path != nil && path.Status == "PATH_VALID_AT_EVALUATION_TIME" {
		r.ReportedChain = append(r.ReportedChain, path.Chain...)
	}
	return r, nil
}
