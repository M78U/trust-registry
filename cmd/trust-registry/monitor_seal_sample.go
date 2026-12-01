//go:build maintainer

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/M78U/trust-registry/pkg/review"
)

func runMonitorSealSample(args []string, out io.Writer) error {
	f := flag.NewFlagSet("sources monitor-seal-sample", flag.ContinueOnError)
	pin := f.String("snapshot-sha256", "", "independent snapshot SHA-256")
	manifest := f.String("manifest", "", "private purpose evidence manifest")
	manifestPin := f.String("manifest-sha256", "", "independent manifest SHA-256")
	summary := f.String("summary", "", "private SigLens DocumentSummaryV1 JSON")
	summaryPin := f.String("summary-sha256", "", "independent summary SHA-256")
	document := f.String("document", "", "original private PDF/OFD file")
	documentPin := f.String("document-sha256", "", "independent original document SHA-256")
	evidence := f.String("evidence", "", "existing private evidence directory")
	at := f.String("at", "", "explicit review time RFC3339")
	docIndex := f.Int("document-index", 1, "one-based document position (PDF: 1)")
	entryIndex := f.Int("entry-index", 0, "one-based signature position")
	role := f.String("role", "", "SIGNER or MAKER")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 || *pin == "" || *manifest == "" || *manifestPin == "" || *summary == "" ||
		*summaryPin == "" || *document == "" || *documentPin == "" || *evidence == "" ||
		*at == "" || *entryIndex < 1 || *docIndex < 1 || (*role != "SIGNER" && *role != "MAKER") {
		return errors.New("explicit snapshot, manifest, summary and document pins/files, evidence directory, role, entry and time required")
	}
	when, err := time.Parse(time.RFC3339Nano, *at)
	if err != nil { return err }
	raw, err := readSnapshot(f.Arg(0))
	if err != nil { return err }
	m, err := readSmall(*manifest, review.MaxPurposeManifestBytes)
	if err != nil { return err }
	s, err := readSmall(*summary, review.MaxSampleSummaryBytes)
	if err != nil { return err }
	d, err := readSmall(*document, review.MaxSampleDocumentBytes)
	if err != nil { return err }
	report, err := review.CheckSealSample(raw, m, s, d, review.SealSampleOptions{
		SnapshotSHA256:*pin, ManifestSHA256:*manifestPin, SummarySHA256:*summaryPin, DocumentSHA256:*documentPin,
		EvidenceDir:*evidence, At:when.UTC(), DocumentIndex:*docIndex, EntryIndex:*entryIndex, Role:*role,
	})
	if err != nil { return err }
	return json.NewEncoder(out).Encode(report)
}
