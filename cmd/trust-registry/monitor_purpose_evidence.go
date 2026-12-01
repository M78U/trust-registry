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

func runMonitorPurposeEvidence(args []string, out io.Writer) error {
	f := flag.NewFlagSet("sources monitor-purpose-evidence", flag.ContinueOnError)
	pin := f.String("snapshot-sha256", "", "independent snapshot SHA-256")
	manifest := f.String("manifest", "", "private purpose evidence manifest JSON")
	manifestPin := f.String("manifest-sha256", "", "independent exact manifest SHA-256")
	evidence := f.String("evidence", "", "existing private evidence directory")
	at := f.String("at", "", "explicit evaluation time RFC3339")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 || *pin == "" || *manifest == "" || *manifestPin == "" || *evidence == "" || *at == "" {
		return errors.New("snapshot, manifest, independent pins, private evidence directory and evaluation time required")
	}
	when, err := time.Parse(time.RFC3339Nano, *at)
	if err != nil {
		return err
	}
	raw, err := readSnapshot(f.Arg(0))
	if err != nil {
		return err
	}
	b, err := readSmall(*manifest, review.MaxPurposeManifestBytes)
	if err != nil {
		return err
	}
	report, err := review.CheckPurposeEvidence(raw, b, *pin, *manifestPin, *evidence, when.UTC())
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}
