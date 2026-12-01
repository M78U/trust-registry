//go:build maintainer

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/M78U/trust-registry/pkg/registry"
	"github.com/M78U/trust-registry/pkg/sources"
)

func readComparisonOriginal(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > registry.MaxCertificateInput {
		return nil, errors.New("bounded regular original file required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("original changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(f, registry.MaxCertificateInput+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > registry.MaxCertificateInput {
		return nil, errors.New("original size limit")
	}
	return raw, nil
}

func runMonitorCompareCertificates(args []string, out io.Writer) error {
	f := flag.NewFlagSet("sources monitor-compare-certificates", flag.ContinueOnError)
	var pins, claims []string
	f.Func("sha256", "independent original file SHA-256, in positional file order", func(s string) error {
		if len(pins) >= 4 {
			return errors.New("original pin limit")
		}
		pins = append(pins, s)
		return nil
	})
	f.Func("claim", "optional 64-hex published digest claim (diagnostic only)", func(s string) error {
		if len(claims) >= 8 {
			return errors.New("claim limit")
		}
		claims = append(claims, s)
		return nil
	})
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() < 1 || f.NArg() > 4 || len(pins) != f.NArg() {
		return errors.New("usage: sources monitor-compare-certificates --sha256 PIN [--sha256 PIN] [--claim HEX] FILE [FILE]")
	}
	inputs := make([]sources.CertificateComparisonInput, 0, f.NArg())
	for i, path := range f.Args() {
		raw, err := readComparisonOriginal(path)
		if err != nil {
			return err
		}
		inputs = append(inputs, sources.CertificateComparisonInput{Original: raw, OriginalSHA256: pins[i]})
	}
	report, err := sources.CompareCertificateOriginals(inputs, claims)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}
