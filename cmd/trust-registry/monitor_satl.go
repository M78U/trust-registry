//go:build maintainer

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/M78U/trust-registry/pkg/sources"
)

func runMonitorSATL(args []string,out io.Writer)error {
	enc:=json.NewEncoder(out)
	if args[0]=="monitor-satl-plan" {
		if len(args)!=1 { return errors.New("usage: sources monitor-satl-plan") }
		r,err:=sources.PlanSATLOriginals()
		if err!=nil { return err }
		return enc.Encode(r)
	}
	f:=flag.NewFlagSet("sources monitor-satl-match",flag.ContinueOnError)
	id:=f.String("id","","selected SATL research lead ID")
	programPin:=f.String("program-sha256","","independent program original file SHA-256")
	issuerPin:=f.String("issuer-sha256","","independent issuer original file SHA-256")
	if err:=f.Parse(args[1:]);err!=nil { return err }
	if f.NArg()!=2 || *id=="" || *programPin=="" || *issuerPin=="" {
		return errors.New("usage: sources monitor-satl-match --id ID --program-sha256 PIN --issuer-sha256 PIN PROGRAM_FILE ISSUER_FILE")
	}
	p,err:=readComparisonOriginal(f.Arg(0))
	if err!=nil { return err }
	i,err:=readComparisonOriginal(f.Arg(1))
	if err!=nil { return err }
	r,err:=sources.MatchSATLOriginals(*id,sources.CertificateComparisonInput{Original:p,OriginalSHA256:*programPin},sources.CertificateComparisonInput{Original:i,OriginalSHA256:*issuerPin})
	if err!=nil { return err }
	return enc.Encode(r)
}
