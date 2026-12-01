//go:build maintainer

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"

	"github.com/M78U/trust-registry/pkg/sources"
)

func runMonitorSubmission(args []string,out io.Writer)error{
	f:=flag.NewFlagSet("sources "+args[0],flag.ContinueOnError)
	pin:=f.String("sha256","","exact input SHA-256")
	var kind,dest string
	if args[0]=="monitor-submission-export"{
		f.StringVar(&kind,"kind","","SOURCE_OBSERVATION or CERTIFICATE_ACQUISITION")
		f.StringVar(&dest,"out","","new private submission file")
	}
	if err:=f.Parse(args[1:]);err!=nil{return err}
	if f.NArg()!=1||*pin==""{return errors.New("explicit input file and SHA-256 required")}
	info,err:=os.Lstat(f.Arg(0));if err!=nil{return err}
	if !info.Mode().IsRegular()||info.Mode().Perm()&0077!=0{return errors.New("private regular input file required")}
	switch args[0]{
	case "monitor-submission-export":
		if dest==""||kind==""{return errors.New("explicit kind and new output required")}
		parent,err:=os.Lstat(filepath.Dir(dest));if err!=nil{return err}
		if !parent.IsDir()||parent.Mode().Perm()&0077!=0{return errors.New("existing private output directory required")}
		raw,err:=readSmall(f.Arg(0),sources.MaxSourceObservationBytes);if err!=nil{return err}
		b,r,err:=sources.BuildSubmission(kind,raw,*pin);if err!=nil{return err}
		if err:=writeNew(dest,b);err!=nil{return err}
		return json.NewEncoder(out).Encode(r)
	case "monitor-submission-inspect":
		raw,err:=readSmall(f.Arg(0),sources.MaxSubmissionBytes);if err!=nil{return err}
		r,err:=sources.InspectSubmission(raw,*pin);if err!=nil{return err}
		return json.NewEncoder(out).Encode(r)
	default:return errors.New("unknown submission command")
	}
}
