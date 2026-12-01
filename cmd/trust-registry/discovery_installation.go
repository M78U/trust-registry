package main

import (
 "crypto/ed25519"
 "crypto/x509"
 "encoding/json"
 "errors"
 "flag"
 "io"
 "time"

 "github.com/M78U/trust-registry/pkg/registry"
)

func runDiscoveryDatasetState(sub string,args []string,out io.Writer)error{
 flags:=flag.NewFlagSet("discovery-dataset "+sub,flag.ContinueOnError)
 state:=flags.String("state","","private local discovery state directory")
 pubPath:=flags.String("public-key","","independently pinned Ed25519 public key PEM")
 at:=flags.String("at","","explicit UTC RFC3339 time for testing; default current clock")
 var bootstrap bool
 var certificate,fingerprint string
 var depth int
 switch sub{
 case "install":
  flags.BoolVar(&bootstrap,"bootstrap",false,"explicit bootstrap into a new state directory")
 case "paths":
  flags.StringVar(&certificate,"certificate","","local DER/PEM input")
  flags.StringVar(&fingerprint,"fingerprint","","starting SHA-256")
  flags.IntVar(&depth,"max-depth",registry.MaxPathDepth,"maximum path nodes")
 case "load":
 default:return errors.New("unknown discovery state command")
 }
 if err:=flags.Parse(args);err!=nil{return err}
 if *state==""||*pubPath==""{return errors.New("state and independently pinned public-key required")}
 if (sub=="install"&&flags.NArg()!=1)||(sub!="install"&&flags.NArg()!=0){return errors.New("install requires one dataset file; load/paths take no positional arguments")}
 if sub=="paths"&&certificate==""&&fingerprint==""{return errors.New("paths requires certificate or fingerprint")}
 now:=time.Now().UTC().Truncate(time.Second)
 if *at!=""{
  t,err:=time.Parse(time.RFC3339,*at);if err!=nil{return err}
  if t.Format(time.RFC3339)!=*at||t.Location()!=time.UTC||t.Nanosecond()!=0{return errors.New("canonical UTC time required")}
  now=t
 }
 der,err:=readPEM(*pubPath,"PUBLIC KEY");if err!=nil{return err}
 k,err:=x509.ParsePKIXPublicKey(der);if err!=nil{return err}
 key,ok:=k.(ed25519.PublicKey);if !ok{return errors.New("Ed25519 public key required")}
 enc:=json.NewEncoder(out)
 if sub=="install"{
  raw,err:=readDiscoveryFile(flags.Arg(0),registry.MaxDiscoveryDatasetBytes);if err!=nil{return err}
  report,err:=registry.InstallDiscoveryDataset(*state,raw,registry.DiscoveryInstallOptions{Key:key,At:now,Bootstrap:bootstrap})
  if err!=nil{return err}
  return enc.Encode(report)
 }
 inv,report,err:=registry.LoadInstalledDiscoveryDataset(*state,key,now);if err!=nil{return err}
 if sub=="load"{return enc.Encode(report)}
 var input []byte
 if certificate!=""{
  input,err=readDiscoveryFile(certificate,registry.MaxCertificateInput);if err!=nil{return err}
  record,_,err:=registry.ParseCertificate(input);if err!=nil{return err}
  if fingerprint!=""&&fingerprint!=record.FingerprintSHA256{return errors.New("fingerprint does not match input certificate")}
  fingerprint=record.FingerprintSHA256
 }
 g,err:=inv.Graph(input);if err!=nil{return err}
 paths,err:=g.Paths(fingerprint,depth);if err!=nil{return err}
 return enc.Encode(struct{
  Authentication registry.DiscoveryInstallReport `json:"installation"`
  Paths any `json:"paths"`
 }{report,paths})
}
