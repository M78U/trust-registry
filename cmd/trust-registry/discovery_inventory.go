package main

import (
 "encoding/json"
 "errors"
 "flag"
 "io"

 "github.com/M78U/trust-registry/pkg/registry"
)

func runDiscoveryInventory(args []string,out io.Writer)error{
 if len(args)==0{return errors.New("usage: discovery-inventory list | graph | paths")}
 sub:=args[0]
 if sub!="list"&&sub!="graph"&&sub!="paths"{return errors.New("unknown discovery-inventory command")}
 flags:=flag.NewFlagSet("discovery-inventory "+sub,flag.ContinueOnError)
 root:=flags.String("registry","registry/discovery","local unsigned discovery inventory")
 cert:=flags.String("certificate","","optional local DER/PEM input")
 fp:=flags.String("fingerprint","","start SHA-256 for paths")
 depth:=flags.Int("max-depth",registry.MaxPathDepth,"maximum path nodes")
 if err:=flags.Parse(args[1:]);err!=nil{return err}
 if flags.NArg()!=0{return errors.New("unexpected arguments")}
 if sub!="paths"&&(*fp!=""||*depth!=registry.MaxPathDepth){return errors.New("path options require paths")}
 if sub=="list"&&*cert!=""{return errors.New("certificate option requires graph or paths")}
 inv,err:=registry.LoadDiscoveryInventory(*root);if err!=nil{return err}
 enc:=json.NewEncoder(out)
 if sub=="list"{return enc.Encode(struct{Kind string `json:"kind"`;TrustStatus string `json:"trustStatus"`;ReleaseAuthenticated bool `json:"releaseAuthenticated"`;Certificates []registry.CertificateRecord `json:"certificates"`}{"UNAUTHENTICATED_DISCOVERY_INVENTORY","NOT_ESTABLISHED",false,inv.Records()})}
 var input []byte
 if *cert!=""{input,err=readInput(*cert);if err!=nil{return err};if len(input)==0{return errors.New("empty certificate")}}
 if sub=="paths"&&*fp==""{if input==nil{return errors.New("paths requires fingerprint or certificate")};r,_,err:=registry.ParseCertificate(input);if err!=nil{return err};*fp=r.FingerprintSHA256}
 g,err:=inv.Graph(input);if err!=nil{return err}
 if sub=="graph"{v,err:=g.Export();if err!=nil{return err};return enc.Encode(v)}
 p,err:=g.Paths(*fp,*depth);if err!=nil{return err};return enc.Encode(p)
}
