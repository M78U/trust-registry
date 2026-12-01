package main

import (
 "context"
 "crypto/ed25519"
 "crypto/x509"
 "encoding/json"
 "errors"
 "flag"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "time"

 "github.com/M78U/trust-registry/pkg/registry"
)

func discoveryPinnedKey(path string)(ed25519.PublicKey,error){
 der,err:=readPEM(path,"PUBLIC KEY");if err!=nil{return nil,err}
 k,err:=x509.ParsePKIXPublicKey(der);if err!=nil{return nil,err}
 key,ok:=k.(ed25519.PublicKey);if !ok{return nil,errors.New("Ed25519 public key required")}
 return key,nil
}

func cleanDiscoveryRevision(ctx context.Context)(string,error){
 runGit:=func(args ...string)(string,error){
  cmd:=exec.CommandContext(ctx,"git",args...)
  raw,err:=cmd.Output();return strings.TrimSpace(string(raw)),err
 }
 prefix,err:=runGit("rev-parse","--show-prefix");if err!=nil||prefix!=""{return "",errors.New("stage requires repository root")}
 status,err:=runGit("status","--porcelain=v1","--untracked-files=all");if err!=nil||status!=""{return "",errors.New("stage requires clean checkout")}
 return runGit("rev-parse","HEAD")
}

func runDiscoveryDistribution(sub string,args []string,out io.Writer)error{
 flags:=flag.NewFlagSet("discovery-dataset "+sub,flag.ContinueOnError)
 pubPath:=flags.String("public-key","","independently pinned Ed25519 public key PEM")
 switch sub{
 case "fetch":
  state:=flags.String("state","","private discovery state directory")
  bootstrap:=flags.Bool("bootstrap",false,"explicit first installation")
  if err:=flags.Parse(args);err!=nil{return err}
  if flags.NArg()!=0||*state==""||*pubPath==""{return errors.New("fetch requires state and public-key; no URL or time override")}
  key,err:=discoveryPinnedKey(*pubPath);if err!=nil{return err}
  report,err:=registry.FetchDiscoveryDataset(context.Background(),*state,registry.DiscoveryInstallOptions{Key:key,Bootstrap:*bootstrap})
  if err!=nil{return err}
  return json.NewEncoder(out).Encode(report)
 case "stage":
  if err:=flags.Parse(args);err!=nil{return err}
  if flags.NArg()!=1||*pubPath==""{return errors.New("stage requires public-key and signed dataset file")}
  key,err:=discoveryPinnedKey(*pubPath);if err!=nil{return err}
  ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
  rev,err:=cleanDiscoveryRevision(ctx);if err!=nil{return err}
  local,err:=registry.LoadDiscoveryInventory("registry/discovery");if err!=nil{return err}
  raw,err:=readDiscoveryFile(flags.Arg(0),registry.MaxStaticDiscoveryDatasetBytes);if err!=nil{return err}
  report,err:=registry.ValidateDiscoveryPublication(raw,key,time.Now().UTC().Truncate(time.Second),rev,local);if err!=nil{return err}
  // Require a normal static build, not legacy release staging. Verify exact
  // published certificate objects against signed inventory before adding it.
  for _,d:=range []string{"web","web/dist","web/dist/v1","web/dist/v1/certificates"}{
   info,err:=os.Lstat(d);if err!=nil||!info.IsDir(){return errors.New("normal web build required before stage")}
  }
  for _,rec:=range local.Records(){
   expected,err:=local.DER(rec.FingerprintSHA256);if err!=nil{return err}
   actual,err:=readDiscoveryFile(filepath.Join("web/dist/v1/certificates",rec.FingerprintSHA256+".der"),registry.MaxCertificateInput);if err!=nil{return err}
   if string(actual)!=string(expected){return errors.New("web build certificate differs from signed dataset")}
  }
  again,err:=cleanDiscoveryRevision(ctx);if err!=nil||again!=rev{return errors.New("checkout changed during stage")}
  dir:="web/dist/v1/datasets"
  if err:=os.Mkdir(dir,0755);err!=nil{return err}
  if err:=writeDiscoveryFile(filepath.Join(dir,"latest.json"),raw);err!=nil{_ = os.Remove(dir);return err}
  return json.NewEncoder(out).Encode(struct{Status string `json:"status"`;Authentication registry.DiscoveryDatasetReport `json:"authentication"`}{"LOCAL_STATIC_DATASET_STAGED",report})
 default:return errors.New("unknown discovery distribution command")
 }
}
