package main

import (
 "crypto/ed25519"
 "crypto/x509"
 "encoding/json"
 "errors"
 "flag"
 "io"
 "os"
 "path/filepath"
 "time"

 "github.com/M78U/trust-registry/pkg/registry"
)

func readDiscoveryFile(path string,max int64)([]byte,error){
 info,err:=os.Lstat(path);if err!=nil{return nil,err}
 if !info.Mode().IsRegular()||info.Size()>max{return nil,errors.New("invalid discovery input type or size")}
 f,err:=os.Open(path);if err!=nil{return nil,err};defer f.Close()
 opened,err:=f.Stat();if err!=nil{return nil,err}
 if !opened.Mode().IsRegular()||!os.SameFile(info,opened){return nil,errors.New("discovery input changed while opening")}
 raw,err:=io.ReadAll(io.LimitReader(f,max+1));if err!=nil{return nil,err}
 if len(raw)==0||int64(len(raw))>max{return nil,errors.New("discovery input size limit")}
 return raw,nil
}

// Publish a completed local file without replacing an existing name.
// The output directory is operator-controlled; hard links are required.
func writeDiscoveryFile(path string,raw []byte)error{
 f,err:=os.CreateTemp(filepath.Dir(path),".discovery-");if err!=nil{return err}
 name:=f.Name();defer os.Remove(name)
 n,err:=f.Write(raw);if err==nil&&n!=len(raw){err=io.ErrShortWrite}
 if err==nil{err=f.Sync()};closeErr:=f.Close();if err==nil{err=closeErr}
 if err!=nil{return err}
 return os.Link(name,path)
}
func runDiscoveryDataset(args []string,out io.Writer)error{
 if len(args)==0{return errors.New("usage: discovery-dataset build | verify | install | load | paths | fetch | stage")}
 flags:=flag.NewFlagSet("discovery-dataset "+args[0],flag.ContinueOnError)
 switch args[0]{
 case "build":
  root:=flags.String("registry","registry/discovery","local discovery inventory")
  sequence:=flags.Uint64("sequence",0,"positive monotonic release sequence")
  revision:=flags.String("source-revision","","asserted full Git commit SHA-1")
  created:=flags.String("created-at","","UTC RFC3339 creation time")
  expires:=flags.String("expires-at","","UTC RFC3339 expiry time")
  keyPath:=flags.String("key","","independently managed Ed25519 PKCS8 PEM")
  dest:=flags.String("out","","new output file")
  if err:=flags.Parse(args[1:]);err!=nil{return err}
  if flags.NArg()!=0||*keyPath==""||*dest==""{return errors.New("build requires key, out, sequence, source-revision, created-at, expires-at")}
  start,err:=time.Parse(time.RFC3339,*created);if err!=nil{return err}
  end,err:=time.Parse(time.RFC3339,*expires);if err!=nil{return err}
  if start.Format(time.RFC3339)!=*created||end.Format(time.RFC3339)!=*expires{return errors.New("canonical UTC timestamps required")}
  der,err:=readPEM(*keyPath,"PRIVATE KEY");if err!=nil{return err}
  k,err:=x509.ParsePKCS8PrivateKey(der);if err!=nil{return err}
  key,ok:=k.(ed25519.PrivateKey);if !ok{return errors.New("Ed25519 private key required")}
  inv,err:=registry.LoadDiscoveryInventory(*root);if err!=nil{return err}
  raw,err:=registry.SignDiscoveryDataset(inv,*sequence,*revision,start,end,key);if err!=nil{return err}
  if err:=writeDiscoveryFile(*dest,raw);err!=nil{return err}
  return json.NewEncoder(out).Encode(map[string]any{"status":"LOCAL_SIGNED_DISCOVERY_DATASET_WRITTEN","bytes":len(raw),"trustStatus":"NOT_ESTABLISHED","releaseAuthenticated":false})
 case "verify":
  pubPath:=flags.String("public-key","","independently pinned Ed25519 PUBLIC KEY PEM")
  previousPath:=flags.String("checkpoint","","caller-protected checkpoint JSON")
  bootstrap:=flags.Bool("bootstrap",false,"explicit first verification without rollback checkpoint")
  nextPath:=flags.String("checkpoint-out","","optional new checkpoint file (no overwrite)")
  at:=flags.String("at","","explicit UTC RFC3339 evaluation time; defaults to current clock")
  if err:=flags.Parse(args[1:]);err!=nil{return err}
  if flags.NArg()!=1||*pubPath==""||*bootstrap!=(*previousPath==""){return errors.New("verify requires public-key and exactly one of bootstrap/checkpoint, followed by dataset file")}
  now:=time.Now().UTC().Truncate(time.Second)
  if *at!=""{var err error;now,err=time.Parse(time.RFC3339,*at);if err!=nil{return err};if now.Format(time.RFC3339)!=*at{return errors.New("canonical UTC time required")}}
  der,err:=readPEM(*pubPath,"PUBLIC KEY");if err!=nil{return err}
  k,err:=x509.ParsePKIXPublicKey(der);if err!=nil{return err};pub,ok:=k.(ed25519.PublicKey);if !ok{return errors.New("Ed25519 public key required")}
  var previous *registry.DiscoveryDatasetCheckpoint
  if *previousPath!=""{raw,err:=readDiscoveryFile(*previousPath,4096);if err!=nil{return err};c,err:=registry.DecodeDiscoveryCheckpoint(raw);if err!=nil{return err};previous=&c}
  raw,err:=readDiscoveryFile(flags.Arg(0),registry.MaxDiscoveryDatasetBytes);if err!=nil{return err}
  _,report,err:=registry.AuthenticateDiscoveryDataset(raw,pub,now,previous,*bootstrap);if err!=nil{return err}
  if *nextPath!=""{next,err:=registry.DiscoveryCheckpointBytes(report.NextCheckpoint);if err!=nil{return err};if err:=writeDiscoveryFile(*nextPath,next);err!=nil{return err}}
  return json.NewEncoder(out).Encode(report)
 case "fetch","stage":
  return runDiscoveryDistribution(args[0],args[1:],out)
 case "install","load","paths":
  return runDiscoveryDatasetState(args[0],args[1:],out)
 default:return errors.New("unknown discovery-dataset command")
 }
}
