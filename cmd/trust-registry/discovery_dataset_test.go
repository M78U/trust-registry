package main

import (
 "bytes"
 "crypto/ed25519"
 "crypto/x509"
 "encoding/pem"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestDiscoveryDatasetCLI(t *testing.T){
 dir:=t.TempDir()
 key:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4},ed25519.SeedSize))
 private,err:=x509.MarshalPKCS8PrivateKey(key);if err!=nil{t.Fatal(err)}
 public,err:=x509.MarshalPKIXPublicKey(key.Public());if err!=nil{t.Fatal(err)}
 privPath,pubPath:=filepath.Join(dir,"priv.pem"),filepath.Join(dir,"pub.pem")
 if err:=os.WriteFile(privPath,pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:private}),0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(pubPath,pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY",Bytes:public}),0600);err!=nil{t.Fatal(err)}
 dest,cp:=filepath.Join(dir,"dataset.json"),filepath.Join(dir,"checkpoint.json")
 var out bytes.Buffer
 build:=[]string{"discovery-dataset","build","--registry","../../registry/discovery","--key",privPath,"--sequence","1","--source-revision",strings.Repeat("a",40),"--created-at","2026-12-01T00:00:00Z","--expires-at","2026-12-02T00:00:00Z","--out",dest}
 if err:=run(build,&out);err!=nil{t.Fatal(err)}
 before,err:=os.ReadFile(dest);if err!=nil{t.Fatal(err)}
 if err:=run(build,&out);err==nil{t.Fatal("overwrote dataset")}
 after,err:=os.ReadFile(dest);if err!=nil||!bytes.Equal(before,after){t.Fatal("dataset changed",err)}
 verify:=[]string{"discovery-dataset","verify","--public-key",pubPath,"--bootstrap","--at","2026-12-01T01:00:00Z","--checkpoint-out",cp,dest}
 out.Reset();if err:=run(verify,&out);err!=nil{t.Fatal(err)}
 if !strings.Contains(out.String(),"\"datasetAuthenticated\":true")||!strings.Contains(out.String(),"\"releaseAuthenticated\":false"){t.Fatal(out.String())}
 if _,err:=os.Stat(cp);err!=nil{t.Fatal(err)}
 if err:=run(verify,&out);err==nil{t.Fatal("overwrote checkpoint")}
 if err:=run([]string{"discovery-dataset","verify","--public-key",pubPath,"--checkpoint",cp,"--at","2026-12-01T02:00:00Z",dest},&out);err!=nil{t.Fatal(err)}
 if err:=run([]string{"discovery-dataset","verify","--public-key",pubPath,"--at","2026-12-01T02:00:00Z",dest},&out);err==nil{t.Fatal("implicit bootstrap")}

 state:=filepath.Join(dir,"state")
 install:=[]string{"discovery-dataset","install","--state",state,"--public-key",pubPath,"--at","2026-12-01T01:00:00Z","--bootstrap",dest}
 out.Reset();if err:=run(install,&out);err!=nil{t.Fatal(err)}
 if !strings.Contains(out.String(),"\"status\":\"INSTALLED_DISCOVERY_DATASET\""){t.Fatal(out.String())}
 if err:=run(install,&out);err==nil{t.Fatal("rebootstrap")}
 out.Reset();if err:=run([]string{"discovery-dataset","load","--state",state,"--public-key",pubPath,"--at","2026-12-01T02:00:00Z"},&out);err!=nil{t.Fatal(err)}
 if !strings.Contains(out.String(),"\"datasetAuthenticated\":true"){t.Fatal(out.String())}
 if err:=run([]string{"discovery-dataset","load","--state",state,"--public-key",pubPath,"--at","2026-12-02T00:00:00Z"},&out);err==nil{t.Fatal("expired state")}
 out.Reset();if err:=run([]string{"discovery-dataset","paths","--state",state,"--public-key",pubPath,"--at","2026-12-01T02:00:00Z","--fingerprint","a799d523843f9bc76b962fe6b0af634b17753a31ea9b28ec4f6862137a65577e"},&out);err!=nil{t.Fatal(err)}
 if !strings.Contains(out.String(),"\"installation\"")||!strings.Contains(out.String(),"\"paths\""){t.Fatal(out.String())}
}
