package registry

import (
 "os"
 "path/filepath"
 "testing"
)
func TestPublicDiscoveryInventory(t *testing.T){
 i,err:=LoadDiscoveryInventory("../../registry/discovery");if err!=nil{t.Fatal(err)}
 if len(i.Records())!=6{t.Fatalf("expected six initial CA objects, got %d",len(i.Records()))}
 der,err:=i.DER(nationalRootSHA256);if err!=nil||digest(der)!=nationalRootSHA256{t.Fatal("root not available",err)}
 der[0]^=1;again,err:=i.DER(nationalRootSHA256);if err!=nil||digest(again)!=nationalRootSHA256{t.Fatal("mutable DER")}
 g,err:=i.Graph(nil);if err!=nil{t.Fatal(err)}
 report,err:=g.Export();if err!=nil{t.Fatal(err)}
 if report.TrustStatus!="NOT_ESTABLISHED"||len(report.Nodes)!=6{t.Fatal("invalid discovery graph")}
 pairs:=map[string]string{
 "a799d523843f9bc76b962fe6b0af634b17753a31ea9b28ec4f6862137a65577e":"d459ac76fb99d2fd5b9a27de9168010c4ddaefa4d2299a1d1688b5d026b32aaf",
 "23434a3078adbe51df267504f5655107ed1aa4e555d3df21f479f1b4e4610a08":"a07919a6391bcd6e15fb33a41b43a938ef3d19cf54f0198ec29d02364bc5a0ec",
 "d03f82e2dcfb65f883d9b549bd57989656a127246c1582979ce6bcb1f9aa1181":nationalRootSHA256,
 }
 for child,parent:=range pairs{
  found:=false
  for _,e:=range report.Edges{
   if e.ChildSHA256==child&&e.IssuerSHA256==parent{
    found=true
    // The historic SM2 edge may have unsupported critical extensions;
    // never weaken the direct-issuer policy to manufacture MATCHED.
    if parent!=nationalRootSHA256&&e.DirectIssuerStatus!="MATCHED"{t.Fatalf("RSA edge not matched: %+v",e)}
    t.Logf("edge %s -> %s: signature=%s direct=%s reason=%s",child,parent,e.SignatureStatus,e.DirectIssuerStatus,e.Reason)
   }
  }
  if !found{t.Fatalf("missing candidate %s -> %s",child,parent)}
 }
}
func TestDiscoveryInventoryRejectsExtraAndTamperedFiles(t *testing.T){
 src:="../../registry/discovery"
 root:=t.TempDir();dir:=filepath.Join(root,"certificates")
 if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
 m,err:=os.ReadFile(filepath.Join(src,"manifest.json"));if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(root,"manifest.json"),m,0600);err!=nil{t.Fatal(err)}
 files,err:=os.ReadDir(filepath.Join(src,"certificates"));if err!=nil{t.Fatal(err)}
 for _,f:=range files{raw,err:=os.ReadFile(filepath.Join(src,"certificates",f.Name()));if err!=nil{t.Fatal(err)};if err=os.WriteFile(filepath.Join(dir,f.Name()),raw,0600);err!=nil{t.Fatal(err)}}
 path:=filepath.Join(dir,"extra.der");if err:=os.WriteFile(path,[]byte("bad"),0600);err!=nil{t.Fatal(err)}
 if _,err:=LoadDiscoveryInventory(root);err==nil{t.Fatal("unexpected file accepted")}
 if err:=os.Remove(path);err!=nil{t.Fatal(err)}
 rootPath:=filepath.Join(dir,nationalRootSHA256+".der");raw,err:=os.ReadFile(rootPath);if err!=nil{t.Fatal(err)};raw[len(raw)-1]^=1
 if err:=os.WriteFile(rootPath,raw,0600);err!=nil{t.Fatal(err)}
 if _,err:=LoadDiscoveryInventory(root);err==nil{t.Fatal("tampered DER accepted")}
}
