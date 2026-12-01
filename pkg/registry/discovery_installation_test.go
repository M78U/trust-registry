package registry

import (
 "bytes"
 "crypto/ed25519"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestDiscoveryInstalledLifecycle(t *testing.T){
 inv,err:=LoadDiscoveryInventory("../../registry/discovery");if err!=nil{t.Fatal(err)}
 key:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21},ed25519.SeedSize));pub:=key.Public().(ed25519.PublicKey)
 other:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22},ed25519.SeedSize)).Public().(ed25519.PublicKey)
 now:=time.Date(2026,12,1,0,0,0,0,time.UTC)
 build:=func(seq uint64,at time.Time,rev string)[]byte{t.Helper();raw,err:=SignDiscoveryDataset(inv,seq,rev,at,at.Add(time.Hour),key);if err!=nil{t.Fatal(err)};return raw}
 rev:=strings.Repeat("a",40)
 one:=build(1,now,rev)
 later:=now.Add(2*time.Hour)
 two:=build(2,later,rev)
 three:=build(3,later,rev)
 root:=filepath.Join(t.TempDir(),"state")
 opt:=DiscoveryInstallOptions{Key:pub,At:now,Bootstrap:true}
 bad:=bytes.Clone(one);bad[len(bad)-2]^=1
 if _,err:=InstallDiscoveryDataset(root,bad,opt);err==nil{t.Fatal("invalid bootstrap")}
 if _,err:=os.Stat(root);!os.IsNotExist(err){t.Fatal("failed verification created state")}
 if _,err:=InstallDiscoveryDataset(root,one,DiscoveryInstallOptions{Key:pub,At:now});err==nil{t.Fatal("implicit bootstrap")}
 first,err:=InstallDiscoveryDataset(root,one,opt);if err!=nil{t.Fatal(err)}
 if first.InstalledCheckpoint.Sequence!=1||first.Status!="INSTALLED_DISCOVERY_DATASET"{t.Fatal(first)}
 if _,err:=InstallDiscoveryDataset(root,one,opt);err==nil{t.Fatal("rebootstrap accepted")}
 v,report,err:=LoadInstalledDiscoveryDataset(root,pub,now);if err!=nil||report.InstalledCheckpoint.Sequence!=1||len(v.Records())!=6{t.Fatal("load",err)}
 if _,err:=v.DER(nationalRootSHA256);err!=nil{t.Fatal(err)}
 if _,_,err:=LoadInstalledDiscoveryDataset(root,other,now);err==nil{t.Fatal("wrong key accepted")}
 if _,_,err:=LoadInstalledDiscoveryDataset(root,pub,later);err==nil{t.Fatal("expired current accepted")}
 next:=DiscoveryInstallOptions{Key:pub,At:later}
 second,err:=InstallDiscoveryDataset(root,two,next);if err!=nil||second.InstalledCheckpoint.Sequence!=2{t.Fatal("update expired prior",err)}
 conflict:=build(2,later,strings.Repeat("b",40))
 if _,err:=InstallDiscoveryDataset(root,conflict,next);err==nil{t.Fatal("same-sequence conflict")}
 rollback:=build(1,later,rev)
 if _,err:=InstallDiscoveryDataset(root,rollback,next);err==nil{t.Fatal("rollback")}
 if _,err:=InstallDiscoveryDataset(root,bad,next);err==nil{t.Fatal("bad update")}
 if _,r,err:=LoadInstalledDiscoveryDataset(root,pub,later);err!=nil||r.InstalledCheckpoint.Sequence!=2{t.Fatal("failed update changed state",err)}
 same,err:=InstallDiscoveryDataset(root,two,next);if err!=nil||same.Status!="ALREADY_INSTALLED"||same.InstalledCheckpoint!=second.InstalledCheckpoint{t.Fatal("idempotence",err)}
 third,err:=InstallDiscoveryDataset(root,three,next);if err!=nil{t.Fatal(err)}
 files,err:=os.ReadDir(root);if err!=nil{t.Fatal(err)}
 if third.CommitDurabilityStatus=="DIRECTORY_SYNCED"&&!third.CleanupPending{
  if len(files)!=2{t.Fatal("retention")}
  if _,err:=os.Stat(filepath.Join(root,discoveryRecordName(first.InstalledCheckpoint)));!os.IsNotExist(err){t.Fatal("old version retained")}
 }else if !third.CleanupPending||len(files)<2{t.Fatal("unsafe cleanup after uncertain durability")}
 if _,_,err:=LoadInstalledDiscoveryDataset(root,pub,later.Add(-time.Second));err==nil{t.Fatal("clock rollback")}
 if err:=os.Mkdir(filepath.Join(root,".lock"),0700);err!=nil{t.Fatal(err)}
 if _,_,err:=LoadInstalledDiscoveryDataset(root,pub,later);err==nil{t.Fatal("concurrent access allowed")}
 if err:=os.Remove(filepath.Join(root,".lock"));err!=nil{t.Fatal(err)}
 // Corrupt newest: an older valid record must never be used as fallback.
 if err:=os.WriteFile(filepath.Join(root,discoveryRecordName(third.InstalledCheckpoint)),[]byte("corrupt"),0600);err!=nil{t.Fatal(err)}
 if v,_,err:=LoadInstalledDiscoveryDataset(root,pub,later);err==nil||v!=nil{t.Fatal("fell back after corruption")}
 if _,err:=InstallDiscoveryDataset(root,three,next);err==nil{t.Fatal("update bypassed corrupt checkpoint")}
}

func TestDiscoveryInstalledRejectsUnexpectedState(t *testing.T){
 root:=t.TempDir()
 if err:=os.WriteFile(filepath.Join(root,"unexpected"),[]byte("x"),0600);err!=nil{t.Fatal(err)}
 pub:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23},ed25519.SeedSize)).Public().(ed25519.PublicKey)
 now:=time.Date(2026,12,1,0,0,0,0,time.UTC)
 if _,_,err:=LoadInstalledDiscoveryDataset(root,pub,now);err==nil{t.Fatal("unexpected file accepted")}
}
