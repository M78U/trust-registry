package registry

import (
 "bytes"
 "crypto/ed25519"
 "encoding/json"
 "strings"
 "testing"
 "time"
)

func TestDiscoveryDatasetAuthentication(t *testing.T){
 inv,err:=LoadDiscoveryInventory("../../registry/discovery");if err!=nil{t.Fatal(err)}
 key:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7},ed25519.SeedSize))
 pub:=key.Public().(ed25519.PublicKey)
 other:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8},ed25519.SeedSize)).Public().(ed25519.PublicKey)
 now:=time.Date(2026,12,1,0,0,0,0,time.UTC);expires:=now.Add(24*time.Hour);rev:=strings.Repeat("a",40)
 build:=func(seq uint64,revision string)[]byte{t.Helper();b,err:=SignDiscoveryDataset(inv,seq,revision,now,expires,key);if err!=nil{t.Fatal(err)};return b}
 one:=build(1,rev);two:=build(2,rev)
 if !bytes.Equal(one,build(1,rev)){t.Fatal("nondeterministic signing")}
 got,rep,err:=AuthenticateDiscoveryDataset(one,pub,now,nil,true);if err!=nil{t.Fatal(err)}
 if !rep.DatasetAuthenticated||rep.ReleaseAuthenticated||rep.TrustStatus!="NOT_ESTABLISHED"||rep.CheckpointStatus!="EXPLICIT_BOOTSTRAP_NO_ROLLBACK_CHECK"||rep.CertificateCount!=6{t.Fatalf("unexpected report %+v",rep)}
 if _,err:=got.DER(nationalRootSHA256);err!=nil{t.Fatal(err)}
 if _,err:=got.Graph(nil);err!=nil{t.Fatal(err)}
 checkpoint,err:=DiscoveryCheckpointBytes(rep.NextCheckpoint);if err!=nil{t.Fatal(err)}
 cp,err:=DecodeDiscoveryCheckpoint(checkpoint);if err!=nil||cp!=rep.NextCheckpoint{t.Fatal("checkpoint round trip",err)}
 _,next,err:=AuthenticateDiscoveryDataset(two,pub,now.Add(time.Second),&cp,false);if err!=nil||next.NextCheckpoint.Sequence!=2{t.Fatal("advance failed",err)}
 if _,_,err:=AuthenticateDiscoveryDataset(two,pub,now.Add(time.Second),&next.NextCheckpoint,false);err!=nil{t.Fatal("idempotent verification failed",err)}
 reject:=func(raw []byte,k ed25519.PublicKey,at time.Time,c *DiscoveryDatasetCheckpoint,bootstrap bool){t.Helper();if v,_,err:=AuthenticateDiscoveryDataset(raw,k,at,c,bootstrap);err==nil||v!=nil{t.Fatal("invalid dataset accepted")}}
 reject(one,other,now,nil,true);reject(one,pub,now,nil,false);reject(one,pub,now,&cp,true)
 reject(one,pub,expires,nil,true);reject(one,pub,now.Add(-time.Second),nil,true)
 reject(one,pub,now.Add(time.Second),&next.NextCheckpoint,false)
 reject(build(2,strings.Repeat("b",40)),pub,now.Add(time.Second),&next.NextCheckpoint,false)
 reject(two,pub,now,&next.NextCheckpoint,false)
 wrong:=cp;wrong.KeyID=strings.Repeat("c",64);reject(two,pub,now,&wrong,false)
 var e discoveryDatasetEnvelope;if err:=json.Unmarshal(one,&e);err!=nil{t.Fatal(err)}
 e.Signature[0]^=1;bad,_:=canonicalJSON(e);reject(bad,pub,now,nil,true)
 if err:=json.Unmarshal(one,&e);err!=nil{t.Fatal(err)}
 e.Payload[len(e.Payload)-2]^=1;bad,_=canonicalJSON(e);reject(bad,pub,now,nil,true)
 reject(append([]byte(" "),one...),pub,now,nil,true)
 if _,err:=SignDiscoveryDataset(inv,0,rev,now,expires,key);err==nil{t.Fatal("zero sequence accepted")}
 if _,err:=SignDiscoveryDataset(inv,1,rev,now,now.Add(32*24*time.Hour),key);err==nil{t.Fatal("excess validity accepted")}
}

func TestDiscoveryDatasetRejectsSignedInvalidMaterial(t *testing.T){
 inv,err:=LoadDiscoveryInventory("../../registry/discovery");if err!=nil{t.Fatal(err)}
 key:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9},ed25519.SeedSize));pub:=key.Public().(ed25519.PublicKey)
 now:=time.Date(2026,12,1,0,0,0,0,time.UTC)
 raw,err:=SignDiscoveryDataset(inv,1,strings.Repeat("a",40),now,now.Add(time.Hour),key);if err!=nil{t.Fatal(err)}
 for _,edit:=range []func(*discoveryDatasetPayload){
  func(p *discoveryDatasetPayload){p.TrustStatus="TRUSTED"},
  func(p *discoveryDatasetPayload){p.Certificates=p.Certificates[:1]},
  func(p *discoveryDatasetPayload){p.Certificates[0].DER[0]^=1},
  func(p *discoveryDatasetPayload){p.Inventory.Entries[0].SourceID="unapproved"},
  func(p *discoveryDatasetPayload){p.Certificates[0],p.Certificates[1]=p.Certificates[1],p.Certificates[0]},
 }{
  var e discoveryDatasetEnvelope;if err:=json.Unmarshal(raw,&e);err!=nil{t.Fatal(err)}
  var p discoveryDatasetPayload;if err:=json.Unmarshal(e.Payload,&p);err!=nil{t.Fatal(err)}
  edit(&p);e.Payload,_=canonicalJSON(p);e.PayloadSHA256=digest(e.Payload);e.Signature=ed25519.Sign(key,discoveryMessage(e.Payload))
  bad,_:=canonicalJSON(e)
  if i,_,err:=AuthenticateDiscoveryDataset(bad,pub,now,nil,true);err==nil||i!=nil{t.Fatal("signed invalid payload accepted")}
 }
}
