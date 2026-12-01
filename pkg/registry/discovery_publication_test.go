package registry

import (
 "bytes"
 "crypto/ed25519"
 "strings"
 "testing"
 "time"
)

func TestDiscoveryPublication(t *testing.T){
 inv,err:=LoadDiscoveryInventory("../../registry/discovery");if err!=nil{t.Fatal(err)}
 key:=ed25519.NewKeyFromSeed(bytes.Repeat([]byte{33},ed25519.SeedSize))
 pub:=key.Public().(ed25519.PublicKey)
 at:=time.Date(2026,12,1,0,0,0,0,time.UTC)
 rev:=strings.Repeat("a",40)
 raw,err:=SignDiscoveryDataset(inv,1,rev,at,at.Add(time.Hour),key);if err!=nil{t.Fatal(err)}
 report,err:=ValidateDiscoveryPublication(raw,pub,at,rev,inv)
 if err!=nil||report.CertificateCount!=6||!report.DatasetAuthenticated||report.TrustStatus!="NOT_ESTABLISHED"{t.Fatal(report,err)}
 if _,err:=ValidateDiscoveryPublication(raw,pub,at,strings.Repeat("b",40),inv);err==nil{t.Fatal("revision mismatch")}
 if _,err:=ValidateDiscoveryPublication(raw,pub,at.Add(time.Hour),rev,inv);err==nil{t.Fatal("expired package")}
 inv.manifest.Entries[0].Label="different"
 if _,err:=ValidateDiscoveryPublication(raw,pub,at,rev,inv);err==nil{t.Fatal("manifest mismatch")}
}
