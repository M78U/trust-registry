package registry

import (
 "bytes"
 "crypto/ed25519"
 "errors"
 "time"
)

// ValidateDiscoveryPublication checks the signed package against the exact
// local canonical inventory and expected revision. It does not itself
// inspect Git; the staging command supplies the clean checkout revision.
// No private key needed. This is not a trust authorization.
func ValidateDiscoveryPublication(raw []byte,key ed25519.PublicKey,at time.Time,revision string,local *DiscoveryInventory)(DiscoveryDatasetReport,error){
 var empty DiscoveryDatasetReport
 if local==nil||len(raw)>MaxStaticDiscoveryDatasetBytes||!discoveryRevision(revision){return empty,errors.New("invalid static publication inputs")}
 inv,report,err:=AuthenticateDiscoveryDataset(raw,key,at,nil,true);if err!=nil{return empty,err}
 if report.SourceRevision!=revision{return empty,errors.New("signed dataset revision differs from checkout")}
 expected,err:=canonicalJSON(local.manifest);if err!=nil{return empty,err}
 actual,err:=canonicalJSON(inv.manifest);if err!=nil{return empty,err}
 if !bytes.Equal(expected,actual)||len(local.objects)!=len(inv.objects){return empty,errors.New("signed dataset inventory differs from checkout")}
 for fp,der:=range local.objects{if !bytes.Equal(der,inv.objects[fp]){return empty,errors.New("signed dataset certificate differs from checkout")}}
 return report,nil
}
