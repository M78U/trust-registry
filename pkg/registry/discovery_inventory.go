package registry

import (
 "bytes"
 "crypto/sha1"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "time"
 "unicode"
 "unicode/utf8"

 "github.com/emmansun/gmsm/smx509"
)

// DiscoveryInventory is an unsigned, locally controlled public CA material
// inventory. It is never a trust store or authenticated update channel.
type DiscoveryInventory struct {
 manifest DiscoveryManifest
 objects map[string][]byte
 records []CertificateRecord
}
type DiscoverySource struct {
 ID string `json:"id"`
 CatalogURL string `json:"catalogURL"`
 ReferenceURL string `json:"referenceURL"`
 ReferenceLabel string `json:"referenceLabel"`
 ObservedOn string `json:"observedOn"`
 Basis string `json:"basis"`
 IdentityCheck string `json:"identityCheck"`
}
type DiscoveryEntry struct {
 SHA256 string `json:"sha256"`
 PublisherSHA1 string `json:"publisherSHA1"`
 Label string `json:"label"`
 AlgorithmHint string `json:"algorithmHint"`
 Purpose string `json:"purpose"`
 Origin string `json:"origin"`
 OriginURL *string `json:"originURL"`
 SourceID string `json:"sourceId"`
 OriginArtifactSHA256 *string `json:"originArtifactSHA256"`
}
type DiscoveryManifest struct {
 SchemaVersion string `json:"schemaVersion"`
 Kind string `json:"kind"`
 TrustStatus string `json:"trustStatus"`
 Sources []DiscoverySource `json:"sources"`
 Entries []DiscoveryEntry `json:"entries"`
}
const nationalRootSHA256="9c28d3847414bfff1a5749e7e2381146f82842083e8c592e16a612d04a5ba8cd"
var discoverySourceRules=[]DiscoverySource{
{ID:"bjca-national-root-bundle", CatalogURL:"https://www.bjca.cn/service/down_198.html", ReferenceURL:"https://www.gdca.com.cn/export/sites/default/customer_service/.content/attachments/GDCA-CPS-V4.5.pdf", ReferenceLabel:"GDCA CPS v4.5 appendix 2, p.172", Basis:"OWNER_APPROVED_PUBLIC_ROOT_COPY", IdentityCheck:"PUBLIC_BUNDLE_LOCAL_DER_AND_GDCA_SHA1"},
{ID:"sheca-public-repository", CatalogURL:"https://www.sheca.com/repository", ReferenceURL:"https://assets-cdn.sheca.com/documents/UniTrust%20%E8%AF%81%E4%B9%A6%E8%AE%A4%E8%AF%81%E4%B8%9A%E5%8A%A1%E8%A7%84%E5%88%99%20v3.8.2-revised.pdf", ReferenceLabel:"UniTrust CPS v3.8.2 §9.17", Basis:"PUBLIC_CATALOG_COMPLETE_COPY_DISTRIBUTION", IdentityCheck:"PUBLISHER_SHA1_CORROBORATED_LOCAL_SHA256"},
}
func validDiscoveryText(s string)bool{
 return len(s)>0&&len(s)<=128&&utf8.ValidString(s)&&strings.IndexFunc(s,unicode.IsControl)<0
}
func validateDiscoveryManifest(m DiscoveryManifest)error{
 if m.SchemaVersion!="2"||m.Kind!="PUBLIC_CA_DISCOVERY_INVENTORY"||m.TrustStatus!="NOT_ESTABLISHED"||len(m.Sources)!=len(discoverySourceRules)||m.Entries==nil||len(m.Entries)>256{return errors.New("invalid discovery manifest profile")}
 for i,s:=range m.Sources{
  rule:=discoverySourceRules[i]
  if _,err:=time.Parse("2006-01-02",s.ObservedOn);err!=nil{return errors.New("invalid observation date")}
  rule.ObservedOn=s.ObservedOn
  if s!=rule{return errors.New("unknown discovery source rule")}
 }
 previous:=""
 for _,e:=range m.Entries{
  sha1Bytes,err:=hex.DecodeString(e.PublisherSHA1)
  if !validFingerprint(e.SHA256)||e.SHA256<=previous||err!=nil||len(sha1Bytes)!=20||strings.ToLower(e.PublisherSHA1)!=e.PublisherSHA1||!validDiscoveryText(e.Label){return errors.New("invalid discovery entry")}
  if e.AlgorithmHint!="RSA"&&e.AlgorithmHint!="SM2"&&e.AlgorithmHint!="ECC"{return errors.New("invalid algorithm hint")}
  if e.Purpose!="DOCUMENT_SIGNATURE"&&e.Purpose!="DOCUMENT_SEAL"&&e.Purpose!="TIMESTAMP"{return errors.New("invalid purpose hint")}
  switch e.SourceID{
  case "sheca-public-repository":
   if e.SHA256==nationalRootSHA256||e.OriginArtifactSHA256!=nil{return errors.New("invalid SHECA source")}
   if e.Origin=="AIA_HTTP"&&e.OriginURL!=nil{
    switch *e.OriginURL{case "http://ldap2.sheca.com/cag2.cer","http://ldap2.sheca.com/root/ucag2root.der","http://ldap2.sheca.com/root/shecasm2sub.der":default:return errors.New("unapproved AIA origin")}
   }else if e.Origin!="EMBEDDED_CA"||e.OriginURL!=nil{return errors.New("invalid SHECA origin")}
  case "bjca-national-root-bundle":
   if e.SHA256!=nationalRootSHA256||e.PublisherSHA1!="0605b626168a7a785d37b978b2d7210585d88fd9"||e.Label!="NRCAC ROOTCA 2012"||e.AlgorithmHint!="SM2"||e.Purpose!="DOCUMENT_SEAL"||e.Origin!="PUBLIC_BUNDLE_USER_SUPPLIED"||e.OriginURL==nil||*e.OriginURL!="https://www.bjca.cn/u4d/SM2%E7%AE%97%E6%B3%95/files/BJCASM2CA.zip"||e.OriginArtifactSHA256==nil||*e.OriginArtifactSHA256!="ffdd631602b703f143b8e398a6ad97f9689a9ae8357d0beeda731db68bd06f2a"{return errors.New("invalid exact national root rule")}
  default:return errors.New("unknown source ID")
  }
  previous=e.SHA256
 }
 return nil
}

// LoadDiscoveryInventory reads only exact listed CA DER; no remote fetch,
// policy/anchor loading, or source authentication. The directory must not
// be concurrently modified. The manifest is canonical JSON to reject
// duplicate/unknown fields and ambiguous representations.
func LoadDiscoveryInventory(root string)(*DiscoveryInventory,error){
 if strings.TrimSpace(root)==""{return nil,errors.New("discovery inventory directory required")}
 if err:=ensureDir(root,false);err!=nil{return nil,err}
 raw,err:=readRegular(filepath.Join(root,"manifest.json"),128*1024);if err!=nil{return nil,err}
 var m DiscoveryManifest
 if err:=json.Unmarshal(raw,&m);err!=nil{return nil,err}
 if err:=validateDiscoveryManifest(m);err!=nil{return nil,err}
 canonical,err:=canonicalJSON(m);if err!=nil||!bytes.Equal(raw,canonical){return nil,errors.New("noncanonical discovery manifest")}
 dir:=filepath.Join(root,"certificates");if err:=ensureDir(dir,false);err!=nil{return nil,err}
 files,err:=os.ReadDir(dir);if err!=nil{return nil,err}
 if len(files)!=len(m.Entries){return nil,errors.New("unexpected discovery inventory membership")}
 inv:=&DiscoveryInventory{manifest:m,objects:map[string][]byte{},records:make([]CertificateRecord,0,len(m.Entries))}
 total:=0
 for i,e:=range m.Entries{
  if files[i].Name()!=e.SHA256+".der"||!files[i].Type().IsRegular(){return nil,errors.New("unexpected discovery file")}
  der,err:=readRegular(filepath.Join(dir,files[i].Name()),MaxCertificateInput);if err!=nil{return nil,err}
  total+=len(der);if total>20*1024*1024{return nil,errors.New("discovery DER budget exceeded")}
  sum:=sha1.Sum(der)
  rec,parsed,err:=ParseCertificate(der);if err!=nil{return nil,fmt.Errorf("discovery object %s: %w",e.SHA256,err)}
  if !rec.IsCA||!bytes.Equal(der,parsed)||rec.FingerprintSHA256!=e.SHA256||hex.EncodeToString(sum[:])!=e.PublisherSHA1{return nil,errors.New("discovery DER identity or CA mismatch")}
  inv.objects[e.SHA256]=parsed;inv.records=append(inv.records,rec)
 }
 return inv,nil
}
func(i *DiscoveryInventory)Records()[]CertificateRecord{
 if i==nil{return nil};return append([]CertificateRecord{},i.records...)
}
// DER returns a detached copy of a candidate CA, including self-issued CA.
// The caller independently determines whether a certificate is trusted.
func(i *DiscoveryInventory)DER(fp string)([]byte,error){
 if i==nil||!validFingerprint(fp){return nil,errors.New("valid inventory and SHA-256 required")}
 der,ok:=i.objects[fp];if !ok{return nil,errors.New("discovery certificate not found")}
 return bytes.Clone(der),nil
}
// Graph reuses the existing bounded issuer matching and path implementation.
// An optional leaf is ephemeral and cannot become an issuer. No policy,
// validity time, revocation or trust assessment is made.
func(i *DiscoveryInventory)Graph(input []byte)(*Graph,error){
 if i==nil{return nil,errors.New("discovery inventory required")}
 nodes:=make(map[string]parsedNode,len(i.records)+1)
 for _,r:=range i.records{
  c,err:=smx509.ParseCertificate(i.objects[r.FingerprintSHA256]);if err!=nil{return nil,err}
  nodes[r.FingerprintSHA256]=parsedNode{record:r,cert:c,inventory:true}
 }
 if input!=nil{
  r,der,err:=ParseCertificate(input);if err!=nil{return nil,err}
  if _,ok:=nodes[r.FingerprintSHA256];!ok{
   c,err:=smx509.ParseCertificate(der);if err!=nil{return nil,err}
   nodes[r.FingerprintSHA256]=parsedNode{record:r,cert:c}
  }
 }
 return buildGraph(nodes)
}
