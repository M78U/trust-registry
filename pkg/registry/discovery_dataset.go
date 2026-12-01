package registry

import (
 "bytes"
 "crypto/ed25519"
 "crypto/sha1"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "time"
)

const MaxDiscoveryDatasetBytes = 40 << 20
const maxDiscoveryPayloadBytes = 30 << 20
const maxDiscoverySequence = uint64(1<<53 - 1)
const maxDiscoveryValidity = 31 * 24 * time.Hour
const discoveryDatasetDomain = "M78U Trust Registry discovery dataset v1\x00"

type discoveryDatasetObject struct {
 SHA256 string `json:"sha256"`
 DER []byte `json:"der"`
}
type discoveryDatasetPayload struct {
 SchemaVersion string `json:"schemaVersion"`
 Kind string `json:"kind"`
 Sequence uint64 `json:"sequence"`
 SourceRevision string `json:"sourceRevision"`
 CreatedAt time.Time `json:"createdAt"`
 ExpiresAt time.Time `json:"expiresAt"`
 TrustStatus string `json:"trustStatus"`
 Inventory DiscoveryManifest `json:"inventory"`
 Certificates []discoveryDatasetObject `json:"certificates"`
}
type discoveryDatasetEnvelope struct {
 SchemaVersion string `json:"schemaVersion"`
 Kind string `json:"kind"`
 KeyID string `json:"keyId"`
 PayloadSHA256 string `json:"payloadSHA256"`
 Payload []byte `json:"payload"`
 Signature []byte `json:"signature"`
}

// DiscoveryDatasetCheckpoint must be independently protected and persisted
// by the caller. It is not interchangeable with a snapshot/TUF checkpoint.
type DiscoveryDatasetCheckpoint struct {
 SchemaVersion string `json:"schemaVersion"`
 Kind string `json:"kind"`
 KeyID string `json:"keyId"`
 Sequence uint64 `json:"sequence"`
 PayloadSHA256 string `json:"payloadSHA256"`
 VerifiedAt time.Time `json:"verifiedAt"`
}

type DiscoveryDatasetReport struct {
 SchemaVersion string `json:"schemaVersion"`
 Kind string `json:"kind"`
 DatasetAuthenticated bool `json:"datasetAuthenticated"`
 ReleaseAuthenticated bool `json:"releaseAuthenticated"`
 TrustStatus string `json:"trustStatus"`
 Sequence uint64 `json:"sequence"`
 SourceRevision string `json:"sourceRevision"`
 CreatedAt time.Time `json:"createdAt"`
 ExpiresAt time.Time `json:"expiresAt"`
 CertificateCount int `json:"certificateCount"`
 CheckpointStatus string `json:"checkpointStatus"`
 NextCheckpoint DiscoveryDatasetCheckpoint `json:"nextCheckpoint"`
}

func discoveryTime(t time.Time)bool{
 return !t.IsZero()&&t.Location()==time.UTC&&t.Nanosecond()==0&&t.Year()>=1970&&t.Year()<=9999
}
func discoveryRevision(s string)bool{
 b,err:=hex.DecodeString(s)
 return err==nil&&len(b)==20&&hex.EncodeToString(b)==s
}
func discoverySequence(n uint64)bool{return n>0&&n<=maxDiscoverySequence}
func discoveryPayloadInventory(p discoveryDatasetPayload)(*DiscoveryInventory,error){
 if p.SchemaVersion!="1"||p.Kind!="DISCOVERY_CA_DATASET"||p.TrustStatus!="NOT_ESTABLISHED"||!discoverySequence(p.Sequence)||!discoveryRevision(p.SourceRevision)||!discoveryTime(p.CreatedAt)||!discoveryTime(p.ExpiresAt)||!p.ExpiresAt.After(p.CreatedAt)||p.ExpiresAt.Sub(p.CreatedAt)>maxDiscoveryValidity{return nil,errors.New("invalid discovery dataset metadata")}
 if err:=validateDiscoveryManifest(p.Inventory);err!=nil{return nil,err}
 if len(p.Certificates)==0||len(p.Certificates)!=len(p.Inventory.Entries){return nil,errors.New("invalid discovery dataset membership")}
 inv:=&DiscoveryInventory{manifest:p.Inventory,objects:map[string][]byte{},records:make([]CertificateRecord,0,len(p.Certificates))}
 total:=0
 for i,o:=range p.Certificates{
  e:=p.Inventory.Entries[i]
  total+=len(o.DER)
  if total>20<<20||len(o.DER)==0||len(o.DER)>MaxCertificateInput||o.SHA256!=e.SHA256||digest(o.DER)!=o.SHA256{return nil,errors.New("discovery dataset object identity or budget")}
  sum:=sha1.Sum(o.DER)
  if hex.EncodeToString(sum[:])!=e.PublisherSHA1{return nil,errors.New("discovery publisher fingerprint mismatch")}
  rec,der,err:=ParseCertificate(o.DER)
  if err!=nil{return nil,fmt.Errorf("discovery dataset certificate: %w",err)}
  if !rec.IsCA||!bytes.Equal(der,o.DER)||rec.FingerprintSHA256!=o.SHA256{return nil,errors.New("discovery dataset requires exact CA DER")}
  inv.objects[o.SHA256]=der
  inv.records=append(inv.records,rec)
 }
 return inv,nil
}
func discoveryMessage(payload []byte)[]byte{return []byte(discoveryDatasetDomain+digest(payload))}

// SignDiscoveryDataset authenticates discovery material, never trust anchors.
// All inputs including revision/sequence/time are operator supplied; this
// function does not assert that the revision is a clean Git checkout.
func SignDiscoveryDataset(inv *DiscoveryInventory, sequence uint64, revision string, created,expires time.Time,key ed25519.PrivateKey)([]byte,error){
 if inv==nil||len(key)!=ed25519.PrivateKeySize||!bytes.Equal(ed25519.NewKeyFromSeed(key[:ed25519.SeedSize]),key){return nil,errors.New("inventory and consistent Ed25519 private key required")}
 p:=discoveryDatasetPayload{SchemaVersion:"1",Kind:"DISCOVERY_CA_DATASET",Sequence:sequence,SourceRevision:revision,CreatedAt:created,ExpiresAt:expires,TrustStatus:"NOT_ESTABLISHED",Inventory:inv.manifest,Certificates:make([]discoveryDatasetObject,0,len(inv.manifest.Entries))}
 for _,e:=range inv.manifest.Entries{der,err:=inv.DER(e.SHA256);if err!=nil{return nil,err};p.Certificates=append(p.Certificates,discoveryDatasetObject{e.SHA256,der})}
 if len(inv.objects)!=len(p.Certificates){return nil,errors.New("inventory membership changed")}
 if _,err:=discoveryPayloadInventory(p);err!=nil{return nil,err}
 raw,err:=canonicalJSON(p);if err!=nil||len(raw)>maxDiscoveryPayloadBytes{return nil,errors.New("discovery payload exceeds limit")}
 envelope:=discoveryDatasetEnvelope{"1","SIGNED_DISCOVERY_CA_DATASET",digest(key.Public().(ed25519.PublicKey)),digest(raw),raw,ed25519.Sign(key,discoveryMessage(raw))}
 encoded,err:=canonicalJSON(envelope);if err!=nil||len(encoded)>MaxDiscoveryDatasetBytes{return nil,errors.New("discovery envelope exceeds limit")}
 return encoded,nil
}

func validDiscoveryCheckpoint(c DiscoveryDatasetCheckpoint)bool{
 return c.SchemaVersion=="1"&&c.Kind=="DISCOVERY_DATASET_CHECKPOINT"&&validFingerprint(c.KeyID)&&discoverySequence(c.Sequence)&&validFingerprint(c.PayloadSHA256)&&discoveryTime(c.VerifiedAt)
}
func DecodeDiscoveryCheckpoint(raw []byte)(DiscoveryDatasetCheckpoint,error){
 var c DiscoveryDatasetCheckpoint
 if len(raw)==0||len(raw)>4096{return c,errors.New("invalid discovery checkpoint size")}
 if err:=json.Unmarshal(raw,&c);err!=nil{return c,err}
 canonical,err:=canonicalJSON(c)
 if err!=nil||!bytes.Equal(raw,canonical)||!validDiscoveryCheckpoint(c){return DiscoveryDatasetCheckpoint{},errors.New("invalid or noncanonical discovery checkpoint")}
 return c,nil
}
func DiscoveryCheckpointBytes(c DiscoveryDatasetCheckpoint)([]byte,error){
 if !validDiscoveryCheckpoint(c){return nil,errors.New("invalid discovery checkpoint")}
 return canonicalJSON(c)
}

// AuthenticateDiscoveryDataset verifies an independently pinned Ed25519
// key, current validity window and caller checkpoint BEFORE returning CA
// material. Bootstrap is explicit and has no rollback guarantee. No network,
// persistent state, key rotation, source authorization or path validation.
// The caller must protect the key pin, checkpoint and clock.
func AuthenticateDiscoveryDataset(raw []byte,key ed25519.PublicKey,at time.Time,previous *DiscoveryDatasetCheckpoint,bootstrap bool)(*DiscoveryInventory,DiscoveryDatasetReport,error){
 var empty DiscoveryDatasetReport
 if len(raw)==0||len(raw)>MaxDiscoveryDatasetBytes||len(key)!=ed25519.PublicKeySize||!discoveryTime(at)||bootstrap!=(previous==nil){return nil,empty,errors.New("invalid discovery verification configuration")}
 id:=digest(key)
 if previous!=nil&&(!validDiscoveryCheckpoint(*previous)||previous.KeyID!=id||at.Before(previous.VerifiedAt)){return nil,empty,errors.New("invalid discovery checkpoint, key change or clock rollback")}
 var e discoveryDatasetEnvelope
 if err:=json.Unmarshal(raw,&e);err!=nil{return nil,empty,err}
 if e.SchemaVersion!="1"||e.Kind!="SIGNED_DISCOVERY_CA_DATASET"||e.KeyID!=id||len(e.Payload)==0||len(e.Payload)>maxDiscoveryPayloadBytes||e.PayloadSHA256!=digest(e.Payload)||len(e.Signature)!=ed25519.SignatureSize||!ed25519.Verify(key,discoveryMessage(e.Payload),e.Signature){return nil,empty,errors.New("discovery dataset signature or identity mismatch")}
 canonical,err:=canonicalJSON(e)
 if err!=nil||!bytes.Equal(raw,canonical){return nil,empty,errors.New("noncanonical discovery envelope")}
 var p discoveryDatasetPayload
 if err:=json.Unmarshal(e.Payload,&p);err!=nil{return nil,empty,err}
 canonical,err=canonicalJSON(p)
 if err!=nil||!bytes.Equal(e.Payload,canonical){return nil,empty,errors.New("noncanonical discovery payload")}
 if !discoveryTime(p.CreatedAt)||!discoveryTime(p.ExpiresAt)||at.Before(p.CreatedAt)||!at.Before(p.ExpiresAt){return nil,empty,errors.New("discovery dataset outside validity window")}
 status:="EXPLICIT_BOOTSTRAP_NO_ROLLBACK_CHECK"
 if previous!=nil{
  if p.Sequence<previous.Sequence||(p.Sequence==previous.Sequence&&e.PayloadSHA256!=previous.PayloadSHA256){return nil,empty,errors.New("discovery dataset rollback or same-sequence conflict")}
  status="MATCHED_OR_ADVANCED_CALLER_CHECKPOINT"
 }
 inv,err:=discoveryPayloadInventory(p);if err!=nil{return nil,empty,err}
 report:=DiscoveryDatasetReport{SchemaVersion:"1",Kind:"AUTHENTICATED_DISCOVERY_DATASET",DatasetAuthenticated:true,ReleaseAuthenticated:false,TrustStatus:"NOT_ESTABLISHED",Sequence:p.Sequence,SourceRevision:p.SourceRevision,CreatedAt:p.CreatedAt,ExpiresAt:p.ExpiresAt,CertificateCount:len(inv.records),CheckpointStatus:status,NextCheckpoint:DiscoveryDatasetCheckpoint{"1","DISCOVERY_DATASET_CHECKPOINT",id,p.Sequence,e.PayloadSHA256,at}}
 return inv,report,nil
}
