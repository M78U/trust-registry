package registry

import (
 "bytes"
 "crypto/ed25519"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "regexp"
 "sort"
 "strconv"
 "time"
)

// Discovery state is separate from unsigned inventory and legacy snapshot/TUF.
// The caller must protect the local state directory, its parents, key and clock.
const MaxDiscoveryInstalledRecordBytes = 56 << 20
const maxDiscoveryStateEntries = 128
const discoveryRetainVersions = 2
var discoveryInstalledName = regexp.MustCompile(`^([0-9]{20})-([a-f0-9]{64})\.json$`)

type DiscoveryInstallOptions struct {
 Key ed25519.PublicKey
 At time.Time
 Bootstrap bool
}
type discoveryInstalledRecord struct {
 SchemaVersion string `json:"schemaVersion"`
 Kind string `json:"kind"`
 Checkpoint DiscoveryDatasetCheckpoint `json:"checkpoint"`
 Dataset []byte `json:"dataset"`
}
type DiscoveryInstallReport struct {
 Status string `json:"status"`
 Authentication DiscoveryDatasetReport `json:"authentication"`
 InstalledCheckpoint DiscoveryDatasetCheckpoint `json:"installedCheckpoint"`
 CleanupPending bool `json:"cleanupPending"`
 CommitDurabilityStatus string `json:"commitDurabilityStatus"`
}
type discoveryStateEntry struct {
 sequence uint64
 name string
}

func discoveryRecordName(c DiscoveryDatasetCheckpoint)string{
 return fmt.Sprintf("%020d-%s.json",c.Sequence,c.PayloadSHA256)
}
func validDiscoveryInstallOptions(o DiscoveryInstallOptions)bool{
 return len(o.Key)==ed25519.PublicKeySize&&discoveryTime(o.At)
}
func withDiscoveryState(root string,bootstrap bool,fn func(string,string)error)error{
 if root==""{return errors.New("discovery state directory required")}
 abs,err:=filepath.Abs(root);if err!=nil{return err}
 if bootstrap{
  if err:=os.Mkdir(abs,0700);err!=nil{return fmt.Errorf("bootstrap requires a new discovery state directory: %w",err)}
 }
 if err:=ensureDir(abs,false);err!=nil{return err}
 lock:=filepath.Join(abs,".lock")
 if err:=os.Mkdir(lock,0700);err!=nil{return fmt.Errorf("discovery state lock unavailable: %w",err)}
 defer os.Remove(lock)
 return fn(abs,lock)
}
func discoveryStateEntries(dir string)([]discoveryStateEntry,error){
 f,err:=os.Open(dir);if err!=nil{return nil,err};defer f.Close()
 entries,err:=f.ReadDir(maxDiscoveryStateEntries+2)
 if err!=nil&&err!=io.EOF{return nil,err}
 if len(entries)>maxDiscoveryStateEntries+1{return nil,errors.New("discovery state entry budget exceeded")}
 var records []discoveryStateEntry
 seen:=map[uint64]bool{}
 for _,e:=range entries{
  if e.Name()==".lock"&&e.IsDir(){continue}
  m:=discoveryInstalledName.FindStringSubmatch(e.Name())
  if len(m)!=3||!e.Type().IsRegular(){return nil,errors.New("unexpected discovery state entry")}
  seq,err:=strconv.ParseUint(m[1],10,64)
  if err!=nil||!discoverySequence(seq)||seen[seq]{return nil,errors.New("invalid or duplicate installed discovery sequence")}
  seen[seq]=true
  records=append(records,discoveryStateEntry{seq,e.Name()})
 }
 sort.Slice(records,func(i,j int)bool{return records[i].sequence<records[j].sequence})
 return records,nil
}
func readDiscoveryInstalled(dir,name string)(discoveryInstalledRecord,error){
 var rec discoveryInstalledRecord
 raw,err:=readRegular(filepath.Join(dir,name),MaxDiscoveryInstalledRecordBytes);if err!=nil{return rec,err}
 if err:=json.Unmarshal(raw,&rec);err!=nil{return rec,err}
 canonical,err:=canonicalJSON(rec)
 if err!=nil||!bytes.Equal(raw,canonical)||rec.SchemaVersion!="1"||rec.Kind!="INSTALLED_DISCOVERY_DATASET"||!validDiscoveryCheckpoint(rec.Checkpoint)||discoveryRecordName(rec.Checkpoint)!=name||len(rec.Dataset)==0||len(rec.Dataset)>MaxDiscoveryDatasetBytes{return discoveryInstalledRecord{},errors.New("invalid installed discovery record")}
 return rec,nil
}
func authenticateDiscoveryInstalled(rec discoveryInstalledRecord,key ed25519.PublicKey,at time.Time)(*DiscoveryInventory,DiscoveryDatasetReport,error){
 inv,report,err:=AuthenticateDiscoveryDataset(rec.Dataset,key,at,&rec.Checkpoint,false)
 if err!=nil{return nil,DiscoveryDatasetReport{},err}
 if report.NextCheckpoint.Sequence!=rec.Checkpoint.Sequence||report.NextCheckpoint.PayloadSHA256!=rec.Checkpoint.PayloadSHA256||report.NextCheckpoint.KeyID!=rec.Checkpoint.KeyID{return nil,DiscoveryDatasetReport{},errors.New("installed discovery checkpoint mismatch")}
 return inv,report,nil
}

// The temporary file resides inside the lock directory. Linking the fully
// written file into the state directory is the sole commit point. No
// checkpoint/current-pointer split. Requires local hard-link support.
func commitDiscoveryInstalled(dir,lock string,rec discoveryInstalledRecord)error{
 raw,err:=canonicalJSON(rec);if err!=nil{return err}
 if len(raw)>MaxDiscoveryInstalledRecordBytes{return errors.New("discovery installed record budget exceeded")}
 f,err:=os.CreateTemp(lock,"record-");if err!=nil{return err}
 defer os.Remove(f.Name())
 n,err:=f.Write(raw);if err==nil&&n!=len(raw){err=io.ErrShortWrite}
 if err==nil{err=f.Sync()}
 closeErr:=f.Close();if err==nil{err=closeErr}
 if err!=nil{return err}
 return os.Link(f.Name(),filepath.Join(dir,discoveryRecordName(rec.Checkpoint)))
}

// Confirm the new directory entry before removing older records. Some
// filesystems/platforms do not support directory sync; in that case retain
// older records and explicitly report durability unconfirmed.
func discoveryCommitDurability(dir string,records []discoveryStateEntry)(bool,string){
 f,err:=os.Open(dir)
 if err!=nil{return true,"DIRECTORY_SYNC_UNCONFIRMED"}
 err=f.Sync()
 closeErr:=f.Close()
 if err!=nil||closeErr!=nil{return true,"DIRECTORY_SYNC_UNCONFIRMED"}
 return pruneDiscoveryRecords(dir,records),"DIRECTORY_SYNCED"
}

// Prune only older records after commit or successful authentication of the
// current record. Never fall back to a prior record if the newest is invalid.
// Cleanup errors do not roll back an accepted installation.
func pruneDiscoveryRecords(dir string,records []discoveryStateEntry)bool{
 pending:=false
 for i:=0;i<len(records)-discoveryRetainVersions;i++{
  if err:=os.Remove(filepath.Join(dir,records[i].name));err!=nil{pending=true}
 }
 return pending
}

// InstallDiscoveryDataset accepts a local signed package. No network access.
// Verify a previous installation at its accepted time so expiration does not
// block forward updates. A new state requires explicit bootstrap; an existing
// state never bootstraps or resets silently.
func InstallDiscoveryDataset(root string,raw []byte,o DiscoveryInstallOptions)(DiscoveryInstallReport,error){
 var result DiscoveryInstallReport
 if !validDiscoveryInstallOptions(o)||root==""{return result,errors.New("invalid discovery installation options")}
 if o.Bootstrap{
  if _,_,err:=AuthenticateDiscoveryDataset(raw,o.Key,o.At,nil,true);err!=nil{return result,err}
 }
 err:=withDiscoveryState(root,o.Bootstrap,func(dir,lock string)error{
  records,err:=discoveryStateEntries(dir);if err!=nil{return err}
  var previous *DiscoveryDatasetCheckpoint
  var prior discoveryInstalledRecord
  if len(records)==0{
   if !o.Bootstrap{return errors.New("missing installed discovery record; explicit new-state bootstrap required")}
  }else{
   if o.Bootstrap{return errors.New("bootstrap forbidden for existing discovery state")}
   prior,err=readDiscoveryInstalled(dir,records[len(records)-1].name);if err!=nil{return err}
   if o.At.Before(prior.Checkpoint.VerifiedAt){return errors.New("clock earlier than installed discovery checkpoint")}
   if _,_,err:=authenticateDiscoveryInstalled(prior,o.Key,prior.Checkpoint.VerifiedAt);err!=nil{return err}
   previous=&prior.Checkpoint
  }
  _,auth,err:=AuthenticateDiscoveryDataset(raw,o.Key,o.At,previous,o.Bootstrap);if err!=nil{return err}
  if previous!=nil&&auth.Sequence==previous.Sequence{
   pending,durability:=discoveryCommitDurability(dir,records)
   result=DiscoveryInstallReport{"ALREADY_INSTALLED",auth,*previous,pending,durability}
   return nil
  }
  if len(records)>=maxDiscoveryStateEntries{return errors.New("discovery state full; inspect pending cleanup")}
  rec:=discoveryInstalledRecord{"1","INSTALLED_DISCOVERY_DATASET",auth.NextCheckpoint,raw}
  if err:=commitDiscoveryInstalled(dir,lock,rec);err!=nil{return err}
  records=append(records,discoveryStateEntry{auth.Sequence,discoveryRecordName(rec.Checkpoint)})
  pending,durability:=discoveryCommitDurability(dir,records)
  result=DiscoveryInstallReport{"INSTALLED_DISCOVERY_DATASET",auth,rec.Checkpoint,pending,durability}
  return nil
 })
 if err!=nil{return DiscoveryInstallReport{},err}
 return result,nil
}

// LoadInstalledDiscoveryDataset returns only the highest installed sequence
// after current-time verification. Expired, corrupted or wrong-key state
// fails closed; no fallback to old versions or unsigned inventory.
// Successful reads do not change the persisted acceptance clock.
func LoadInstalledDiscoveryDataset(root string,key ed25519.PublicKey,at time.Time)(*DiscoveryInventory,DiscoveryInstallReport,error){
 var inv *DiscoveryInventory
 var report DiscoveryInstallReport
 if len(key)!=ed25519.PublicKeySize||!discoveryTime(at){return nil,report,errors.New("invalid discovery load options")}
 err:=withDiscoveryState(root,false,func(dir,lock string)error{
  records,err:=discoveryStateEntries(dir);if err!=nil{return err}
  if len(records)==0{return errors.New("no installed discovery dataset")}
  rec,err:=readDiscoveryInstalled(dir,records[len(records)-1].name);if err!=nil{return err}
  v,auth,err:=authenticateDiscoveryInstalled(rec,key,at);if err!=nil{return err}
  inv=v
  report=DiscoveryInstallReport{"LOADED_DISCOVERY_DATASET",auth,rec.Checkpoint,len(records)>discoveryRetainVersions,"NOT_CHECKED_ON_LOAD"}
  return nil
 })
 if err!=nil{return nil,DiscoveryInstallReport{},err}
 return inv,report,nil
}
