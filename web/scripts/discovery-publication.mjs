// Build-only validation of the public, signed discovery publication.
import {createHash,createPublicKey,verify} from "node:crypto";
import {lstat,readFile,readdir} from "node:fs/promises";
import {join} from "node:path";
const MAX=25*1024*1024,MAX_PAYLOAD=30*1024*1024;
const domain="M78U Trust Registry discovery dataset v1\x00";
const check=(ok,msg)=>{if(!ok)throw new Error("discovery publication: "+msg)};
const sha=b=>createHash("sha256").update(b).digest("hex");
const hex=(v,n)=>typeof v==="string"&&v.length===n&&/^[a-f0-9]+$/.test(v);
const keys=(v,expected)=>v&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).join(",")===expected;
const sequence=v=>Number.isSafeInteger(v)&&v>0;
// Match Go's MarshalIndent for this constrained schema, including HTML escaping.
const canonical=v=>JSON.stringify(v,null,2).replace(/[<>&\u2028\u2029]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"))+"\n";
function parse(raw){
 const v=JSON.parse(raw.toString("utf8"));
 check(Buffer.from(canonical(v),"utf8").equals(raw),"noncanonical JSON");
 return v;
}
function b64(s,max){
 check(typeof s==="string"&&s.length>0&&s.length<=Math.ceil(max/3)*4,"base64 budget");
 const raw=Buffer.from(s,"base64");
 check(raw.length<=max&&raw.toString("base64")===s,"invalid base64");
 return raw;
}
function utc(s){
 check(typeof s==="string"&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s),"UTC time required");
 const t=Date.parse(s);
 check(Number.isFinite(t)&&t>=0&&new Date(t).toISOString().replace(".000Z","Z")===s,"invalid UTC time");
 return t;
}
function validatePolicy(p){
 check(keys(p,"schemaVersion,mode,keyId,minimumSequence")&&p.schemaVersion==="1","policy schema");
 check((p.mode==="DISABLED"&&p.keyId===null&&p.minimumSequence===null)||(p.mode==="REQUIRED"&&hex(p.keyId,64)&&sequence(p.minimumSequence)),"policy configuration");
}
function publisher(pem){
 check(Buffer.isBuffer(pem)&&pem.length<=4096,"key size");
 const key=createPublicKey(pem);
 check(key.asymmetricKeyType==="ed25519","Ed25519 public key required");
 const spki=key.export({type:"spki",format:"der"});
 check(spki.length===44&&spki.subarray(0,12).toString("hex")==="302a300506032b6570032100","public key encoding");
 check(Buffer.from(key.export({type:"spki",format:"pem"})).equals(pem),"exact public PEM required");
 return {key,id:sha(spki.subarray(12))};
}
export function validateSignedPublication(raw,pem,policy,inventory,at){
 validatePolicy(policy);
 check(policy.mode==="REQUIRED"&&Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=MAX,"signed publication required or size limit");
 check(inventory&&inventory.manifest&&Array.isArray(inventory.objects),"validated inventory required");
 check(Number.isSafeInteger(at)&&at>=0,"invalid build clock");
 const {key,id}=publisher(pem);
 check(id===policy.keyId,"publisher key pin mismatch");
 const envelope=parse(raw);
 check(keys(envelope,"schemaVersion,kind,keyId,payloadSHA256,payload,signature")&&envelope.schemaVersion==="1"&&envelope.kind==="SIGNED_DISCOVERY_CA_DATASET"&&envelope.keyId===id,"envelope profile");
 const payload=b64(envelope.payload,MAX_PAYLOAD),sig=b64(envelope.signature,64),digest=sha(payload);
 check(sig.length===64&&envelope.payloadSHA256===digest&&verify(null,Buffer.from(domain+digest,"ascii"),key,sig),"signature mismatch");
 const p=parse(payload);
 check(keys(p,"schemaVersion,kind,sequence,sourceRevision,createdAt,expiresAt,trustStatus,inventory,certificates")&&p.schemaVersion==="1"&&p.kind==="DISCOVERY_CA_DATASET"&&p.trustStatus==="NOT_ESTABLISHED"&&sequence(p.sequence)&&p.sequence>=policy.minimumSequence&&hex(p.sourceRevision,40),"payload profile or sequence floor");
 const start=utc(p.createdAt),end=utc(p.expiresAt);
 check(end>start&&end-start<=31*86400000&&at>=start&&at<end,"dataset not current");
 check(canonical(p.inventory)===canonical(inventory.manifest),"signed inventory manifest differs from checkout");
 check(Array.isArray(p.certificates)&&p.certificates.length>0&&p.certificates.length===inventory.objects.length&&p.certificates.length<=256,"certificate membership");
 let total=0;
 for(let i=0;i<p.certificates.length;i++){
  const c=p.certificates[i],expected=inventory.objects[i];
  check(keys(c,"sha256,der")&&c.sha256===expected.row.sha256,"certificate identity/order");
  const der=b64(c.der,1024*1024);total+=der.length;
  check(total<=20*1024*1024&&sha(der)===c.sha256&&der.equals(expected.raw),"certificate bytes differ from checkout");
 }
 return {sequence:p.sequence,sourceRevision:p.sourceRevision,keyId:id,createdAt:p.createdAt,expiresAt:p.expiresAt,certificateCount:p.certificates.length,sha256:sha(raw),trustStatus:"NOT_ESTABLISHED"};
}
async function regular(path,max){
 const info=await lstat(path);
 check(info.isFile()&&info.size>0&&info.size<=max,"invalid file or size");
 const raw=await readFile(path);
 check(raw.length===info.size&&raw.length<=max,"file size changed");
 return raw;
}
export async function loadDiscoveryPublication(dir,inventory,{required=false,at=Date.now()}={}){
 check((await lstat(dir)).isDirectory(),"invalid publication directory");
 const policy=parse(await regular(join(dir,"policy.json"),4096));
 validatePolicy(policy);
 const names=(await readdir(dir)).sort().join(",");
 if(policy.mode==="DISABLED"){
  check(!required&&names==="README.md,policy.json","publication disabled or unexpected files");
  return null;
 }
 check(names==="README.md,latest.json,policy.json,publisher.pem","publication files incomplete or unexpected");
 const raw=await regular(join(dir,"latest.json"),MAX);
 const pem=await regular(join(dir,"publisher.pem"),4096);
 return {raw,summary:validateSignedPublication(raw,pem,policy,inventory,at)};
}
