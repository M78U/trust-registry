// Build-time only. Public discovery candidates, never a trust store.
import {X509Certificate,createHash} from "node:crypto";
import {lstat,readdir,readFile} from "node:fs/promises";
import {join} from "node:path";
const check=(ok,msg)=>{if(!ok)throw new Error("discovery inventory: "+msg)};
const keys=(x,k)=>x&&typeof x==="object"&&!Array.isArray(x)&&Object.keys(x).sort().join(",")===k.split(",").sort().join(",");
const hash=(b,alg)=>createHash(alg).update(b).digest("hex");
const hex=(v,n)=>typeof v==="string"&&v.length===n&&/^[a-f0-9]+$/.test(v);
const safeText=(v,n)=>typeof v==="string"&&v.length>0&&v.length<=n&&!/[\u0000-\u001f\u007f]/.test(v);
const date=v=>typeof v==="string"&&/^\d{4}-\d{2}-\d{2}$/.test(v)&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString().slice(0,10)===v;
const catalog="https://www.sheca.com/repository";
const policy="https://assets-cdn.sheca.com/documents/UniTrust%20%E8%AF%81%E4%B9%A6%E8%AE%A4%E8%AF%81%E4%B8%9A%E5%8A%A1%E8%A7%84%E5%88%99%20v3.8.2-revised.pdf";
const httpOrigins=new Set(["http://ldap2.sheca.com/cag2.cer","http://ldap2.sheca.com/root/ucag2root.der","http://ldap2.sheca.com/root/shecasm2sub.der"]);
async function regular(path,max){
 const s=await lstat(path);check(s.isFile()&&s.size>0&&s.size<=max,"invalid file or size");
 const raw=await readFile(path);check(raw.length===s.size&&raw.length<=max,"file changed");return raw;
}
export function validateManifest(m){
 check(keys(m,"schemaVersion,kind,trustStatus,source,entries")&&m.schemaVersion==="1"&&m.kind==="PUBLIC_CA_DISCOVERY_INVENTORY"&&m.trustStatus==="NOT_ESTABLISHED","profile");
 const s=m.source;
 check(keys(s,"id,catalogURL,policyURL,policyVersion,policySection,observedOn,basis,identityCheck")&&s.id==="sheca-public-repository"&&s.catalogURL===catalog&&s.policyURL===policy&&s.policyVersion==="3.8.2"&&s.policySection==="9.17"&&date(s.observedOn)&&s.basis==="PUBLIC_CATALOG_COMPLETE_COPY_DISTRIBUTION"&&s.identityCheck==="PUBLISHER_SHA1_CORROBORATED_LOCAL_SHA256","source rule");
 check(Array.isArray(m.entries)&&m.entries.length<=256,"entry budget");
 let previous="";
 for(const e of m.entries){
  check(keys(e,"sha256,publisherSHA1,label,algorithmHint,purpose,origin,originURL")&&hex(e.sha256,64)&&e.sha256>previous&&hex(e.publisherSHA1,40)&&safeText(e.label,128)&&["RSA","SM2","ECC"].includes(e.algorithmHint)&&["DOCUMENT_SIGNATURE","DOCUMENT_SEAL","TIMESTAMP"].includes(e.purpose),"record");
  check((e.origin==="AIA_HTTP"&&httpOrigins.has(e.originURL))||(e.origin==="EMBEDDED_CA"&&e.originURL===null),"origin");
  previous=e.sha256;
 }
 return m;
}
export function inspectObject(entry,raw){
 check(Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=1024*1024,"DER budget");
 check(hash(raw,"sha256")===entry.sha256&&hash(raw,"sha1")===entry.publisherSHA1,"fingerprint mismatch");
 const c=new X509Certificate(raw);
 check(c.raw.equals(raw)&&c.ca===true,"not exact CA DER");
 // Self-issued is a name comparison, not self-signature or trust validation.
 const pem=c.toString();check(new X509Certificate(pem).raw.equals(raw),"PEM round trip");
 return {row:{...entry,subject:c.subject,issuer:c.issuer,serialNumber:c.serialNumber.toLowerCase(),notBefore:new Date(c.validFrom).toISOString(),notAfter:new Date(c.validTo).toISOString(),selfIssued:c.subject===c.issuer,bytes:raw.length,trustStatus:"NOT_ESTABLISHED"},raw,pem};
}
export async function loadDiscoveryInventory(root){
 check((await lstat(root)).isDirectory(),"invalid inventory directory");
 const manifest=validateManifest(JSON.parse((await regular(join(root,"manifest.json"),128*1024)).toString("utf8")));
 const dir=join(root,"certificates");check((await lstat(dir)).isDirectory(),"invalid certificate directory");
 const names=(await readdir(dir)).sort(),expected=manifest.entries.map(e=>e.sha256+".der");
 check(names.length===expected.length&&names.every((n,i)=>n===expected[i]),"unexpected/missing certificate");
 const objects=[];let total=0;
 for(const e of manifest.entries){
  const raw=await regular(join(dir,e.sha256+".der"),1024*1024);
  total+=raw.length;check(total<=20*1024*1024,"total DER budget");
  objects.push(inspectObject(e,raw));
 }
 return {source:manifest.source,objects,trustStatus:"NOT_ESTABLISHED",releaseAuthenticated:false};
}
