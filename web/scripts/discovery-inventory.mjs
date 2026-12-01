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
const nationalRoot="9c28d3847414bfff1a5749e7e2381146f82842083e8c592e16a612d04a5ba8cd";
const nationalSHA1="0605b626168a7a785d37b978b2d7210585d88fd9";
const nationalBundle="ffdd631602b703f143b8e398a6ad97f9689a9ae8357d0beeda731db68bd06f2a";
const nationalURL="https://www.bjca.cn/u4d/SM2%E7%AE%97%E6%B3%95/files/BJCASM2CA.zip";
const approvedSources=[{"id":"bjca-national-root-bundle","catalogURL":"https://www.bjca.cn/service/down_198.html","referenceURL":"https://www.gdca.com.cn/export/sites/default/customer_service/.content/attachments/GDCA-CPS-V4.5.pdf","referenceLabel":"GDCA CPS v4.5 appendix 2, p.172","observedOn":"2026-12-01","basis":"OWNER_APPROVED_PUBLIC_ROOT_COPY","identityCheck":"PUBLIC_BUNDLE_LOCAL_DER_AND_GDCA_SHA1"},{"id":"sheca-public-repository","catalogURL":"https://www.sheca.com/repository","referenceURL":"https://assets-cdn.sheca.com/documents/UniTrust%20%E8%AF%81%E4%B9%A6%E8%AE%A4%E8%AF%81%E4%B8%9A%E5%8A%A1%E8%A7%84%E5%88%99%20v3.8.2-revised.pdf","referenceLabel":"UniTrust CPS v3.8.2 §9.17","observedOn":"2026-12-01","basis":"PUBLIC_CATALOG_COMPLETE_COPY_DISTRIBUTION","identityCheck":"PUBLISHER_SHA1_CORROBORATED_LOCAL_SHA256"}];
export function validateManifest(m){
 check(keys(m,"schemaVersion,kind,trustStatus,sources,entries")&&m.schemaVersion==="2"&&m.kind==="PUBLIC_CA_DISCOVERY_INVENTORY"&&m.trustStatus==="NOT_ESTABLISHED","profile");
 check(Array.isArray(m.sources)&&m.sources.length===approvedSources.length,"source count");
 for(let i=0;i<approvedSources.length;i++){
  const s=m.sources[i],expected=approvedSources[i];
  check(keys(s,Object.keys(expected).join(","))&&Object.keys(expected).every(k=>k==="observedOn"?date(s[k]):s[k]===expected[k]),"source rule");
 }
 check(Array.isArray(m.entries)&&m.entries.length<=256,"entry budget");
 let previous="";
 for(const e of m.entries){
  check(keys(e,"sha256,publisherSHA1,label,algorithmHint,purpose,origin,originURL,sourceId,originArtifactSHA256")&&hex(e.sha256,64)&&e.sha256>previous&&hex(e.publisherSHA1,40)&&safeText(e.label,128)&&["RSA","SM2","ECC"].includes(e.algorithmHint)&&["DOCUMENT_SIGNATURE","DOCUMENT_SEAL","TIMESTAMP"].includes(e.purpose),"record");
  if(e.sourceId==="sheca-public-repository"){
   check(e.sha256!==nationalRoot&&e.originArtifactSHA256===null&&((e.origin==="AIA_HTTP"&&httpOrigins.has(e.originURL))||(e.origin==="EMBEDDED_CA"&&e.originURL===null)),"SHECA origin");
  }else{
   check(e.sourceId==="bjca-national-root-bundle"&&e.sha256===nationalRoot&&e.publisherSHA1===nationalSHA1&&e.label==="NRCAC ROOTCA 2012"&&e.algorithmHint==="SM2"&&e.purpose==="DOCUMENT_SEAL"&&e.origin==="PUBLIC_BUNDLE_USER_SUPPLIED"&&e.originURL===nationalURL&&e.originArtifactSHA256===nationalBundle,"national root exception");
  }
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
 const manifestText=(await regular(join(root,"manifest.json"),128*1024)).toString("utf8");
 const manifest=validateManifest(JSON.parse(manifestText));
 check(manifestText===JSON.stringify(manifest,null,2)+"\n","noncanonical manifest");
 const dir=join(root,"certificates");check((await lstat(dir)).isDirectory(),"invalid certificate directory");
 const names=(await readdir(dir)).sort(),expected=manifest.entries.map(e=>e.sha256+".der");
 check(names.length===expected.length&&names.every((n,i)=>n===expected[i]),"unexpected/missing certificate");
 const objects=[];let total=0;
 for(const e of manifest.entries){
  const raw=await regular(join(dir,e.sha256+".der"),1024*1024);
  total+=raw.length;check(total<=20*1024*1024,"total DER budget");
  objects.push(inspectObject(e,raw));
 }
 return {manifest,sources:manifest.sources,objects,trustStatus:"NOT_ESTABLISHED",releaseAuthenticated:false};
}
