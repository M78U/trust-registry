// Static discovery hints from exact CA DER. Not the Go path validator.
// Node X509 verifies selected RSA/ECDSA signatures only; SM2 stays unchecked.
import {X509Certificate,createHash} from "node:crypto";
const fail=msg=>{throw new Error("issuer index: "+msg)};
const sha=b=>createHash("sha256").update(b).digest("hex");
function tlv(b,p,end=b.length){
 if(p<0||p+2>end)fail("truncated DER");
 const start=p,tag=b[p++];if((tag&31)===31)fail("unexpected high tag");
 let n=b[p++];if(n&128){
  const k=n&127;if(k<1||k>4||p+k>end||b[p]===0)fail("invalid DER length");
  n=0;for(let j=0;j<k;j++)n=n*256+b[p++];
  if(n<128)fail("nonminimal DER length");
 }
 if(n>end-p)fail("truncated DER value");
 return {tag,start,value:p,end:p+n};
}
function children(b,t){
 const a=[];let p=t.value;
 while(p<t.end){if(a.length>=128)fail("DER member budget");const v=tlv(b,p,t.end);a.push(v);p=v.end}
 return a;
}
function expect(t,tag){if(!t||t.tag!==tag)fail("unexpected DER field");return t}
function contents(b,t){return b.subarray(t.value,t.end)}
function whole(b,t){return b.subarray(t.start,t.end)}
function one(b,tag){const t=expect(tlv(b,0),tag);if(t.end!==b.length)fail("trailing DER");return t}
export function identity(raw){
 const outer=children(raw,one(raw,48));
 if(outer.length!==3)fail("certificate fields");
 const tbs=children(raw,expect(outer[0],48));
 const offset=tbs[0]?.tag===160?1:0;
 if(tbs.length<offset+6)fail("TBSCertificate fields");
 expect(tbs[offset],2);expect(tbs[offset+1],48);
 const issuer=whole(raw,expect(tbs[offset+2],48));
 expect(tbs[offset+3],48);
 const subject=whole(raw,expect(tbs[offset+4],48));expect(tbs[offset+5],48);
 const outerAlgorithm=children(raw,expect(outer[1],48));
 const algorithm=contents(raw,expect(outerAlgorithm[0],6)).toString("hex");
 expect(outer[2],3);
 let ski="",aki="",seen=new Set(),extensionBlock=false;
 for(const item of tbs.slice(offset+6)){
  if(item.tag!==163){if(![129,130].includes(item.tag))fail("unexpected optional field");continue}
  if(extensionBlock)fail("duplicate extension block");extensionBlock=true;
  const inner=children(raw,item);if(inner.length!==1)fail("extension wrapper");
  for(const ext of children(raw,expect(inner[0],48))){
   const fields=children(raw,expect(ext,48));
   if(fields.length<2||fields.length>3)fail("extension fields");
   const oid=contents(raw,expect(fields[0],6)).toString("hex");
   if(seen.has(oid))fail("duplicate extension");seen.add(oid);
   if(fields.length===3)expect(fields[1],1);
   const value=contents(raw,expect(fields.at(-1),4));
   if(oid==="551d0e"){
    const key=contents(value,one(value,4));if(!key.length||key.length>128)fail("SKI size");ski=key.toString("hex");
   }
   if(oid==="551d23"){
    let keySeen=false;
    for(const field of children(value,one(value,48))){
     if(field.tag===128){if(keySeen)fail("duplicate AKI");keySeen=true;const key=contents(value,field);if(!key.length||key.length>128)fail("AKI size");aki=key.toString("hex")}
     else if(![161,130].includes(field.tag))fail("unexpected AKI field");
    }
   }
  }
 }
 return {issuer,subject,issuerNameSHA256:sha(issuer),subjectNameSHA256:sha(subject),ski,aki,algorithm};
}
const algorithms=new Map([
 ["2a864886f70d01010b","rsa"],["2a864886f70d01010c","rsa"],["2a864886f70d01010d","rsa"],
 ["2a8648ce3d040302","ec"],["2a8648ce3d040303","ec"],["2a8648ce3d040304","ec"]
]);
function signature(child,parent){
 const family=algorithms.get(child.id.algorithm);
 if(!family)return "NOT_CHECKED_ALGORITHM";
 try{
  const key=parent.cert.publicKey;
  if(key.asymmetricKeyType!==family)return "NOT_CHECKED_KEY_TYPE";
  return child.cert.verify(key)?"VERIFIED":"NOT_VERIFIED";
 }catch{return "NOT_CHECKED_RUNTIME"}
}
function append(map,key,fp){if(!key)return;const a=map.get(key)||[];a.push(fp);map.set(key,a)}
function sortedMap(map){return Object.fromEntries([...map.entries()].sort(([a],[b])=>a<b?-1:a>b?1:0))}
export function buildIssuerRelationships(objects){
 if(!Array.isArray(objects)||objects.length>256)fail("inventory budget");
 const items=[],fps=new Set(),bySubject=new Map(),bySKI=new Map();let total=0;
 for(const {row,raw} of objects){
  if(!Buffer.isBuffer(raw)||raw.length>1024*1024||sha(raw)!==row.sha256||fps.has(row.sha256))fail("object identity");
  total+=raw.length;if(total>20*1024*1024)fail("total DER budget");
  const cert=new X509Certificate(raw);if(!cert.ca||!cert.raw.equals(raw))fail("not exact CA");
  fps.add(row.sha256);items.push({fp:row.sha256,cert,id:identity(raw)});
 }
 items.sort((a,b)=>a.fp<b.fp?-1:a.fp>b.fp?1:0);
 const index=new Map(items.map(i=>[i.fp,i]));
 for(const i of items){append(bySubject,i.id.subjectNameSHA256,i.fp);append(bySKI,i.id.ski,i.fp)}
 const nodes=[],edges=[];
 for(const child of items){
  const {id,fp}=child,selfIssued=id.issuer.equals(id.subject);
  const selfSignatureStatus=selfIssued?signature(child,child):"NOT_CHECKED_NOT_SELF_ISSUED";
  const candidates=new Set([...(bySubject.get(id.issuerNameSHA256)||[]),...(id.aki?bySKI.get(id.aki)||[]:[])]);
  candidates.delete(fp);
  if(edges.length+candidates.size>16384)fail("edge budget");
  let verified=0;
  for(const parentFP of [...candidates].sort()){
   const parent=index.get(parentFP);
   const issuerDNMatch=id.issuer.equals(parent.id.subject),both=!!id.aki&&!!parent.id.ski;
   const akiSkiMatch=both&&id.aki===parent.id.ski,keyIdentifierConflict=both&&!akiSkiMatch;
   if(!issuerDNMatch&&!akiSkiMatch)continue;
   const signatureStatus=signature(child,parent);
   const candidateStatus=issuerDNMatch&&!keyIdentifierConflict&&signatureStatus==="VERIFIED"?"SIGNATURE_AND_IDENTIFIERS_MATCH":"CANDIDATE_ONLY";
   if(candidateStatus==="SIGNATURE_AND_IDENTIFIERS_MATCH")verified++;
   edges.push({childSHA256:fp,issuerSHA256:parentFP,issuerDNMatch,akiSkiMatch,keyIdentifierConflict,signatureStatus,candidateStatus});
  }
  nodes.push({sha256:fp,subjectNameSHA256:id.subjectNameSHA256,issuerNameSHA256:id.issuerNameSHA256,subjectKeyIdentifier:id.ski,authorityKeyIdentifier:id.aki,selfIssued,selfSignatureStatus,candidateCount:candidates.size,signatureMatchedCount:verified,issuerStatus:selfIssued?"SELF_ISSUED_CANDIDATE":verified?"SIGNATURE_MATCH_FOUND":candidates.size?"CANDIDATE_REQUIRES_CHECK":"NO_IDENTIFIER_CANDIDATE"});
 }
 const common={schemaVersion:"1",trustStatus:"NOT_ESTABLISHED",releaseAuthenticated:false,inventorySHA256:sha(Buffer.from(items.map(i=>i.fp+"\n").join(""),"ascii"))};
 return {relationships:{...common,kind:"STATIC_CA_RELATIONSHIP_PREVIEW",verificationScope:"IDENTIFIERS_AND_SELECTED_RAW_SIGNATURES_ONLY",nodes,edges},issuers:{...common,kind:"STATIC_ISSUER_LOOKUP_PREVIEW",subjectNameSHA256:sortedMap(bySubject),subjectKeyIdentifier:sortedMap(bySKI)}};
}
