import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash,generateKeyPairSync,sign} from "node:crypto";
import {mkdtemp,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {loadDiscoveryInventory} from "./discovery-inventory.mjs";
import {loadDiscoveryPublication,validateSignedPublication} from "./discovery-publication.mjs";
const sha=b=>createHash("sha256").update(b).digest("hex");
const json=v=>Buffer.from(JSON.stringify(v,null,2).replace(/[<>&\u2028\u2029]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"))+"\n");
const root=fileURLToPath(new URL("../../registry/discovery",import.meta.url));
const at=Date.parse("2026-12-01T01:00:00Z");
async function fixture(){
 const inventory=await loadDiscoveryInventory(root);
 const {privateKey,publicKey}=generateKeyPairSync("ed25519");
 const pem=Buffer.from(publicKey.export({type:"spki",format:"pem"}));
 const keyId=sha(publicKey.export({type:"spki",format:"der"}).subarray(12));
 const policy={schemaVersion:"1",mode:"REQUIRED",keyId,minimumSequence:2};
 const payload={schemaVersion:"1",kind:"DISCOVERY_CA_DATASET",sequence:2,sourceRevision:"a".repeat(40),createdAt:"2026-12-01T00:00:00Z",expiresAt:"2026-12-02T00:00:00Z",trustStatus:"NOT_ESTABLISHED",inventory:inventory.manifest,certificates:inventory.objects.map(o=>({sha256:o.row.sha256,der:o.raw.toString("base64")}))};
 const build=(p=payload)=>{
  const body=json(p),digest=sha(body);
  return json({schemaVersion:"1",kind:"SIGNED_DISCOVERY_CA_DATASET",keyId,payloadSHA256:digest,payload:body.toString("base64"),signature:sign(null,Buffer.from("M78U Trust Registry discovery dataset v1\x00"+digest,"ascii"),privateKey).toString("base64")});
 };
 return {inventory,pem,policy,payload,build};
}
test("valid package binds six exact objects, key and minimum sequence",async()=>{
 const f=await fixture(),raw=f.build(),s=validateSignedPublication(raw,f.pem,f.policy,f.inventory,at);
 assert.equal(s.certificateCount,6);assert.equal(s.sequence,2);assert.equal(s.sha256,sha(raw));assert.equal(s.trustStatus,"NOT_ESTABLISHED");
 assert.throws(()=>validateSignedPublication(raw,f.pem,{...f.policy,minimumSequence:3},f.inventory,at));
 assert.throws(()=>validateSignedPublication(raw,f.pem,{...f.policy,keyId:"b".repeat(64)},f.inventory,at));
 assert.throws(()=>validateSignedPublication(raw,f.pem,f.policy,f.inventory,Date.parse(f.payload.expiresAt)));
 const corrupt=JSON.parse(raw);corrupt.signature=Buffer.alloc(64).toString("base64");
 assert.throws(()=>validateSignedPublication(json(corrupt),f.pem,f.policy,f.inventory,at));
 assert.throws(()=>validateSignedPublication(Buffer.concat([Buffer.from(" "),raw]),f.pem,f.policy,f.inventory,at));
});
test("even correctly signed altered inventory or trust assertion fails",async()=>{
 const f=await fixture();
 for(const edit of [p=>p.inventory.entries[0].label="changed",p=>p.certificates.reverse(),p=>p.certificates[0].der=Buffer.from("bad").toString("base64"),p=>p.trustStatus="TRUSTED",p=>p.sequence=1,p=>p.expiresAt="2027-01-05T00:00:00Z"]){
  const p=structuredClone(f.payload);edit(p);
  assert.throws(()=>validateSignedPublication(f.build(p),f.pem,f.policy,f.inventory,at));
 }
});
test("disabled is explicit; required build cannot silently omit the package",async()=>{
 const f=await fixture(),dir=await mkdtemp(join(tmpdir(),"publication-"));
 try{
  await writeFile(join(dir,"README.md"),"test");
  await writeFile(join(dir,"policy.json"),json({schemaVersion:"1",mode:"DISABLED",keyId:null,minimumSequence:null}));
  assert.equal(await loadDiscoveryPublication(dir,f.inventory,{at}),null);
  await assert.rejects(loadDiscoveryPublication(dir,f.inventory,{at,required:true}));
  await writeFile(join(dir,"latest.json"),f.build());
  await assert.rejects(loadDiscoveryPublication(dir,f.inventory,{at}));
  await writeFile(join(dir,"policy.json"),json(f.policy));
  await assert.rejects(loadDiscoveryPublication(dir,f.inventory,{at}));
  await writeFile(join(dir,"publisher.pem"),f.pem);
  const loaded=await loadDiscoveryPublication(dir,f.inventory,{at,required:true});
  assert.deepEqual(loaded.raw,f.build());assert.equal(loaded.summary.sequence,2);
  await writeFile(join(dir,"unexpected"),"bad");
  await assert.rejects(loadDiscoveryPublication(dir,f.inventory,{at}));
 }finally{await rm(dir,{recursive:true,force:true})}
});
