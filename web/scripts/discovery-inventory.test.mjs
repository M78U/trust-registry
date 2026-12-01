import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile,cp,mkdtemp,rm,writeFile} from "node:fs/promises";
import {fileURLToPath} from "node:url";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {loadDiscoveryInventory,validateManifest,inspectObject} from "./discovery-inventory.mjs";
const root=fileURLToPath(new URL("../../registry/discovery",import.meta.url));
const load=async()=>JSON.parse(await readFile(join(root,"manifest.json"),"utf8"));
test("public seed DER exact hashes, CA attributes, and PEM round trip",async()=>{
 const v=await loadDiscoveryInventory(root);
 assert.equal(v.objects.length,6);
 assert.equal(v.objects.filter(o=>o.row.selfIssued).length,3);
 assert.equal(v.objects.filter(o=>o.row.algorithmHint==="SM2").length,2);
 assert.equal(v.releaseAuthenticated,false);
 assert.equal(v.sources.length,2);
 assert.equal(v.objects.find(o=>o.row.sha256==="9c28d3847414bfff1a5749e7e2381146f82842083e8c592e16a612d04a5ba8cd").row.sourceId,"bjca-national-root-bundle");
 assert.ok(v.objects.every(o=>o.row.trustStatus==="NOT_ESTABLISHED"&&o.pem.startsWith("-----BEGIN CERTIFICATE-----")));
});
test("reject modified bytes, unknown source, private input and false trust claims",async()=>{
 const m=await load(),e=m.entries[0],raw=await readFile(join(root,"certificates",e.sha256+".der"));
 const changed=Buffer.from(raw);changed[changed.length-1]^=1;
 assert.throws(()=>inspectObject(e,changed));
 for(const edit of [x=>x.trustStatus="TRUSTED",x=>x.sources[0].catalogURL="https://evil.test",x=>x.entries.find(e=>e.sourceId==="bjca-national-root-bundle").sha256="a".repeat(64),x=>x.entries.find(e=>e.sourceId==="bjca-national-root-bundle").originArtifactSHA256=null,x=>x.entries[0].sourceId="unknown",x=>x.entries[0].originURL="http://127.0.0.1",x=>x.entries[0].leaf="secret",x=>x.entries.reverse(),x=>x.entries.push(x.entries[0])]){
  const copy=structuredClone(m);edit(copy);assert.throws(()=>validateManifest(copy));
 }
});
test("reject unlisted inventory objects",async()=>{
 const tmp=await mkdtemp(join(tmpdir(),"discovery-test-"));
 try{
  await cp(root,join(tmp,"inventory"),{recursive:true});
  await writeFile(join(tmp,"inventory","certificates","unexpected.der"),"no");
  await assert.rejects(loadDiscoveryInventory(join(tmp,"inventory")));
 }finally{await rm(tmp,{recursive:true,force:true})}
});
