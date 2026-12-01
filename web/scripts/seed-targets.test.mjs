import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {projectSeedTargets} from "./seed-targets.mjs";
const load=()=>JSON.parse(readFileSync(new URL("../../pkg/sources/signing-seed-targets.json",import.meta.url),"utf8"));
test("six exact research targets are not an inventory or trust store",()=>{
 const rows=projectSeedTargets(load());
 assert.equal(rows.length,6);
 assert.equal(rows.filter(x=>x.role==="ROOT").length,3);
 assert.equal(new Set(rows.map(x=>x.sha256)).size,6);
 assert.ok(rows.every(x=>x.redistributionStatus==="NOT_REVIEWED"));
 assert.equal(rows.find(x=>x.id==="sheca-sm2").parentId,"nrcac-rootca");
 assert.equal(rows.find(x=>x.id==="sheca-g2").parentId,"uca-root-g2");
 assert.equal(rows.find(x=>x.id==="sheca-rapid").parentId,"uca-rapid-root");
});
test("reject malformed identities, extra fields, duplicates, fake clearance and dangling parents",()=>{
 for(const edit of [d=>d.entries[0].sha256="bad",d=>d.entries[0].der="secret",d=>d.entries[1].sha256=d.entries[0].sha256,d=>d.entries[1].redistributionStatus="APPROVED",d=>d.entries[1].parentId="unknown",d=>d.entries[0].parentId=d.entries[1].id,d=>d.trustStatus="TRUSTED"]){
  const d=load();edit(d);assert.throws(()=>projectSeedTargets(d));
 }
});
