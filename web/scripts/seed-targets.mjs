// Public research target metadata only; never a certificate inventory or trust graph.
const keys=(obj,expected)=>obj&&typeof obj==="object"&&!Array.isArray(obj)&&Object.keys(obj).sort().join(",")===expected.split(",").sort().join(",");
const check=(v)=>{if(!v)throw new Error("invalid signing seed targets")};
export function projectSeedTargets(input){
 check(keys(input,"schemaVersion,kind,trustStatus,entries")&&input.schemaVersion==="1"&&input.kind==="SIGNING_CA_SEED_TARGETS"&&input.trustStatus==="NOT_ESTABLISHED"&&Array.isArray(input.entries)&&input.entries.length<=64);
 const ids=new Map(),hashes=new Set();
 for(const e of input.entries){
  check(keys(e,"id,label,role,algorithm,sha256,parentId,observation,purpose,redistributionStatus")&&typeof e.id==="string"&&/^[a-z0-9][a-z0-9-]{0,63}$/.test(e.id)&&!ids.has(e.id)&&typeof e.label==="string"&&e.label.length>0&&e.label.length<=128&&["ROOT","INTERMEDIATE"].includes(e.role)&&["RSA","SM2","ECC"].includes(e.algorithm)&&typeof e.sha256==="string"&&/^[a-f0-9]{64}$/.test(e.sha256)&&!hashes.has(e.sha256)&&["PUBLIC_TECHNICAL_SAMPLE","AIA_HTTP","EMBEDDED_PUBLIC_CA_CANDIDATE"].includes(e.observation)&&["DOCUMENT_SEAL","DOCUMENT_SIGNATURE","TIMESTAMP"].includes(e.purpose)&&e.redistributionStatus==="NOT_REVIEWED");
  ids.set(e.id,e);hashes.add(e.sha256);
 }
 for(const e of input.entries){
  if(e.role==="ROOT")check(e.parentId===null);
  else {const p=ids.get(e.parentId);check(p&&p.role==="ROOT"&&p.purpose===e.purpose);}
 }
 // This deliberately shallow grouping reflects the initial sample targets, not verified edges.
 return input.entries.map(e=>({...e}));
}
