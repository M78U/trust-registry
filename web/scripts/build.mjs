import {readFile,mkdir,writeFile,copyFile,rm,readdir,stat} from "node:fs/promises";
import {fileURLToPath} from "node:url";
import {resolve,dirname} from "node:path";
import {project} from "./projection.mjs";
import {projectSeedTargets} from "./seed-targets.mjs";
import {loadDiscoveryInventory} from "./discovery-inventory.mjs";
import {buildIssuerRelationships} from "./issuer-relationships.mjs";
import {loadDiscoveryPublication} from "./discovery-publication.mjs";
const args=process.argv.slice(2);
if(args.length>1||(args.length===1&&args[0]!=="--legacy-preview"))throw new Error("usage: node scripts/build.mjs [--legacy-preview]");
const legacy=args[0]==="--legacy-preview";
const here=dirname(fileURLToPath(import.meta.url)),web=resolve(here,".."),root=resolve(web,".."),dist=resolve(web,"dist");
const load=async name=>JSON.parse(await readFile(resolve(root,"pkg/sources",name),"utf8"));
const data=project(await load("sheca.json"),await load("satl.json"),await load("sheca-endpoints.json"),await load("multi-ca.json"));
data.seedTargets=projectSeedTargets(await load("signing-seed-targets.json"));
const inventory=legacy?{sources:[],objects:[],trustStatus:"NOT_ESTABLISHED",releaseAuthenticated:false}:await loadDiscoveryInventory(resolve(root,"registry/discovery"));
data.discovery={schemaVersion:"2",kind:"UNAUTHENTICATED_DISCOVERY_PREVIEW",sources:inventory.sources,trustStatus:inventory.trustStatus,releaseAuthenticated:false,certificates:inventory.objects.map(({row})=>({...row,derPath:"/v1/certificates/"+row.sha256+".der",pemPath:"/v1/certificates/"+row.sha256+".pem"}))};
const required=process.env.DISCOVERY_PUBLICATION_REQUIRED;
if(required!==undefined&&required!=="0"&&required!=="1")throw new Error("invalid DISCOVERY_PUBLICATION_REQUIRED");
if(legacy&&required==="1")throw new Error("legacy build cannot satisfy required discovery publication");
const publication=legacy?null:await loadDiscoveryPublication(resolve(root,"registry/discovery-publication"),inventory,{required:required==="1"});
data.publication=publication?.summary??null;
const derived=buildIssuerRelationships(inventory.objects);
data.relationships=derived.relationships;
const dataModule="export const DATA = "+JSON.stringify(data)+";\n";
if(Buffer.byteLength(dataModule,"utf8")>1024*1024)throw new Error("data module budget exceeded");
// Do not erase a previous build until all inputs have been validated.
await rm(dist,{recursive:true,force:true});await mkdir(dist);
const names=["index.html","style.css","app.js","graph.js","_headers","robots.txt","icon.svg","404.html"];
for(const name of names)await copyFile(resolve(web,"src",name),resolve(dist,name));
await copyFile(resolve(here,"projection.mjs"),resolve(dist,"projection.js"));
await copyFile(resolve(here,"graph-model.mjs"),resolve(dist,"graph-model.js"));
await writeFile(resolve(dist,"data.js"),dataModule);
if(!legacy){
 const caDir=resolve(dist,"v1/certificates");
 await mkdir(caDir,{recursive:true});
 for(const {row,raw,pem} of inventory.objects){
  await writeFile(resolve(caDir,row.sha256+".der"),raw);
  await writeFile(resolve(caDir,row.sha256+".pem"),pem);
 }
 await writeFile(resolve(caDir,"index.json"),JSON.stringify(data.discovery,null,2)+"\n");
 const relationshipDir=resolve(dist,"v1/relationships"),issuerDir=resolve(dist,"v1/issuers");
 await mkdir(relationshipDir,{recursive:true});await mkdir(issuerDir,{recursive:true});
 await writeFile(resolve(relationshipDir,"index.json"),JSON.stringify(derived.relationships,null,2)+"\n");
 await writeFile(resolve(issuerDir,"index.json"),JSON.stringify(derived.issuers,null,2)+"\n");
 if(publication){
  const datasetDir=resolve(dist,"v1/datasets");await mkdir(datasetDir);
  await writeFile(resolve(datasetDir,"latest.json"),publication.raw);
 }
}
let count=0,total=0;
async function checkAssets(dir){
 for(const name of await readdir(dir)){
  const path=resolve(dir,name),s=await stat(path);
  if(s.isDirectory()){await checkAssets(path);continue}
  if(!s.isFile()||s.size>25*1024*1024)throw new Error("static asset size/type limit");
  count++;total+=s.size;
 }
}
await checkAssets(dist);
if(count!==names.length+3+(legacy?0:2*inventory.objects.length+3+(publication?1:0))||count>1024||total>64*1024*1024)throw new Error("static output budget or membership");
console.log("Explorer preview built: "+inventory.objects.length+" public discovery CA originals, "+data.certificates.length+" research rows; "+(publication?"signed discovery sequence "+publication.summary.sequence:"no signed discovery publication")+"; no trusted anchors or authorized trust release.");
