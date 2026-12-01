#!/usr/bin/env node
// Local operator-only tool. Never signs in Cloudflare or pushes Git.
import {createHash,createPublicKey} from "node:crypto";
import {execFileSync} from "node:child_process";
import {lstat,mkdir,mkdtemp,readFile,readdir,realpath,rm,writeFile} from "node:fs/promises";
import {basename,dirname,isAbsolute,join,relative,resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {loadDiscoveryInventory} from "../web/scripts/discovery-inventory.mjs";
import {validateSignedPublication} from "../web/scripts/discovery-publication.mjs";
const MAX=25*1024*1024;
const sha=b=>createHash("sha256").update(b).digest("hex");
const json=v=>JSON.stringify(v,null,2)+"\n";
const check=(ok,msg)=>{if(!ok)throw new Error(msg)};
const hex=(v,n)=>typeof v==="string"&&v.length===n&&/^[a-f0-9]+$/.test(v);
const seq=v=>Number.isSafeInteger(v)&&v>0;
const now=()=>new Date().toISOString().replace(/\.\d{3}Z$/,"Z");
const root=resolve(dirname(fileURLToPath(import.meta.url)),"..");
export function parseArgs(args){
 const opts=new Map();
 for(const a of args){
  const i=a.indexOf("="),key=a.slice(0,i),value=a.slice(i+1);
  check(i>0&&["--key","--public-key","--out","--days"].includes(key)&&value&&!opts.has(key),"usage: node scripts/prepare-discovery-release.mjs --key=FILE --public-key=FILE --out=NEW_DIR [--days=30]");
  opts.set(key,value);
 }
 for(const k of ["--key","--public-key","--out"])check(opts.has(k),"missing "+k);
 const d=opts.get("--days")??"30";
 check(/^(?:[1-9]|[12][0-9]|30)$/.test(d),"days must be 1..30");
 return {key:opts.get("--key"),publicKey:opts.get("--public-key"),out:opts.get("--out"),days:Number(d)};
}
export function outsideCheckout(root,path){
 const rel=relative(root,path);
 return rel===".."||rel.startsWith("../")||rel.startsWith("..\\")||isAbsolute(rel);
}
export function nextPublicationSequence(policy,previous,keyId){
 check(hex(keyId,64)&&policy?.schemaVersion==="1"&&Object.keys(policy).join(",")==="schemaVersion,mode,keyId,minimumSequence","invalid publication policy");
 if(policy.mode==="DISABLED"){
  check(policy.keyId===null&&policy.minimumSequence===null&&previous===null,"invalid initial publication");
  return 1;
 }
 check(policy.mode==="REQUIRED"&&policy.keyId===keyId&&seq(policy.minimumSequence),"publisher change or invalid floor");
 check(previous?.datasetAuthenticated===true&&previous.releaseAuthenticated===false&&previous.trustStatus==="NOT_ESTABLISHED"&&previous.nextCheckpoint?.keyId===keyId&&seq(previous.sequence)&&previous.sequence>=policy.minimumSequence&&previous.nextCheckpoint.sequence===previous.sequence,"previous signed publication not authenticated");
 check(previous.sequence<Number.MAX_SAFE_INTEGER,"sequence exhausted");
 return previous.sequence+1;
}
async function regular(path,max){
 const info=await lstat(path);
 check(info.isFile()&&info.size>0&&info.size<=max,"invalid input file or size: "+path);
 const raw=await readFile(path);
 check(raw.length===info.size&&raw.length<=max,"input changed: "+path);
 return raw;
}
function command(bin,args,cwd,{capture=false}={}){
 // No shell interpolation, no key material in command arguments or logs.
 const result=execFileSync(bin,args,{cwd,env:{...process.env,GOWORK:"off"},encoding:"utf8",stdio:["ignore",capture?"pipe":"inherit","inherit"],maxBuffer:2*1024*1024,timeout:10*60*1000});
 return capture?result.trim():"";
}
function revision(repo){
 check(command("git",["rev-parse","--show-toplevel"],repo,{capture:true})===repo,"repository root mismatch");
 check(command("git",["status","--porcelain=v1","--untracked-files=all"],repo,{capture:true})==="","clean checkout required");
 const rev=command("git",["rev-parse","HEAD"],repo,{capture:true});
 check(hex(rev,40),"invalid Git revision");
 return rev;
}
async function prepare(opts){
 const repo=await realpath(root),key=await realpath(opts.key),pubPath=await realpath(opts.publicKey);
 const parent=await realpath(dirname(resolve(opts.out))),out=join(parent,basename(resolve(opts.out)));
 check(outsideCheckout(repo,key)&&outsideCheckout(repo,pubPath)&&outsideCheckout(repo,out),"keep key files and output outside checkout");
 const keyInfo=await lstat(key);
 check(keyInfo.isFile()&&keyInfo.size>0&&keyInfo.size<=16*1024,"invalid signing key file");
 if(process.platform!=="win32")check((keyInfo.mode&0o077)===0,"signing key permissions must exclude group/other");
 try{await lstat(out);throw new Error("output already exists")}catch(e){if(e.code!=="ENOENT")throw e}
 const pem=await regular(pubPath,4096),pub=createPublicKey(pem),spki=pub.export({type:"spki",format:"der"});
 check(pub.asymmetricKeyType==="ed25519"&&spki.length===44&&Buffer.from(pub.export({type:"spki",format:"pem"})).equals(pem),"canonical Ed25519 public PEM required");
 const keyId=sha(spki.subarray(12)),rev=revision(repo);
 const pubDir=join(repo,"registry/discovery-publication"),policyBytes=await regular(join(pubDir,"policy.json"),4096),policy=JSON.parse(policyBytes);
 check(json(policy)===policyBytes.toString("utf8"),"noncanonical publication policy");
 const names=(await readdir(pubDir)).sort().join(",");
 check(policy.mode==="DISABLED"?names==="README.md,policy.json":policy.mode==="REQUIRED"&&names==="README.md,latest.json,policy.json,publisher.pem","invalid publication directory");
 if(policy.mode==="REQUIRED"){
  check(policy.keyId===keyId&&(await regular(join(pubDir,"publisher.pem"),4096)).equals(pem),"publisher rotation requires a separate procedure");
 }else nextPublicationSequence(policy,null,keyId);
 const scratch=await mkdtemp(join(parent,".discovery-release-"));
 let outputCreated=false;
 try{
  const cli=join(scratch,process.platform==="win32"?"trust-registry.exe":"trust-registry");
  command("go",["test","-mod=readonly","./pkg/registry","./cmd/trust-registry","-run","TestDiscovery","-v"],repo);
  command("go",["build","-mod=readonly","-o",cli,"./cmd/trust-registry"],repo);
  const web=join(repo,"web");
  const tests=(await readdir(join(web,"scripts"))).filter(n=>n.endsWith(".test.mjs")).sort().map(n=>join("scripts",n));
  check(tests.length>0,"missing web tests");
  command(process.execPath,["--test",...tests],web);
  command(process.execPath,["--test","scripts/prepare-discovery-release.test.mjs"],repo);
  check(revision(repo)===rev,"checkout changed during validation");
  let previous=null;
  const checkpoint=join(scratch,"previous-checkpoint.json");
  if(policy.mode==="REQUIRED"){
   const oldPath=join(pubDir,"latest.json"),old=JSON.parse(await regular(oldPath,MAX));
   // The old claimed creation time is merely an evaluation input. The
   // pinned Go verifier must authenticate the old package before use.
   check(typeof old.payload==="string"&&old.payload.length<=MAX,"invalid previous envelope");
   const p=JSON.parse(Buffer.from(old.payload,"base64"));
   check(typeof p.createdAt==="string"&&p.createdAt.length===20,"invalid previous creation time");
   previous=JSON.parse(command(cli,["discovery-dataset","verify","--public-key",pubPath,"--bootstrap","--at",p.createdAt,"--checkpoint-out",checkpoint,oldPath],repo,{capture:true}));
  }
  const sequence=nextPublicationSequence(policy,previous,keyId),created=now(),expires=new Date(Date.parse(created)+opts.days*86400000).toISOString().replace(".000Z","Z");
  const rawPath=join(scratch,"latest.json");
  command(cli,["discovery-dataset","build","--sequence",String(sequence),"--source-revision",rev,"--created-at",created,"--expires-at",expires,"--key",key,"--out",rawPath],repo);
  const report=JSON.parse(command(cli,["discovery-dataset","verify","--public-key",pubPath,...(previous?["--checkpoint",checkpoint]:["--bootstrap"]),rawPath],repo,{capture:true}));
  check(report.datasetAuthenticated===true&&report.releaseAuthenticated===false&&report.trustStatus==="NOT_ESTABLISHED"&&report.sequence===sequence&&report.sourceRevision===rev&&report.nextCheckpoint?.keyId===keyId,"unexpected Go verification report");
  const next={schemaVersion:"1",mode:"REQUIRED",keyId,minimumSequence:sequence};
  const raw=await regular(rawPath,MAX),inventory=await loadDiscoveryInventory(join(repo,"registry/discovery"));
  const summary=validateSignedPublication(raw,pem,next,inventory,Date.now());
  check(summary.sequence===sequence&&summary.sourceRevision===rev&&summary.certificateCount===report.certificateCount,"Go/Node verification mismatch");
  check(revision(repo)===rev,"checkout changed during signing");
  await mkdir(out,{mode:0o700});outputCreated=true;
  await writeFile(join(out,"publisher.pem"),pem,{flag:"wx"});
  await writeFile(join(out,"latest.json"),raw,{flag:"wx"});
  await writeFile(join(out,"policy.json"),json(next),{flag:"wx"});
  return {status:"LOCAL_DISCOVERY_RELEASE_PREPARED",output:out,...summary,previousSequence:previous?.sequence??null,livePublished:false};
 }catch(e){
  if(outputCreated)await rm(out,{recursive:true,force:true});
  throw e;
 }finally{await rm(scratch,{recursive:true,force:true})}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 try{console.log(JSON.stringify(await prepare(parseArgs(process.argv.slice(2))),null,2))}
 catch(e){console.error("discovery release preparation failed: "+e.message);process.exitCode=1}
}
