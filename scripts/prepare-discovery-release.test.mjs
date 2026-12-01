import {test} from "node:test";
import assert from "node:assert/strict";
import {parseArgs,outsideCheckout,nextPublicationSequence} from "./prepare-discovery-release.mjs";
const id="a".repeat(64),other="b".repeat(64);
const disabled={schemaVersion:"1",mode:"DISABLED",keyId:null,minimumSequence:null};
const required={schemaVersion:"1",mode:"REQUIRED",keyId:id,minimumSequence:3};
const prior={datasetAuthenticated:true,releaseAuthenticated:false,trustStatus:"NOT_ESTABLISHED",sequence:3,nextCheckpoint:{keyId:id,sequence:3}};
test("release command requires explicit external key, public key and new output",()=>{
 const args=["--key=/keys/private.pem","--public-key=/keys/public.pem","--out=/out/one"];
 assert.equal(parseArgs(args).days,30);
 assert.equal(parseArgs([...args,"--days=7"]).days,7);
 for(const invalid of ["--days=31","--days=0","--days=01","--days=1.5","--key=x","--unknown=1"])assert.throws(()=>parseArgs([...args,invalid]));
 assert.throws(()=>parseArgs(args.slice(1)));
});
test("bootstrap and renewal sequence, pin and old signature report checks",()=>{
 assert.equal(nextPublicationSequence(disabled,null,id),1);
 assert.equal(nextPublicationSequence(required,prior,id),4);
 assert.throws(()=>nextPublicationSequence(disabled,prior,id));
 assert.throws(()=>nextPublicationSequence(required,null,id));
 assert.throws(()=>nextPublicationSequence(required,prior,other));
 for(const p of [{...prior,datasetAuthenticated:false},{...prior,trustStatus:"TRUSTED"},{...prior,sequence:2},{...prior,nextCheckpoint:{keyId:other,sequence:3}},{...prior,sequence:Number.MAX_SAFE_INTEGER,nextCheckpoint:{keyId:id,sequence:Number.MAX_SAFE_INTEGER}}])assert.throws(()=>nextPublicationSequence(required,p,id));
});
test("checkout path containment distinguishes siblings from descendants",()=>{
 assert.equal(outsideCheckout("/tmp/repo","/tmp/repo"),false);
 assert.equal(outsideCheckout("/tmp/repo","/tmp/repo/private/key"),false);
 assert.equal(outsideCheckout("/tmp/repo","/tmp/repo-other/key"),true);
 assert.equal(outsideCheckout("/tmp/repo","/tmp/keys/key"),true);
});
