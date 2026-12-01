import {DATA} from "./data.js";
import {searchRows} from "./projection.js";
import {mountEvidenceGraph} from "./graph.js";
let graphUI;
const $=id=>document.getElementById(id);
const el=(tag,value,cls)=>{const e=document.createElement(tag);if(value!==undefined)e.textContent=String(value);if(cls)e.className=cls;return e};
const link=(label,url)=>{const a=el("a",label+" ↗");a.href=url;a.rel="noreferrer";return a};
const labels={ROOT:"根证书",INTERMEDIATE:"中间证书",LISTED:"目录列出",DISUSE:"停用目录",GENERAL_RESEARCH:"通用研究",SM2_RESEARCH:"国密研究",EVENT_RESEARCH:"事件证书",TIMESTAMP_RESEARCH:"时间戳",HISTORICAL_RESEARCH:"历史研究",TLS_ONLY_TRANSITION:"TLS 用途变更线索",SM_ROOT_STORE:"国密根证书清单",CHAIN_LISTING:"证书链线索",CERTIFICATE_NAME_LEAD:"证书名称线索",OFFICIAL_PAGE_OBSERVED:"官方页面观察",OFFICIAL_SEARCH_INDEX_ONLY:"仅搜索索引",OFFICIAL_RELATED_POLICY_PAGE:"相关策略页面",DOCUMENT_SIGNING_RESEARCH:"文档签名",MICROSOFT_DOCUMENT_SIGNING_LIST:"Microsoft 文档签名清单",MOZILLA_ROOT_INCLUSION_RECORD:"Mozilla 根证书收录记录",HUAWEI_SM_ROOT_LIST:"Huawei 国密根清单",HUAWEI_ROOT_LIST:"Huawei 根证书清单"};
const policyNames={"document-signing":"电子文档签名","electronic-seal-signing":"电子签章","seal-maker":"制章","timestamping":"时间戳"};
function field(dl,name,value){dl.append(el("dt",name));const dd=el("dd");dd.append(value instanceof Node?value:document.createTextNode(value));dl.append(dd);}
function row(r){
 const d=el("details");d.id="ca-"+r.id;
 const s=el("summary"),n=el("div",r.label,"row-name");n.append(el("small",r.authority+" · "+labels[r.listingStatus]+" · "+labels[r.track]));s.append(n,el("span",labels[r.role],"row-role"));d.append(s);
 const section=el("div",undefined,"detail"),dl=el("dl");
 field(dl,"CA",r.authorityName);field(dl,"目录观察日期",r.observedOn);field(dl,"目录所列到期日",r.validUntil?r.validUntil+"（未从 DER 核实）":"未提供");
 field(dl,"官方 SHA-1",r.sha1?el("code",r.sha1):"未提供");field(dl,"独立 SHA-256 线索",r.sha256Lead?el("code",r.sha256Lead.fingerprint):"尚未取得");
 if(r.sha256Lead)field(dl,"第三方证据",link(labels[r.sha256Lead.scope],r.sha256Lead.sourceURL));
 field(dl,"原始文件入口",r.endpointLocated?link("已定位 · 查看来源页面",r.endpointSourceURL):r.role==="CHAIN_LISTING"?link("链文件线索 · 查看来源页面",r.sourceURL):"待定位");
 field(dl,"来源",link(r.authority+" 来源页面",r.sourceURL));field(dl,"证据状态",labels[r.listingStatus]);field(dl,"证书身份",r.role==="CHAIN_LISTING"?"尚未核对证书链原件及成员":"尚未核对证书原件");field(dl,"分发许可","尚未审核");field(dl,"信任状态","NOT_ESTABLISHED");
 section.append(dl);const btn=el("button","在星图中探索","graph-action");btn.type="button";btn.addEventListener("click",()=>graphUI?.focusCatalog(r.id));section.append(btn);d.append(section);return d;
}
const seedPurpose={DOCUMENT_SEAL:"电子印章",DOCUMENT_SIGNATURE:"文件签署",TIMESTAMP:"时间戳"};
const seedObservation={PUBLIC_TECHNICAL_SAMPLE:"公开技术样本",AIA_HTTP:"HTTP AIA 取得",EMBEDDED_PUBLIC_CA_CANDIDATE:"签署容器内嵌 CA"};
function downloadLink(label,path){const a=el("a",label,"seed-download");a.href=path;a.download="";return a}
const signatureLabels={VERIFIED:"签发签名通过",NOT_VERIFIED:"签名未验证通过",NOT_CHECKED_ALGORITHM:"算法尚未检查",NOT_CHECKED_KEY_TYPE:"公钥类型尚未检查",NOT_CHECKED_RUNTIME:"运行环境未能检查",NOT_CHECKED_NOT_SELF_ISSUED:"非自颁发"};
const issuerLabels={SELF_ISSUED_CANDIDATE:"自颁发 CA 候选",SIGNATURE_MATCH_FOUND:"发现签名及标识匹配的候选上级",CANDIDATE_REQUIRES_CHECK:"存在候选上级，仍需检查",NO_IDENTIFIER_CANDIDATE:"当前索引无标识匹配项"};
function openDiscoveryCertificate(fp){
 $("seed-search").value="";renderSeeds();
 const target=$("discovery-"+fp);if(target){target.open=true;target.querySelector("summary").focus();target.scrollIntoView({block:"center"});}
}
function certificateButton(fp,label){
 const b=el("button",label,"graph-action");b.type="button";b.addEventListener("click",()=>openDiscoveryCertificate(fp));return b;
}
function renderRelationships(){
 const graph=DATA.relationships,rows=new Map(DATA.discovery.certificates.map(r=>[r.sha256,r]));
 if(graph?.kind!=="STATIC_CA_RELATIONSHIP_PREVIEW"||graph.trustStatus!=="NOT_ESTABLISHED"||graph.releaseAuthenticated!==false||!Array.isArray(graph.nodes)||!Array.isArray(graph.edges)||graph.nodes.length!==rows.size||graph.nodes.some(n=>!rows.has(n.sha256))||graph.edges.some(e=>!rows.has(e.childSHA256)||!rows.has(e.issuerSHA256)))throw new Error("unexpected relationship projection");
 const matched=graph.edges.filter(e=>e.candidateStatus==="SIGNATURE_AND_IDENTIFIERS_MATCH").length;
 $("relationship-count").textContent=graph.nodes.length?graph.nodes.length+" 张 CA · "+graph.edges.length+" 条候选关系 · "+matched+" 条签名及标识匹配":"此兼容预览未发布证书关系";
 const cards=[];
 for(const node of graph.nodes){
  const card=el("article",undefined,"relationship-card"),row=rows.get(node.sha256);
  card.append(certificateButton(node.sha256,row.label),el("p",issuerLabels[node.issuerStatus],"note"));
  if(node.selfIssued)card.append(el("p","自签名："+(signatureLabels[node.selfSignatureStatus]||node.selfSignatureStatus),"note"));
  for(const e of graph.edges.filter(e=>e.childSHA256===node.sha256)){
   const parent=el("div",undefined,"relationship-edge");
   parent.append(el("span","↑ 候选签发者"),certificateButton(e.issuerSHA256,rows.get(e.issuerSHA256).label));
   parent.append(el("small",(signatureLabels[e.signatureStatus]||e.signatureStatus)+" · DN "+(e.issuerDNMatch?"匹配":"不匹配")+" · AKI/SKI "+(e.akiSkiMatch?"匹配":e.keyIdentifierConflict?"冲突":"未匹配")));
   card.append(parent);
  }
  cards.push(card);
 }
 $("relationship-results").replaceChildren(...cards);
 if(graph.nodes.length){$("relationship-index").hidden=false;$("issuer-index").hidden=false;}
}
function renderSeeds(){
 const q=$("seed-search").value.trim().toLowerCase(),published=DATA.discovery.certificates;
 const found=new Set(published.map(r=>r.sha256));
 const pending=DATA.seedTargets.filter(r=>!found.has(r.sha256));
 const rows=[...published.map(r=>({...r,available:true})),...pending.map(r=>({...r,available:false}))];
 const hits=rows.filter(r=>!q||[r.label,r.algorithmHint||r.algorithm,r.sha256,r.subject||"",r.issuer||"",r.publisherSHA1||""].some(v=>v.toLowerCase().includes(q)));
 $("seed-count").textContent=hits.length+" / "+rows.length+" 条 · "+published.length+" 张可获取 CA · "+pending.length+" 个待补充目标";
 const groups=[];
 for(const purpose of Object.keys(seedPurpose)){
  const members=hits.filter(r=>r.purpose===purpose).sort((a,b)=>Number(b.selfIssued??(b.role==="ROOT"))-Number(a.selfIssued??(a.role==="ROOT"))||a.label.localeCompare(b.label));
  if(!members.length)continue;
  const card=el("article",undefined,"seed-family");
  const missing=members.filter(r=>!r.available).length;
  card.append(el("h3",seedPurpose[purpose]),el("p",missing?"含待补充目标 · 候选材料":"公开候选材料 · 未建立信任","note"));
  for(const r of members){
   const detail=el("details"),summary=el("summary"),name=el("div",r.label,"row-name");
   detail.id="discovery-"+r.sha256;
   name.append(el("small",(r.algorithmHint||r.algorithm)+" · "+(r.available?(r.selfIssued?"自颁发 CA 候选":"CA 候选"):"待入库")+" · "+(r.available?"原件可获取":"仅研究目标")));
   summary.append(name);detail.append(summary);
   const dl=el("dl",undefined,"seed-fields");
   field(dl,"SHA-256",el("code",r.sha256));
   if(r.available){
    field(dl,"Subject",r.subject);field(dl,"Issuer",r.issuer);
    field(dl,"CA 序列号",el("code",r.serialNumber));
    const n=DATA.relationships.nodes.find(n=>n.sha256===r.sha256);
    if(n){field(dl,"SKI",n.subjectKeyIdentifier?el("code",n.subjectKeyIdentifier):"无");field(dl,"AKI",n.authorityKeyIdentifier?el("code",n.authorityKeyIdentifier):"无");field(dl,"签发者发现",issuerLabels[n.issuerStatus]);}
    field(dl,"有效期 (UTC)",r.notBefore+" — "+r.notAfter);
    field(dl,"官方目录 SHA-1",el("code",r.publisherSHA1));
    const source=DATA.discovery.sources.find(s=>s.id===r.sourceId);
    if(!source)throw new Error("missing source");
    const national=source.id==="bjca-national-root-bundle";
    field(dl,"原件来源",r.origin==="AIA_HTTP"?"用户报告 HTTP 来源："+r.originURL:national?link("BJCA 公开证书链（用户提供 ZIP）",r.originURL):"签署容器中提取的公共 CA");
    field(dl,"来源证据",link(national?"BJCA 官方证书链目录":"SHECA 官方目录",source.catalogURL));
    field(dl,national?"身份佐证":"再分发依据",link(source.referenceLabel,source.referenceURL));
    if(national){field(dl,"原始 ZIP SHA-256",el("code",r.originArtifactSHA256));field(dl,"再分发依据","项目维护者批准的公开根证书完整复制；非官方授权声明");}
    field(dl,"身份核对",national?"用户提供的公开证书链原件，与 GDCA 官方 SHA-1 及本地 SHA-256 一致":"本地 SHA-256 与官方目录 SHA-1；直接官方 DER 比对待完成");
    field(dl,"信任状态","NOT_ESTABLISHED");detail.append(dl);
    const links=el("div",undefined,"seed-downloads");
    links.append(downloadLink("DER 原件",r.derPath),downloadLink("PEM",r.pemPath));detail.append(links);
   }else{
    field(dl,"原件来源",seedObservation[r.observation]);field(dl,"公开入库","待确认精确来源及再分发条件");
    field(dl,"信任状态","NOT_ESTABLISHED");detail.append(dl);
   }
   card.append(detail);
  }
  groups.push(card);
 }
 $("seed-results").replaceChildren(...groups);
 if(!groups.length)$("seed-results").append(el("p","未找到匹配的证书或研究目标。","note"));
}
function render(){
 const rows=searchRows(DATA,$("search").value,$("role").value,$("track").value,$("status").value,$("authority").value);
 $("result-count").textContent=rows.length+" / "+DATA.certificates.length+" 条研究目录记录";
 $("results").replaceChildren(...rows.map(row));
 if(!rows.length)$("results").append(el("p","没有匹配的目录记录。未找到并不表示证书不可信。","note"));
}
function openCA(id){
 $("search").value="";$("authority").value="";$("role").value="";$("track").value="";$("status").value="";render();
 const target=$("ca-"+id);if(target){target.open=true;target.querySelector("summary").focus();target.scrollIntoView({block:"center"});}
}
try{
 if(DATA.schemaVersion!=="1"||DATA.kind!=="PUBLIC_RESEARCH_CATALOG_PREVIEW"||DATA.trustStatus!=="NOT_ESTABLISHED"||DATA.releaseAuthenticated!==false)throw new Error("unexpected data profile");
 if(!Array.isArray(DATA.seedTargets)||DATA.discovery?.schemaVersion!=="2"||!Array.isArray(DATA.discovery.sources)||DATA.discovery?.kind!=="UNAUTHENTICATED_DISCOVERY_PREVIEW"||DATA.discovery.trustStatus!=="NOT_ESTABLISHED"||DATA.discovery.releaseAuthenticated!==false||!Array.isArray(DATA.discovery.certificates))throw new Error("unexpected discovery projection");
 const present=new Set(DATA.discovery.certificates.map(r=>r.sha256));
 $("count-seed").textContent=DATA.seedTargets.filter(r=>!present.has(r.sha256)).length;
 $("count-inventory").textContent=present.size;
 if(DATA.discovery.sources.length)$("inventory-index").hidden=false;
 const pub=DATA.publication;
 if(pub){
  const current=Date.now()>=Date.parse(pub.createdAt)&&Date.now()<Date.parse(pub.expiresAt);
  $("dataset-status").textContent=current?"构建时发布签名校验通过 · 候选认证材料":"该已发布数据集不在当前有效期内，请勿作为当前版本安装";
  $("dataset-metadata").textContent="Sequence "+pub.sequence+" · "+pub.certificateCount+" 张 CA · 有效至 "+pub.expiresAt+" · SHA-256 "+pub.sha256;
  $("dataset-details").hidden=false;
  $("dataset-download").hidden=!current;
 }
 renderRelationships();
 $("seed-search").addEventListener("input",renderSeeds);renderSeeds();
 $("count-ca").textContent=DATA.certificates.length;$("count-hash").textContent=DATA.certificates.filter(r=>r.sha256Lead).length;$("count-satl").textContent=DATA.program.length;
 for(const id of ["search","authority","role","track","status"])$(id).addEventListener(id==="search"?"input":"change",render);
 render();
 graphUI=mountEvidenceGraph(DATA,openCA);
 for(const r of DATA.program){
  const item=el("div",undefined,"program-row"),name=el("div",r.label);name.append(el("span"," · "+r.authority));const evidence=el("div");evidence.append(el("span","NAME_LEAD_ONLY · "+r.observedOn));
  if(r.candidateListingId){const a=el("a","查看同名 SHECA 目录线索");a.href="#ca-"+r.candidateListingId;a.addEventListener("click",e=>{e.preventDefault();openCA(r.candidateListingId)});evidence.append(a)}
  item.append(name,evidence);$("program-list").append(item);
 }
 for(const p of DATA.policies){const item=el("article",undefined,"policy");item.append(el("h3",policyNames[p.purpose]),el("code",p.id+" · v"+p.version),el("p","CN · 空策略模板 · 0 个授权信任锚"));$("policy-list").append(item)}
}catch{ $("seed-count").textContent="数据无法载入，请重新打开页面。";$("result-count").textContent="研究目录无法载入，请重新打开页面。";$("result-count").className="error"; }
