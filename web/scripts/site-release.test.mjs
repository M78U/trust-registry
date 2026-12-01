import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
const html=readFileSync(new URL("../src/index.html",import.meta.url),"utf8");
const repo="https://github.com/M78U/trust-registry";
test("open-source preview exposes repository and version links without changing research boundary",()=>{
  const nav=html.match(/<nav\b[^>]*>[\s\S]*?<\/nav>/)?.[0]??"";
  const hero=html.match(/<section class="hero"[\s\S]*?<\/section>/)?.[0]??"";
  const footer=html.match(/<footer\b[\s\S]*?<\/footer>/)?.[0]??"";
  for(const region of [nav,hero,footer])assert.ok(region.includes('href="'+repo+'"'));
  for(const region of [hero,footer])assert.ok(region.includes('href="'+repo+'/releases/tag/v0.2.0-preview.2"'));
  assert.ok(hero.includes("v0.2.0-preview.2 Developer Preview"));
  assert.ok(!hero.includes("/releases/tag/0.1.0"));
  assert.ok(hero.includes("仅源码发布"));
  assert.ok(html.includes("NOT ESTABLISHED"));
  assert.ok(html.includes("没有正式信任锚"));
  assert.ok(html.includes('<strong>0</strong><span>已授权信任锚</span>'));
  assert.ok(footer.includes('href="'+repo+'/blob/main/LICENSE"'));
});

test("Homebrew onboarding describes the released ARM64 source-build scope",()=>{
  const section=html.match(/<section id="install"[\s\S]*?<\/section>/)?.[0]??"";
  assert.ok(html.includes('href="#install"'));
  assert.ok(section.includes("Homebrew Tap 已更新至 0.2.0-preview.2 源码构建配方"));
  assert.ok(section.includes("最新源码预览版为 v0.2.0-preview.2"));
  assert.ok(section.includes("新版原生 Homebrew 安装及测试结果尚待确认"));
  assert.ok(section.includes("不包含独立 Maintainer、定时任务或 Webhook 通知"));
  for(const value of ["brew tap m78u/tap","brew install m78u/tap/trust-registry","macOS · Apple Silicon","Go 1.26.11","暂不提供 Bottle 或 Intel 版本","trust-registry init --registry ./local-registry","trust-registry validate --registry ./local-registry","未预置可信 CA、生产信任锚或 TUF 管理工具","https://github.com/M78U/homebrew-tap"])assert.ok(section.includes(value),value);
});

test("signing-first site keeps research targets distinct from released certificates",()=>{
 assert.ok(html.includes("开放电子签署认证材料服务"));
 assert.ok(html.indexOf('id="seed"')<html.indexOf('id="catalog"'));
 assert.ok(html.includes('id="seed-search"')&&html.includes('id="seed-results"'));
 assert.ok(html.includes("未入库目标单独标识")&&html.includes('id="count-inventory"')&&html.includes('id="inventory-index"'));
 assert.ok(html.includes("https://siglens.m78u.com")&&html.includes('class="research-fold"')&&html.includes('href="#research"'));
 assert.ok(!html.includes('type="file"'));
});

test("public CA relationships are distinct from the historical research graph",()=>{
 assert.ok(html.indexOf('id="ca-relationships"')<html.indexOf('id="research"'));
 assert.ok(html.includes('id="relationship-results"')&&html.includes('href="/v1/relationships/index.json"')&&html.includes('href="/v1/issuers/index.json"'));
 assert.ok(html.includes("国密签名在此 Web 构建中不检查")&&html.includes("不是完整路径验证"));
});

test("signed discovery download is hidden until build includes a validated package",()=>{
 assert.ok(html.includes('id="datasets"')&&html.includes('id="dataset-details" hidden'));
 assert.ok(html.includes('href="/v1/datasets/latest.json"')&&html.includes("客户端必须使用独立取得的发布公钥"));
 assert.ok(html.includes("尚未启用签名数据集发布"));
});
