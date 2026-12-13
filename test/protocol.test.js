import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {execFileSync} from "node:child_process";
import {route} from "../src/routes.js";
import delivery from "../api/unet/attestations/delivery.js";
import {serviceId,origin,issuerId} from "../src/config.js";
import {ageCheck} from "../src/policy.js";
import {providerDatabaseOptions} from "../src/provider-database-options.js";

test("Engage readiness endpoints implement SDK protocol v2, including both official routes",async()=>{
  const service = JSON.parse(readFileSync("public/.well-known/unet-service.json"));
  assert.equal(service.serviceId,serviceId);
  assert.equal(service.origin,origin);
  assert.deepEqual(service.accountPolicy,{mode:"single",maxAccounts:1,policyVersion:2});
  assert.equal(service.miniapp.launchReadinessVersion,1);
  const routes = [...Object.entries(service.endpoints),...Object.entries(service.issuer.endpoints)];
  assert.equal(routes.length,13);
  assert.equal(new Set(routes.map(r=>r[1])).size,13);
  const previous = process.env.VERCEL_ENV;
  try {
    process.env.VERCEL_ENV = "production";
    for (const [name,url] of routes) {
      assert.equal(new URL(url).origin,origin);
      const response = await route(new Request(url,{method:"OPTIONS"}),()=>assert.fail("no DB for discovery"));
      assert.equal(response.status,204,name);
      assert.equal(response.headers.get("x-unet-protocol-version"),"2");
      assert.ok(response.headers.get("allow").split(", ").includes(name==="status"?"GET":"POST"));
    }
    assert.equal((await route(new Request("https://other.invalid/api/unet/overview"))).status,404);
    process.env.VERCEL_ENV = "preview";
    assert.equal((await route(new Request(service.endpoints.challenge,{method:"OPTIONS"}))).status,404);
  } finally { if (previous === undefined) delete process.env.VERCEL_ENV; else process.env.VERCEL_ENV=previous; }
});

test("fixed wallet delivery route admits only one exact requestId and still requires the bearer",async()=>{
  const url=origin+"/api/unet/attestations/delivery";
  const options=await delivery.fetch(new Request(url,{method:"OPTIONS"}));
  assert.equal(options.status,204);
  assert.equal(options.headers.get("x-unet-protocol-version"),"2");
  const get=query=>route(new Request(url+"?"+query),()=>({query:()=>assert.fail("no lookup before capability")}));
  for (const query of ["","requestId=","requestId=bad%20id","requestId=x&requestId=y",
    "requestId=x&action=delivery","requestId=x&deliveryCapability=secret","other=x"]) {
    assert.equal((await get(query)).status,400);
  }
  const response=await get("requestId=fixture-1");
  assert.equal(response.status,403);
  assert.equal((await response.json()).error,"delivery_capability_invalid");
});

test("wrong profile, unapproved signer, alternate age range and ambiguous matches fail closed",()=>{
  const env = {UNET_AGE_SCHEMA_ID:"schema",UNET_AGE_REQUEST_TYPE:"demo",UNET_AGE_VK_ID:"vk"};
  const row = {requestType:"demo",issuerId,issuerServiceId:serviceId,schemaId:"schema",vkId:"vk",
    templateType:"age",proofProfileId:"claim_range_v1",issuerKeyHashes:["123"],
    predicateParams:{claimPath:"age",claimType:"u64",lowerBound:18,upperBound:4294967295},
    credentialPolicy:{validityMode:"fixed",defaultValidityDays:7}};
  const check = (...checks)=>ageCheck({checks},env,"123");
  assert.equal(check(row),row);
  assert.throws(()=>check(row,row));
  for (const patch of [{issuerId:"wrong"},{status:"draft"},{issuerKeyHashes:[]},{schemaId:"other"},
    {proofProfileId:"other"},{predicateParams:{...row.predicateParams,lowerBound:17}},{credentialPolicy:{validityMode:"none"}}])
    assert.throws(()=>check({...row,...patch}));
});
test("SQL matches the pinned SDK and required TLS cannot be disabled",()=>{
  assert.equal(execFileSync(process.execPath,["scripts/migrate.js"],{encoding:"utf8"}).trim(),
    readFileSync("scripts/setup.sql","utf8").replaceAll("\r","").trim());
  assert.throws(()=>providerDatabaseOptions("postgres://db.example.org/test?sslmode=disable",{NODE_ENV:"production"}));
  assert.equal(providerDatabaseOptions("postgres://db.example.org/test?channel_binding=require").ssl.rejectUnauthorized,true);
  assert.doesNotMatch(readFileSync("public/app.js","utf8"),/PRIVATE_KEY|UNET_PROVIDER_DATABASE|DASHBOARD_BROADCAST|age_subjects/);
});
