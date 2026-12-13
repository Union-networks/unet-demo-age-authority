import test from "node:test";
import assert from "node:assert/strict";
import {runInNewContext} from "node:vm";
import {readFileSync} from "node:fs";
import {setTimeout as delay} from "node:timers/promises";
import {origin, serviceId} from "../src/config.js";
import {refreshRevocation} from "../src/issuance.js";

test("Android launch completes after current account; request is explicit and ACK must be confirmed",async()=>{
  const elements=Object.fromEntries(["action","status","qr","declaration","birth-date"].map(k=>[k,{dataset:{}}]));
  const date=elements["birth-date"];
  date.reportValidity=()=>Boolean(date.value);
  const events=[], attempts=new Map();
  const window = new EventTarget();
  const document=Object.assign(new EventTarget(),{getElementById:id=>elements[id]});
  const challenge={serviceId,origin,requestRef:"fixture-ref",challenge:"fixture",protocolVersion:2,
    challengeUrl:origin+"/challenge",approvalUrl:origin+"/approve",expiresAtIso:new Date(Date.now()+90000).toISOString()};
  const user={scopedUserId:"account"};
  let state="unassigned";
  const send=(id,result)=>queueMicrotask(()=>window.__unetReceiveHostMessage({source:"unet-host",id,ok:true,result}));
  const context={clientRequestId:"fixture",deliveryPublicKey:"key",holderRevocationSigner:"addr",holderBinding:"123",
    deliveryCapabilityHash:"hash",serviceAccountGenerationCommitment:"commitment"};
  window.ReactNativeWebView={postMessage(raw){
    const {id,action,payload}=JSON.parse(raw);
    events.push(action);
    if(action==="host.createServiceSession") send(id,{...user,requestRef:challenge.requestRef,approved:true,
      launchReadiness:{version:1,launchToken:"a".repeat(64),expiresAtMs:Date.now()+14000}});
    else if(action==="host.completeLaunch") {assert.equal(payload.state,"ready");send(id,{completed:true});}
    else if(action==="host.prepareProviderCredentialRequest") send(id,context);
    else if(action==="host.importProviderCredential") {
      assert.equal(payload.requestId,"fixture-id");
      state="delivered";
      send(id,{state:"acknowledged",imported:true});
    } else assert.fail(action);
  }};
  const fetch=async (url,options)=>{
    events.push(url);
    const ok=value=>Response.json({success:true,...value});
    if (url.endsWith("/challenge")) return ok({challenge});
    if (url.endsWith("/exchange")) return ok(user);
    if (url.endsWith("/overview")) return ok({...user,state,requestType:"age_check",reference:"selector",eulaVersion:"1.0.0"});
    if (url.endsWith("/demo-age")) {
      assert.equal(options.headers["x-age-account"],user.scopedUserId);
      assert.deepEqual(JSON.parse(options.body),{birthDate:date.value});
      if (date.value==="1990-01-01") state="eligible";
      return ok({declared:state==="eligible"});
    }
    if (url.endsWith("/request")) {
      assert.deepEqual(JSON.parse(options.body),{...context,eulaVersion:"1.0.0"});
      assert.equal(options.headers["x-age-account"],user.scopedUserId);
      return ok({request:{requestId:"fixture-id"},delivery:{requestId:"fixture-id",issuerOrigin:origin}});
    }
    if (url.endsWith("/process")) return ok({});
    assert.fail(url);
  };
  runInNewContext(readFileSync("public/app.js","utf8"),{window,document,fetch,location:{origin},
    crypto,TextEncoder,TextDecoder,AbortController,AbortSignal,URL,setTimeout,clearTimeout,
    localStorage:{getItem:k=>attempts.get(k),setItem:(k,v)=>attempts.set(k,v),removeItem:k=>attempts.delete(k)}});
  for(let n=0;n<50 && elements.action.disabled;n++) await delay(5);
  assert.deepEqual(events,["/api/unet/login/challenge","host.createServiceSession","/api/unet/login/exchange",
    "/api/unet/overview","host.completeLaunch"]);
  assert.equal(elements.declaration.hidden,false);
  date.value="2020-01-01";
  await elements.action.onclick();
  assert.match(elements.status.textContent,/under 18/);
  date.value="1990-01-01";
  await elements.action.onclick();
  assert.equal(date.value,"");
  assert.equal(elements.declaration.hidden,true);
  assert.equal(elements.action.textContent,"Request 18+ credential");
  assert.ok(!events.includes("host.prepareProviderCredentialRequest"));
  await elements.action.onclick();
  assert.equal(elements.status.textContent,"Wallet delivery confirmed.");
  assert.equal(attempts.size,0);
  assert.equal(events.filter(a=>a==="host.prepareProviderCredentialRequest").length,1);
});

test("unknown status cannot revoke; exact holder revocation updates its original row",async t=>{
  const hash="a".repeat(64), original={requestId:"fixture",attestationHash:hash,state:"delivered"};
  const policy={ledger:{readUrl:"https://read.invalid"}};
  let stored;
  const db={connect:async()=>db,release(){},query:async(sql,values)=>{
    if(sql.startsWith("SELECT")) return {rows:[{request_record:original}]};
    if(sql.startsWith("UPDATE")) {stored=values[3]; return {rowCount:1};}
  }};
  const saved=global.fetch;
  t.after(()=>{global.fetch=saved});
  for(const [status,id] of [["unknown",hash],["revoked","e".repeat(64)],["revoked",hash]]) {
    global.fetch=async()=>Response.json({success:true,result:{protocolVersion:2,status,attestationHash:"0x"+id}});
    if (status!=="revoked"||id!==hash) {
      await assert.rejects(refreshRevocation(db,policy,original));
      assert.equal(stored,undefined);
    } else assert.equal(await refreshRevocation(db,policy,original),true);
  }
  assert.equal(stored.state,"revoked");
  assert.equal(stored.requestId,original.requestId);
});
