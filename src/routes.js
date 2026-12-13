import {timingSafeEqual} from "node:crypto";
import {createUnetProtocolOptionsHandler,assertDirectLoginBrowserOrigin} from "@u-net/server";
import {database,subject} from "./database.js";
import {login,officialInbox,principal,selfTest} from "./login.js";
import {origin,serviceId,json,requireThat,eulaVersion} from "./config.js";
import {broadcast} from "./broadcast.js";
import {admit,deliver,revoke,refreshRevocation} from "./issuance.js";
import {processIssue,processRevocation,sweep} from "./worker.js";
import {activePolicy} from "./policy.js";
import {syntheticAge} from "./age-policy.js";

const methods = {
  "login/challenge":{GET:"challengeDetails",POST:"challenge"},
  "login/approve":{POST:"approve"}, "login/status":{GET:"challengeStatus"},
  "login/exchange":{POST:"exchange"}, "account/retire":{POST:"retire"},
  "official-inbox":{POST:"officialInbox"}, "official-messaging/broadcast":{POST:"broadcast"},
  "self-test":{POST:"selfTest"}, "overview":{GET:"overview"}, "recovery":{GET:"recovery"},
  "demo-age":{POST:"declareAge"},
  "attestations/request":{POST:"request"}, "attestations/process":{POST:"process"},
  "attestations/delivery":{GET:"delivery"}, "attestations/acknowledge":{POST:"ack"},
  "attestations/renew":{POST:"renew"}, "attestations/revoke":{POST:"revoke"}
};

async function overview(db,account) {
  const person = await subject(db,account);
  requireThat(person.status === "active","login_required");
  let policy;
  if (person.eligible && process.env.UNET_AGE_ISSUANCE_ENABLED === "true") {
    policy = await activePolicy();
  }
  const requestType = policy?.check.requestType;
  const recent = (await db.query(`SELECT r.request_id,r.idempotency_key,r.state,r.check_id,r.attestation_hash,b.valid_until,
      v.request_id IS NOT NULL AS revoking FROM unet_attestation_requests_v2 r JOIN age_bindings b USING(request_id)
      LEFT JOIN age_revocations v USING(request_id)
      WHERE r.service_account_ref=$1 ORDER BY r.created_at DESC LIMIT 1`,[account])).rows[0];
  if (policy && recent?.check_id === requestType && ["ready","delivered"].includes(recent.state)
      && await refreshRevocation(db,policy,{requestId:recent.request_id,attestationHash:recent.attestation_hash})) {
    recent.state = "revoked";
  }
  const pristine = !recent && person.revision === 1 && !person.enabled && !person.birthday && person.declared_demo_age == null;
  const state = pristine ? "unassigned" : !person.eligible ? "ineligible" :
    !requestType ? "setup" : !recent || ["revoked","denied"].includes(recent.state) ? "eligible" :
    recent.revoking ? "revoking" : Number(recent.valid_until) <= Date.now()/1000 ? "expired" : recent.state;
  const resume = ["pending","ready"].includes(state) && recent.check_id === requestType;
  return json({success:true,scopedUserId:account,reference:person.reference,state,requestType,eulaVersion,
    ...(resume ? {requestId:recent.request_id,clientRequestId:recent.idempotency_key} : {})});
}

async function dispatch(db,request,url,action) {
  if (action === "recovery") {
    const secret = process.env.CRON_SECRET;
    const token = Buffer.from(request.headers.get("authorization") || "");
    const expected = Buffer.from("Bearer "+secret);
    requireThat(secret?.length >= 32 && token.length === expected.length && timingSafeEqual(token,expected),"login_required");
    return json(await sweep(db));
  }
  if (action === "overview" || action === "request" || action === "process" || action === "declareAge") {
    assertDirectLoginBrowserOrigin(request,origin,action !== "overview");
    const account = await principal(db,request);
    if (action === "overview") return overview(db,account);
    requireThat(request.headers.get("x-age-account") === account,"login_required");
    const input = await request.json();
    if (action === "declareAge") {
      requireThat(process.env.UNET_AGE_ISSUANCE_ENABLED === "true"
        && process.env.UNET_AGE_REQUEST_TYPE === "demo-age-over-18"
        && process.env.UNET_AGE_SCHEMA_ID === "unet.demo-age-authority.demo-age-over-18.v1","not_eligible");
      requireThat(input && Object.keys(input).length === 1 && typeof input.birthDate === "string","invalid_request");
      const age = syntheticAge(input.birthDate,new Date());
      requireThat(Number.isInteger(age) && age >= 0 && age <= 125,"invalid_request");
      if (age < 18) return json({success:true,declared:false});
      const result = await db.query("SELECT public.declare_demo_age($1,$2) AS saved",[account,age]);
      requireThat(result.rows[0]?.saved,"not_eligible");
      return json({success:true,declared:true});
    }
    if (action === "request") return json(await admit(db,account,input),202);
    requireThat(typeof input.requestId === "string" && (await db.query(
      "SELECT 1 FROM unet_attestation_requests_v2 WHERE service_account_ref=$1 AND request_id=$2 AND state='pending'",
      [account,input.requestId])).rowCount === 1,"invalid_request");
    await processIssue(db,input.requestId);
    return json({success:true});
  }
  if (action === "delivery") {
    const requestId = url.searchParams.get("requestId");
    requireThat(url.searchParams.size === 1 && requestId && /^[A-Za-z0-9._:-]{1,512}$/.test(requestId),"invalid_request");
    const capability = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/i.exec(request.headers.get("authorization") || "")?.[1];
    return json(await deliver(db,requestId,capability));
  }
  if (action === "ack") {
    const body = await request.json();
    requireThat(typeof body.attestationHash === "string","invalid_request");
    return json(await deliver(db,body.requestId,body.deliveryCapability,body.attestationHash));
  }
  if (action === "renew") {
    const result = await admit(db,null,await request.json(),true);
    if (result.request.status === "pending") await processIssue(db,result.request.requestId);
    return json(result,202);
  }
  if (action === "revoke") {
    const body = await request.json();
    const status = await revoke(db,body);
    if (status === "pending") {
      try { await processRevocation(db,body.requestId); }
      catch { return json({success:true,state:"pending"},202); }
    }
    return json({success:true,state:"revoked"});
  }
  if (action === "officialInbox") return officialInbox(db,request);
  if (action === "broadcast") return broadcast(db,request);
  if (action === "selfTest") return selfTest(db,request);
  const {handlers,service} = login(db);
  const response = await handlers[action](request);
  if (action === "retire" && response.ok) await service.retryRetirementCleanup().catch(()=>{});
  return response;
}

export async function route(request,getPool = database) {
  const url = new URL(request.url);
  const path = url.pathname.slice("/api/unet/".length);
  if (url.origin !== origin || !url.pathname.startsWith("/api/unet/") || !Object.hasOwn(methods,path)
    || process.env.VERCEL_ENV === "preview" || (process.env.UNET_PROVIDER_ORIGIN ?? origin) !== origin
    || (process.env.UNET_PROVIDER_SERVICE_ID ?? serviceId) !== serviceId) return json({success:false},404);
  const available = methods[path];
  if (request.method === "OPTIONS") {
    const capability = path.startsWith("attestations/") ? "direct_issuer" :
      path.startsWith("official") ? "official_messaging" : "direct_login";
    return createUnetProtocolOptionsHandler({methods:Object.keys(available),capabilities:[capability]})();
  }
  if (!Object.hasOwn(available,request.method)) return json({success:false},405);
  const action = available[request.method];
  try {
    if (request.method === "POST") {
      requireThat(request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() === "application/json","invalid_request");
      const data = await request.arrayBuffer();
      requireThat(data.byteLength <= 65536,"invalid_request");
      request = new Request(url,{method:"POST",headers:request.headers,body:data});
    }
    return await dispatch(getPool(),request,url,action);
  } catch (e) {
    const status = {login_required:401,not_eligible:403,invalid_request:400,direct_login_origin_mismatch:403,
      delivery_capability_invalid:403,revocation_capability_invalid:403,renewal_capability_invalid:403,
      delivery_acknowledgement_invalid:409,renewal_denied:403,issuer_request_idempotency_conflict:409,
      active_credential_exists:409,issuer_request_in_progress:409,replacement_conflict:409}[e.message];
    const code = typeof status === "number" ? e.message : "provider_temporarily_unavailable";
    if (code === "provider_temporarily_unavailable") console.warn("age_route_unavailable",action);
    return json({success:false,error:code},typeof status === "number" ? status : 503);
  }
}
