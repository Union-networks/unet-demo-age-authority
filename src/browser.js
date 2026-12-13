import QRCode from "qrcode";
import {runMiniappLogin} from "@u-net/web-login";

const el = id => document.getElementById(id);
const action = el("action"), qr = el("qr");
const declaration = el("declaration"), birthDate = el("birth-date");
const native = !!window.ReactNativeWebView;
const lifetime = new AbortController();
const signal = lifetime.signal;
const pause = delay => new Promise(resolve => setTimeout(resolve,delay));
let busy = false;

function message(text,error=false) {
  el("status").textContent = text;
  el("status").dataset.error = String(error);
}
function command(text,handler) {
  action.textContent = text;
  action.hidden = !handler;
  action.disabled = busy;
  action.onclick = handler ? () => run(handler) : null;
}
async function run(handler) {
  if (busy || signal.aborted) return;
  busy = action.disabled = true;
  try { await handler(); }
  catch {
    qr.hidden = true;
    declaration.hidden = true;
    birthDate.value = "";
    message(handler === declareAge ? "Could not confirm your demo age. Check account status before trying again." :
      handler === signIn || handler === refresh ? "Sign-in or account status unavailable." :
      "Delivery not confirmed. Check the existing request before trying again.",true);
    const login = handler === signIn || handler === refresh;
    command(login ? "Retry sign-in" : "Check status", login ? signIn : refresh);
  } finally { busy = action.disabled = false; }
}

async function api(path,body,step=signal) {
  const request = await fetch("/api/unet/"+path,{cache:"no-store",credentials:"same-origin",redirect:"error",
    signal:AbortSignal.any([signal,step,AbortSignal.timeout(45000)]),
    ...(body ? {method:"POST",headers:{"content-type":"application/json",
      ...(path.startsWith("attestations/") || path === "demo-age" ? {"x-age-account":account.scopedUserId} : {})},body:JSON.stringify(body)} : {})});
  const result = await request.json();
  if (path === "demo-age" && request.status === 400 && result.error === "invalid_request") {
    return {invalidDate:true};
  }
  if (!request.ok || result.success !== true || signal.aborted) throw Error();
  return result;
}

function host(action,payload,step=signal,timeout=30000) {
  step.throwIfAborted();
  const id = "age_"+crypto.randomUUID();
  return new Promise((resolve,reject)=>{
    const finish = result => {
      clearTimeout(timer);
      step.removeEventListener("abort",cancel);
      if (window.__unetReceiveHostMessage === receive) window.__unetReceiveHostMessage = previous;
      window.removeEventListener("message",listener);
      document.removeEventListener("message",listener);
      if (!result || step.aborted) reject(Error()); else resolve(result);
    };
    const previous = window.__unetReceiveHostMessage;
    function receive(raw) {
      let value;
      try { value = typeof raw === "string" ? JSON.parse(raw) : raw; } catch { return; }
      if (value?.source === "unet-host" && value.id === id) finish(value.ok === true && value.result);
      else previous?.(raw);
    }
    const listener = event => {
      if (!event.origin || event.origin === location.origin) receive(event.data);
    };
    const cancel = () => finish(null);
    const timer = setTimeout(cancel,timeout);
    step.addEventListener("abort",cancel,{once:true});
    window.__unetReceiveHostMessage = receive;
    window.addEventListener("message",listener);
    document.addEventListener("message",listener);
    try { window.ReactNativeWebView.postMessage(JSON.stringify({id,action,payload})); } catch { cancel(); }
  });
}

async function challenge(step) {
  const c = (await api("login/challenge",{},step)).challenge;
  if (c.serviceId !== "demo-age-authority" || c.origin !== location.origin) throw Error();
  return c;
}
const exchange = (c,step) => api("login/exchange",{requestRef:c.requestRef},step);
let account;

async function initialize(user,step) {
  const data = await api("overview",null,step);
  if (!user?.scopedUserId || data.scopedUserId !== user.scopedUserId) throw Error();
  account = user;
  render(data);
  return data;
}
async function signIn() {
  declaration.hidden = qr.hidden = true;
  birthDate.value = "";
  message("Connecting to U-net...");
  if (location.origin !== "https://gov.egress.live") throw Error();
  if (native) {
    await runMiniappLogin({origin:location.origin,signal,createChallenge:challenge,
      approve:(c,s,ctx)=>host("host.createServiceSession",{requestRef:c.requestRef,publicChallenge:c,loginDeadlineMs:ctx.expiresAtMs},s,60000),
      exchange,initialize,complete:(payload,s)=>host("host.completeLaunch",payload,s,5000)});
    return;
  }
  const {serviceId,origin,requestRef,challengeUrl,expiresAtIso} = await challenge(signal);
  const payload = {kind:"unet_service_login",version:2,serviceId,origin,requestRef,challengeUrl,expiresAtIso};
  await QRCode.toCanvas(qr,"unet://service-login?payload="+encodeURIComponent(JSON.stringify(payload)),{width:330,margin:4});
  qr.hidden = false;
  message("Scan with U-net to sign in.");
  while (Date.now() < Date.parse(expiresAtIso) && !signal.aborted) {
    await pause(1500);
    const status = await api("login/status?requestRef="+encodeURIComponent(requestRef));
    if (status.state === "approved") {
      qr.hidden = true;
      return initialize(await exchange({requestRef},signal),signal);
    }
    if (status.state !== "pending") break;
  }
  throw Error();
}

async function refresh() { await initialize(account,signal); }
async function declareAge() {
  if (!birthDate.reportValidity()) return;
  birthDate.disabled = true;
  try {
    message("Checking your demo age...");
    const result = await api("demo-age",{birthDate:birthDate.value});
    if (result.invalidDate) {
      message("Choose a valid date in the past, up to 125 years ago.",true);
      return;
    }
    if (result.declared === false) {
      message("This date is under 18. No age was saved or credential issued.",true);
      return;
    }
    if (result.declared !== true) throw Error();
    birthDate.value = "";
    declaration.hidden = true;
    await refresh();
  } finally { birthDate.disabled = false; }
}
function render(data) {
  const text = {
    unassigned:"Enter a demo birthday to check if you qualify for 18+.",
    ineligible:"This demo account does not qualify for an 18+ credential.",
    setup:"Signed in. The demo issuer is awaiting configuration.",
    eligible:native ? "Your demo account qualifies for an 18+ credential." : "Eligible. Open this miniapp in U-net to receive your credential.",
    pending:"Your existing request is being processed.",
    ready:"Your credential is ready for wallet delivery.",
    delivered:"Wallet delivery confirmed.",
    expired:"Credential expired.", revoked:"Credential revoked.", revoking:"Revocation pending."
  };
  declaration.hidden = data.state !== "unassigned";
  message(text[data.state] || "Credential unavailable.");
  if (data.state === "unassigned") command("Check and save demo age",declareAge);
  else if (native && data.state === "eligible") command("Request 18+ credential",()=>receive(data));
  else if (native && ["pending","ready"].includes(data.state)) command("Resume delivery",()=>receive(data));
  else command("Check status",refresh);
}

async function receive(data) {
  const {requestType,eulaVersion} = data;
  let {requestId,clientRequestId} = data;
  const selector = "age.issuance."+data.reference;
  if (!requestId) {
    message("Waiting for wallet approval...");
    const consentAttemptId = localStorage.getItem(selector) || "age_"+crypto.randomUUID();
    localStorage.setItem(selector,consentAttemptId);
    const context = await host("host.prepareProviderCredentialRequest",
      {requestType,consentAttemptId,consent:{eulaVersion}},signal,180000);
    const fields = ["clientRequestId","holderBinding","holderRevocationSigner","deliveryPublicKey",
      "deliveryCapabilityHash","serviceAccountGenerationCommitment"];
    if (Object.keys(context).length !== fields.length || !fields.every(k=>typeof context[k]==="string")) throw Error();
    clientRequestId = context.clientRequestId;
    const result = await api("attestations/request",{...context,eulaVersion});
    requestId = result.request.requestId;
    if (!requestId || requestId !== result.delivery.requestId || result.delivery.issuerOrigin !== location.origin) throw Error();
    // The provider now owns the durable request selector. A later fresh
    // request must never reuse the consent for this one.
    localStorage.removeItem(selector);
  }
  message("Preparing secure wallet delivery...");
  const deadline = Date.now()+60000;
  for (let i=0; i<20 && Date.now()<deadline && !document.hidden; i++) {
    if (i%6 === 0 && data.state !== "ready") {
      await api("attestations/process",{requestId}).catch(()=>{});
    }
    const result = await host("host.importProviderCredential",{issuerOrigin:location.origin,requestType,requestId,clientRequestId});
    if (result.state === "acknowledged" && result.imported === true && Object.keys(result).length === 2) {
      localStorage.removeItem(selector);
      return refresh();
    }
    if (!["pending","anchoring"].includes(result.state) || !Number.isFinite(result.retryAfterMs)) throw Error();
    await pause(Math.max(1500,result.retryAfterMs));
  }
  await refresh();
}

window.addEventListener("pagehide",()=>{ birthDate.value=""; lifetime.abort(); },{once:true});
window.addEventListener("pageshow",e=>{ if (e.persisted) location.reload(); });
if (native) void run(signIn);
else command("Sign in with U-net",signIn);
