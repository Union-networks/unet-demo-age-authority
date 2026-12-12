import assert from "node:assert/strict";
import {createHash, webcrypto} from "node:crypto";
import test from "node:test";
import handler from "../api/provider-claim.js";

test("dashboard discovery returns only the exact issuer-bound public proof", async (t) => {
  const id = "test-claim", challenge = "test-challenge", token = "synthetic-only-token";
  const env = {UNET_PROVIDER_CLAIM_ID:id, UNET_PROVIDER_CLAIM_CHALLENGE:challenge,
    UNET_PROVIDER_CLAIM_TOKEN:token, UNET_PROVIDER_SERVICE_ID:"demo-age-authority",
    UNET_PROVIDER_ORIGIN:"https://gov.egress.live", VERCEL_ENV:"production"};
  const before = Object.fromEntries(Object.keys(env).map(key => [key, process.env[key]]));
  t.after(() => { for (const [k,v] of Object.entries(before)) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  } });
  Object.assign(process.env, env);
  const call = (method = "GET", host = "gov.egress.live") => {
    const res = {headers:{}, setHeader(k,v){this.headers[k]=v}, status(n){this.code=n;return this},
      json(body){this.body=body}, end(){}};
    handler({method, headers:{host}}, res);
    return res;
  };
  const response = call();
  assert.equal(response.code, 200);
  assert.match(response.headers["Cache-Control"], /no-store/);
  const key = await webcrypto.subtle.importKey("raw", Buffer.from(createHash("sha256").update(token).digest("hex")),
    {name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const proof = Buffer.from(await webcrypto.subtle.sign("HMAC", key,
    Buffer.from("test-claim.demo-age-authority.https://gov.egress.live.test-challenge"))).toString("base64url");
  assert.deepEqual(response.body, {claimId:id, challenge, serviceId:"demo-age-authority", origin:env.UNET_PROVIDER_ORIGIN, proof});
  assert.equal(call("HEAD").body, undefined);
  assert.equal(call("POST").code,405);
  assert.equal(call("GET","other.invalid").code,404);
  process.env.VERCEL_ENV = "preview";
  assert.equal(call().code,404);
  process.env.VERCEL_ENV = "production";
  process.env.UNET_PROVIDER_SERVICE_ID = "another-service";
  assert.equal(call().body.error,"claim_binding_mismatch");
  process.env.UNET_PROVIDER_SERVICE_ID = env.UNET_PROVIDER_SERVICE_ID;
  for (const k of ["UNET_PROVIDER_CLAIM_ID","UNET_PROVIDER_CLAIM_CHALLENGE","UNET_PROVIDER_CLAIM_TOKEN"]) {
    delete process.env[k];
    assert.equal(call().body.error, "claim_configuration_incomplete");
    process.env[k] = env[k];
  }
});
