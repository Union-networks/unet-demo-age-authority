import test from "node:test";
import assert from "node:assert/strict";
import {Pool} from "pg";
import {readFileSync} from "node:fs";
import {generateKeyPairSync,sign,randomBytes,createHash} from "node:crypto";
import {Interface,keccak256,AbiCoder} from "ethers";
import {x25519} from "@noble/curves/ed25519.js";
import {xchacha20poly1305} from "@noble/ciphers/chacha.js";
import {hkdf} from "@noble/hashes/hkdf.js";
import {sha256} from "@noble/hashes/sha2.js";
import {generateAttestationIssuerEnv,createDomainAdminControlAuthorizationV2} from "@u-net/issuer";
import {route} from "../src/routes.js";
import {processIssue,processRevocation} from "../src/worker.js";
import {serviceId,origin,issuerId,control} from "../src/config.js";
import {admit} from "../src/issuance.js";

const hash = n=>"0x"+n.repeat(64);
const block = {blockHash:hash("a"),checkedHeadHash:hash("b"),blockNumber:1,checkedHeadNumber:2,confirmations:2,requiredConfirmations:2};
const abi = new Interface([
  "function anchor((bytes32 attestationHash,bytes32 issuerIdHash,address holderRevocationSigner,bytes32 requestIdHash,uint64 issuerKeyEpoch,uint256 nonce,uint64 deadline) operation, bytes signature)",
  "function revokeByIssuer((bytes32 attestationHash,bytes32 issuerIdHash,bytes32 requestIdHash,bytes32 reasonHash,uint64 issuerKeyEpoch,uint256 nonce,uint64 deadline) operation, bytes signature)"
]);
function evidence(body) {
  const {kind,chainId,ledgerAddress,signerAddress,attempts,expected} = body;
  const bytes=attempts.map(s=>abi.encodeFunctionData(kind==="anchor"?"anchor":"revokeByIssuer",[s.operation,s.signature]));
  const attemptsDigest=keccak256(AbiCoder.defaultAbiCoder().encode(["string","uint256","address","string","address","bytes[]"],
    ["unet:internal:v2:issuer-operation-target:1",chainId,ledgerAddress,kind,signerAddress,bytes]));
  return {kind,chainId,ledgerAddress,issuerIdHash:expected.issuerIdHash,attestationHash:expected.attestationHash,
    expectedHolderRevocationSigner:expected.holderRevocationSigner??null,attemptsDigest,attemptCount:1,
    maxDeadline:String(attempts[0].operation.deadline),targetStatus:kind==="anchor"?"active":"revoked",
    ...block,blockTimestamp:String(Math.floor(Date.now()/1000)),codeHash:hash("c")};
}

test("isolated PostgreSQL + signed login, readiness, native admission, ledger receipt, ACK and retirement", async t=>{
  assert.equal(process.env.PGHOST,"127.0.0.1");
  assert.equal(process.env.PGUSER,"age_fixture");
  const admin=new Pool();
  t.after(()=>admin.end());
  await admin.query('CREATE DATABASE "demo-age-authority"');
  const owner=new Pool({database:serviceId});
  t.after(()=>owner.end());
  const sql=name=>readFileSync(new URL(name,import.meta.url),"utf8");
  const role=await owner.query(sql("create-role.sql"));
  const pw=role.find(r=>r.rows.length).rows[0].private_runtime_password;
  await owner.query(sql("setup.sql"));
  await owner.query(sql("setup.sql"));
  const pool=new Pool({database:serviceId,user:"age_runtime",password:pw});
  t.after(()=>pool.end());
  const {privateKey,publicKey}=generateKeyPairSync("ed25519");
  const pub=publicKey.export({format:"pem",type:"spki"});
  const priv=privateKey.export({format:"pem",type:"pkcs8"});
  const fixture=await generateAttestationIssuerEnv({serviceId,issuerId});
  for (const line of fixture.env.split("\n")) {
    const pos=line.indexOf("=");
    process.env[line.slice(0,pos)]=line.slice(pos+1);
  }
  Object.assign(process.env,{DASHBOARD_BROADCAST_PUBLIC_KEY_PEM:pub,UNET_PROVIDER_SESSION_SECRET:randomBytes(32).toString("hex"),
    LEDGER_V2_READ_URL:"https://read.invalid",LEDGER_V2_CHAIN_ID:"123",LEDGER_V2_CONTRACT_ADDRESS:"0x"+"1".repeat(40),
    LEDGER_V2_RELAYER_URLS:"https://a.invalid,https://b.invalid",UNET_AGE_ISSUANCE_ENABLED:"true",
    UNET_AGE_REQUEST_TYPE:"demo-age-over-18",UNET_AGE_SCHEMA_ID:"unet.demo-age-authority.demo-age-over-18.v1",UNET_AGE_VK_ID:"vk"});
  const check={issuerServiceId:serviceId,issuerId,requestType:process.env.UNET_AGE_REQUEST_TYPE,schemaId:process.env.UNET_AGE_SCHEMA_ID,vkId:"vk",
    proofProfileId:"claim_range_v1",templateType:"age",issuerKeyHashes:[fixture.credentialPublicKeyHash],
    predicateParams:{claimPath:"age",claimType:"u64",lowerBound:18,upperBound:4294967295},
    credentialPolicy:{validityMode:"fixed",defaultValidityDays:7,renewalMode:"none"}};
  let committed,revoked=false,targetAvailable=false;
  const old=global.fetch;
  t.after(()=>{global.fetch=old});
  global.fetch=async (url,init)=>{
    const {pathname}=new URL(url);
    const data=init?.body && JSON.parse(init.body);
    const json=(payload,status=200)=>Response.json({success:true,protocolVersion:2,...payload},{status});
    if (url===control+"/.well-known/unet-control-keys.json") return json({keys:[{algorithm:"Ed25519",keyId:"test",publicKeyPem:pub}]});
    if (pathname==="/v1/verification-checks") return json({checks:[check]});
    if (pathname.includes("/nonces/issuer/")) return json({result:{issuerIdHash:pathname.split("/").pop(),ledgerNonce:committed?"1":"0"}});
    if (pathname.endsWith("/anchor/reconcile")) {
      if (!committed) return json({status:"pending",reason:"receipt_pending"},202);
      assert.deepEqual(data.operation,committed.operation);
      return json({status:"confirmed",receipt:{...block,chainId:123,ledgerAddress:data.ledgerAddress,
        attestationHash:data.operation.attestationHash,issuerIdHash:data.operation.issuerIdHash,transactionHash:hash("f"),status:"active"}});
    }
    if (pathname.endsWith("/operations/anchor")) {
      if (committed) assert.deepEqual(data,committed);
      committed=data;
      throw Error("simulated lost response");
    }
    if (pathname.endsWith("/target-evidence")) {
      if (!targetAvailable || (data.kind==="issuer_revoke"&&!revoked)) return json({status:"pending",reason:"target_pending"},202);
      return json({status:"target_nonexecutable",evidence:evidence(data)});
    }
    if (pathname.includes("/attestations/")) return json({result:{protocolVersion:2,attestationHash:pathname.split("/").pop(),status:revoked?"revoked":"active"}});
    if (pathname.endsWith("/revoke/issuer")) {revoked=true;return json({transactionHash:hash("d")});}
    throw Error("Unexpected upstream");
  };
  const request=(path,body,headers={})=>route(new Request(origin+"/api/unet/"+path,
    {method:body?"POST":"GET",headers:{origin,"content-type":"application/json",...headers},body:body?JSON.stringify(body):undefined}),()=>pool);
  const probe={version:1,action:"provider.self-test",serviceId,nonce:"probe",checks:["database","replay","direct_login","issuer_storage","delivery","revocation","official_messaging"]};
  const authorization=createDomainAdminControlAuthorizationV2({keyId:"test",privateKeyPem:priv,method:"POST",body:probe,path:"/api/unet/self-test",audience:serviceId});
  const probeHeaders={"x-unet-control-authorization":authorization};
  const results=await (await request("self-test",probe,probeHeaders)).json();
  assert.equal(results.results?.filter(r=>r.status==="passed").length,7,JSON.stringify(results));
  assert.equal((await request("self-test",probe,probeHeaders)).status,403);
  const signed=lines=>sign(null,Buffer.from(lines.join("\n")),privateKey).toString("base64url");
  const created=await request("login/challenge",{});
  const c=(await created.json()).challenge;
  assert.ok(c);
  const secret=created.headers.get("set-cookie").split(";")[0];
  const scopedUserId="demo_account_123456",signedAtIso=new Date().toISOString();
  const approval={protocolVersion:2,serviceId,origin,requestRef:c.requestRef,scopedUserId,accountPublicKeyPem:pub,signedAtIso,
    signature:signed(["unet-direct-login-v2",serviceId,origin,c.requestRef,c.challenge,c.expiresAtIso,scopedUserId,pub,signedAtIso])};
  assert.equal((await request("login/approve",approval)).status,200);
  assert.notEqual((await request("login/exchange",{requestRef:c.requestRef})).status,200);
  const exchanged=await request("login/exchange",{requestRef:c.requestRef},{cookie:secret});
  assert.equal(exchanged.status,200);
  assert.equal(exchanged.headers.getSetCookie().length,2);
  const cookie=exchanged.headers.getSetCookie()[0].split(";")[0];
  const inboxHeaders={"x-unet-inbox-binding":"1"};
  const token=()=>randomBytes(32).toString("base64url");
  const inbox={protocolVersion:2,serviceId,origin,scopedUserId,mailboxAddress:"mbx_"+token(),
    recipientEncryptionPublicKey:token(),sendCapability:"send_"+token(),recipientReference:randomBytes(32).toString("hex")};
  const lines=r=>["unet-official-inbox-registration-v2",r.serviceId,r.origin,r.scopedUserId,r.mailboxAddress,
    r.recipientEncryptionPublicKey,r.sendCapability,r.recipientReference,r.signedAtIso];
  const registration=(changes={})=>{
    const r={...inbox,signedAtIso:new Date().toISOString(),...changes};
    return {...r,signature:signed(lines(r))};
  };
  const register=(r,headers=inboxHeaders)=>request("official-inbox",r,headers);
  const checkAck=async r=>{
    const response=await register(r);
    assert.equal(response.status,200);
    assert.match(response.headers.get("cache-control"),/no-store/);
    assert.deepEqual(await response.json(),{success:true,recipientBinding:{version:1,
      requestDigest:createHash("sha256").update(lines(r).join("\n")).digest("hex")}});
  };
  const denied=async r=>{
    const response=await register(r);
    assert.ok(!response.ok);
    const body=await response.json();
    assert.equal(body.success,false);
    assert.equal(body.recipientBinding,undefined);
  };
  await t.test("official inbox: legacy registration, exact retry, no substitution or rebind",async()=>{
    const legacy=await register(registration(),{});
    assert.deepEqual(await legacy.json(),{success:true});
    const retry=registration();
    await checkAck(retry);
    await checkAck(retry);
    await denied({...retry,signature:token()});
    await denied(registration({signedAtIso:new Date(Date.now()-360000).toISOString()}));
    await denied(registration({recipientEncryptionPublicKey:token()}));
    await denied(registration({sendCapability:"send_"+token()}));
    await denied(registration({recipientReference:randomBytes(32).toString("hex")}));
    await denied(registration({mailboxAddress:"mbx_"+token()}));
    await denied(registration({origin:"https://other.invalid"}));
    await denied(registration({scopedUserId:"different-account"}));
    await checkAck(registration());
    assert.equal((await pool.query("SELECT 1 FROM unet_official_inboxes_v2")).rowCount,1);
  });
  await t.test("official inbox: concurrent new registrations confirm only the committed recipient",async()=>{
    const second="another_demo_account";
    await owner.query("INSERT INTO unet_service_accounts_v2(scoped_user_id,account_public_key_pem,status) VALUES($1,$2,'active')",[second,pub]);
    const fresh=registration({scopedUserId:second,mailboxAddress:"mbx_"+token(),recipientReference:randomBytes(32).toString("hex")});
    const other=registration({...fresh,recipientEncryptionPublicKey:token()});
    const responses=await Promise.all([register(fresh),register(other)]);
    assert.equal(responses.filter(r=>r.ok).length,1);
    const winner=responses[0].ok ? fresh : other;
    await checkAck(winner);
    await owner.query("UPDATE unet_official_inboxes_v2 SET status='retired' WHERE scoped_user_id=$1",[second]);
    await denied(winner);
  });
  const overview=async()=> (await request("overview",null,{cookie})).json();
  const user=await overview();
  assert.equal(user.state,"unassigned");
  await assert.rejects(pool.query("UPDATE age_subjects SET enabled=true"),{code:"42501"});
  await assert.rejects(pool.query("UPDATE age_subjects SET declared_demo_age=50"),{code:"42501"});
  const capability=randomBytes(32).toString("base64url");
  const wallet=x25519.keygen();
  const input={holderBinding:"1234",deliveryPublicKey:Buffer.from(wallet.publicKey).toString("base64url"),
    clientRequestId:"fixture-request-00000001",holderRevocationSigner:"0x"+"a".repeat(40),eulaVersion:"1.0.0",
    deliveryCapabilityHash:createHash("sha256").update(capability).digest("hex"),serviceAccountGenerationCommitment:"e".repeat(64)};
  assert.equal((await request("attestations/request",input,{cookie})).status,401);
  const authenticated = {cookie,"x-age-account":scopedUserId};
  assert.equal((await request("attestations/request",input,authenticated)).status,403);
  const adult={birthDate:"1990-01-01"};
  const declare=(body,headers=authenticated)=>request("demo-age",body,headers);
  assert.equal((await declare(adult,{})).status,401);
  assert.equal((await declare(adult,{cookie,"x-age-account":"other"})).status,401);
  assert.equal((await declare(adult,{...authenticated,origin:"https://other.invalid"})).status,403);
  for (const body of [{age:18},{...adult,reference:user.reference},{birthDate:"2020-02-31"},{birthDate:"2999-01-01"}]) {
    assert.equal((await declare(body)).status,400);
  }
  assert.deepEqual(await (await declare({birthDate:"2020-01-01"})).json(),{success:true,declared:false});
  assert.equal((await overview()).state,"unassigned");
  assert.equal((await request("attestations/request",input,authenticated)).status,403);
  const submissions=await Promise.all([declare(adult),declare(adult)]);
  assert.deepEqual(submissions.map(r=>r.status).sort(),[200,403]);
  assert.equal((await declare({birthDate:"1985-01-01"})).status,403);
  assert.equal((await overview()).state,"eligible");
  const saved=(await owner.query("SELECT synthetic_birth_date,declared_demo_age,revision FROM age_subjects")).rows[0];
  assert.equal(saved.synthetic_birth_date,null);
  assert.equal(saved.revision,2);
  assert.equal(saved.declared_demo_age,Number(new Intl.DateTimeFormat("en",{timeZone:"Europe/Amsterdam",year:"numeric"}).format(new Date()))-1990);
  assert.equal((await request("attestations/request",{...input,age:50},authenticated)).status,400);
  const first=await (await request("attestations/request",input,authenticated)).json();
  const id=first.request.requestId;
  assert.equal((await admit(pool,scopedUserId,input)).request.requestId,id);
  await assert.rejects(admit(pool,scopedUserId,{...input,holderBinding:"456"}));
  await assert.rejects(processIssue(pool,id),/receipt_pending/);
  assert.ok(committed);
  const path="attestations/delivery?requestId="+id;
  const delivery=async()=> (await request(path,null,{authorization:"Bearer "+capability})).json();
  assert.equal((await delivery()).encryptedCredentialEnvelope,undefined);
  await new Promise(resolve=>setTimeout(resolve,15500));
  targetAvailable=true;
  await processIssue(pool,id);
  const item=await delivery();
  assert.equal(item.state,"ready");
  assert.ok(item.encryptedCredentialEnvelope.ciphertext);
  const {senderPublicKey,nonce,ciphertext}=item.encryptedCredentialEnvelope;
  const decode=s=>Buffer.from(s,"base64url");
  const shared=x25519.getSharedSecret(wallet.secretKey,decode(senderPublicKey));
  const key=hkdf(sha256,shared,Buffer.from("unet-credential-delivery-v2"),Buffer.from("credential-envelope"),32);
  const plain=Buffer.from(xchacha20poly1305(key,decode(nonce)).decrypt(decode(ciphertext))).toString();
  const envelope=JSON.parse(plain);
  assert.equal(plain.includes("1990-01-01"),false);
  assert.equal(envelope.attestationCommitment,item.attestationHash);
  assert.equal(envelope.issuerKeyHash,fixture.credentialPublicKeyHash);
  assert.deepEqual(envelope.claims.map(c=>c.path).sort(),["age","service_account_generation","valid_until"]);
  assert.equal(envelope.claims.find(c=>c.path==="age").value,saved.declared_demo_age);
  assert.equal((await request(path,null,{authorization:"Bearer wrong"})).status,403);
  const ack={requestId:id,deliveryCapability:capability,attestationHash:item.attestationHash};
  assert.equal((await request("attestations/acknowledge",{...ack,attestationHash:hash("1")})).status,409);
  for (let i=0;i<2;i++) assert.equal((await request("attestations/acknowledge",ack)).status,200);
  assert.equal((await overview()).state,"delivered");
  assert.equal((await request("attestations/revoke",{...ack,deliveryCapability:"wrong",idempotencyId:"bad"})).status,403);
  const operationId="retire_demo_00000000001";
  const retire={protocolVersion:2,serviceId,origin,operationId,signedAtIso,scopedUserId,
    signature:signed(["unet-service-account-retirement-v2",serviceId,origin,scopedUserId,operationId,signedAtIso])};
  assert.equal((await request("account/retire",retire)).status,200);
  await denied(registration());
  assert.equal((await request("overview",null,{cookie})).status,401);
  assert.equal((await delivery()).encryptedCredentialEnvelope,undefined);
  await processRevocation(pool,id);
  assert.equal((await delivery()).state,"revoked");
  assert.equal(revoked,true);
  assert.equal((await owner.query("SELECT synthetic_birth_date FROM age_subjects")).rows[0].synthetic_birth_date,null);
  assert.equal((await owner.query("SELECT declared_demo_age FROM age_subjects")).rows[0].declared_demo_age,null);
  assert.equal((await pool.query("SELECT declare_demo_age($1,30) AS saved",[scopedUserId])).rows[0].saved,false);
});
