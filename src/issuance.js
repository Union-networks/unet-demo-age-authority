import {createDirectIssuerService, PostgresDirectIssuerRequestStore as Requests,
  TransactionalIssuanceRecoveryStore as Journal} from "@u-net/issuer";
import {x25519} from "@noble/curves/ed25519.js";
import {subject, transaction, queueRevocation} from "./database.js";
import {origin, eulaVersion, requireThat} from "./config.js";
import {activePolicy, contextFor, samePolicy} from "./policy.js";
import {readLedgerStatus} from "./ledger-transport.js";

const fieldLimit = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export function parseContext(body, renewal) {
  const keys = ["clientRequestId","holderBinding","holderRevocationSigner","deliveryPublicKey",
    "deliveryCapabilityHash","eulaVersion",...(renewal ? ["requestId","renewalCapability"] : ["serviceAccountGenerationCommitment"])];
  requireThat(Object.keys(body).length === keys.length && keys.every(k => typeof body[k] === "string" && body[k].length > 0 && body[k].length <= 512)
    && body.eulaVersion === eulaVersion && /^[1-9]\d{0,76}$/.test(body.holderBinding) && BigInt(body.holderBinding) < fieldLimit
    && /^[\w-]{43}$/.test(body.deliveryPublicKey) && /^[a-f0-9]{64}$/.test(body.deliveryCapabilityHash)
    && /^0x[0-9a-f]{40}$/i.test(body.holderRevocationSigner) && !/^0x0+$/.test(body.holderRevocationSigner)
    && (renewal || /^[0-9a-f]{64}$/.test(body.serviceAccountGenerationCommitment)), "invalid_request");
  const key = Buffer.from(body.deliveryPublicKey,"base64url");
  requireThat(key.toString("base64url") === body.deliveryPublicKey,"invalid_request");
  // Reject small-order delivery keys before a pending request can be reserved.
  try { x25519.getSharedSecret(new Uint8Array(32).fill(1),key); } catch { throw Error("invalid_request"); }
  return {holderBinding:body.holderBinding,holderRevocationSigner:body.holderRevocationSigner,
    deliveryPublicKey:body.deliveryPublicKey,deliveryCapabilityHash:body.deliveryCapabilityHash,idempotencyKey:body.clientRequestId};
}

export async function lockedRequest(db, id) {
  const row = (await db.query(`SELECT r.request_record, b.*, v.request_id IS NOT NULL AS revoking
    FROM unet_attestation_requests_v2 r JOIN age_bindings b USING(request_id)
    LEFT JOIN age_revocations v USING(request_id) WHERE r.request_id=$1 FOR UPDATE OF r`, [id])).rows[0];
  requireThat(row);
  return row;
}

export async function current(db, record, policy) {
  const request = record.input.request;
  const person = await subject(db,request.serviceAccountRef,true);
  const binding = await lockedRequest(db,request.requestId);
  requireThat(person.eligible && person.revision === binding.subject_revision && !binding.revoking
    && samePolicy(record,policy,binding), "not_eligible");
  return {person, request:binding.request_record};
}

// The SDK holds its account/check advisory lock on the same connection as
// create(). A committed request always has its frozen policy and recovery journal.
class Admissions extends Requests {
  constructor(db, policy, parent) { super(db); this.policy=policy; this.parent=parent; }
  async beforeAccountTransaction(db,account,check) {
    this.person = await subject(db,account,true);
    requireThat(this.person.eligible && check === this.policy.check.requestType,"not_eligible");
  }
  createTransactionStore(db) {
    const store = new Admissions(db,this.policy,this.parent);
    store.person = this.person;
    return store;
  }
  async create(record) {
    requireThat(performance.now()-this.policy.observedAt < 20000);
    if (record.replacedAttestationHash) {
      const previous = await this.findByAttestationHash(record.replacedAttestationHash);
      requireThat(previous?.requestId === this.parent?.requestId && previous?.state === "delivered"
        && previous.claims.service_account_generation === record.claims.service_account_generation,"replacement_conflict");
      const b = await lockedRequest(this.db,previous.requestId);
      requireThat(!b.revoking && b.subject_revision === this.person.revision,"replacement_conflict");
      if (record.renewalOfRequestId) {
        const p = this.policy.check.credentialPolicy;
        const remaining = Number(b.valid_until)-Date.now()/1000;
        requireThat(p.renewalMode === "silent_reissue" && Number.isInteger(p.renewalWindowDays)
          && remaining > 0 && remaining <= p.renewalWindowDays*86400 && b.policy_digest === this.policy.policyDigest,
          "renewal_denied");
      }
    }
    const context = contextFor(this.policy);
    await super.create(record);
    await this.db.query("INSERT INTO age_bindings VALUES ($1,$2,$3,$4)",
      [record.requestId,this.person.revision,this.policy.policyDigest,context.validUntilEpoch]);
    await new Journal(this.db).reserve({request:record,context});
  }
}

function sdk(store, options = {}) {
  const unavailable = () => { throw Error("worker_required"); };
  return createDirectIssuerService({store,buildCredential:unavailable,anchorCredential:unavailable,
    replacementModeFor:unavailable,revokeReplacedCredential:unavailable,...options});
}

// A holder can revoke directly on the ledger. Absence or a timeout is not revocation.
export async function refreshRevocation(pool, policy, parent) {
  const status = await readLedgerStatus(policy.ledger.readUrl,parent.attestationHash);
  if (status === "revoked") {
    await transaction(pool, async db => {
      const b = await lockedRequest(db,parent.requestId);
      requireThat(b.request_record.attestationHash === parent.attestationHash);
      await new Requests(db).update({...b.request_record,state:"revoked",updatedAtIso:new Date().toISOString()});
    });
    return true;
  }
  requireThat(status === "active");
  return false;
}

export async function admit(pool, account, body, renewal = false) {
  const input = parseContext(body,renewal);
  const store = new Requests(pool);
  if (renewal) {
    await sdk(store).getDelivery(body.requestId, body.renewalCapability);
    account = (await store.get(body.requestId)).serviceAccountRef;
  }
  requireThat((await subject(pool,account)).eligible,"not_eligible");
  const policy = await activePolicy();
  const checkId = policy.check.requestType;
  const active = await store.findActive(account,checkId);
  requireThat(active.length <= 1,"replacement_conflict");
  const parent = active[0];
  if (parent) await refreshRevocation(pool,policy,parent);
  const service = sdk(new Admissions(pool,policy,parent),{
    replacementModeFor:async () => policy.check.credentialPolicy.replacementMode ?? "deny"
  });
  const result = renewal ? await service.createRenewalRequest({...input,requestId:body.requestId,
    deliveryCapability:body.renewalCapability}) : await service.createRequest({...input,serviceAccountRef:account,checkId,
      consent:{text:"Request synthetic proof of age 18+. Terms "+eulaVersion,acceptedAtIso:new Date().toISOString()},
      claims:{service_account_generation:body.serviceAccountGenerationCommitment}});
  return {success:true,request:{requestId:result.requestId,status:result.state},
    delivery:{issuerOrigin:origin,requestId:result.requestId},replacementRequired:result.replacementRequired};
}

export async function deliver(pool, id, capability, ackHash) {
  requireThat(typeof capability === "string" && capability.length > 0 && typeof id === "string" && id.length>0, "delivery_capability_invalid");
  const initial = await sdk(new Requests(pool)).getDelivery(id,capability);
  if (!["ready","delivered"].includes(initial.state)) {
    requireThat(ackHash === undefined,"delivery_acknowledgement_invalid");
    return {success:true,state:initial.state};
  }
  const policy = await activePolicy();
  requireThat(await readLedgerStatus(policy.ledger.readUrl,initial.attestationHash) === "active","not_eligible");
  return transaction(pool, async db => {
    const record = await new Journal(db).get(id);
    requireThat(record?.phase === "completed");
    const {request} = await current(db,record,policy);
    requireThat(request.attestationHash === initial.attestationHash &&
      request.attestationHash === record.preparation.attestationHash && ["ready","delivered"].includes(request.state));
    const store = new Requests(db);
    const service = sdk(store,{revokeReplacedCredential:async ({attestationHash})=>{
      const predecessor = await store.findByAttestationHash(attestationHash);
      requireThat(predecessor && predecessor.serviceAccountRef===request.serviceAccountRef
        && predecessor.checkId === request.checkId && record.input.request.replacedAttestationHash===attestationHash);
      await queueRevocation(db,predecessor.requestId);
    }});
    if (ackHash !== undefined) {
      await service.acknowledgeDelivery(id,capability,ackHash);
      return {success:true};
    }
    return {success:true,...await service.getDelivery(id,capability)};
  });
}

export async function revoke(pool, body) {
  requireThat(["requestId","attestationHash","deliveryCapability","idempotencyId"].every(k => typeof body[k] === "string"
    && body[k].length > 0 && body[k].length <= 512),"invalid_request");
  return transaction(pool,async db => {
    const request = await sdk(new Requests(db)).authorizeRevocation(body);
    const row = await lockedRequest(db,request.requestId);
    requireThat(row.request_record.attestationHash === request.attestationHash);
    if (row.request_record.state === "revoked") return "revoked";
    await queueRevocation(db,request.requestId);
    return "pending";
  });
}
