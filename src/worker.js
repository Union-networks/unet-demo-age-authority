import {PostgresDirectIssuerRequestStore as Requests, TransactionalIssuanceRecoveryStore as Journal,
  PostgresIssuanceRecoveryStore, TransactionalIssuerOperationLane as Lane, PROVIDER_ISSUER_LANE_TABLES,
  checkIssuerLaneTarget, reconcileRecoveryAnchor, createCredentialEnvelopeV2, encryptCredentialEnvelopeV2,
  signLedgerV2Anchor, signLedgerV2IssuerRevoke, ledgerV2IssuerIdHash, ledgerV2RequestHash,
  ledgerV2ReasonHash} from "@u-net/issuer";
import {isDeepStrictEqual} from "node:util";
import {setTimeout as pause} from "node:timers/promises";
import {issuerId,requireThat} from "./config.js";
import {transaction,subject,queueRevocation} from "./database.js";
import {current,lockedRequest} from "./issuance.js";
import {syntheticAge} from "./age-policy.js";
import {activePolicy,ledgerConfig} from "./policy.js";
import {readLedgerNonce,requestJson} from "./ledger-transport.js";
import {login} from "./login.js";

const epoch = () => Math.floor(Date.now()/1000);
const laneStore = db => new Lane(db,PROVIDER_ISSUER_LANE_TABLES.shared);
const update = (db,record,action) => new Journal(db).transition(record.requestId,record.leaseToken,record.revision,action);

function intentFor(request,hash,ledger,revoke=false) {
  return {...ledger.domain,issuerIdHash:ledgerV2IssuerIdHash(issuerId), issuerKeyEpoch:ledger.signer.keyEpoch,
    signerAddress:ledger.signer.address.toLowerCase(),requiredConfirmations:2,attestationHash:"0x"+hash,
    operationId:request.requestId,requestIdHash:ledgerV2RequestHash(request.requestId),
    ...(revoke ? {kind:"issuer_revoke",reasonHash:ledgerV2ReasonHash("issuer_revoked")} :
      {kind:"anchor",holderRevocationSigner:request.holderRevocationSigner})};
}

async function append(db,intent,submission) {
  const lanes = laneStore(db);
  const lane = await lanes.reserve(intent);
  requireThat(lane?.state === "reserved","lane_busy");
  return lanes.append(lane,{nonce:submission.operation.nonce,deadline:submission.operation.deadline,signature:submission.signature});
}

// Retry only the exact persisted bytes. A relayer response is never publication evidence.
async function send(ledger,path,submission) {
  if (submission.operation.deadline <= epoch()) return;
  for (const base of ledger.relayerUrls) {
    try {
      await requestJson(base+path,{method:"POST",headers:{"content-type":"application/json"},
        body:JSON.stringify(submission)},6000);
      return;
    } catch { /* The receipt read resolves a lost response. */ }
  }
}

async function prepare(record,policy,person) {
  const {request,context} = record.input;
  const age = syntheticAge(person.birthday,new Date(context.validFromEpoch*1000));
  requireThat(age >= 18);
  const envelope = await createCredentialEnvelopeV2({
    requestType:request.checkId, schemaId:context.schemaId, issuerId, issuerKeyId:policy.keyId,
    issuerCredentialKeyId:context.credentialKeyId, credentialPrivateKeyPem:policy.credentialPrivateKeyPem,
    holderBinding:request.holderBinding,validFromEpoch:context.validFromEpoch,validUntilEpoch:context.validUntilEpoch,
    statusEpoch:1,claims:[
      {path:"age",type:"u64",value:age},
      {path:"service_account_generation",type:"string",value:request.claims.service_account_generation},
      {path:"valid_until",type:"u64",value:context.validUntilEpoch}
    ]
  });
  return {attestationHash:envelope.attestationCommitment,encryptedCredentialEnvelope:
    encryptCredentialEnvelopeV2(envelope,request.deliveryPublicKey)};
}

async function advance(pool,record) {
  const {request,context} = record.input;
  const policy = await activePolicy();
  const ledger = policy.ledger;
  if (record.phase === "reserved") {
    const {person} = await transaction(pool,db=>current(db,record,policy));
    const preparation = await prepare(record,policy,person);
    record = await transaction(pool,async db=>{
      await current(db,record,policy);
      return update(db,record,{kind:"prepare",preparation});
    });
  }
  const hash = record.preparation.attestationHash;
  const intent = intentFor(request,hash,ledger);
  if (record.phase === "prepared") {
    const nonce = await readLedgerNonce(ledger.readUrl,context.issuerIdHash);
    record = await transaction(pool,async db=>{
      const {request:stored} = await current(db,record,policy);
      requireThat(isDeepStrictEqual(stored,request));
      const submission = signLedgerV2Anchor({...ledger,attestationHash:hash,holderRevocationSigner:request.holderRevocationSigner,
        requestId:request.requestId,nonce,deadline:Math.min(epoch()+300,context.validUntilEpoch)});
      await append(db,intent,submission);
      return update(db,record,{kind:"submit",submission});
    });
  }
  requireThat(record.phase === "submitted" && context.chainId === ledger.domain.chainId
    && context.ledgerAddress === ledger.domain.ledgerAddress && context.issuerKeyEpoch === ledger.signer.keyEpoch);
  const lane = await transaction(pool,db=>laneStore(db).reserve(intent));
  requireThat(lane?.state === "signed" && lane.attempts.length === 1 && lane.attempts[0].signature === record.submission.signature);
  const observation = AbortSignal.timeout(20000);
  const observe = () => reconcileRecoveryAnchor(record,ledger.readUrl,{signal:observation});
  let result = await observe();
  if (result.kind === "pending") {
    await transaction(pool,db=>current(db,record,policy));
    await send(ledger,"/v2/operations/anchor",record.submission);
    // Let confirmations accumulate; only the read-only, exact receipt check repeats.
    for (let i=0; i<5 && !observation.aborted; i++) {
      if (i) await pause(900,undefined,{signal:observation});
      result = await observe();
      if (result.kind !== "pending") break;
    }
  }
  requireThat(result.kind === "confirmed" || result.kind === "revoked","receipt_pending");
  const target = await checkIssuerLaneTarget(lane,ledger.readUrl,{signal:observation});
  requireThat(target.kind === "target_nonexecutable","receipt_pending");
  const revoked = target.evidence.targetStatus === "revoked";
  requireThat(revoked || result.kind === "confirmed");
  const refreshed = await activePolicy();
  await transaction(pool,async db=>{
    const person = await subject(db,request.serviceAccountRef,true);
    const binding = await lockedRequest(db,record.requestId);
    requireThat(!observation.aborted,"receipt_pending");
    requireThat(isDeepStrictEqual(binding.request_record,request));
    await laneStore(db).finishTarget(lane,target.evidence);
    const store = new Requests(db);
    if (revoked) {
      await update(db,record,{kind:"block",category:"policy_denied"});
      await store.update({...request,attestationHash:hash,state:"revoked",updatedAtIso:new Date().toISOString()});
      return;
    }
    const confirmed = await update(db,record,{kind:"confirm",receipt:result.receipt});
    // A retirement during the network wait must never publish an envelope.
    if (!person.eligible || person.revision !== binding.subject_revision || context.validUntilEpoch <= epoch()) {
      await queueRevocation(db,record.requestId);
      await update(db,confirmed,{kind:"block",category:"policy_denied"});
      await store.update({...request,state:"denied",attestationHash:hash,updatedAtIso:new Date().toISOString()});
      return;
    }
    await current(db,record,refreshed);
    await store.update({...request,...record.preparation,state:"ready",ledgerTransactionHash:result.receipt.transactionHash,
      updatedAtIso:new Date().toISOString()});
    await update(db,confirmed,{kind:"complete"});
  });
}

export async function processIssue(pool,id) {
  const journal = new PostgresIssuanceRecoveryStore(pool);
  const record = await journal.claim(id);
  if (!record) return;
  try { await advance(pool,record); }
  catch (error) {
    await transaction(pool,async db=>{
      const person = await subject(db,record.input.request.serviceAccountRef,true);
      const binding = await lockedRequest(db,id);
      const latest = await new Journal(db).get(id);
      if (latest.leaseToken !== record.leaseToken) return;
      // Only a provably unsigned attempt can terminate without ledger reconciliation.
      if (!latest.submission && (!person.eligible || person.revision !== binding.subject_revision
          || latest.input.context.validUntilEpoch <= epoch())) {
        await update(db,latest,{kind:"block",category:"policy_denied"});
        await new Requests(db).update({...binding.request_record,state:"denied",updatedAtIso:new Date().toISOString()});
        return;
      }
      await update(db,latest,{kind:"defer",category:error.message==="receipt_pending"?"receipt_pending":"dependency_unavailable"});
    });
    throw error;
  }
}

export async function processRevocation(pool,id) {
  const ledger = ledgerConfig();
  const nonce = await readLedgerNonce(ledger.readUrl,ledgerV2IssuerIdHash(issuerId));
  const saved = await transaction(pool,async db=>{
    const {request_record:r} = await lockedRequest(db,id);
    const job = (await db.query("SELECT * FROM age_revocations WHERE request_id=$1 AND completed_at IS NULL FOR UPDATE",[id])).rows[0];
    if (!job) return;
    const context = (await new Journal(db).get(id)).input.context;
    requireThat(context.chainId === ledger.domain.chainId && context.ledgerAddress === ledger.domain.ledgerAddress);
    const intent = intentFor(r,r.attestationHash,ledger,true);
    if (job.signed_operation) {
      const lane = await laneStore(db).reserve(intent);
      requireThat(lane?.state === "signed" && lane.attempts[0].signature === job.signed_operation.signature);
      return {lane,submission:job.signed_operation};
    }
    const submission = signLedgerV2IssuerRevoke({...ledger,attestationHash:r.attestationHash,reason:"issuer_revoked",
      requestId:id,nonce,deadline:epoch()+300});
    const lane = await append(db,intent,submission);
    await db.query("UPDATE age_revocations SET signed_operation=$2 WHERE request_id=$1",[id,submission]);
    return {lane,submission};
  });
  if (!saved) return;
  let result = await checkIssuerLaneTarget(saved.lane,ledger.readUrl);
  if (result.kind === "pending") {
    await send(ledger,"/v2/operations/revoke/issuer",saved.submission);
    result = await checkIssuerLaneTarget(saved.lane,ledger.readUrl);
  }
  requireThat(result.kind === "target_nonexecutable" && result.evidence.targetStatus === "revoked","receipt_pending");
  await transaction(pool,async db=>{
    const {request_record:r} = await lockedRequest(db,id);
    await laneStore(db).finishTarget(saved.lane,result.evidence);
    await new Requests(db).update({...r,state:"revoked",updatedAtIso:new Date().toISOString()});
    await db.query("UPDATE age_revocations SET completed_at=now() WHERE request_id=$1",[id]);
  });
}

export async function sweep(pool) {
  const retirement = await login(pool).service.retryRetirementCleanup();
  const tasks = await pool.query(`SELECT request_id, true AS revoke FROM age_revocations WHERE completed_at IS NULL
    UNION ALL SELECT request_id,false FROM unet_issuance_recovery_v2 WHERE phase IN ('reserved','prepared','submitted')
    AND next_attempt_at<=now() AND (lease_until IS NULL OR lease_until<now()) LIMIT 10`);
  let deferred = 0;
  for (const job of tasks.rows) {
    try { await (job.revoke ? processRevocation : processIssue)(pool,job.request_id); }
    catch { deferred++; }
  }
  await pool.query("DELETE FROM unet_direct_login_challenges_v2 WHERE expires_at<now()-interval '1 day'");
  return {retirement,checked:tasks.rowCount,deferred};
}
