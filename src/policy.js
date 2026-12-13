import {createPublicKey, createPrivateKey, createHash} from "node:crypto";
import {isDeepStrictEqual} from "node:util";
import {createIssuerSignerFromEnv, createLedgerV2SignerFromEnv, deriveCredentialPublicKeyHash,
  ledgerV2IssuerIdHash, resolveCredentialValidity} from "@u-net/issuer";
import {serviceId, issuerId, verifier, requireThat} from "./config.js";
import {requestCatalog} from "./catalog.js";
import {join} from "node:path";

const digest = value => createHash("sha256").update(value).digest("hex");
const pem = text => (text?.startsWith('"') ? JSON.parse(text) : text)?.replace(/\\n/g,"\n");
function publicPart(privatePem, publicPem, kind) {
  const key = createPrivateKey(privatePem);
  requireThat(kind === "ed25519" ? key.asymmetricKeyType === kind :
    key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === kind);
  const der = createPublicKey(key).export({format:"der",type:"spki"});
  requireThat(der.equals(createPublicKey(publicPem).export({format:"der",type:"spki"})));
  return "0x" + digest(der);
}

export function ledgerConfig(env = process.env) {
  const chainId = Number(env.LEDGER_V2_CHAIN_ID);
  const ledgerAddress = env.LEDGER_V2_CONTRACT_ADDRESS?.toLowerCase();
  requireThat(Number.isSafeInteger(chainId) && chainId > 0 && /^0x[0-9a-f]{40}$/.test(ledgerAddress)
    && !/^0x0+$/.test(ledgerAddress));
  const endpoint = raw => {
    const url = new URL(raw);
    requireThat(url.protocol === "https:" && !url.search && !url.hash && !url.username && !url.password);
    return url.href.replace(/\/+$/, "");
  };
  const readUrl = endpoint(env.LEDGER_V2_READ_URL);
  const relayerUrls = [...new Set(env.LEDGER_V2_RELAYER_URLS.split(",").map(endpoint))];
  requireThat(relayerUrls.length >= 2);
  const signer = createLedgerV2SignerFromEnv(issuerId,env);
  requireThat(signer.keyId === serviceId + "#ledger-1");
  return {domain:{chainId, ledgerAddress}, signer, readUrl, relayerUrls};
}

export function ageCheck(payload, env, keyHash) {
  const type = env.UNET_AGE_REQUEST_TYPE;
  requireThat(type && env.UNET_AGE_SCHEMA_ID && env.UNET_AGE_VK_ID && !payload?.pageInfo?.hasNextPage);
  const matches = payload.checks.filter(row => row.requestType === type);
  const check = matches[0], p = check?.predicateParams, policy = check?.credentialPolicy;
  requireThat(matches.length === 1 && (check.status === undefined || check.status === "active")
    && check.issuerId === issuerId && check.issuerServiceId === serviceId
    && (!check.issuerMiniProgramId || check.issuerMiniProgramId === serviceId)
    && check.schemaId === env.UNET_AGE_SCHEMA_ID && check.vkId === env.UNET_AGE_VK_ID
    && check.templateType === "age" && check.proofProfileId === "claim_range_v1"
    && p?.claimPath === "age" && p.claimType === "u64" && p.lowerBound === 18
    && p.upperBound === 4294967295 && (p.minimumAge === undefined || p.minimumAge === 18)
    && Array.isArray(check.issuerKeyHashes) && check.issuerKeyHashes.includes(keyHash)
    && policy?.validityMode === "fixed" && policy.defaultValidityDays > 0
    && policy.defaultValidityDays <= 30
    && (!policy.maximumValidityDays || policy.defaultValidityDays <= policy.maximumValidityDays)
    && ["deny", "replace_after_delivery"].includes(policy.replacementMode ?? "deny"));
  return check;
}

export async function activePolicy() {
  const env = process.env;
  requireThat(env.UNET_AGE_ISSUANCE_ENABLED === "true" && env.UNET_AGE_REQUEST_TYPE);
  const signer = createIssuerSignerFromEnv();
  requireThat(signer.issuerId === issuerId && signer.keyId === serviceId+"#issuer-api-1"
    && signer.credentialKeyId === serviceId+"#issuer-credential-1");
  publicPart(pem(signer.privateKeyPem), pem(signer.publicKeyPem), "ed25519");
  const credentialPrivateKeyPem = pem(signer.credentialPrivateKeyPem);
  const credentialPublicKeyPem = pem(signer.credentialPublicKeyPem);
  const credentialKeyFingerprint = publicPart(credentialPrivateKeyPem, credentialPublicKeyPem, "secp256k1");
  const ledger = ledgerConfig();
  process.env.BB_WASM_PATH = join(process.cwd(),"node_modules/@aztec/bb.js/dest/node/barretenberg_wasm/barretenberg-threads.wasm.gz");
  const keyHash = await deriveCredentialPublicKeyHash(credentialPublicKeyPem);
  requireThat(keyHash === env.UNET_ISSUER_CREDENTIAL_PUBLIC_KEY_HASH);
  const catalog = await requestCatalog(verifier, env.UNET_AGE_REQUEST_TYPE);
  const check = ageCheck(catalog, env, keyHash);
  const binding = {schemaId:check.schemaId, ...ledger.domain, issuerId, issuerIdHash:ledgerV2IssuerIdHash(issuerId),
    issuerKeyEpoch:ledger.signer.keyEpoch, requiredConfirmations:2, credentialKeyId:signer.credentialKeyId,
    credentialKeyFingerprint};
  const policyDigest = digest(JSON.stringify([binding,check.requestType,check.vkId,check.predicateId,
    check.credentialPolicy,check.proofProfileId,ledger.signer.address]));
  return {ledger, check, policyDigest, credentialPrivateKeyPem, keyId:signer.keyId, binding,
    observedAt:performance.now()};
}

export function contextFor(policy, now = Date.now()) {
  return {...policy.binding, ...resolveCredentialValidity({policy:policy.check.credentialPolicy, nowEpoch:Math.floor(now/1000)})};
}

export function samePolicy(record, policy, binding) {
  const {validFromEpoch,validUntilEpoch,...frozen} = record.input.context;
  return record.input.request.checkId === policy.check.requestType && isDeepStrictEqual(frozen,policy.binding)
    && binding.policy_digest === policy.policyDigest && Number(binding.valid_until) === validUntilEpoch
    && validFromEpoch <= Date.now()/1000 && validUntilEpoch > Date.now()/1000
    && performance.now() - policy.observedAt < 20000;
}
