import {createHmac, timingSafeEqual, createHash, createPublicKey} from "node:crypto";
import {createDirectLoginService, createDirectLoginWebHandlers, createProviderSelfTestHandler,
  canonicalOfficialInboxRegistration, registerOfficialMessagingInbox,
  PostgresDirectLoginAccountStore, PostgresDirectLoginChallengeStore, PostgresOfficialMessagingInboxStore} from "@u-net/server";
import {fetchUnetControlPublicKeys, verifyDomainAdminControlAuthorizationV2} from "@u-net/issuer";
import {origin, serviceId, control, json, requireThat} from "./config.js";
import {transaction} from "./database.js";

const cookie = "__Host-age_session";
const ttl = 900;
function mac(value) {
  const key = process.env.UNET_PROVIDER_SESSION_SECRET;
  requireThat(key?.length >= 32);
  return createHmac("sha256", key).update(serviceId + "@" + origin + ":" + value).digest("base64url");
}

export function sessionCookie(id) {
  const value = Buffer.from(JSON.stringify([id, Date.now() + ttl * 1000])).toString("base64url");
  return cookie + "=" + value + "." + mac(value) + "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" + ttl;
}

export async function principal(db, request) {
  const cookies = (request.headers.get("cookie") || "").split(";").map(v => v.trim()).filter(v => v.startsWith(cookie + "="));
  const parts = cookies.length === 1 && /^([\w-]+)\.([\w-]{43})$/.exec(cookies[0].slice(cookie.length + 1));
  requireThat(parts && timingSafeEqual(Buffer.from(parts[2]), Buffer.from(mac(parts[1]))), "login_required");
  const [id, expiry] = JSON.parse(Buffer.from(parts[1], "base64url").toString());
  requireThat(Number.isSafeInteger(expiry) && expiry > Date.now()
    && await new PostgresDirectLoginAccountStore(db).getPublicKey(id), "login_required");
  return id;
}

export async function officialInbox(pool, request) {
  const version = request.headers.get("x-unet-inbox-binding");
  requireThat(version === null || version === "1", "invalid_request");
  const registration = await request.json().catch(()=>null);
  requireThat(registration?.origin === origin && registration.serviceId === serviceId
    && ["scopedUserId","mailboxAddress","recipientEncryptionPublicKey","sendCapability",
      "recipientReference","signedAtIso","signature"].every(field =>
      typeof registration[field] === "string" && registration[field] && !/[\r\n\0]/.test(registration[field]))
    && /^[A-Za-z0-9_-]{43}$/.test(registration.recipientEncryptionPublicKey), "invalid_request");
  try {
    await transaction(pool, async db => {
      // Serialize with retirement and competing registrations before checking the signature.
      const {scopedUserId} = registration;
      const account = await db.query(`SELECT 1 FROM unet_service_accounts_v2
        WHERE scoped_user_id=$1 AND status='active' FOR UPDATE`, [scopedUserId]);
      requireThat(account.rowCount === 1, "official_inbox_account_unavailable");
      await registerOfficialMessagingInbox({serviceId,origin,registration,
        accountStore:new PostgresDirectLoginAccountStore(db),
        inboxStore:new PostgresOfficialMessagingInboxStore(db)});
      // The SDK treats the same mailbox/reference as idempotent even if the key differs.
      const saved = await db.query(`SELECT 1 FROM unet_official_inboxes_v2
        WHERE scoped_user_id=$1 AND status='active' AND mailbox_address=$2
          AND recipient_encryption_public_key=$3 AND send_capability=$4 AND recipient_reference=$5
        FOR UPDATE`, [scopedUserId,registration.mailboxAddress,registration.recipientEncryptionPublicKey,
        registration.sendCapability,registration.recipientReference]);
      requireThat(saved.rowCount === 1, "official_inbox_binding_conflict");
    });
  } catch (error) {
    if (!error.message?.startsWith("official_inbox_") && error.code !== "23505") throw error;
    return json({success:false,error:"unet_provider_request_failed"},409);
  }
  if (version === null) return json({success:true});
  const requestDigest = createHash("sha256").update(canonicalOfficialInboxRegistration(registration)).digest("hex");
  return json({success:true,recipientBinding:{version:1,requestDigest}});
}

export function login(pool) {
  const accountStore = new PostgresDirectLoginAccountStore(pool);
  const service = createDirectLoginService({
    serviceId, origin, accountStore, challengeStore: new PostgresDirectLoginChallengeStore(pool),
    challengeTtlSeconds: 120, sessionTtlSeconds: ttl,
    onAccountRetired: async id => transaction(pool, async db => {
      await new PostgresOfficialMessagingInboxStore(db).retire(id);
      await db.query(`INSERT INTO age_revocations(request_id)
        SELECT request_id FROM unet_attestation_requests_v2 WHERE service_account_ref=$1
          AND state IN ('ready','delivered') ON CONFLICT DO NOTHING`, [id]);
    })
  });
  const handlers = createDirectLoginWebHandlers({
    serviceId, origin, accountStore, service,
    exchange: async ({scopedUserId}) => {
      await pool.query(`INSERT INTO age_subjects(account_id)
        SELECT scoped_user_id FROM unet_service_accounts_v2 WHERE scoped_user_id=$1 AND status='active'
        ON CONFLICT DO NOTHING`, [scopedUserId]);
      const response = json({success:true, scopedUserId});
      response.headers.append("set-cookie", sessionCookie(scopedUserId));
      return response;
    }
  });
  return {service, handlers};
}

export function selfTest(pool, request) {
  const probe = sql => async () => { await pool.query(sql); };
  return createProviderSelfTestHandler({
    serviceId,
    authorize: async (req, body) => {
      const authorization = req.headers.get("x-unet-control-authorization");
      if (!/^v2\.[\w-]+\.[\w-]+$/.test(authorization || "")) return false;
      const publicKeys = await fetchUnetControlPublicKeys({controlPlaneUrl:control, fetch: (url, init) =>
        fetch(url, {...init, cache:"no-store", redirect:"error", signal:AbortSignal.timeout(3000)})});
      const result = verifyDomainAdminControlAuthorizationV2({body, authorization, publicKeys,
        method:"POST", path:"/api/unet/self-test", audience:serviceId});
      if (!result.valid || !result.payload) return false;
      const digest = createHash("sha256").update(result.payload.nonce).digest("hex");
      return transaction(pool, async db => {
        await db.query("DELETE FROM age_control_nonces WHERE expires_at <= now()");
        return (await db.query("INSERT INTO age_control_nonces VALUES ($1,now()+interval '10 minutes') ON CONFLICT DO NOTHING", [digest])).rowCount === 1;
      });
    },
    checks: {
      database: async () => {
        const {rows:[row]} = await pool.query(`SELECT current_user AS role,current_database() AS name,
          has_column_privilege('age_subjects','enabled','UPDATE') AS can_enable,
          has_column_privilege('age_subjects','synthetic_birth_date','INSERT,UPDATE') AS can_seed,
          has_column_privilege('age_subjects','declared_demo_age','INSERT,UPDATE') AS can_override,
          has_function_privilege('public.declare_demo_age(text,integer)','EXECUTE') AS can_declare`);
        requireThat(row.name === serviceId && row.role === "age_runtime" && !row.can_enable
          && !row.can_seed && !row.can_override && row.can_declare);
        mac("self-test");
      },
      replay: probe("SELECT digest FROM age_control_nonces LIMIT 0"),
      direct_login: probe("SELECT 1 FROM unet_service_accounts_v2,unet_direct_login_challenges_v2,unet_account_retirement_jobs_v2 LIMIT 0"),
      issuer_storage: probe("SELECT 1 FROM unet_attestation_requests_v2,age_bindings,age_subjects LIMIT 0"),
      delivery: probe("SELECT 1 FROM unet_issuance_recovery_v2 LIMIT 0"),
      revocation: probe("SELECT 1 FROM age_revocations,unet_issuer_operation_lanes_v2 LIMIT 0"),
      official_messaging: async () => {
        const key = createPublicKey(process.env.DASHBOARD_BROADCAST_PUBLIC_KEY_PEM?.replace(/\\n/g,"\n"));
        requireThat(key.asymmetricKeyType === "ed25519");
        await pool.query("SELECT 1 FROM unet_official_inboxes_v2,unet_official_broadcasts_v2 LIMIT 0");
      }
    }
  })(request);
}
