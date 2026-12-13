// Adapted from U-net Safety Center 6ede13e for the isolated age provider.
import { createHash, randomBytes } from "node:crypto";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  createProviderBroadcastHandler
} from "@u-net/server";
import { serviceId } from "./config.js";
const messagingBaseUrl = "https://messaging.egress.live";
const dashboardPublicKey = () => process.env.DASHBOARD_BROADCAST_PUBLIC_KEY_PEM?.replace(/\\n/g, "\n").trim();
function encryptPayload(recipientPublicKey, payload) {
  const recipient = Buffer.from(recipientPublicKey, "base64url");
  if (recipient.length !== 32) throw new Error("recipient_key_invalid");
  const ephemeral = x25519.keygen(randomBytes(32));
  const shared = x25519.getSharedSecret(ephemeral.secretKey, recipient);
  const key = hkdf(sha256, shared, Buffer.from("unet-official-account-v1"), Buffer.from("official-account-message"), 32);
  const nonce = randomBytes(24);
  const ciphertext = xchacha20poly1305(key, nonce).encrypt(Buffer.from(JSON.stringify(payload), "utf8"));
  return {
    v: 1,
    senderEncryptionPublicKey: Buffer.from(ephemeral.publicKey).toString("base64url"),
    nonce: nonce.toString("base64url"),
    ciphertext: Buffer.from(ciphertext).toString("base64url")
  };
}
const messagePayload = (request) => {
  const title = typeof request.content.title === "string" ? request.content.title : request.pushTitle;
  const text = typeof request.content.body === "string" ? request.content.body : typeof request.content.text === "string" ? request.content.text : "";
  const actions = Array.isArray(request.content.actions) ? request.content.actions : [];
  const action = actions.find((candidate) => candidate && typeof candidate === "object" && candidate.type === "open_mini_program");
  return {
    version: 2,
    kind: "rich_official_message",
    title,
    text,
    rich: request.content,
    ...action ? { action } : {}
  };
};
async function dispatchBroadcast(db, request) {
  const outcomes = { delivered: 0, storedWithoutPush: 0, blocked: 0, missingKey: 0, failed: 0 };
  let cursor = "";
  for (; ; ) {
    const page = await db.query(
      `SELECT scoped_user_id,mailbox_address,recipient_encryption_public_key,send_capability,recipient_reference
       FROM unet_official_inboxes_v2
       WHERE status='active' AND EXISTS (SELECT 1 FROM unet_service_accounts_v2 a WHERE a.scoped_user_id=unet_official_inboxes_v2.scoped_user_id AND a.status='active') AND scoped_user_id>$1
       ORDER BY scoped_user_id ASC LIMIT 100`,
      [cursor]
    );
    if (!page.rows.length) break;
    for (const recipient of page.rows) {
      try {
        const ciphertext = encryptPayload(recipient.recipient_encryption_public_key, messagePayload(request));
        const response = await fetch(`${messagingBaseUrl}/v2/mailboxes/${encodeURIComponent(recipient.mailbox_address)}/messages`, {
          method: "POST", redirect: "error", signal: AbortSignal.timeout(6000),
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            sendCapability: recipient.send_capability,
            idempotencyKey: `broadcast_${createHash("sha256").update(`${request.idempotencyKey}:${recipient.recipient_reference}`).digest("base64url")}`,
            ciphertext
          })
        });
        if (response.ok) outcomes.storedWithoutPush += 1;
        else if (response.status === 403) outcomes.blocked += 1;
        else outcomes.failed += 1;
      } catch (error) {
        if (error instanceof Error && error.message === "recipient_key_invalid") outcomes.missingKey += 1;
        else outcomes.failed += 1;
      }
    }
    cursor = page.rows.at(-1)?.scoped_user_id ?? cursor;
    if (page.rows.length < 100) break;
  }
  return outcomes;
}
export async function broadcast(db, request) {
  const publicKey = dashboardPublicKey();
  if (!publicKey) return Response.json({ success: false, error: "broadcast_configuration_unavailable" }, { status: 503 });
  const handler = createProviderBroadcastHandler({
    serviceId,
    dashboardPublicKeyPem: publicKey,
    claimIdempotency: async (idempotencyKey) => {
      const result = await db.query(
        `INSERT INTO unet_official_broadcasts_v2(idempotency_key,status)
         VALUES($1,'processing')
         ON CONFLICT(idempotency_key) DO UPDATE SET status='processing',updated_at=now()
         WHERE unet_official_broadcasts_v2.status='failed'
         RETURNING idempotency_key`,
        [idempotencyKey]
      );
      return Boolean(result.rowCount);
    },
    dispatch: async (input) => {
      try {
        const outcomes = await dispatchBroadcast(db, input);
        await db.query(
          "UPDATE unet_official_broadcasts_v2 SET status='completed',outcomes=$2,updated_at=now() WHERE idempotency_key=$1",
          [input.idempotencyKey, outcomes]
        );
        return outcomes;
      } catch (error) {
        await db.query(
          "UPDATE unet_official_broadcasts_v2 SET status='failed',updated_at=now() WHERE idempotency_key=$1",
          [input.idempotencyKey]
        );
        throw error;
      }
    }
  });
  return handler(request);
}
