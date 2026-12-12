import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";

const {serviceId, origin} = JSON.parse(readFileSync(new URL("../public/.well-known/unet-miniapp.json", import.meta.url), "utf8"));
const host = new URL(origin).host;

export default function providerClaim(req, res) {
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  if (req.headers.host !== host || process.env.VERCEL_ENV === "preview") {
    return res.status(404).end();
  }
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.setHeader("Allow", "GET, HEAD");
    return res.status(405).end();
  }
  const {UNET_PROVIDER_SERVICE_ID: configuredId, UNET_PROVIDER_ORIGIN: configuredOrigin,
    UNET_PROVIDER_CLAIM_ID: claimId, UNET_PROVIDER_CLAIM_CHALLENGE: challenge,
    UNET_PROVIDER_CLAIM_TOKEN: token} = process.env;
  if ((configuredId !== undefined && configuredId !== serviceId)
      || (configuredOrigin !== undefined && configuredOrigin !== origin)) {
    return res.status(503).json({error: "claim_binding_mismatch"});
  }
  if (![claimId, challenge, token].every(v => typeof v === "string" && v.length > 0 && v.trim() === v)) {
    return res.status(503).json({error: "claim_configuration_incomplete"});
  }
  // The verifier uses the ASCII hex hash as the HMAC key, not the raw digest.
  const key = createHash("sha256").update(token).digest("hex");
  const proof = createHmac("sha256", key).update([claimId, serviceId, origin, challenge].join(".")).digest("base64url");
  if (req.method === "HEAD") return res.status(200).end();
  return res.status(200).json({claimId, challenge, serviceId, origin, proof});
}
