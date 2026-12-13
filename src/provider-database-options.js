// Same TLS and required SCRAM channel-binding checks as Demo Supermarket.
import { Pool } from "pg";
import { checkServerIdentity } from "node:tls";
import { RequiredChannelBindingClient } from "./provider-channel-binding.js";
function invalidConfiguration(reason) {
  return Object.assign(new Error("provider_database_configuration_invalid"), { configurationReason: reason });
}
export function providerDatabaseOptions(connectionString, env = process.env) {
  const production = env.NODE_ENV === "production";
  if (!connectionString) {
    throw new Error("provider_database_configuration_missing");
  }
  let url;
  try {
    url = new URL(connectionString);
  } catch {
    throw invalidConfiguration("malformed_url");
  }
  if (!["postgres:", "postgresql:"].includes(url.protocol) || !url.hostname || url.hash) {
    throw invalidConfiguration("invalid_target");
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  const plaintext = loopback && !production;
  const allowed = /* @__PURE__ */ new Set(["sslmode", "ssl", "channel_binding", "application_name", "connect_timeout", "options"]);
  for (const key of url.searchParams.keys()) {
    if (url.searchParams.getAll(key).length !== 1) throw invalidConfiguration("duplicate_parameter");
    if (!allowed.has(key)) throw invalidConfiguration("unsupported_parameter");
  }
  const channelBinding = url.searchParams.get("channel_binding");
  if (channelBinding !== null && !["require", "prefer", "disable"].includes(channelBinding)) {
    throw invalidConfiguration("invalid_channel_binding");
  }
  const sslmode = url.searchParams.get("sslmode");
  const ssl = url.searchParams.get("ssl");
  if (sslmode !== null && !["require", "verify-ca", "verify-full", ...plaintext ? ["disable"] : []].includes(sslmode)) {
    throw new Error("provider_database_tls_required");
  }
  if (ssl !== null && !["true", "1", ...plaintext ? ["false", "0"] : []].includes(ssl)) {
    throw new Error("provider_database_tls_required");
  }
  url.searchParams.delete("sslmode");
  url.searchParams.delete("ssl");
  url.searchParams.delete("channel_binding");
  const ca = env.UNET_PROVIDER_DATABASE_CA?.replace(/\\n/g, "\n").trim();
  if (ca && !/^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----$/.test(ca)) {
    throw new Error("provider_database_ca_invalid");
  }
  const tlsRequired = channelBinding === "require" || !plaintext || sslmode !== null && sslmode !== "disable" || ssl === "true" || ssl === "1" || Boolean(ca);
  if (channelBinding === "require" && (sslmode === "disable" || ssl === "false" || ssl === "0")) {
    throw new Error("provider_database_tls_required");
  }
  return {
    connectionString: url.toString(),
    ssl: tlsRequired ? {
      rejectUnauthorized: true,
      ...ca ? { ca } : {},
      // pg supplies SNI for DNS names, but not IP literals. Bind identity checks
      // to the URL target, never Node's fallback hostname for socket-based TLS.
      checkServerIdentity: (_host, certificate) => checkServerIdentity(url.hostname.replace(/^\[|\]$/g, ""), certificate)
    } : false,
    enableChannelBinding: channelBinding === "require" || channelBinding === "prefer",
    ...channelBinding === "require" ? { Client: RequiredChannelBindingClient } : {},
    connectionTimeoutMillis: 1e4,
    max: 5
  };
}
