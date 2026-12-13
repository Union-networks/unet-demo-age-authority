// Adapted from U-net Safety Center 6ede13e for the isolated age provider.
const REQUEST_MS = 1e4;
const MAX_RESPONSE_BYTES = 64 * 1024;
const UINT256_MAX = (1n << 256n) - 1n;
function record(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("invalid_response");
  return value;
}
function hash(value) {
  if (typeof value !== "string" || !/^(?:0x)?[a-fA-F0-9]{64}$/.test(value)) throw new Error("invalid_hash");
  return `0x${value.replace(/^0x/, "").toLowerCase()}`;
}
function endpoint(base, path) {
  const url = new URL(base);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) throw new Error("invalid_endpoint");
  url.pathname = `${url.pathname.replace(/\/+$/, "")}${path}`;
  return url.href;
}
export async function requestJson(url, init, budgetMs = REQUEST_MS, signal) {
  if (!Number.isFinite(budgetMs) || budgetMs <= 0) throw new Error("invalid_budget");
  const duration = Math.min(REQUEST_MS, budgetMs);
  const deadline = performance.now() + duration;
  const controller = new AbortController();
  let reader;
  let timer;
  let expired = false;
  let completed = false;
  let cancel;
  const cancelled = new Promise((_, reject) => {
    cancel = () => {
      expired = true;
      reject(new Error("request_cancelled"));
      controller.abort();
      void reader?.cancel().catch(() => void 0);
    };
    signal?.addEventListener("abort", cancel, { once: true });
    if (signal?.aborted) cancel();
  });
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      expired = true;
      reject(new Error("request_deadline"));
      controller.abort();
      void reader?.cancel().catch(() => void 0);
    }, duration);
  });
  const response = (async () => {
    if (expired) throw new Error("request_cancelled");
    const result = await fetch(url, { ...init, cache: "no-store", redirect: "error", signal: controller.signal });
    const contentType = result.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
    if (expired || performance.now() >= deadline || !result.ok || result.redirected || !result.body || contentType !== "application/json") {
      void result.body?.cancel().catch(() => void 0);
      throw new Error("invalid_response");
    }
    reader = result.body.getReader();
    const chunks = [];
    let length = 0;
    for (; ; ) {
      const chunk = await reader.read();
      if (expired || performance.now() >= deadline) throw new Error("request_deadline");
      if (chunk.done) break;
      length += chunk.value.byteLength;
      if (length > MAX_RESPONSE_BYTES) throw new Error("response_too_large");
      chunks.push(chunk.value);
    }
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const payload = record(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
    if (payload.success !== true || performance.now() >= deadline) throw new Error("invalid_response");
    return payload;
  })();
  try {
    const payload = await Promise.race([response, timeout, cancelled]);
    completed = true;
    return payload;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancel);
    if (!completed) controller.abort();
    if (reader) {
      void reader.cancel().catch(() => void 0);
      reader.releaseLock();
    }
  }
}
function statusResult(payload, commitment) {
  const result = record(payload.result);
  if (result.protocolVersion !== 2 || result.attestationHash !== commitment || typeof result.status !== "string" || !["unknown", "active", "revoked"].includes(result.status)) throw new Error("invalid_status");
  return result.status;
}
export async function readLedgerStatus(readUrl, commitment, budgetMs) {
  try {
    const exact = hash(commitment);
    return statusResult(await requestJson(endpoint(readUrl, `/v2/attestations/${exact}`), {}, budgetMs), exact);
  } catch {
    throw new Error("ledger_v2_status_unavailable");
  }
}
export async function readLedgerNonce(readUrl, issuerIdHash) {
  try {
    const exact = hash(issuerIdHash);
    const payload = await requestJson(endpoint(readUrl, `/v2/nonces/issuer/${exact}`), {});
    const result = record(payload.result);
    const nonce = result.ledgerNonce;
    if (result.issuerIdHash !== exact || typeof nonce !== "string" || nonce.length > 78 || !/^(0|[1-9][0-9]*)$/.test(nonce) || BigInt(nonce) > UINT256_MAX) throw new Error("invalid_nonce");
    return nonce;
  } catch {
    throw new Error("ledger_v2_nonce_unavailable");
  }
}
