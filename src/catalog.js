// Adapted from U-net Safety Center 6ede13e for the isolated age provider.
const REQUEST_MS = 1e4;
const MAX_RESPONSE_BYTES = 64 * 1024;
function bestEffortCleanup(cleanup) {
  try {
    void Promise.resolve(cleanup()).catch(() => void 0);
  } catch {
  }
}
function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
export async function requestCatalog(baseUrl, requestType) {
  const deadline = performance.now() + REQUEST_MS;
  const controller = new AbortController();
  let reader;
  let timer;
  let expired = false;
  let completed = false;
  try {
    if (/[\\\s]/u.test(baseUrl)) throw new Error("invalid_endpoint");
    const base = new URL(baseUrl);
    if (base.protocol !== "https:" || base.username || base.password || baseUrl.includes("?") || baseUrl.includes("#")) {
      throw new Error("invalid_endpoint");
    }
    const url = `${base.href.replace(/\/+$/, "")}/v1/verification-checks?status=active&query=${encodeURIComponent(requestType)}`;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        expired = true;
        reject(new Error("request_deadline"));
        bestEffortCleanup(() => controller.abort());
        bestEffortCleanup(() => reader?.cancel());
      }, REQUEST_MS);
    });
    const response = (async () => {
      const result = await fetch(url, { cache: "no-store", redirect: "error", signal: controller.signal });
      const contentType = result.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
      if (expired || performance.now() >= deadline || !result.ok || result.redirected || !result.body || contentType !== "application/json") {
        bestEffortCleanup(() => result.body?.cancel());
        throw new Error("invalid_response");
      }
      reader = result.body.getReader();
      const bytes = new Uint8Array(MAX_RESPONSE_BYTES);
      let length = 0;
      for (; ; ) {
        const chunk = await reader.read();
        if (expired || performance.now() >= deadline) throw new Error("request_deadline");
        if (chunk.done) break;
        if (chunk.value.byteLength > MAX_RESPONSE_BYTES - length) throw new Error("response_too_large");
        bytes.set(chunk.value, length);
        length += chunk.value.byteLength;
      }
      const payload2 = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, length)));
      if (performance.now() >= deadline) throw new Error("request_deadline");
      return payload2;
    })();
    const payload = await Promise.race([response, timeout]);
    completed = true;
    return payload;
  } catch {
    throw new Error("verification_catalog_unavailable");
  } finally {
    bestEffortCleanup(() => clearTimeout(timer));
    if (!completed) bestEffortCleanup(() => controller.abort());
    if (reader) {
      bestEffortCleanup(() => reader?.cancel());
      bestEffortCleanup(() => reader?.releaseLock());
    }
  }
}
