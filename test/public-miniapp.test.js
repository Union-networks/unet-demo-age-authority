import assert from "node:assert/strict";
import {readFile, readdir} from "node:fs/promises";
import test from "node:test";

const root = new URL("../public/", import.meta.url);
test("the public manifest pins only the login and delivery permissions", async () => {
  const m = JSON.parse(await readFile(new URL(".well-known/unet-miniapp.json", root), "utf8"));
  assert.equal(m.serviceId, "demo-age-authority");
  assert.equal(m.miniProgramId, m.serviceId);
  assert.equal(m.origin, "https://gov.egress.live");
  assert.equal(m.launchUrl, m.origin + "/");
  assert.deepEqual(m.permissions, ["identity.scoped","attestations.request","attestations.refresh"]);
  assert.deepEqual(m.notificationCategories, []);
  assert.equal(Object.hasOwn(m, "domainClaim"), false);
  assert.deepEqual((await readdir(new URL(".well-known/", root))).sort(), ["unet-miniapp.json","unet-service.json"]);
});

test("page uses local assets and labels the hidden demo date as self-declared", async () => {
  const html = await readFile(new URL("index.html", root), "utf8");
  assert.match(html, /<h1>Demo Age Authority<\/h1>/);
  assert.match(html, /Sign in with U-net/);
  assert.match(html, /id="declaration" hidden/);
  assert.match(html, /id="birth-date" type="date" required autocomplete="off"/);
  assert.match(html, /Self-declared/);
  for (const [, path] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    assert.match(path, /^\/[a-z.-]+$/);
    assert.ok((await readFile(new URL(path.slice(1), root))).length > 0);
  }
  const config = JSON.parse(await readFile(new URL("../vercel.json", root), "utf8"));
  assert.equal(config.outputDirectory, "public");
});
