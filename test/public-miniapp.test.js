import assert from "node:assert/strict";
import {readFile, readdir} from "node:fs/promises";
import test from "node:test";

const root = new URL("../public/", import.meta.url);
test("the public manifest launches only the read-only canonical miniapp", async () => {
  const m = JSON.parse(await readFile(new URL(".well-known/unet-miniapp.json", root), "utf8"));
  assert.equal(m.serviceId, "demo-age-authority");
  assert.equal(m.miniProgramId, m.serviceId);
  assert.equal(m.origin, "https://gov.egress.live");
  assert.equal(m.launchUrl, m.origin + "/");
  assert.deepEqual(m.permissions, []);
  assert.deepEqual(m.notificationCategories, []);
  assert.equal(Object.hasOwn(m, "domainClaim"), false);
  assert.deepEqual(await readdir(new URL(".well-known/", root)), ["unet-miniapp.json"]);
});

test("landing page references only shipped local assets and takes no requests", async () => {
  const html = await readFile(new URL("index.html", root), "utf8");
  assert.match(html, /<h1>Demo Age Authority<\/h1>/);
  assert.match(html, /Not issuing yet/);
  assert.doesNotMatch(html, /<(?:script|form|input)\b/i);
  for (const [, path] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    assert.match(path, /^\/[a-z.-]+$/);
    assert.ok((await readFile(new URL(path.slice(1), root))).length > 0);
  }
  const config = JSON.parse(await readFile(new URL("../vercel.json", root), "utf8"));
  assert.equal(config.outputDirectory, "public");
});
