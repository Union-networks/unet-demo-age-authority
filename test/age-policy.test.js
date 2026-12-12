import assert from "node:assert/strict";
import test from "node:test";
import { eligibleForSyntheticAge18 as eligible } from "../src/age-policy.js";

test("turns 18 at issuer-local midnight, not UTC midnight", () => {
  assert.equal(eligible("2008-07-07", new Date("2026-07-06T21:59:59Z")), false);
  assert.equal(eligible("2008-07-07", new Date("2026-07-06T22:00:00Z")), true);
  assert.equal(eligible("2008-12-12", new Date("2026-12-11T22:59:59Z")), false);
  assert.equal(eligible("2008-12-12", new Date("2026-12-11T23:00:00Z")), true);
});

test("eligible older subject, ineligible younger or future subject", () => {
  const now = new Date("2026-12-12T10:00:00Z");
  assert.equal(eligible("1980-12-31", now), true);
  assert.equal(eligible("2008-12-13", now), false);
  assert.equal(eligible("2030-01-01", now), false);
});

test("leap day follows the documented synthetic policy", () => {
  assert.equal(eligible("2008-02-29", new Date("2026-02-28T22:59:59Z")), false);
  assert.equal(eligible("2008-02-29", new Date("2026-02-28T23:00:00Z")), true);
});

test("missing, malformed and impossible dates or an invalid clock grant nothing", () => {
  const now = new Date("2026-12-12T10:00:00Z");
  for (const bad of [null, undefined, "", 18, true, "2001-02-29", "2008-02-31",
    "2008-07-00", "0000-01-01", "1970-1-01", "1970-01-01T00:00:00Z"]) {
    assert.equal(eligible(bad, now), false);
  }
  assert.equal(eligible("1980-01-01", new Date(NaN)), false);
});
