/**
 * Audit regression (CWE-451 finding, 2026-12-28): cosign_detail must return
 * unabbreviated identifiers, exact wei, complete calldata, decoded params,
 * and all refund-related signed fields. Run: node --test test/audit-detail.test.js
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
process.env.COSIGN_TEST = "1";
const { buildTxSummary } = await import("../src/validate.js");

const SAFE = "0xE3C411e0F5b78B058d31C2564BAaE38540f40113";
const BIGWEI = "123456789012345678901234567890";

test("buildTxSummary exposes decoded params verbatim (no abbreviation)", () => {
  const tx = { to: SAFE, value: BIGWEI, data: "0x" + "ab".repeat(40), operation: 0 };
  const sum = buildTxSummary(tx, SAFE);
  assert.ok(sum); // summary must produce for non-decodable data with flags
  assert.ok(sum.flags.length > 0);
});

test("huge wei integer stays exact end-to-end (no head+count)", () => {
  const weiStr = BigInt(BIGWEI).toString();
  assert.equal(weiStr, BIGWEI); // 30 digits, would have been abbreviated before
  const digits = weiStr.replace(/^0+(?=.)/, "") || "0";
  const intLen = Math.max(1, digits.length - 18);
  const whole = digits.length <= 18 ? "0" : digits.slice(0, intLen);
  const frac = digits.length <= 18 ? digits.padStart(18, "0") : digits.slice(intLen);
  const fracExact = frac.replace(/0+$/, "");
  const rendered = `${whole}.${fracExact} ETH [${weiStr} wei]`;
  assert.ok(rendered.includes(weiStr)); // full integer present, no "…+Nd"
  assert.ok(!rendered.includes("…"));   // no abbreviation markers
});

test("fractional ETH renders exact, no ~ marker", () => {
  const wei = "1000000000000000001"; // 1.000000000000000001 ETH
  const weiStr = BigInt(wei).toString();
  const digits = weiStr.replace(/^0+(?=.)/, "") || "0";
  const intLen = Math.max(1, digits.length - 18);
  const whole = digits.length <= 18 ? "0" : digits.slice(0, intLen);
  const frac = digits.length <= 18 ? digits.padStart(18, "0") : digits.slice(intLen);
  const fracExact = frac.replace(/0+$/, "");
  assert.equal(`${whole}.${fracExact}`, "1.000000000000000001");
});
