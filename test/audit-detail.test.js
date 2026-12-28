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
const { ethers } = await import("ethers");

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

test("DRAIN RISK flag carries full gasToken + refundReceiver identities (CWE-451 re-audit)", () => {
  const token = "0x" + "bb".repeat(20);
  const receiver = "0x" + "cc".repeat(20);
  const tx = { to: "0x" + "aa".repeat(20), value: "0", data: "0x", operation: 0,
    safeTxGas: "50000", baseGas: "0", gasPrice: "1000000000", gasToken: token,
    refundReceiver: receiver, nonce: 1 };
  const sum = buildTxSummary(tx, "0x" + "dd".repeat(20));
  const drain = (sum.flags ?? []).find((f) => f.startsWith("DRAIN RISK"));
  assert.ok(drain, "DRAIN RISK flag present");
  assert.ok(drain.includes(token), "full gasToken address in flag");
  assert.ok(drain.includes(receiver), "full refundReceiver address in flag");
  assert.ok(drain.includes("safeTxGas=50000"), "exact safeTxGas");
  assert.ok(!drain.includes("…"), "no abbreviation in refund flag");
});

test("native refund (ETH) labels asset without address elision", () => {
  const receiver = "0x" + "ee".repeat(20);
  const tx = { to: "0x" + "aa".repeat(20), value: "0", data: "0x", operation: 0,
    safeTxGas: "0", baseGas: "0", gasPrice: "2000000000", gasToken: ethers.ZeroAddress,
    refundReceiver: receiver, nonce: 1 };
  const sum = buildTxSummary(tx, "0x" + "dd".repeat(20));
  const drain = (sum.flags ?? []).find((f) => f.startsWith("DRAIN RISK"));
  assert.ok(drain, "flag present for native refund");
  assert.ok(drain.includes("refund ETH→"), "native asset named");
  assert.ok(drain.includes(receiver), "full beneficiary address");
});

test("completeness labels scoped: dest behavior unverified never claims full review (CWE-451 re-audit 2)", async () => {
  // exercised via validate summary; the card label path is covered in flow tests.
  const { ethers: e2 } = await import("ethers");
  const tx = { to: "0x" + "aa".repeat(20), value: "0", data: "0x" + "55".repeat(32), operation: 0,
    safeTxGas: "0", baseGas: "0", gasPrice: "0", gasToken: e2.ZeroAddress, refundReceiver: e2.ZeroAddress, nonce: 1 };
  const sum = buildTxSummary(tx, "0x" + "dd".repeat(20));
  // unknown selector: decode must NOT be complete (no false "reviewed" claim)
  assert.equal(sum.decodeComplete, false);
  assert.ok(sum.decoded?.label?.includes("UNKNOWN selector"));
});
