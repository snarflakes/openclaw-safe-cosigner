/**
 * CWE-345 regression: prior-owner confirmations must be cryptographically
 * verified against the EIP-712 SafeTx digest — a forged/mismatched service
 * confirmation must never satisfy the revalidation gate. Pure-crypto checks
 * for the verification primitive used in revalidateBeforeSigning.
 * Run: node --test test/cwe345.test.js
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ethers } from "ethers";

const domain = { verifyingContract: "0xE3C411e0F5b78B058d31C2564BAaE38540f40113", chainId: 4663 };
const types = { SafeTx: [
  { name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" },
  { name: "operation", type: "uint8" }, { name: "safeTxGas", type: "uint256" }, { name: "baseGas", type: "uint256" },
  { name: "gasPrice", type: "uint256" }, { name: "gasToken", type: "address" },
  { name: "refundReceiver", type: "address" }, { name: "nonce", type: "uint256" },
]};
const BASE = { to: ethers.Wallet.createRandom().address, value: "0", data: "0x", operation: 0,
  safeTxGas: "0", baseGas: "0", gasPrice: "0", gasToken: ethers.ZeroAddress,
  refundReceiver: ethers.ZeroAddress, nonce: 2 };
const value = (over = {}) => ({ ...BASE, ...over });

test("real owner signature recovers to claimed owner", async () => {
  const owner = new ethers.Wallet(ethers.Wallet.createRandom().privateKey);
  const sig = await owner.signTypedData(domain, types, value());
  const recovered = ethers.verifyTypedData(domain, types, value(), sig).toLowerCase();
  assert.equal(recovered, owner.address.toLowerCase());
});

test("signature by a different key recovers to a different address than claimed", async () => {
  const attacker = new ethers.Wallet(ethers.Wallet.createRandom().privateKey);
  const claimed = new ethers.Wallet(ethers.Wallet.createRandom().privateKey).address.toLowerCase();
  const sig = await attacker.signTypedData(domain, types, value());
  const recovered = ethers.verifyTypedData(domain, types, value(), sig).toLowerCase();
  assert.notEqual(recovered, claimed); // gate must fail on this comparison
});

test("digest is field-sensitive: modified payload changes recovery target", async () => {
  const owner = new ethers.Wallet(ethers.Wallet.createRandom().privateKey);
  const sig = await owner.signTypedData(domain, types, value({ nonce: 3 }));
  const recovered = ethers.verifyTypedData(domain, types, value({ nonce: 2 }), sig).toLowerCase();
  assert.notEqual(recovered, owner.address.toLowerCase());
});

test("malformed signature throws (treated as unverified, fail closed)", () => {
  const shortSig = "0x" + "ab".repeat(30); // 60 hex chars, not 130
  assert.throws(() => ethers.verifyTypedData(domain, types, value(), shortSig));
});
