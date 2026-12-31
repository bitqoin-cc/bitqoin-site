#!/usr/bin/env node
/**
 * BitQoin (BTQ) Standalone Offline WOTS+ Proof Verifier
 * Zero-dependency Node.js (>=18) verifier for `bitqoin-wots-proof-v1` JSON receipts.
 *
 * Usage:
 *   node verify-wots.mjs bitqoin-wots-proof.json
 *   node verify-wots.mjs --self-test
 */

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";

const sha256 = (buf) => createHash("sha256").update(buf).digest();

function wotsChain(startBytes, steps) {
  let cur = startBytes;
  for (let i = 0; i < steps; i++) cur = sha256(cur);
  return cur;
}

function bytesToBase16WithChecksum(hashBytes) {
  const digits = new Array(67);
  let csum = 0;
  for (let i = 0; i < 32; i++) {
    const hi = (hashBytes[i] >> 4) & 0x0f;
    const lo = hashBytes[i] & 0x0f;
    digits[i * 2] = hi;
    digits[i * 2 + 1] = lo;
    csum += (15 - hi) + (15 - lo);
  }
  digits[64] = (csum >> 8) & 0x0f;
  digits[65] = (csum >> 4) & 0x0f;
  digits[66] = csum & 0x0f;
  return digits;
}

export function verifyWotsBundle(payload, pkHex, sigHex) {
  if (typeof payload !== "string") throw new Error("Missing payload string.");
  if (!/^[0-9a-f]{64}$/i.test(pkHex || "")) {
    throw new Error("pkFingerprint must be exactly 64 hex chars (32 bytes SHA-256).");
  }
  if (!/^[0-9a-f]{4288}$/i.test(sigHex || "")) {
    throw new Error("signatureHex must be exactly 4,288 hex chars (67 chains × 32 bytes).");
  }

  const pkBytes = Buffer.from(pkHex, "hex");
  const sigBytes = Buffer.from(sigHex, "hex");
  const msgHash = sha256(Buffer.from(payload, "utf8"));
  const digits = bytesToBase16WithChecksum(msgHash);

  const pkRecoveredAll = Buffer.alloc(67 * 32);
  for (let i = 0; i < 67; i++) {
    const sigChunk = sigBytes.subarray(i * 32, (i + 1) * 32);
    const pkPart = wotsChain(sigChunk, 15 - digits[i]);
    pkPart.copy(pkRecoveredAll, i * 32);
  }

  const recoveredFp = sha256(pkRecoveredAll);
  return {
    ok: timingSafeEqual(pkBytes, recoveredFp),
    msgHashHex: msgHash.toString("hex"),
    expectedPkFp: pkBytes.toString("hex"),
    recoveredPkFp: recoveredFp.toString("hex"),
  };
}

function runSelfTest() {
  const payload = `btq|self-test|${new Date().toISOString()}`;
  const msgHash = sha256(Buffer.from(payload, "utf8"));
  const digits = bytesToBase16WithChecksum(msgHash);
  const sigAll = Buffer.alloc(67 * 32);
  const pkAll = Buffer.alloc(67 * 32);

  for (let i = 0; i < 67; i++) {
    const sk = randomBytes(32);
    wotsChain(sk, digits[i]).copy(sigAll, i * 32);
    wotsChain(sk, 15).copy(pkAll, i * 32);
  }

  const pkFp = sha256(pkAll).toString("hex");
  const sigHex = sigAll.toString("hex");
  const pass = verifyWotsBundle(payload, pkFp, sigHex);
  const fail = verifyWotsBundle(payload + "!", pkFp, sigHex);

  if (!pass.ok || fail.ok) {
    console.error("✗ Self-test FAILED");
    process.exit(1);
  }
  console.log("✓ Self-test PASSED (valid proof verified, 1-char tamper rejected)");
}

const arg = process.argv[2];
if (!arg) {
  console.error("Usage: node verify-wots.mjs <proof.json | --self-test>");
  process.exit(1);
}

if (arg === "--self-test") {
  runSelfTest();
} else {
  const receipt = JSON.parse(readFileSync(arg, "utf8"));
  const res = verifyWotsBundle(receipt.payload, receipt.pkFingerprint, receipt.signatureHex);
  console.log(res.ok ? "✓ VALID WOTS+ PROOF" : "✗ INVALID WOTS+ PROOF");
  console.log("Payload:            ", receipt.payload);
  console.log("SHA-256 Digest:     ", res.msgHashHex);
  console.log("Expected PK FP:     ", res.expectedPkFp);
  console.log("Recovered PK FP:    ", res.recoveredPkFp);
  process.exit(res.ok ? 0 : 1);
}
