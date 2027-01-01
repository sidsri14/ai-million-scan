import test from "node:test";
import assert from "node:assert/strict";
import { scanPqcText, validatePqcRequest, auditPqcFiles } from "../lib/audit-pqc.mjs";

test("validatePqcRequest rejects bad input fail-closed", () => {
  assert.equal(validatePqcRequest(null).ok, false);
  assert.equal(validatePqcRequest({}).ok, false);
  assert.equal(validatePqcRequest({ files: [] }).ok, false);
});

test("flags quantum-vulnerable RSA, ECDSA, and Ed25519", () => {
  const { findings } = scanPqcText(
    [
      'const jwtAlg = "RS256";',
      'crypto.generateKeyPair("ec", { namedCurve: "prime256v1" });',
      'crypto.generateKeyPair("ed25519", {});',
    ].join("\n"),
    "auth.ts",
  );
  assert.equal(findings.length, 3);
  assert.ok(findings.some((f) => f.rule === "pqc-vulnerable-rsa"));
  assert.ok(findings.some((f) => f.rule === "pqc-vulnerable-ecc"));
  assert.ok(findings.some((f) => f.rule === "pqc-vulnerable-ed25519-x25519"));
});

test("detects NIST ML-KEM / ML-DSA and hybrid X25519MLKEM768 as quantum-safe", () => {
  const res = auditPqcFiles([
    { name: "kem.go", text: "// Use X25519MLKEM768 and ML-DSA-65 for FIPS 203 / 204" },
  ]);
  assert.equal(res.verdict, "pass");
  assert.equal(res.cnsa_2_0_compliant, true);
  assert.equal(res.pqc_readiness_score, 100);
  assert.ok(res.safe_count >= 1);
  assert.equal(res.cbom[0].quantum_status, "quantum-safe");
});

test("flags AES-128 as weak under CNSA 2.0", () => {
  const res = auditPqcFiles([
    { name: "cipher.ts", text: 'const cipher = "aes-128-gcm";' },
  ]);
  assert.equal(res.verdict, "warn");
  assert.equal(res.weak_count, 1);
  assert.equal(res.cnsa_2_0_compliant, false);
  assert.equal(res.pqc_readiness_score, 85);
});
