// Post-Quantum Cryptography (PQC) Readiness & CBOM Scanner.
// Flags quantum-vulnerable asymmetric algorithms (RSA, ECDSA, ECDH, DH, Ed25519),
// weak/non-CNSA-2.0 hashes/ciphers (SHA-1, MD5, 3DES, AES-128), and detects
// NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA) adoption.

import { LIMITS } from "./scan.mjs";

export const PQC_RULES = [
  {
    id: "pqc-vulnerable-rsa",
    algorithm: "RSA",
    quantum_status: "vulnerable",
    level: "high",
    re: /\b(?:RS256|RS384|RS512|PS256|PS384|PS512|RSA_PKCS1|rsa\.GenerateKey|RSA\.generate|generateKeyPair\(['"]rsa['"]|BEGIN RSA PRIVATE KEY)\b/i,
    nist_guidance: "Migrate key exchange to ML-KEM (FIPS 203) and signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
  },
  {
    id: "pqc-vulnerable-ecc",
    algorithm: "ECDSA/ECDH",
    quantum_status: "vulnerable",
    level: "high",
    re: /\b(?:ES256|ES384|ES512|prime256v1|secp256r1|secp256k1|secp384r1|ecdsa\.GenerateKey|ecdh\.P256|generateKeyPair\(['"]ec['"]|BEGIN EC PRIVATE KEY)\b/i,
    nist_guidance: "Replace standalone ECC with ML-KEM/ML-DSA or hybrid X25519MLKEM768 during transition.",
  },
  {
    id: "pqc-vulnerable-ed25519-x25519",
    algorithm: "Ed25519/X25519",
    quantum_status: "vulnerable",
    level: "high",
    re: /\b(?:Ed25519|X25519|ed25519\.GenerateKey|generateKeyPair\(['"](?:ed25519|x25519)['"]|crypto\/ed25519)\b(?![^\n]*MLKEM)/i,
    nist_guidance: "Pair X25519 with ML-KEM-768 (hybrid) and migrate signatures to ML-DSA (FIPS 204).",
  },
  {
    id: "pqc-vulnerable-dh",
    algorithm: "Diffie-Hellman",
    quantum_status: "vulnerable",
    level: "high",
    re: /\b(?:createDiffieHellman|DiffieHellman|DH_generate_key|modp\d+)\b/i,
    nist_guidance: "Replace classical Diffie-Hellman with ML-KEM (FIPS 203).",
  },
  {
    id: "pqc-broken-hash-cipher",
    algorithm: "MD5/SHA-1/3DES/RC4",
    quantum_status: "weak",
    level: "high",
    re: /\b(?:createHash\(['"](?:md5|sha1)['"]\)|hashlib\.(?:md5|sha1)\b|crypto\/(?:md5|sha1)|DES-EDE3|3DES|RC4-MD5)\b/i,
    nist_guidance: "Deprecated even classically; migrate to SHA-384/SHA-512 or SHA-3 (CNSA 2.0).",
  },
  {
    id: "pqc-non-cnsa2-aes128",
    algorithm: "AES-128",
    quantum_status: "weak",
    level: "med",
    re: /\b(?:aes-128-gcm|aes-128-cbc|AES_128_GCM|AES128)\b/i,
    nist_guidance: "Upgrade to AES-256-GCM to maintain 128-bit post-quantum security under Grover's algorithm (CNSA 2.0).",
  },
];

export const PQC_SAFE_RE = /\b(?:ML-KEM(?:-\d+)?|MLKEM\d*|X25519MLKEM768|ML-DSA(?:-\d+)?|SLH-DSA(?:-\d+)?|FIPS[\s-]?20[345]|kyber\d*|dilithium\d*|sphincs\+?|liboqs|pqcrypto)\b/i;

export function scanPqcText(text, file = "<input>") {
  const findings = [];
  const pqc_safe_detected = [];
  const lines = text.split(/\r?\n/);

  lines.forEach((line, i) => {
    for (const rule of PQC_RULES) {
      const m = line.match(rule.re);
      if (m) {
        findings.push({
          file,
          line: i + 1,
          rule: rule.id,
          algorithm: rule.algorithm,
          quantum_status: rule.quantum_status,
          level: rule.level,
          nist_guidance: rule.nist_guidance,
          match: m[0].slice(0, 80),
        });
      }
    }
    const safeMatch = line.match(PQC_SAFE_RE);
    if (safeMatch) {
      pqc_safe_detected.push({
        file,
        line: i + 1,
        algorithm: safeMatch[0],
        quantum_status: "quantum-safe",
      });
    }
  });

  return { findings, pqc_safe_detected };
}

export function validatePqcRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "body must be a JSON object" };
  }
  let files;
  if (typeof body.text === "string") {
    files = [{ name: typeof body.name === "string" && body.name ? body.name : "crypto.ts", text: body.text }];
  } else if (Array.isArray(body.files)) {
    if (body.files.length === 0) return { ok: false, error: "files must not be empty" };
    if (body.files.length > LIMITS.maxFiles) return { ok: false, error: `at most ${LIMITS.maxFiles} files per call` };
    files = [];
    for (const f of body.files) {
      if (!f || typeof f !== "object" || typeof f.text !== "string") {
        return { ok: false, error: "each file needs a string 'text'" };
      }
      files.push({ name: typeof f.name === "string" && f.name ? f.name : "crypto.ts", text: f.text });
    }
  } else {
    return { ok: false, error: "provide 'text' (string) or 'files' (array of {name?, text})" };
  }
  let total = 0;
  for (const f of files) {
    if (f.text.length > LIMITS.maxCharsPerFile) return { ok: false, error: `file exceeds ${LIMITS.maxCharsPerFile} characters` };
    total += f.text.length;
  }
  if (total > LIMITS.maxTotalChars) return { ok: false, error: `request exceeds ${LIMITS.maxTotalChars} characters` };
  return { ok: true, files };
}

export function auditPqcFiles(files) {
  const allFindings = [];
  const allSafe = [];

  for (const f of files) {
    const { findings, pqc_safe_detected } = scanPqcText(f.text, f.name);
    allFindings.push(...findings);
    allSafe.push(...pqc_safe_detected);
  }

  const vulnerable_count = allFindings.filter((f) => f.quantum_status === "vulnerable").length;
  const weak_count = allFindings.filter((f) => f.quantum_status === "weak").length;
  const safe_count = allSafe.length;

  const penalty = vulnerable_count * 30 + weak_count * 15;
  const pqc_readiness_score = Math.max(0, Math.min(100, 100 - penalty));
  const cnsa_2_0_compliant = vulnerable_count === 0 && weak_count === 0;
  const verdict = vulnerable_count > 0 ? "block" : weak_count > 0 ? "warn" : "pass";

  const cbom = [
    ...allFindings.map((f) => ({
      algorithm: f.algorithm,
      quantum_status: f.quantum_status,
      file: f.file,
      line: f.line,
      guidance: f.nist_guidance,
    })),
    ...allSafe.map((s) => ({
      algorithm: s.algorithm,
      quantum_status: s.quantum_status,
      file: s.file,
      line: s.line,
      guidance: "NIST FIPS 203/204/205 aligned.",
    })),
  ];

  return {
    scanned: files.length,
    vulnerable_count,
    weak_count,
    safe_count,
    pqc_readiness_score,
    cnsa_2_0_compliant,
    verdict,
    cbom,
    findings: allFindings,
    disclaimer: "Static cryptographic inventory & PQC readiness check (NIST FIPS 203/204/205 & CNSA 2.0).",
  };
}
