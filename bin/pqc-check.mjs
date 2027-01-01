#!/usr/bin/env node
// Local CLI & CI test gate for Post-Quantum Cryptography (PQC) readiness.
// Usage: node bin/pqc-check.mjs [dir] [--json] [--strict]

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, extname } from "node:path";
import { auditPqcFiles } from "../lib/audit-pqc.mjs";

const CODE_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".go", ".rs", ".java", ".pem", ".crt", ".yaml", ".yml", ".toml", ".json"]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "target", ".next", "__pycache__", ".venv"]);

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else if (CODE_EXTS.has(extname(entry).toLowerCase()) && st.size <= 100_000) out.push(full);
  }
  return out;
}

const args = process.argv.slice(2);
const json = args.includes("--json");
const strict = args.includes("--strict");
const targetDir = args.find((a) => !a.startsWith("--")) || process.cwd();

const filePaths = walk(targetDir);
const files = filePaths.map((p) => ({ name: relative(targetDir, p) || p, text: readFileSync(p, "utf8") }));
const report = auditPqcFiles(files);

if (json) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`PQC Readiness Report: ${targetDir}`);
  console.log(`Scanned: ${report.scanned} files | Score: ${report.pqc_readiness_score}/100 | CNSA 2.0: ${report.cnsa_2_0_compliant} | Verdict: ${report.verdict.toUpperCase()}`);
  console.log(`Vulnerable: ${report.vulnerable_count} | Weak: ${report.weak_count} | Quantum-Safe hits: ${report.safe_count}`);
  for (const f of report.findings) {
    console.log(`  [${f.level.toUpperCase()}] ${f.file}:${f.line} ${f.algorithm} (${f.match}) -> ${f.nist_guidance}`);
  }
}

const failed = report.vulnerable_count > 0 || (strict && report.weak_count > 0);
process.exit(failed ? 1 : 0);
