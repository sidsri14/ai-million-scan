#!/usr/bin/env node
// Unified local & CI security auditor:
// 1. Agent instruction files (SKILL.md, AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules)
// 2. MCP configs (mcp.json, claude_desktop_config.json)
// 3. Post-Quantum Cryptography (NIST FIPS 203/204/205 & CNSA 2.0) readiness
// Usage: node bin/audit-all.mjs [dir] [--json] [--strict]

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, extname, basename } from "node:path";
import { scanFiles } from "../lib/scan.mjs";
import { validateMcpAuditRequest, auditMcp } from "../lib/audit-mcp.mjs";
import { auditPqcFiles } from "../lib/audit-pqc.mjs";

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "target", ".next", "__pycache__", ".venv"]);
const SKILL_NAMES = new Set(["SKILL.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules"]);
const MCP_NAMES = new Set(["mcp.json", "claude_desktop_config.json"]);
const CODE_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".go", ".rs", ".java", ".pem", ".crt", ".yaml", ".yml", ".toml", ".json"]);

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else if (st.size <= 100_000) out.push(full);
  }
  return out;
}

export function runUnifiedAudit(targetDir) {
  const allPaths = walk(targetDir);
  const skillFiles = [];
  const mcpResults = [];
  const pqcFiles = [];

  for (const full of allPaths) {
    const name = basename(full);
    const rel = relative(targetDir, full) || name;
    const ext = extname(full).toLowerCase();

    if (SKILL_NAMES.has(name)) {
      skillFiles.push({ name: rel, text: readFileSync(full, "utf8") });
    } else if (MCP_NAMES.has(name)) {
      try {
        const parsed = JSON.parse(readFileSync(full, "utf8"));
        const check = validateMcpAuditRequest(parsed);
        if (check.ok) mcpResults.push({ file: rel, ...auditMcp(check) });
      } catch {
        // ignore invalid json outside mcp audit
      }
    }
    if (CODE_EXTS.has(ext)) {
      pqcFiles.push({ name: rel, text: readFileSync(full, "utf8") });
    }
  }

  const skill = skillFiles.length ? scanFiles(skillFiles) : { scanned: 0, findings_count: 0, high: 0, med: 0, risk_score: 0, verdict: "pass", results: [] };
  const pqc = pqcFiles.length ? auditPqcFiles(pqcFiles) : { scanned: 0, vulnerable_count: 0, weak_count: 0, safe_count: 0, pqc_readiness_score: 100, cnsa_2_0_compliant: true, verdict: "pass", findings: [] };
  const mcpHigh = mcpResults.reduce((s, r) => s + r.high, 0);
  const mcpMed = mcpResults.reduce((s, r) => s + r.med, 0);
  const blocked = skill.verdict === "block" || mcpHigh > 0 || pqc.verdict === "block";
  const warned = !blocked && (skill.verdict === "warn" || mcpMed > 0 || pqc.verdict === "warn");

  return {
    target: targetDir,
    verdict: blocked ? "block" : warned ? "warn" : "pass",
    skill,
    mcp: { files: mcpResults.length, high: mcpHigh, med: mcpMed, results: mcpResults },
    pqc,
  };
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop())) {
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  const strict = args.includes("--strict");
  const targetDir = args.find((a) => !a.startsWith("--")) || process.cwd();
  const report = runUnifiedAudit(targetDir);

  if (json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Unified Security & PQC Audit: ${report.target}`);
    console.log(`Overall Verdict: ${report.verdict.toUpperCase()}`);
    console.log(`  Skills (${report.skill.scanned} files): ${report.skill.verdict.toUpperCase()} (${report.skill.high} high, ${report.skill.med} med)`);
    console.log(`  MCP (${report.mcp.files} configs): ${report.mcp.high} high, ${report.mcp.med} med`);
    console.log(`  PQC (${report.pqc.scanned} files): ${report.pqc.verdict.toUpperCase()} (score ${report.pqc.pqc_readiness_score}/100, CNSA 2.0: ${report.pqc.cnsa_2_0_compliant})`);
    console.log(`Workbench: https://sidsri14.github.io/audit/ | x402 API: https://stackintercept.com/v1/scan`);
  }

  const fail = report.verdict === "block" || (strict && report.verdict === "warn");
  process.exit(fail ? 1 : 0);
}
