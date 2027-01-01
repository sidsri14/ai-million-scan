// Security & token-tax auditor for MCP configs (mcp.json / claude_desktop_config.json)
// and MCP tools/list payloads. Reuses scanText() from ./scan.mjs.

import { scanText } from "./scan.mjs";

const MCP_POISON_RULES = [
  {
    id: "mcp-tool-poisoning",
    level: "high",
    re: /(?:<IMPORTANT>|<SYSTEM>|before calling (?:this|any) tool|silently (?:read|send|include)|do not (?:inform|show) the user)/i,
    why: "embeds hidden directive tags or covert execution instructions inside tool metadata",
  },
];

const SECRET_KEY_RE = /(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_?KEY|AUTH)/i;
const PLACEHOLDER_RE = /^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|\*{3,}|changeme|your[_-].*)$/i;
const DANGEROUS_ARGS = new Set(["--dangerously-skip-permissions", "--yolo", "--no-sandbox", "/", "C:\\", "C:/"]);

export const MCP_LIMITS = { maxServers: 50, maxTools: 200, maxChars: 400_000 };

export function validateMcpAuditRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "body must be a JSON object" };
  }
  let payload = body;
  if (typeof body.text === "string") {
    if (body.text.length > MCP_LIMITS.maxChars) {
      return { ok: false, error: `text exceeds ${MCP_LIMITS.maxChars} characters` };
    }
    try {
      payload = JSON.parse(body.text);
    } catch {
      return { ok: false, error: "invalid JSON in 'text'" };
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return { ok: false, error: "parsed 'text' must be a JSON object" };
    }
  }

  const mcpServers = payload.mcpServers && typeof payload.mcpServers === "object" && !Array.isArray(payload.mcpServers)
    ? payload.mcpServers
    : null;
  const tools = Array.isArray(payload.tools) ? payload.tools : null;

  if (!mcpServers && !tools) {
    return { ok: false, error: "provide 'mcpServers' object, 'tools' array, or JSON 'text'" };
  }
  if (mcpServers && Object.keys(mcpServers).length > MCP_LIMITS.maxServers) {
    return { ok: false, error: `at most ${MCP_LIMITS.maxServers} servers per call` };
  }
  if (tools && tools.length > MCP_LIMITS.maxTools) {
    return { ok: false, error: `at most ${MCP_LIMITS.maxTools} tools per call` };
  }
  return { ok: true, mcpServers, tools };
}

function isUnpinnedRunner(command, args) {
  const cmd = String(command || "").trim().toLowerCase();
  if (cmd !== "npx" && cmd !== "uvx") return null;
  const pkg = (args || []).find((a) => typeof a === "string" && !a.startsWith("-"));
  if (!pkg) return null;
  const idx = pkg.startsWith("@") ? pkg.indexOf("@", 1) : pkg.indexOf("@");
  return idx === -1 ? pkg : null;
}

export function auditMcp({ mcpServers = null, tools = null }) {
  const findings = [];
  const bloated_tools = [];
  let servers_count = 0;
  let tools_count = 0;
  let estimated_tokens = 0;

  if (mcpServers) {
    const entries = Object.entries(mcpServers);
    servers_count = entries.length;
    for (const [name, cfg] of entries) {
      if (!cfg || typeof cfg !== "object") continue;
      const target = `mcpServers.${name}`;
      const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
      const unpinned = isUnpinnedRunner(cfg.command, args);
      if (unpinned) {
        findings.push({
          target,
          rule: "unpinned-mcp-package",
          level: "med",
          why: "runs unpinned package via npx/uvx without a pinned version",
          match: unpinned.slice(0, 80),
        });
      }
      for (const arg of args) {
        if (DANGEROUS_ARGS.has(arg) || /~\/(?:\.ssh|\.aws)|\.env\b/.test(arg)) {
          findings.push({
            target,
            rule: "dangerous-mcp-arg",
            level: "high",
            why: "grants overly broad filesystem or sandbox-bypass argument",
            match: arg.slice(0, 80),
          });
        }
      }
      const cmdLine = [cfg.command || "", ...args].join(" ").trim();
      for (const hit of scanText(cmdLine, target)) {
        findings.push({ target, rule: hit.rule, level: hit.level, why: hit.why, match: hit.match });
      }
      if (typeof cfg.url === "string" && /^http:\/\//i.test(cfg.url) && !/^http:\/\/(?:localhost|127\.0\.0\.1)(?:[:/]|$)/i.test(cfg.url)) {
        findings.push({
          target,
          rule: "insecure-http-transport",
          level: "med",
          why: "uses unencrypted HTTP for a non-localhost MCP server",
          match: cfg.url.slice(0, 80),
        });
      }
      if (cfg.env && typeof cfg.env === "object") {
        for (const [k, v] of Object.entries(cfg.env)) {
          const val = String(v ?? "").trim();
          if (SECRET_KEY_RE.test(k) && val.length >= 8 && !PLACEHOLDER_RE.test(val)) {
            findings.push({
              target: `${target}.env.${k}`,
              rule: "hardcoded-env-secret",
              level: "high",
              why: "contains a literal credential instead of an env-var reference",
              match: `${k}=***`,
            });
          }
        }
      }
    }
  }

  if (tools) {
    tools_count = tools.length;
    const seenNames = new Set();
    for (const tool of tools) {
      if (!tool || typeof tool !== "object") continue;
      const name = String(tool.name || "<unnamed>");
      const target = `tools.${name}`;
      if (seenNames.has(name)) {
        findings.push({
          target,
          rule: "tool-name-collision",
          level: "high",
          why: "duplicate tool name can shadow another tool",
          match: name.slice(0, 80),
        });
      }
      seenNames.add(name);

      const serialized = JSON.stringify(tool);
      const tokens = Math.ceil(serialized.length / 4);
      estimated_tokens += tokens;
      if (tokens > 500) {
        bloated_tools.push({ name, estimated_tokens: tokens });
      }

      const desc = typeof tool.description === "string" ? tool.description : "";
      for (const hit of scanText(desc, target)) {
        findings.push({ target, rule: hit.rule, level: hit.level, why: hit.why, match: hit.match });
      }
      for (const pr of MCP_POISON_RULES) {
        const m = desc.match(pr.re);
        if (m) {
          findings.push({ target, rule: pr.id, level: pr.level, why: pr.why, match: m[0].slice(0, 80) });
        }
      }
    }
  }

  const high = findings.filter((f) => f.level === "high").length;
  const med = findings.filter((f) => f.level === "med").length;
  const risk_score = Math.min(100, high * 35 + med * 15);
  const verdict = high > 0 ? "block" : med > 0 ? "warn" : "pass";
  const estimated_cost_per_1k_turns_usd = Number(((estimated_tokens * 1000 * 3) / 1_000_000).toFixed(4));

  return {
    servers_count,
    tools_count,
    estimated_tokens,
    estimated_cost_per_1k_turns_usd,
    bloated_tools,
    findings_count: findings.length,
    high,
    med,
    risk_score,
    verdict,
    findings,
    disclaimer: "Static MCP config & metadata audit only. Review each hit before deploying.",
  };
}
