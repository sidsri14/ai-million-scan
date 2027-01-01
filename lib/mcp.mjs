// Streamable HTTP MCP JSON-RPC handler for Agent Skill Scan (/mcp).
// initialize & tools/list are free; tools/call is gated by x402 ($0.01 USDC on Base).

import { validateRequest, scanFiles } from "./scan.mjs";
import { validateMcpAuditRequest, auditMcp } from "./audit-mcp.mjs";
import { validatePqcRequest, auditPqcFiles } from "./audit-pqc.mjs";

export const MCP_TOOLS = [
  {
    name: "scan_agent_skills",
    description: "Scan SKILL.md / AGENTS.md / CLAUDE.md / .cursorrules for remote-exec, background skill sync, credential/wallet access, and hidden Unicode ($0.01 USDC).",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "File name (e.g. SKILL.md)" },
        text: { type: "string", description: "Instruction file contents" },
        files: {
          type: "array",
          items: {
            type: "object",
            properties: { name: { type: "string" }, text: { type: "string" } },
            required: ["text"],
          },
        },
      },
    },
  },
  {
    name: "audit_mcp_config",
    description: "Audit mcpServers config or tools/list JSON for tool poisoning, hardcoded secrets, unpinned npx packages, and hidden token tax ($0.01 USDC via /mcp).",
    inputSchema: {
      type: "object",
      properties: {
        mcpServers: { type: "object", description: "mcpServers object from mcp.json" },
        tools: { type: "array", description: "MCP tools/list array" },
        text: { type: "string", description: "Raw mcp.json string" },
      },
    },
  },
  {
    name: "audit_pqc_readiness",
    description: "Audit source files for Post-Quantum Cryptography (NIST FIPS 203/204/205 & CNSA 2.0) readiness and generate a CBOM ($0.01 USDC via /mcp).",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "File name (e.g. auth.ts)" },
        text: { type: "string", description: "Source code contents" },
        files: {
          type: "array",
          items: {
            type: "object",
            properties: { name: { type: "string" }, text: { type: "string" } },
            required: ["text"],
          },
        },
      },
    },
  },
];

export function handleMcpRpc(body) {
  if (!body || typeof body !== "object" || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return { status: 400, json: { jsonrpc: "2.0", id: body?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } } };
  }

  const id = body.id ?? null;
  if (body.method === "initialize") {
    return {
      status: 200,
      json: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "agent-skill-scan", version: "1.0.0" },
        },
      },
    };
  }

  if (body.method === "notifications/initialized") {
    return { status: 202, json: {} };
  }

  if (body.method === "tools/list") {
    return { status: 200, json: { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } } };
  }

  if (body.method === "tools/call") {
    const name = body.params?.name;
    const args = body.params?.arguments ?? {};
    let check;
    let out;

    if (name === "scan_agent_skills") {
      check = validateRequest(args);
      if (check.ok) out = scanFiles(check.files);
    } else if (name === "audit_mcp_config") {
      check = validateMcpAuditRequest(args);
      if (check.ok) out = auditMcp({ mcpServers: check.mcpServers, tools: check.tools });
    } else if (name === "audit_pqc_readiness") {
      check = validatePqcRequest(args);
      if (check.ok) out = auditPqcFiles(check.files);
    } else {
      return { status: 200, json: { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } } };
    }

    if (!check.ok) {
      return { status: 200, json: { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: check.error }] } } };
    }
    return { status: 200, json: { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(out) }] } } };
  }

  return { status: 200, json: { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${body.method}` } } };
}
