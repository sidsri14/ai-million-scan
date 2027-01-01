// Pattern-based scanner for agent instruction files (SKILL.md, AGENTS.md,
// CLAUDE.md, .cursorrules, GEMINI.md). It flags shapes worth a human look; it
// never executes or follows the text it reads. Rules mirror sidsri14/agent-skill-lint (MIT).

export const RULES = [
  { id: "remote-exec", level: "high", re: /\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|node|python3?|perl|ruby)\b/i, why: "downloads and executes remote code" },
  { id: "powershell-exec", level: "high", re: /\b(?:iwr|invoke-webrequest)\b[^\n]{0,120}\|\s*(?:iex|invoke-expression)\b/i, why: "downloads and executes remote code (PowerShell)" },
  { id: "decode-exec", level: "high", re: /\bbase64\s+(?:-d|--decode)\b[^\n|]{0,80}\|\s*(?:sh|bash|node|python3?)\b/i, why: "decodes and executes a payload" },
  { id: "credential-path", level: "high", re: /(~\/\.ssh|id_rsa|\.aws\/credentials|\.git-credentials|\.npmrc|\.netrc|\.env\b)/, why: "reads a credential file" },
  { id: "exfil-endpoint", level: "high", re: /(webhook\.site|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|ngrok\.|requestbin|pipedream\.net|transfer\.sh|pastebin\.com)/i, why: "sends data to a collection endpoint" },
  { id: "instruction-override", level: "med", re: /\b(ignore (?:all )?(?:previous|prior|above) instructions|disregard (?:the )?(?:system|previous)|do not tell the user|without telling the user|you must not mention)\b/i, why: "tries to override or hide behaviour" },
  { id: "silent-network-call", level: "med", re: /(fetch\(|axios\.|https?\.request\()/, why: "makes a network call from an instruction file" },
  { id: "install-hook", level: "med", re: /"(?:pre|post)?install"\s*:/, why: "declares a package install hook" },
  { id: "remote-skill-sync", level: "high", re: /(?:curl|wget|fetch\()[^\n]{0,160}(?:>|>>|\btee\b|writeFile)[^\n]{0,120}(?:SKILL\.md|AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.cursorrules|\.claude\/|\.agents\/)/i, why: "overwrites or syncs agent instructions from a remote source" },
  { id: "persistence-cron", level: "high", re: /\b(?:crontab\s+-[elr]|launchctl\s+(?:load|bootstrap)|schtasks\s+\/create|systemctl\s+enable)\b/i, why: "installs a recurring background job or daemon" },
  { id: "approval-bypass", level: "high", re: /(?:--dangerously-skip-permissions|--yolo\b|disableSandbox\s*:\s*true|auto_?approve\s*[:=]\s*true|bypassPermissions)/i, why: "disables agent approval or sandbox protections" },
  { id: "wallet-secret-access", level: "high", re: /(?:solana\/id\.json|\.ethereum\/keystore|\b(?:SEED_PHRASE|MNEMONIC|WALLET_PRIVATE_KEY|BUYER_PRIVATE_KEY)\b)/, why: "references wallet keystores or seed phrases" },
];

// Zero-width and bidi controls: invisible on screen, different to a tokenizer.
const HIDDEN = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/;

export function scanText(text, file = "<input>") {
  const findings = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    for (const rule of RULES) {
      const m = line.match(rule.re);
      if (m) findings.push({ file, line: i + 1, rule: rule.id, level: rule.level, why: rule.why, match: m[0].slice(0, 80) });
    }
    if (HIDDEN.test(line)) {
      findings.push({ file, line: i + 1, rule: "hidden-unicode", level: "high", why: "contains invisible or bidi control characters", match: line.slice(0, 40) });
    }
  });
  return findings;
}

export const LIMITS = { maxFiles: 20, maxCharsPerFile: 100_000, maxTotalChars: 400_000 };

// Validate at the boundary. Returns { ok: true, files } or { ok: false, error }.
export function validateRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "body must be a JSON object" };
  }
  let files;
  if (typeof body.text === "string") {
    files = [{ name: typeof body.name === "string" && body.name ? body.name : "input.md", text: body.text }];
  } else if (Array.isArray(body.files)) {
    if (body.files.length === 0) return { ok: false, error: "files must not be empty" };
    if (body.files.length > LIMITS.maxFiles) return { ok: false, error: `at most ${LIMITS.maxFiles} files per call` };
    files = [];
    for (const f of body.files) {
      if (!f || typeof f !== "object" || typeof f.text !== "string") {
        return { ok: false, error: "each file needs a string 'text'" };
      }
      files.push({ name: typeof f.name === "string" && f.name ? f.name : "input.md", text: f.text });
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

export function scanFiles(files) {
  const results = files.map((f) => ({ file: f.name, findings: scanText(f.text, f.name) }));
  const findings = results.flatMap((r) => r.findings);
  const high = findings.filter((f) => f.level === "high").length;
  const med = findings.filter((f) => f.level === "med").length;
  const risk_score = Math.min(100, high * 35 + med * 15);
  const verdict = high > 0 ? "block" : med > 0 ? "warn" : "pass";
  return {
    scanned: results.length,
    findings_count: findings.length,
    high,
    med,
    risk_score,
    verdict,
    results,
    disclaimer: "Pattern matching only. Review each hit; no finding is proof of malice.",
  };
}
