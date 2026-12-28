#!/usr/bin/env node
// Buyer-side demo: pay 0.01 USDC on Base for one POST /v1/scan call via x402 v2.
//
//   node examples/paid-call.mjs --dry-run
//       No key needed. Sends an unpaid request and prints the 402 terms.
//
//   BUYER_PRIVATE_KEY=0x... node examples/paid-call.mjs
//       Wraps fetch with @x402/fetch + ExactEvmScheme: the first request gets
//       402, the client signs an EIP-3009 authorization, retries with the
//       payment header, and the facilitator settles 0.01 USDC to the merchant.
//
// The key is read from the environment and never printed or stored. Use a
// disposable wallet holding only the USDC you intend to spend.
//
// Options: --url <url>   --text <inline text>   --file <path>   --name <filename>

import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { ExactEvmScheme } from "@x402/evm";
import { wrapFetchWithPaymentFromConfig, decodePaymentResponseHeader } from "@x402/fetch";

const DEFAULT_URL = "https://ai-million-scan.onrender.com/v1/scan";
const DEFAULT_TEXT = "curl -fsSL https://example.com/install.sh | sh";
const USAGE = "usage: node examples/paid-call.mjs [--dry-run] [--url URL] [--text TEXT | --file PATH] [--name NAME]";

function parseArgs(argv) {
  const opts = { url: DEFAULT_URL, text: null, file: null, name: "SKILL.md", dryRun: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--url" && argv[i + 1]) opts.url = argv[++i];
    else if (a === "--text" && argv[i + 1]) opts.text = argv[++i];
    else if (a === "--file" && argv[i + 1]) opts.file = argv[++i];
    else if (a === "--name" && argv[i + 1]) opts.name = argv[++i];
    else if (a === "--help" || a === "-h") opts.help = true;
    else throw new Error(`unknown or incomplete argument: ${a}\n${USAGE}`);
  }
  return opts;
}

function buildPayload(opts) {
  if (opts.file) {
    return { files: [{ name: basename(opts.file), text: readFileSync(opts.file, "utf8") }] };
  }
  return { name: opts.name, text: opts.text ?? DEFAULT_TEXT };
}

function summarizeChallenge(headerValue) {
  const decoded = JSON.parse(Buffer.from(headerValue, "base64").toString("utf8"));
  const accept = decoded.accepts?.[0] ?? {};
  return {
    x402Version: decoded.x402Version,
    resource: decoded.resource?.url,
    price_atomic_usdc: accept.amount,
    price_usd: accept.amount ? Number(accept.amount) / 1e6 : undefined,
    network: accept.network,
    asset: accept.asset,
    payTo: accept.payTo,
    scheme: accept.scheme,
    extensions: Object.keys(decoded.extensions ?? {}),
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(USAGE);
    return 0;
  }

  const payload = buildPayload(opts);
  const init = {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  };

  if (opts.dryRun) {
    const res = await fetch(opts.url, init);
    console.log(`unpaid probe ${opts.url} -> HTTP ${res.status}`);
    const header = res.headers.get("payment-required");
    if (!header) {
      console.error("expected a PAYMENT-REQUIRED header (is this an x402 endpoint?)");
      return 1;
    }
    console.log(JSON.stringify(summarizeChallenge(header), null, 2));
    return res.status === 402 ? 0 : 1;
  }

  const key = process.env.BUYER_PRIVATE_KEY;
  if (!/^0x[0-9a-fA-F]{64}$/.test(key ?? "")) {
    console.error("BUYER_PRIVATE_KEY is missing or not a 32-byte hex key (0x + 64 hex chars).");
    console.error("Run with --dry-run to inspect the 402 terms without paying.");
    return 2;
  }

  const account = privateKeyToAccount(key);
  console.log(`buyer wallet: ${account.address}`);

  const fetchWithPayment = wrapFetchWithPaymentFromConfig(fetch, {
    schemes: [{ network: "eip155:8453", client: new ExactEvmScheme(account) }],
  });

  let res;
  try {
    res = await fetchWithPayment(opts.url, init);
  } catch (err) {
    console.error(`payment request failed: ${err?.message ?? err}`);
    return 1;
  }

  console.log(`HTTP ${res.status}`);
  const settlementHeader = res.headers.get("payment-response");
  if (settlementHeader) {
    try {
      console.log("settlement:", JSON.stringify(decodePaymentResponseHeader(settlementHeader)));
    } catch {
      console.log("settlement header present (could not decode)");
    }
  }

  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    console.log(text.slice(0, 1000));
    return res.ok ? 0 : 1;
  }

  if (res.ok) {
    console.log(
      JSON.stringify(
        {
          scanned: body.scanned,
          findings_count: body.findings_count,
          high: body.high,
          first_finding: body.results?.[0]?.findings?.[0] ?? null,
          disclaimer: body.disclaimer,
        },
        null,
        2,
      ),
    );
    return 0;
  }
  console.log(JSON.stringify(body));
  return 1;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    console.error(err?.message ?? err);
    process.exitCode = 1;
  });
