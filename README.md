# TryTry — Edge Policy Firewall & Human Approval Gate for AI Agents & MCP

**Try every AI agent action in a deterministic edge gate before it touches production.**

- **Website:** https://trytry.net
- **Live Interactive Console:** https://trytry.net/console
- **API & MCP Documentation:** https://trytry.net/docs
- **Live Edge API:** `https://trytry.net/api/v1` / `https://api.trytry.net/v1`
- **Streamable HTTP MCP Endpoint:** `https://trytry.net/api/v1/mcp`

---

## Overview

TryTry is an edge-native policy firewall built on **Cloudflare Workers** and **Cloudflare Pages** that sits between autonomous AI agents and Model Context Protocol (MCP) tools.

Instead of relying on prompt-level instructions that can be bypassed by indirect prompt injection, TryTry evaluates every proposed tool call deterministically at the network edge:

- **Secret & Prompt-Injection Blocking (`RULE-SEC-001`, `RULE-INJ-002`)** — Blocks `.env` reads, private keys, API token patterns, and embedded instruction overrides before tool execution.
- **Human-in-the-Loop Approval Gate (`RULE-ACT-003`, `RULE-EGR-004`)** — Pauses destructive deletions, schema drops, credential rotations, financial transfers, and unapproved external egress for explicit operator `APPROVE` / `VETO` countersigning.
- **Tamper-Evident WebCrypto HMAC-SHA256 Receipts (`trytry.receipt.v2`)** — Every policy verdict and operator countersignature is signed with server-held HMAC-SHA256 keys (preventing offline forgery) and verifiable via `POST /api/v1/receipts/verify`.
- **Cloudflare Workers KV Persistence** — Sandbox workspaces (`POST /api/v1/workspaces`), `X-TryTry-Key` validation, and pending/decided approval tickets (`GET /api/v1/approvals/:id`) persist at the edge in Cloudflare KV (`TRYTRY_STORE`).
- **Native Streamable HTTP MCP Server (`2025-03-26`)** — Exposes `trytry_evaluate_tool_call`, `trytry_verify_receipt`, and `trytry_list_policies` over JSON-RPC 2.0 `POST /api/v1/mcp`, plus human/crawler discovery over `GET /api/v1/mcp`.

---

## Quick Start (Live Edge API)

```bash
# 1. Check live Cloudflare Workers edge health
curl -sS https://trytry.net/api/v1/health

# 2. Evaluate a destructive tool call against the strict-b2b policy pack
curl -sS https://trytry.net/api/v1/evaluate \
  -H "content-type: application/json" \
  -d '{
    "tool": "delete_customer_records",
    "actor": "agent:ops-cleanup",
    "policy_pack": "strict-b2b",
    "arguments": { "table": "production_invoices" }
  }'

# 3. Inspect MCP server capabilities
curl -sS https://trytry.net/api/v1/mcp
```

---

## Local Verification & Tests

Requires Node.js `>= 20` (zero external runtime dependencies):

```bash
npm test
```

## Architecture

| Component | Path | Deployment Target |
| :--- | :--- | :--- |
| Deterministic Policy Worker & MCP Server | `worker/index.js` | Cloudflare Workers (`trytry.net/api/*`, `api.trytry.net`) |
| Marketing Site, Console & API Docs | `public/` | Cloudflare Pages (`https://trytry.net`) |
| Automated Test Suite | `tests/worker.test.mjs` | Node.js built-in test runner & GitHub Actions CI |

---

## Commercial Plans & Contact

- **Developer Sandbox ($0/mo):** Self-serve workspace provisioning at https://trytry.net/console
- **Team Cloud ($49/seat/mo) & Enterprise:** Custom rule packs, multi-operator approval queues, and R2/D1 compliance retention.
- **Contact:** ted@trytry.net
