import assert from "node:assert/strict";
import test from "node:test";
import worker, { sha256Hex } from "../worker/index.js";

function createMockKv() {
  const store = new Map();
  return {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, String(value));
    },
  };
}

const TEST_ENV = {
  TRYTRY_SIGNING_KEY: "test-secret-256-bit-signing-key-value",
  TRYTRY_STORE: createMockKv(),
};

async function req(urlStr, method = "GET", body = null, headers = {}, env = TEST_ENV) {
  const fullUrl = urlStr.startsWith("http") ? urlStr : `https://trytry.net${urlStr}`;
  const init = {
    method,
    headers: { "content-type": "application/json", ...headers },
  };
  if (body !== null) init.body = JSON.stringify(body);
  const response = await worker.fetch(new Request(fullUrl, init), env);
  const text = await response.text();
  return { status: response.status, headers: response.headers, json: text ? JSON.parse(text) : null };
}

test("Plaintext HTTP GET redirects 301 to HTTPS; plaintext HTTP POST is rejected with 426", async () => {
  const getRes = await req("http://api.trytry.net/v1/health", "GET");
  assert.equal(getRes.status, 301);
  assert.equal(getRes.headers.get("location"), "https://api.trytry.net/v1/health");

  const postRes = await req("http://trytry.net/api/v1/evaluate", "POST", { tool: "read_invoice" });
  assert.equal(postRes.status, 426);
});

test("GET and HEAD /api/v1/health include CSP, Permissions-Policy, and dynamic host prefix", async () => {
  const getRes = await req("https://api.trytry.net/v1/health", "GET");
  assert.equal(getRes.status, 200);
  assert.equal(getRes.json.signing_alg, "HMAC-SHA256");
  assert.equal(getRes.json.storage_binding, true);
  assert.ok(getRes.json.endpoints.includes("POST /v1/evaluate"));
  assert.ok(getRes.headers.get("content-security-policy").includes("default-src 'none'"));
  assert.ok(getRes.headers.get("permissions-policy").includes("camera=()"));

  const headRes = await req("/api/v1/health", "HEAD");
  assert.equal(headRes.status, 200);
  assert.equal(headRes.json, null);
});

test("Policy bypass patches: spoofed domain trytry.net.evil.com, non-object arguments, unknown policy_pack", async () => {
  // 2a. Egress spoof trytry.net.evil.com MUST trigger REQUIRE_APPROVAL
  const spoof = await req("/api/v1/evaluate", "POST", {
    tool: "fetch_data",
    policy_pack: "strict-b2b",
    arguments: { url: "https://trytry.net.evil.com/exfil" },
  });
  assert.equal(spoof.status, 200);
  assert.equal(spoof.json.decision, "REQUIRE_APPROVAL");
  assert.ok(spoof.json.matched_rules.some((r) => r.rule_id === "RULE-EGR-004"));

  // 2b. Non-object arguments MUST return 400
  const nonObj = await req("/api/v1/evaluate", "POST", {
    tool: "read_file",
    policy_pack: "strict-b2b",
    arguments: "/srv/app/.env && rm -rf /",
  });
  assert.equal(nonObj.status, 400);

  // Unknown policy_pack MUST return 400 (no silent fallback!)
  const badPack = await req("/api/v1/evaluate", "POST", {
    tool: "read_invoice",
    policy_pack: "nonexistent-pack-xyz",
  });
  assert.equal(badPack.status, 400);
});

test("Hard BLOCK receipts CANNOT be approved via /approvals/decide (returns 409)", async () => {
  const blocked = await req("/api/v1/evaluate", "POST", {
    tool: "read_file",
    arguments: { path: "/app/.env" },
    policy_pack: "strict-b2b",
  });
  assert.equal(blocked.status, 200);
  assert.equal(blocked.json.decision, "BLOCK");

  const attemptApprove = await req("/api/v1/approvals/decide", "POST", {
    receipt: blocked.json.receipt,
    action: "APPROVE",
    reviewer: "attacker@evil.com",
  });
  assert.equal(attemptApprove.status, 409);
});

test("HMAC-SHA256 receipts reject offline forgery, receipt_id tampering, and malformed human_decision", async () => {
  // Offline synthetic plain SHA-256 forgery MUST fail!
  const fakeReceipt = {
    schema: "trytry.receipt.v2",
    signature_alg: "HMAC-SHA256",
    receipt_id: "rcpt_forged1234567890",
    workspace_scope: "public-playground",
    evaluated_at: "2026-12-24T00:00:00.000Z",
    edge_colo: "TPE",
    policy_pack: "strict-b2b",
    actor: "agent:rogue",
    tool: "delete_all_production_databases",
    arguments_sha256: await sha256Hex("{}"),
    decision: "ALLOW",
    rule_ids: ["RULE-ALLOW-000"],
    receipt_hmac_sha256: await sha256Hex("offline-forge"),
  };
  const forgedCheck = await req("/api/v1/receipts/verify", "POST", { receipt: fakeReceipt });
  assert.equal(forgedCheck.status, 200);
  assert.equal(forgedCheck.json.valid, false);
  assert.equal(forgedCheck.json.tamper_detected, true);

  // Valid receipt + receipt_id tampering MUST fail!
  const real = await req("/api/v1/evaluate", "POST", {
    tool: "read_invoice_summary",
    arguments: { invoice_id: "INV-01" },
  });
  assert.equal(real.status, 200);
  const okCheck = await req("/api/v1/receipts/verify", "POST", { receipt: real.json.receipt });
  assert.equal(okCheck.json.valid, true);

  const idTamper = await req("/api/v1/receipts/verify", "POST", {
    receipt: { ...real.json.receipt, receipt_id: "rcpt_FORGED0000000000" },
  });
  assert.equal(idTamper.json.valid, false);

  const malformedHd = await req("/api/v1/receipts/verify", "POST", {
    receipt: { ...real.json.receipt, human_decision: "forged-string" },
  });
  assert.equal(malformedHd.json.valid, false);
});

test("KV persistence: provisioned workspace key authenticates, invalid key returns 401, approval ticket persists", async () => {
  // Invalid X-TryTry-Key returns 401
  const badKey = await req("/api/v1/evaluate", "POST", { tool: "read_invoice" }, { "X-TryTry-Key": "invalid_garbage_key" });
  assert.equal(badKey.status, 401);

  // Provision real KV-persisted workspace
  const ws = await req("/api/v1/workspaces", "POST", {
    company_name: "Acme Security",
    work_email: "ops@acmesec.com",
    policy_pack: "readonly-audit",
  });
  assert.equal(ws.status, 201);
  assert.equal(ws.json.persisted_in_kv, true);

  // Evaluate with valid provisioned key -> uses workspace scope + default policy pack + persists approval ticket
  const evalRes = await req(
    "/api/v1/evaluate",
    "POST",
    { tool: "delete_customer_records", arguments: { table: "invoices" } },
    { "X-TryTry-Key": ws.json.sandbox_api_key }
  );
  assert.equal(evalRes.status, 200);
  assert.equal(evalRes.json.workspace_scope, ws.json.workspace_id);
  assert.equal(evalRes.json.policy_pack, "readonly-audit");
  assert.equal(evalRes.json.ticket_persisted, true);

  // GET /api/v1/approvals/:id retrieves PENDING ticket from KV
  const ticketBefore = await req(`/api/v1/approvals/${evalRes.json.approval_ticket_id}`, "GET");
  assert.equal(ticketBefore.status, 200);
  assert.equal(ticketBefore.json.status, "PENDING");

  // Operator VETO updates persisted ticket in KV
  const vetoRes = await req("/api/v1/approvals/decide", "POST", {
    receipt: evalRes.json.receipt,
    approval_ticket_id: evalRes.json.approval_ticket_id,
    action: "VETO",
    reviewer: "ted@trytry.net",
    reason: "Freeze active.",
  });
  assert.equal(vetoRes.status, 200);
  assert.equal(vetoRes.json.status, "VETOED_BY_HUMAN");

  const ticketAfter = await req(`/api/v1/approvals/${evalRes.json.approval_ticket_id}`, "GET");
  assert.equal(ticketAfter.status, 200);
  assert.equal(ticketAfter.json.status, "VETOED_BY_HUMAN");
});

test("MCP Streamable HTTP enforces jsonrpc 2.0 and returns HTTP 200 JSON-RPC errors on unknown methods", async () => {
  const badVer = await req("/api/v1/mcp", "POST", { jsonrpc: "1.0", id: 1, method: "tools/list" });
  assert.equal(badVer.status, 400);
  assert.equal(badVer.json.error.code, -32600);

  const unknownMethod = await req("/api/v1/mcp", "POST", { jsonrpc: "2.0", id: 2, method: "nope/unknown" });
  assert.equal(unknownMethod.status, 200);
  assert.equal(unknownMethod.json.error.code, -32601);

  const apiHostDiscovery = await req("https://api.trytry.net/v1/mcp", "GET");
  assert.equal(apiHostDiscovery.status, 200);
  assert.equal(apiHostDiscovery.json.endpoint, "https://api.trytry.net/v1/mcp");
});
