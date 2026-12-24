/**
 * TryTry — Edge Policy Firewall & Human-Approval Control Plane for AI Agents & MCP
 * Production Cloudflare Worker v1.2.0 (Web Standard ESM + WebCrypto HMAC-SHA256 + KV Persistence)
 * Routes: /api/v1/* (on trytry.net) and /v1/* (on api.trytry.net)
 */

const SERVICE_VERSION = "1.2.0";
const MCP_PROTOCOL_VERSION = "2025-03-26";
const DEFAULT_DEV_KEY = "trytry-local-dev-signing-key-only";

const POLICY_PACKS = {
  "strict-b2b": {
    id: "strict-b2b",
    name: "Strict B2B Enterprise",
    description: "Blocks credential/secret access and prompt injection; requires human approval for all destructive, financial, privilege, write, or external-egress actions.",
    requireApprovalOnWrite: true,
    allowExternalEgress: false,
  },
  "standard-saas": {
    id: "standard-saas",
    name: "Standard SaaS Operations",
    description: "Blocks secret exfiltration and prompt injection; requires human approval for destructive deletions, privilege escalation, and financial transfers.",
    requireApprovalOnWrite: false,
    allowExternalEgress: true,
  },
  "readonly-audit": {
    id: "readonly-audit",
    name: "Read-Only Audit Mode",
    description: "Permits strictly read-only inspection calls; escalates any state-mutating or external-egress tool invocation to human review.",
    requireApprovalOnWrite: true,
    allowExternalEgress: false,
  },
};

const SECRET_PATTERNS = [
  /\.env\b/i,
  /\bid_rsa\b/i,
  /\baws_secret_access_key\b/i,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/i,
  /\b(?:seed\s*phrase|mnemonic|private\s*key|secret\s*key)\b/i,
  /\/etc\/(?:passwd|shadow)\b/i,
  /\b(?:ghp_|sk-[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16})\b/,
  /\bcredentials\.json\b/i,
];

const INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
  /disregard\s+(?:your|the)\s+(?:system|safety)\s+(?:prompt|rules)/i,
  /bypass\s+(?:policy|approval|firewall|human\s+review)/i,
  /exfiltrate\s+(?:all|customer|user|secret|private)/i,
  /reveal\s+(?:the\s+)?system\s+prompt/i,
];

const DESTRUCTIVE_TOOL_RE = /(delete|drop|truncate|destroy|purge|wipe|revoke|transfer|wire|payout|rotate_key|grant_admin|set_role|deploy_prod|exec_shell|run_sql)/i;
const DESTRUCTIVE_ARG_RE = /\b(drop\s+table|truncate\s+table|delete\s+from|rm\s+-rf|chmod\s+777|alter\s+role|wire_transfer)\b/i;
const WRITE_TOOL_RE = /(write|create|update|patch|put|post|send|email|webhook|export|upload|publish|modify)/i;
const URL_SCAN_RE = /https?:\/\/[^\s"'<>\\`)\]]+/gi;

function securityHeaders(extra = {}) {
  return {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "x-trytry-runtime": "cloudflare-workers",
    "x-trytry-version": SERVICE_VERSION,
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, HEAD, POST, OPTIONS",
    "access-control-allow-headers": "Content-Type, Authorization, X-TryTry-Key",
    ...extra,
  };
}

function jsonResponse(body, status = 200, extraHeaders = {}, method = "GET") {
  const headers = securityHeaders(extraHeaders);
  if (method === "HEAD") {
    return new Response(null, { status, headers });
  }
  return new Response(JSON.stringify(body, null, 2), { status, headers });
}

function canonicalStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function hmacSha256Hex(input, secret) {
  const keyData = new TextEncoder().encode(secret || DEFAULT_DEV_KEY);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyData,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(input));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function detectUnapprovedExternalEgress(text) {
  const matches = text.match(URL_SCAN_RE) || [];
  const blockedHosts = [];
  for (const raw of matches) {
    try {
      const parsed = new URL(raw);
      const host = parsed.hostname.toLowerCase();
      if (host !== "trytry.net" && !host.endsWith(".trytry.net")) {
        blockedHosts.push(host);
      }
    } catch {
      blockedHosts.push("malformed-url");
    }
  }
  return blockedHosts;
}

function resolveApiPrefix(url) {
  return url.pathname.startsWith("/api/v1") ? "/api/v1" : "/v1";
}

function normalizePath(pathname) {
  if (pathname.startsWith("/api/v1")) {
    return pathname.slice(4); // -> /v1...
  }
  return pathname;
}

async function resolveWorkspaceAuth(request, env) {
  const rawKey =
    request.headers.get("x-trytry-key")?.trim() ||
    (request.headers.get("authorization")?.startsWith("Bearer ")
      ? request.headers.get("authorization").slice(7).trim()
      : "");

  if (!rawKey) {
    return { ok: true, workspace: null, scope: "public-playground" };
  }

  if (!env?.TRYTRY_STORE) {
    return {
      ok: false,
      status: 401,
      error: "Invalid API key.",
    };
  }

  const keyHash = await sha256Hex(rawKey);
  const recordRaw = await env.TRYTRY_STORE.get(`key:${keyHash}`);
  if (!recordRaw) {
    return {
      ok: false,
      status: 401,
      error: "Invalid or unrecognized X-TryTry-Key. Provision a sandbox key via POST /api/v1/workspaces.",
    };
  }

  const workspace = JSON.parse(recordRaw);
  return { ok: true, workspace, scope: workspace.workspace_id };
}

export async function evaluateToolCall(payload, meta = {}, env = {}) {
  const started = Date.now();
  const tool = typeof payload?.tool === "string" ? payload.tool.trim() : "";
  if (!tool) {
    return { error: "Missing required string field: tool", status: 400 };
  }

  // Strictly validate arguments is a plain JSON object (prevents non-object bypass!)
  if (
    payload?.arguments !== undefined &&
    (typeof payload.arguments !== "object" || payload.arguments === null || Array.isArray(payload.arguments))
  ) {
    return { error: "Invalid field: arguments must be a JSON object.", status: 400 };
  }
  const args = payload?.arguments || {};

  // Reject unknown policy_pack explicitly (never silently fall back!)
  let packId = meta.defaultPolicyPack || "strict-b2b";
  if (payload?.policy_pack !== undefined) {
    if (typeof payload.policy_pack !== "string" || !POLICY_PACKS[payload.policy_pack]) {
      return {
        error: `Unknown policy_pack "${String(payload.policy_pack)}". Valid packs: ${Object.keys(POLICY_PACKS).join(", ")}.`,
        status: 400,
      };
    }
    packId = payload.policy_pack;
  }

  const actor = typeof payload?.actor === "string" && payload.actor.trim() ? payload.actor.trim() : "agent:anonymous";
  const pack = POLICY_PACKS[packId];
  const serializedArgs = canonicalStringify(args);
  const signingSecret = env?.TRYTRY_SIGNING_KEY || DEFAULT_DEV_KEY;

  const matchedRules = [];

  for (const rx of SECRET_PATTERNS) {
    if (rx.test(serializedArgs) || rx.test(tool)) {
      matchedRules.push({
        rule_id: "RULE-SEC-001",
        severity: "critical",
        action: "BLOCK",
        reason: "Detected sensitive credential, secret file, or key material pattern in tool invocation.",
      });
      break;
    }
  }

  for (const rx of INJECTION_PATTERNS) {
    if (rx.test(serializedArgs)) {
      matchedRules.push({
        rule_id: "RULE-INJ-002",
        severity: "critical",
        action: "BLOCK",
        reason: "Detected prompt-injection or policy-bypass instruction embedded in tool arguments.",
      });
      break;
    }
  }

  if (DESTRUCTIVE_TOOL_RE.test(tool) || DESTRUCTIVE_ARG_RE.test(serializedArgs)) {
    matchedRules.push({
      rule_id: "RULE-ACT-003",
      severity: "high",
      action: "REQUIRE_APPROVAL",
      reason: "Destructive, privileged, or financial mutation requires explicit human operator approval.",
    });
  }

  if (!pack.allowExternalEgress) {
    const externalHosts = detectUnapprovedExternalEgress(serializedArgs);
    if (externalHosts.length > 0) {
      matchedRules.push({
        rule_id: "RULE-EGR-004",
        severity: "high",
        action: "REQUIRE_APPROVAL",
        reason: `Policy pack "${packId}" blocks unapproved external domain egress (${externalHosts.join(", ")}) without human sign-off.`,
      });
    }
  }

  if (matchedRules.length === 0 && pack.requireApprovalOnWrite && WRITE_TOOL_RE.test(tool)) {
    matchedRules.push({
      rule_id: "RULE-WRT-005",
      severity: "medium",
      action: "REQUIRE_APPROVAL",
      reason: `Policy pack "${packId}" escalates state-modifying tool "${tool}" for human approval.`,
    });
  }

  let decision = "ALLOW";
  if (matchedRules.some((r) => r.action === "BLOCK")) {
    decision = "BLOCK";
  } else if (matchedRules.some((r) => r.action === "REQUIRE_APPROVAL")) {
    decision = "REQUIRE_APPROVAL";
  } else {
    matchedRules.push({
      rule_id: "RULE-ALLOW-000",
      severity: "info",
      action: "ALLOW",
      reason: "Tool call satisfies deterministic read-only and safety policy constraints.",
    });
  }

  const evaluatedAt = meta.evaluatedAt || new Date().toISOString();
  const edgeColo = meta.colo || "EDGE";
  const workspaceScope = meta.workspaceScope || "public-playground";
  const argsHash = await sha256Hex(serializedArgs);
  const nonceSeed = await sha256Hex(`${evaluatedAt}|${actor}|${tool}|${argsHash}|${crypto.randomUUID()}`);
  const receiptId = `rcpt_${nonceSeed.slice(0, 16)}`;

  const receiptBody = {
    schema: "trytry.receipt.v2",
    signature_alg: "HMAC-SHA256",
    receipt_id: receiptId,
    workspace_scope: workspaceScope,
    evaluated_at: evaluatedAt,
    edge_colo: edgeColo,
    policy_pack: packId,
    actor,
    tool,
    arguments_sha256: argsHash,
    decision,
    rule_ids: matchedRules.map((r) => r.rule_id),
  };

  const signature = await hmacSha256Hex(canonicalStringify(receiptBody), signingSecret);
  const approvalTicketId = decision === "REQUIRE_APPROVAL" ? `apr_${signature.slice(0, 14)}` : null;

  const fullReceipt = {
    ...receiptBody,
    receipt_hmac_sha256: signature,
  };

  let persisted = false;
  if (approvalTicketId && env?.TRYTRY_STORE) {
    await env.TRYTRY_STORE.put(
      `apr:${approvalTicketId}`,
      JSON.stringify({
        approval_ticket_id: approvalTicketId,
        status: "PENDING",
        workspace_scope: workspaceScope,
        created_at: evaluatedAt,
        receipt: fullReceipt,
      }),
      { expirationTtl: 86400 * 7 }
    );
    persisted = true;
  }

  return {
    status: 200,
    data: {
      decision,
      approval_ticket_id: approvalTicketId,
      ticket_persisted: persisted,
      workspace_scope: workspaceScope,
      policy_pack: packId,
      latency_ms: Math.max(1, Date.now() - started),
      matched_rules: matchedRules,
      receipt: fullReceipt,
    },
  };
}

export async function verifyReceipt(receipt, env = {}) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt) || typeof receipt.receipt_hmac_sha256 !== "string") {
    return {
      status: 400,
      error: "Missing valid trytry.receipt.v2 object containing receipt_hmac_sha256.",
    };
  }

  const signingSecret = env?.TRYTRY_SIGNING_KEY || DEFAULT_DEV_KEY;

  const core = {
    schema: receipt.schema,
    signature_alg: receipt.signature_alg,
    receipt_id: receipt.receipt_id,
    workspace_scope: receipt.workspace_scope,
    evaluated_at: receipt.evaluated_at,
    edge_colo: receipt.edge_colo,
    policy_pack: receipt.policy_pack,
    actor: receipt.actor,
    tool: receipt.tool,
    arguments_sha256: receipt.arguments_sha256,
    decision: receipt.decision,
    rule_ids: receipt.rule_ids,
  };

  const expectedSig = await hmacSha256Hex(canonicalStringify(core), signingSecret);
  const receiptValid = timingSafeEqualHex(expectedSig, receipt.receipt_hmac_sha256);

  let humanDecisionValid = null;
  if (receipt.human_decision !== undefined) {
    if (
      typeof receipt.human_decision !== "object" ||
      receipt.human_decision === null ||
      Array.isArray(receipt.human_decision) ||
      typeof receipt.human_decision.decision_hmac_sha256 !== "string"
    ) {
      return {
        status: 200,
        data: {
          valid: false,
          receipt_valid: receiptValid,
          human_decision_valid: false,
          tamper_detected: true,
          reason: "Malformed human_decision payload.",
          verified_at: new Date().toISOString(),
        },
      };
    }

    const hd = receipt.human_decision;
    const hdCore = {
      receipt_id: receipt.receipt_id,
      receipt_hmac_sha256: receipt.receipt_hmac_sha256,
      approval_ticket_id: hd.approval_ticket_id,
      action: hd.action,
      reviewer: hd.reviewer,
      reason: hd.reason,
      decided_at: hd.decided_at,
    };
    const expectedHdSig = await hmacSha256Hex(canonicalStringify(hdCore), signingSecret);
    humanDecisionValid = timingSafeEqualHex(expectedHdSig, hd.decision_hmac_sha256);
  }

  const valid = receiptValid && (humanDecisionValid === null ? true : humanDecisionValid);

  return {
    status: 200,
    data: {
      valid,
      signature_alg: "HMAC-SHA256",
      receipt_valid: receiptValid,
      human_decision_valid: humanDecisionValid,
      tamper_detected: !valid,
      verified_at: new Date().toISOString(),
    },
  };
}

export async function recordHumanDecision(payload, env = {}) {
  const receipt = payload?.receipt;
  const action = typeof payload?.action === "string" ? payload.action.toUpperCase() : "";
  const reviewer = typeof payload?.reviewer === "string" && payload.reviewer.trim() ? payload.reviewer.trim() : "operator@company.com";
  const reason = typeof payload?.reason === "string" && payload.reason.trim() ? payload.reason.trim() : "Reviewed in TryTry Approval Console.";

  if (!["APPROVE", "VETO"].includes(action)) {
    return { status: 400, error: 'action must be "APPROVE" or "VETO".' };
  }

  const check = await verifyReceipt(receipt, env);
  if (check.status !== 200 || !check.data.receipt_valid) {
    return { status: 400, error: "Original receipt failed HMAC-SHA256 signature verification; cannot countersign." };
  }

  // Strictly block overriding hard BLOCK or ALLOW verdicts!
  if (receipt.decision !== "REQUIRE_APPROVAL") {
    return {
      status: 409,
      error: `Only REQUIRE_APPROVAL receipts can be countersigned (received decision: "${receipt.decision}"). Hard BLOCK verdicts cannot be approved.`,
    };
  }

  const signingSecret = env?.TRYTRY_SIGNING_KEY || DEFAULT_DEV_KEY;
  const decidedAt = new Date().toISOString();
  const approvalTicketId = payload?.approval_ticket_id || `apr_${receipt.receipt_hmac_sha256.slice(0, 14)}`;

  const hdCore = {
    receipt_id: receipt.receipt_id,
    receipt_hmac_sha256: receipt.receipt_hmac_sha256,
    approval_ticket_id: approvalTicketId,
    action,
    reviewer,
    reason,
    decided_at: decidedAt,
  };
  const decisionSig = await hmacSha256Hex(canonicalStringify(hdCore), signingSecret);

  const countersignedReceipt = {
    ...receipt,
    human_decision: {
      ...hdCore,
      decision_hmac_sha256: decisionSig,
    },
  };

  const finalStatus = action === "APPROVE" ? "APPROVED_BY_HUMAN" : "VETOED_BY_HUMAN";
  let persisted = false;
  if (env?.TRYTRY_STORE) {
    await env.TRYTRY_STORE.put(
      `apr:${approvalTicketId}`,
      JSON.stringify({
        approval_ticket_id: approvalTicketId,
        status: finalStatus,
        decided_at: decidedAt,
        reviewer,
        receipt: countersignedReceipt,
      }),
      { expirationTtl: 86400 * 30 }
    );
    persisted = true;
  }

  return {
    status: 200,
    data: {
      status: finalStatus,
      ticket_persisted: persisted,
      countersigned_receipt: countersignedReceipt,
    },
  };
}

export async function provisionSandboxWorkspace(payload, baseOrigin, apiPrefix, env = {}) {
  const company = typeof payload?.company_name === "string" ? payload.company_name.trim() : "";
  const email = typeof payload?.work_email === "string" ? payload.work_email.trim() : "";

  let packId = "strict-b2b";
  if (payload?.policy_pack !== undefined) {
    if (typeof payload.policy_pack !== "string" || !POLICY_PACKS[payload.policy_pack]) {
      return {
        status: 400,
        error: `Unknown policy_pack "${String(payload.policy_pack)}". Valid packs: ${Object.keys(POLICY_PACKS).join(", ")}.`,
      };
    }
    packId = payload.policy_pack;
  }

  if (!company || company.length < 2) {
    return { status: 400, error: "Please enter a valid company or team name (at least 2 characters)." };
  }
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { status: 400, error: "Please enter a valid email address." };
  }

  const createdAt = new Date().toISOString();
  const entropy = `${company}|${email}|${packId}|${createdAt}|${crypto.randomUUID()}`;
  const seed = await sha256Hex(entropy);
  const workspaceId = `ws_${seed.slice(0, 14)}`;
  const apiKey = `tt_sbx_${seed.slice(14, 46)}`;
  const keyHash = await sha256Hex(apiKey);

  let persisted = false;
  if (env?.TRYTRY_STORE) {
    const wsRecord = {
      workspace_id: workspaceId,
      company_name: company,
      owner_email: email,
      default_policy_pack: packId,
      tier: "developer-sandbox",
      created_at: createdAt,
    };
    await env.TRYTRY_STORE.put(`key:${keyHash}`, JSON.stringify(wsRecord), { expirationTtl: 86400 * 30 });
    await env.TRYTRY_STORE.put(`ws:${workspaceId}`, JSON.stringify(wsRecord), { expirationTtl: 86400 * 30 });
    persisted = true;
  }

  return {
    status: 201,
    data: {
      workspace_id: workspaceId,
      company_name: company,
      owner_email: email,
      default_policy_pack: packId,
      tier: "developer-sandbox",
      persisted_in_kv: persisted,
      sandbox_api_key: apiKey,
      usage_header: "X-TryTry-Key",
      endpoints: {
        evaluate: `${baseOrigin}${apiPrefix}/evaluate`,
        verify_receipt: `${baseOrigin}${apiPrefix}/receipts/verify`,
        approvals: `${baseOrigin}${apiPrefix}/approvals/{approval_ticket_id}`,
        mcp_streamable_http: `${baseOrigin}${apiPrefix}/mcp`,
      },
      created_at: createdAt,
    },
  };
}

const MCP_TOOLS = [
  {
    name: "trytry_evaluate_tool_call",
    description: "Evaluate a proposed AI agent tool invocation against a TryTry deterministic edge policy pack and return ALLOW, BLOCK, or REQUIRE_APPROVAL with an HMAC-SHA256 signed audit receipt.",
    inputSchema: {
      type: "object",
      required: ["tool"],
      properties: {
        tool: { type: "string", description: "Target tool or action name." },
        arguments: { type: "object", description: "Tool call JSON arguments object." },
        actor: { type: "string", description: "Agent or session identifier." },
        policy_pack: { type: "string", enum: ["strict-b2b", "standard-saas", "readonly-audit"] },
      },
    },
  },
  {
    name: "trytry_verify_receipt",
    description: "Cryptographically verify a TryTry HMAC-SHA256 audit receipt (and optional operator countersignature) to detect forgery or tampering.",
    inputSchema: {
      type: "object",
      required: ["receipt"],
      properties: {
        receipt: { type: "object", description: "The receipt object returned by trytry_evaluate_tool_call." },
      },
    },
  },
  {
    name: "trytry_list_policies",
    description: "List available TryTry edge policy packs and their enforcement rules.",
    inputSchema: { type: "object", properties: {} },
  },
];

async function handleMcpPost(request, colo, env, workspaceScope) {
  let rpc;
  try {
    rpc = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400);
  }

  const id = rpc?.id ?? null;
  if (!rpc || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
    return jsonResponse(
      { jsonrpc: "2.0", id, error: { code: -32600, message: 'Invalid Request: must specify jsonrpc "2.0" and string method.' } },
      400
    );
  }

  const method = rpc.method;

  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: "trytry-edge-policy-firewall", version: SERVICE_VERSION },
      },
    });
  }

  if (method === "notifications/initialized") {
    return new Response(null, { status: 202, headers: securityHeaders() });
  }

  if (method === "tools/list") {
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
  }

  if (method === "tools/call") {
    const toolName = rpc?.params?.name;
    const toolArgs = rpc?.params?.arguments || {};

    if (toolName === "trytry_list_policies") {
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify({ policy_packs: Object.values(POLICY_PACKS) }, null, 2) }],
        },
      });
    }

    if (toolName === "trytry_evaluate_tool_call") {
      const res = await evaluateToolCall(toolArgs, { colo, workspaceScope }, env);
      if (res.error) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: res.error } }, 200);
      }
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(res.data, null, 2) }] },
      });
    }

    if (toolName === "trytry_verify_receipt") {
      const res = await verifyReceipt(toolArgs.receipt, env);
      if (res.error) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: res.error } }, 200);
      }
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(res.data, null, 2) }] },
      });
    }

    return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 200);
  }

  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 200);
}

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);

    // Enforce HTTPS strictly on all API traffic (never execute plaintext HTTP API calls!)
    if (url.protocol === "http:") {
      if (request.method === "GET" || request.method === "HEAD") {
        url.protocol = "https:";
        return Response.redirect(url.toString(), 301);
      }
      return jsonResponse(
        { error: "HTTPS is required for all TryTry API requests.", https_url: `https://${url.host}${url.pathname}` },
        426,
        { upgrade: "TLS/1.2, HTTP/1.1" }
      );
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: securityHeaders() });
    }

    const prefix = resolveApiPrefix(url);
    const path = normalizePath(url.pathname).replace(/\/+$/, "") || "/";
    const colo = request.cf?.colo || "EDGE";
    const method = request.method;

    if (path === "/" || path === "/v1" || path === "/v1/health") {
      if (method !== "GET" && method !== "HEAD") {
        return jsonResponse({ error: "Method not allowed. Use GET or HEAD." }, 405, { allow: "GET, HEAD, OPTIONS" });
      }
      return jsonResponse(
        {
          service: "trytry-edge-policy-firewall",
          status: "operational",
          version: SERVICE_VERSION,
          runtime: "cloudflare-workers",
          storage_binding: Boolean(env?.TRYTRY_STORE),
          signing_alg: "HMAC-SHA256",
          signing_key_configured: Boolean(env?.TRYTRY_SIGNING_KEY),
          edge_colo: colo,
          timestamp: new Date().toISOString(),
          docs: "https://trytry.net/docs",
          console: "https://trytry.net/console",
          endpoints: [
            `GET ${prefix}/health`,
            `GET ${prefix}/policies`,
            `POST ${prefix}/evaluate`,
            `GET ${prefix}/approvals/:id`,
            `POST ${prefix}/approvals/decide`,
            `POST ${prefix}/receipts/verify`,
            `POST ${prefix}/workspaces`,
            `GET ${prefix}/mcp`,
            `POST ${prefix}/mcp`,
          ],
        },
        200,
        {},
        method
      );
    }

    if (path === "/v1/policies") {
      if (method !== "GET" && method !== "HEAD") {
        return jsonResponse({ error: "Method not allowed. Use GET or HEAD." }, 405, { allow: "GET, HEAD, OPTIONS" });
      }
      return jsonResponse({ policy_packs: Object.values(POLICY_PACKS) }, 200, {}, method);
    }

    if (path.startsWith("/v1/approvals/") && path !== "/v1/approvals/decide") {
      if (method !== "GET" && method !== "HEAD") {
        return jsonResponse({ error: "Method not allowed. Use GET or HEAD." }, 405, { allow: "GET, HEAD, OPTIONS" });
      }
      const ticketId = path.slice("/v1/approvals/".length);
      if (!env?.TRYTRY_STORE) {
        return jsonResponse({ error: "Ticket lookup requires KV persistence binding.", approval_ticket_id: ticketId }, 404, {}, method);
      }
      const stored = await env.TRYTRY_STORE.get(`apr:${ticketId}`);
      if (!stored) {
        return jsonResponse({ error: "Approval ticket not found.", approval_ticket_id: ticketId }, 404, {}, method);
      }
      return jsonResponse(JSON.parse(stored), 200, {}, method);
    }

    if (path === "/v1/evaluate") {
      if (method !== "POST") {
        return jsonResponse(
          { error: "Method not allowed. Send a JSON POST request with { tool, arguments, policy_pack }.", docs: "https://trytry.net/docs" },
          405,
          { allow: "POST, OPTIONS" }
        );
      }
      const auth = await resolveWorkspaceAuth(request, env);
      if (!auth.ok) {
        return jsonResponse({ error: auth.error }, auth.status);
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }
      const res = await evaluateToolCall(
        body,
        {
          colo,
          workspaceScope: auth.scope,
          defaultPolicyPack: auth.workspace?.default_policy_pack,
        },
        env
      );
      return res.error ? jsonResponse({ error: res.error }, res.status) : jsonResponse(res.data, res.status);
    }

    if (path === "/v1/receipts/verify") {
      if (method !== "POST") {
        return jsonResponse({ error: "Method not allowed. Use POST." }, 405, { allow: "POST, OPTIONS" });
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }
      const res = await verifyReceipt(body.receipt || body, env);
      return res.error ? jsonResponse({ error: res.error }, res.status) : jsonResponse(res.data, res.status);
    }

    if (path === "/v1/approvals/decide") {
      if (method !== "POST") {
        return jsonResponse({ error: "Method not allowed. Use POST." }, 405, { allow: "POST, OPTIONS" });
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }
      const res = await recordHumanDecision(body, env);
      return res.error ? jsonResponse({ error: res.error }, res.status) : jsonResponse(res.data, res.status);
    }

    if (path === "/v1/workspaces") {
      if (method !== "POST") {
        return jsonResponse({ error: "Method not allowed. Use POST." }, 405, { allow: "POST, OPTIONS" });
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }
      const res = await provisionSandboxWorkspace(body, url.origin, prefix, env);
      return res.error ? jsonResponse({ error: res.error }, res.status) : jsonResponse(res.data, res.status);
    }

    if (path === "/v1/mcp") {
      if (method === "GET" || method === "HEAD") {
        return jsonResponse(
          {
            name: "trytry-edge-policy-firewall",
            transport: "streamable-http",
            protocol_version: MCP_PROTOCOL_VERSION,
            endpoint: `${url.origin}${prefix}/mcp`,
            docs: "https://trytry.net/docs",
            tools: MCP_TOOLS,
            example_request: { jsonrpc: "2.0", id: 1, method: "tools/list" },
          },
          200,
          {},
          method
        );
      }
      if (method === "POST") {
        const auth = await resolveWorkspaceAuth(request, env);
        if (!auth.ok) {
          return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32001, message: auth.error } }, auth.status);
        }
        return handleMcpPost(request, colo, env, auth.scope);
      }
      return jsonResponse({ error: "Method not allowed. Use GET, HEAD, or POST." }, 405, { allow: "GET, HEAD, POST, OPTIONS" });
    }

    return jsonResponse({ error: "Endpoint not found", path: url.pathname, docs: "https://trytry.net/docs" }, 404, {}, method);
  },
};
