/**
 * TryTry — Edge Policy Firewall & Human-Approval Control Plane for AI Agents & MCP
 * Production Cloudflare Worker (Web Standard ESM + WebCrypto SHA-256)
 * Routes: /api/v1/* (on trytry.net) and /v1/* (on api.trytry.net)
 */

const SERVICE_VERSION = "1.1.0";
const MCP_PROTOCOL_VERSION = "2025-03-26";

const POLICY_PACKS = {
  "strict-b2b": {
    id: "strict-b2b",
    name: "Strict B2B Enterprise",
    description: "Blocks credential/secret access and prompt injection; requires human approval for all destructive, financial, privilege, or external-egress actions.",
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
    description: "Permits strictly read-only inspection calls; escalates any state-mutating tool invocation to human review.",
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
const EXTERNAL_EGRESS_RE = /(https?:\/\/(?!(?:[a-z0-9-]+\.)?trytry\.net\b)[a-z0-9.-]+\.[a-z]{2,})/i;

function securityHeaders(extra = {}) {
  return {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "x-trytry-runtime": "cloudflare-workers",
    "x-trytry-version": SERVICE_VERSION,
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "Content-Type, Authorization, X-TryTry-Key",
    ...extra,
  };
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: securityHeaders(extraHeaders),
  });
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

function normalizePath(pathname) {
  if (pathname.startsWith("/api/v1")) {
    return pathname.slice(4); // -> /v1...
  }
  return pathname;
}

export async function evaluateToolCall(payload, meta = {}) {
  const started = Date.now();
  const tool = typeof payload?.tool === "string" ? payload.tool.trim() : "";
  if (!tool) {
    return {
      error: "Missing required string field: tool",
      status: 400,
    };
  }

  const args = payload?.arguments && typeof payload.arguments === "object" ? payload.arguments : {};
  const actor = typeof payload?.actor === "string" && payload.actor.trim() ? payload.actor.trim() : "agent:anonymous";
  const packId = POLICY_PACKS[payload?.policy_pack] ? payload.policy_pack : "strict-b2b";
  const pack = POLICY_PACKS[packId];
  const serializedArgs = canonicalStringify(args);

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

  if (!pack.allowExternalEgress && EXTERNAL_EGRESS_RE.test(serializedArgs)) {
    matchedRules.push({
      rule_id: "RULE-EGR-004",
      severity: "high",
      action: "REQUIRE_APPROVAL",
      reason: `Policy pack "${packId}" blocks unapproved external domain egress without human sign-off.`,
    });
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
  const edgeColo = meta.colo || "GLOBAL";

  const receiptBody = {
    schema: "trytry.receipt.v1",
    evaluated_at: evaluatedAt,
    edge_colo: edgeColo,
    policy_pack: packId,
    actor,
    tool,
    arguments_sha256: await sha256Hex(serializedArgs),
    decision,
    rule_ids: matchedRules.map((r) => r.rule_id),
  };

  const receiptHash = await sha256Hex(canonicalStringify(receiptBody));
  const receiptId = `rcpt_${receiptHash.slice(0, 16)}`;
  const approvalTicketId = decision === "REQUIRE_APPROVAL" ? `apr_${receiptHash.slice(16, 28)}` : null;

  return {
    status: 200,
    data: {
      decision,
      approval_ticket_id: approvalTicketId,
      policy_pack: packId,
      latency_ms: Math.max(1, Date.now() - started),
      matched_rules: matchedRules,
      receipt: {
        receipt_id: receiptId,
        ...receiptBody,
        receipt_sha256: receiptHash,
      },
    },
  };
}

export async function verifyReceipt(receipt) {
  if (!receipt || typeof receipt !== "object" || typeof receipt.receipt_sha256 !== "string") {
    return {
      status: 400,
      error: "Missing valid receipt object containing receipt_sha256.",
    };
  }

  const core = {
    schema: receipt.schema,
    evaluated_at: receipt.evaluated_at,
    edge_colo: receipt.edge_colo,
    policy_pack: receipt.policy_pack,
    actor: receipt.actor,
    tool: receipt.tool,
    arguments_sha256: receipt.arguments_sha256,
    decision: receipt.decision,
    rule_ids: receipt.rule_ids,
  };

  const expectedHash = await sha256Hex(canonicalStringify(core));
  const valid = expectedHash === receipt.receipt_sha256;

  let humanDecisionValid = null;
  if (receipt.human_decision && typeof receipt.human_decision === "object") {
    const hd = receipt.human_decision;
    const hdCore = {
      receipt_sha256: receipt.receipt_sha256,
      approval_ticket_id: hd.approval_ticket_id,
      action: hd.action,
      reviewer: hd.reviewer,
      reason: hd.reason,
      decided_at: hd.decided_at,
    };
    const expectedHdHash = await sha256Hex(canonicalStringify(hdCore));
    humanDecisionValid = expectedHdHash === hd.decision_sha256;
  }

  return {
    status: 200,
    data: {
      valid: valid && (humanDecisionValid === null ? true : humanDecisionValid),
      receipt_valid: valid,
      human_decision_valid: humanDecisionValid,
      provided_sha256: receipt.receipt_sha256,
      recomputed_sha256: expectedHash,
      tamper_detected: !valid || humanDecisionValid === false,
      verified_at: new Date().toISOString(),
    },
  };
}

export async function recordHumanDecision(payload) {
  const receipt = payload?.receipt;
  const action = typeof payload?.action === "string" ? payload.action.toUpperCase() : "";
  const reviewer = typeof payload?.reviewer === "string" && payload.reviewer.trim() ? payload.reviewer.trim() : "operator@company.com";
  const reason = typeof payload?.reason === "string" && payload.reason.trim() ? payload.reason.trim() : "Reviewed in TryTry Approval Console.";

  if (!["APPROVE", "VETO"].includes(action)) {
    return { status: 400, error: 'action must be "APPROVE" or "VETO".' };
  }

  const check = await verifyReceipt(receipt);
  if (check.status !== 200 || !check.data.receipt_valid) {
    return { status: 400, error: "Original receipt failed SHA-256 verification; cannot countersign." };
  }

  const decidedAt = new Date().toISOString();
  const approvalTicketId = payload?.approval_ticket_id || `apr_${receipt.receipt_sha256.slice(16, 28)}`;
  const hdCore = {
    receipt_sha256: receipt.receipt_sha256,
    approval_ticket_id: approvalTicketId,
    action,
    reviewer,
    reason,
    decided_at: decidedAt,
  };
  const decisionSha256 = await sha256Hex(canonicalStringify(hdCore));

  return {
    status: 200,
    data: {
      status: action === "APPROVE" ? "APPROVED_BY_HUMAN" : "VETOED_BY_HUMAN",
      countersigned_receipt: {
        ...receipt,
        human_decision: {
          ...hdCore,
          decision_sha256: decisionSha256,
        },
      },
    },
  };
}

export async function provisionSandboxWorkspace(payload) {
  const company = typeof payload?.company_name === "string" ? payload.company_name.trim() : "";
  const email = typeof payload?.work_email === "string" ? payload.work_email.trim() : "";
  const packId = POLICY_PACKS[payload?.policy_pack] ? payload.policy_pack : "strict-b2b";

  if (!company || company.length < 2) {
    return { status: 400, error: "Please enter a valid company or team name (at least 2 characters)." };
  }
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { status: 400, error: "Please enter a valid email address." };
  }

  const createdAt = new Date().toISOString();
  const seed = await sha256Hex(`${company}|${email}|${packId}|${createdAt}`);
  const workspaceId = `ws_${seed.slice(0, 14)}`;
  const apiKey = `tt_sbx_${seed.slice(14, 46)}`;

  return {
    status: 201,
    data: {
      workspace_id: workspaceId,
      company_name: company,
      owner_email: email,
      default_policy_pack: packId,
      tier: "developer-sandbox",
      sandbox_api_key: apiKey,
      endpoints: {
        evaluate: "https://trytry.net/api/v1/evaluate",
        verify_receipt: "https://trytry.net/api/v1/receipts/verify",
        mcp_streamable_http: "https://trytry.net/api/v1/mcp",
      },
      created_at: createdAt,
    },
  };
}

const MCP_TOOLS = [
  {
    name: "trytry_evaluate_tool_call",
    description: "Evaluate a proposed AI agent tool invocation against a TryTry deterministic edge policy pack and return an ALLOW, BLOCK, or REQUIRE_APPROVAL verdict with a SHA-256 audit receipt.",
    inputSchema: {
      type: "object",
      required: ["tool"],
      properties: {
        tool: { type: "string", description: "Target tool or action name (e.g. read_invoice, delete_records, exec_shell)." },
        arguments: { type: "object", description: "Tool call JSON arguments." },
        actor: { type: "string", description: "Agent or session identifier." },
        policy_pack: { type: "string", enum: ["strict-b2b", "standard-saas", "readonly-audit"] },
      },
    },
  },
  {
    name: "trytry_verify_receipt",
    description: "Cryptographically recompute and verify a TryTry SHA-256 audit receipt to detect post-hoc tampering.",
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
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
];

async function handleMcpPost(request, colo) {
  let rpc;
  try {
    rpc = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400);
  }

  const id = rpc?.id ?? null;
  const method = rpc?.method;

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
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    });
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
      const res = await evaluateToolCall(toolArgs, { colo });
      if (res.error) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: res.error } }, 400);
      }
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(res.data, null, 2) }] },
      });
    }

    if (toolName === "trytry_verify_receipt") {
      const res = await verifyReceipt(toolArgs.receipt);
      if (res.error) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: res.error } }, 400);
      }
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(res.data, null, 2) }] },
      });
    }

    return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
  }

  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: securityHeaders() });
    }

    const url = new URL(request.url);
    const path = normalizePath(url.pathname).replace(/\/+$/, "") || "/";
    const colo = request.cf?.colo || "EDGE";

    if (path === "/" || path === "/v1" || path === "/v1/health") {
      if (request.method !== "GET") {
        return jsonResponse({ error: "Method not allowed. Use GET." }, 405, { allow: "GET, OPTIONS" });
      }
      return jsonResponse({
        service: "trytry-edge-policy-firewall",
        status: "operational",
        version: SERVICE_VERSION,
        runtime: "cloudflare-workers",
        edge_colo: colo,
        timestamp: new Date().toISOString(),
        docs: "https://trytry.net/docs",
        console: "https://trytry.net/console",
        endpoints: [
          "GET /api/v1/health",
          "GET /api/v1/policies",
          "POST /api/v1/evaluate",
          "POST /api/v1/approvals/decide",
          "POST /api/v1/receipts/verify",
          "POST /api/v1/workspaces",
          "GET /api/v1/mcp",
          "POST /api/v1/mcp",
        ],
      });
    }

    if (path === "/v1/policies") {
      if (request.method !== "GET") {
        return jsonResponse({ error: "Method not allowed. Use GET." }, 405, { allow: "GET, OPTIONS" });
      }
      return jsonResponse({ policy_packs: Object.values(POLICY_PACKS) });
    }

    if (path === "/v1/evaluate") {
      if (request.method !== "POST") {
        return jsonResponse(
          { error: "Method not allowed. Send a JSON POST request with { tool, arguments, policy_pack }.", docs: "https://trytry.net/docs" },
          405,
          { allow: "POST, OPTIONS" }
        );
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }
      const res = await evaluateToolCall(body, { colo });
      return res.error ? jsonResponse({ error: res.error }, res.status) : jsonResponse(res.data, res.status);
    }

    if (path === "/v1/receipts/verify") {
      if (request.method !== "POST") {
        return jsonResponse({ error: "Method not allowed. Use POST." }, 405, { allow: "POST, OPTIONS" });
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }
      const res = await verifyReceipt(body.receipt || body);
      return res.error ? jsonResponse({ error: res.error }, res.status) : jsonResponse(res.data, res.status);
    }

    if (path === "/v1/approvals/decide") {
      if (request.method !== "POST") {
        return jsonResponse({ error: "Method not allowed. Use POST." }, 405, { allow: "POST, OPTIONS" });
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }
      const res = await recordHumanDecision(body);
      return res.error ? jsonResponse({ error: res.error }, res.status) : jsonResponse(res.data, res.status);
    }

    if (path === "/v1/workspaces") {
      if (request.method !== "POST") {
        return jsonResponse({ error: "Method not allowed. Use POST." }, 405, { allow: "POST, OPTIONS" });
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }
      const res = await provisionSandboxWorkspace(body);
      return res.error ? jsonResponse({ error: res.error }, res.status) : jsonResponse(res.data, res.status);
    }

    if (path === "/v1/mcp") {
      if (request.method === "GET") {
        return jsonResponse({
          name: "trytry-edge-policy-firewall",
          transport: "streamable-http",
          protocol_version: MCP_PROTOCOL_VERSION,
          endpoint: "https://trytry.net/api/v1/mcp",
          docs: "https://trytry.net/docs",
          tools: MCP_TOOLS,
          example_request: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/list",
          },
        });
      }
      if (request.method === "POST") {
        return handleMcpPost(request, colo);
      }
      return jsonResponse({ error: "Method not allowed. Use GET or POST." }, 405, { allow: "GET, POST, OPTIONS" });
    }

    return jsonResponse(
      { error: "Endpoint not found", path: url.pathname, docs: "https://trytry.net/docs" },
      404
    );
  },
};
