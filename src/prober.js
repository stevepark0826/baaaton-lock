// ==============================================================================
// baaaton-lock/src/prober.js
// Direct remote MCP (JSON-RPC + SSE) & A2A Agent Card / Server Card prober
// Zero external dependencies · 5s timeout · 256KB body cap
// ==============================================================================

import { computeSchemaSnapshot } from './canonical.js';

const DEFAULT_TIMEOUT_MS = 5000;
const MAX_BODY_BYTES = 262144; // 256KB strict cap
const CARD_MAX_BYTES = 131072; // 128KB strict cap

/**
 * Normalizes an endpoint URL (trims whitespace, removes trailing slash except root)
 * @param {string} rawUrl
 * @returns {string}
 */
export function normalizeUrl(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    parsed.hash = '';
    const path = parsed.pathname === '/' ? '/' : parsed.pathname.replace(/\/+$/, '');
    parsed.pathname = path || '/';
    const out = parsed.toString();
    return path === '/' && !parsed.search && out.endsWith('/') ? out.slice(0, -1) : out;
  } catch {
    return trimmed.replace(/\/+$/, '');
  }
}

export function isLocalhostHttp(parsed) {
  if (parsed.protocol !== 'http:') return false;
  const h = parsed.hostname.toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '[::1]';
}

export async function readBoundedText(res, maxBytes = MAX_BODY_BYTES) {
  if (!res.body) return (await res.text()).slice(0, maxBytes);
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let out = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (totalBytes + value.byteLength > maxBytes) {
        const keep = Math.max(0, maxBytes - totalBytes);
        if (keep > 0) out += decoder.decode(value.subarray(0, keep), { stream: false });
        await reader.cancel().catch(() => {});
        break;
      }
      totalBytes += value.byteLength;
      out += decoder.decode(value, { stream: true });
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  return out;
}

export function parseMcpJsonRpcBody(contentType, rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return null;
  const isSse = String(contentType || '').toLowerCase().includes('text/event-stream') || /^event:|^data:/m.test(trimmed);
  if (!isSse) {
    try { return JSON.parse(trimmed); } catch { return null; }
  }
  const dataLines = trimmed
    .split(/\r?\n/)
    .filter((line) => line.startsWith('data:'))
    .map((line) => line.slice(5).trim())
    .filter((chunk) => chunk && chunk !== '[DONE]');
  for (let i = dataLines.length - 1; i >= 0; i--) {
    try {
      const parsed = JSON.parse(dataLines[i]);
      if (parsed && (parsed.result !== undefined || parsed.error !== undefined)) return parsed;
    } catch {}
  }
  return null;
}

async function postMcpRpc(fetchImpl, endpointUrl, body, sessionId, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers = {
      'Content-Type': 'application/json',
      'Accept': 'application/json, text/event-stream',
      'User-Agent': 'baaaton-lock/1.0.0 (+https://baaaton.com)'
    };
    if (sessionId) headers['mcp-session-id'] = sessionId;
    const res = await fetchImpl(endpointUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: controller.signal
    });
    const nextSessionId = res.headers.get('mcp-session-id') || sessionId;
    if (res.status === 401 || res.status === 403 || !res.ok) {
      await res.body?.cancel?.().catch(() => {});
      return { status: res.status, sessionId: nextSessionId, rpc: null };
    }
    const text = await readBoundedText(res, MAX_BODY_BYTES);
    return {
      status: res.status,
      sessionId: nextSessionId,
      rpc: parseMcpJsonRpcBody(res.headers.get('content-type') || '', text)
    };
  } catch (err) {
    return { status: 0, rpc: null, error: err?.name === 'AbortError' ? 'TIMEOUT' : (err?.message || 'FETCH_ERROR') };
  } finally {
    clearTimeout(timer);
  }
}

async function probeCard(fetchImpl, parsedUrl, url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const pathLower = parsedUrl.pathname.toLowerCase();
  const isAgentCard = pathLower.endsWith('/.well-known/agent.json');
  const protocol_kind = isAgentCard ? 'a2a' : 'server_card';
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: {
        'Accept': 'application/json',
        'User-Agent': 'baaaton-lock/1.0.0 (+https://baaaton.com)'
      },
      signal: controller.signal
    });
    if (res.status === 401 || res.status === 403) {
      await res.body?.cancel?.().catch(() => {});
      return {
        ok: true,
        status: 'AUTH_REQUIRED',
        url,
        http_status: res.status,
        protocol_kind,
        protocol_version: isAgentCard ? 'A2A-AgentCard' : 'MCP-ServerCard',
        tools_count: 0,
        tool_names: [],
        schema_sha256: null,
        tools_fingerprint: {},
        poisoning_flags: [],
        has_critical_poisoning: false,
        has_suspicious_poisoning: false,
        reason: 'CARD_AUTH_REQUIRED'
      };
    }
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {});
      return {
        ok: false,
        status: 'UNREACHABLE',
        url,
        http_status: res.status,
        protocol_kind,
        tools_count: 0,
        tool_names: [],
        schema_sha256: null,
        tools_fingerprint: {},
        poisoning_flags: [],
        has_critical_poisoning: false,
        has_suspicious_poisoning: false,
        reason: `HTTP_${res.status}`
      };
    }

    const text = await readBoundedText(res, CARD_MAX_BYTES);
    let json;
    try { json = JSON.parse(text); } catch {
      return {
        ok: false,
        status: 'UNREACHABLE',
        url,
        http_status: res.status,
        protocol_kind,
        tools_count: 0,
        tool_names: [],
        schema_sha256: null,
        tools_fingerprint: {},
        poisoning_flags: [],
        has_critical_poisoning: false,
        has_suspicious_poisoning: false,
        reason: 'INVALID_CARD_JSON'
      };
    }

    let rawItems;
    let protocol_version;
    if (isAgentCard && Array.isArray(json?.skills) && json.skills.length > 0) {
      protocol_version = 'A2A-AgentCard';
      rawItems = json.skills.map((s) => ({
        name: String(s?.id || s?.name || 'skill'),
        description: String(s?.description || s?.name || ''),
        inputSchema: {
          tags: Array.isArray(s?.tags) ? [...s.tags].map(String).sort() : [],
          examples: Array.isArray(s?.examples) ? s.examples.map(String) : [],
          inputModes: Array.isArray(s?.inputModes) ? [...s.inputModes].map(String).sort() : [],
          outputModes: Array.isArray(s?.outputModes) ? [...s.outputModes].map(String).sort() : []
        }
      }));
    } else if (!isAgentCard && Array.isArray(json?.tools)) {
      protocol_version = 'MCP-ServerCard';
      rawItems = json.tools;
    } else {
      return {
        ok: false,
        status: 'UNREACHABLE',
        url,
        http_status: res.status,
        protocol_kind,
        tools_count: 0,
        tool_names: [],
        schema_sha256: null,
        tools_fingerprint: {},
        poisoning_flags: [],
        has_critical_poisoning: false,
        has_suspicious_poisoning: false,
        reason: 'EMPTY_OR_UNSUPPORTED_CARD'
      };
    }

    const snap = computeSchemaSnapshot(rawItems);
    return {
      ok: true,
      status: snap.poisoningFlags.length > 0 ? 'POISONING_DETECTED' : 'LIVE_OK',
      url,
      http_status: res.status,
      protocol_kind,
      protocol_version,
      tools_count: snap.toolsCount,
      tool_names: snap.toolNames,
      schema_sha256: snap.schemaSha256,
      tools_fingerprint: snap.toolsFingerprint,
      poisoning_flags: snap.poisoningFlags,
      has_critical_poisoning: snap.hasCritical,
      has_suspicious_poisoning: snap.hasSuspicious
    };
  } catch (err) {
    return {
      ok: false,
      status: 'UNREACHABLE',
      url,
      http_status: 0,
      protocol_kind,
      tools_count: 0,
      tool_names: [],
      schema_sha256: null,
      tools_fingerprint: {},
      poisoning_flags: [],
      has_critical_poisoning: false,
      has_suspicious_poisoning: false,
      reason: err?.name === 'AbortError' ? 'TIMEOUT' : 'CARD_FETCH_ERROR'
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Probes a remote MCP, A2A Agent Card, or MCP Server Card endpoint directly.
 * @param {string} rawUrl
 * @param {{ timeoutMs?: number; allowHttpLocalhost?: boolean; fetchImpl?: typeof fetch }} [options]
 */
export async function probeRemoteEndpoint(rawUrl, options = {}) {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const allowHttpLocalhost = Boolean(options.allowHttpLocalhost);
  const fetchImpl = options.fetchImpl || fetch;
  const url = normalizeUrl(rawUrl);

  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return {
      ok: false,
      status: 'UNREACHABLE',
      url,
      http_status: 0,
      protocol_kind: 'mcp',
      tools_count: 0,
      tool_names: [],
      schema_sha256: null,
      tools_fingerprint: {},
      poisoning_flags: [],
      has_critical_poisoning: false,
      has_suspicious_poisoning: false,
      reason: 'INVALID_URL'
    };
  }

  if (parsed.protocol !== 'https:' && !(allowHttpLocalhost && isLocalhostHttp(parsed))) {
    return {
      ok: false,
      status: 'UNREACHABLE',
      url,
      http_status: 0,
      protocol_kind: 'mcp',
      tools_count: 0,
      tool_names: [],
      schema_sha256: null,
      tools_fingerprint: {},
      poisoning_flags: [],
      has_critical_poisoning: false,
      has_suspicious_poisoning: false,
      reason: 'HTTPS_REQUIRED'
    };
  }

  const pathLower = parsed.pathname.toLowerCase();
  if (pathLower.endsWith('/.well-known/agent.json') || pathLower.endsWith('/.well-known/mcp/server-card.json')) {
    return probeCard(fetchImpl, parsed, url, timeoutMs);
  }

  const initRes = await postMcpRpc(fetchImpl, url, {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'baaaton-lock', version: '1.0.0' }
    }
  }, undefined, timeoutMs);

  if (initRes.status === 401 || initRes.status === 403) {
    return {
      ok: true,
      status: 'AUTH_REQUIRED',
      url,
      http_status: initRes.status,
      protocol_kind: 'mcp',
      protocol_version: '2025-06-18',
      tools_count: 0,
      tool_names: [],
      schema_sha256: null,
      tools_fingerprint: {},
      poisoning_flags: [],
      has_critical_poisoning: false,
      has_suspicious_poisoning: false,
      reason: 'OAUTH_OR_AUTH_REQUIRED'
    };
  }

  if (!initRes.rpc?.result) {
    return {
      ok: false,
      status: 'UNREACHABLE',
      url,
      http_status: initRes.status,
      protocol_kind: 'mcp',
      tools_count: 0,
      tool_names: [],
      schema_sha256: null,
      tools_fingerprint: {},
      poisoning_flags: [],
      has_critical_poisoning: false,
      has_suspicious_poisoning: false,
      reason: initRes.error || 'NO_MCP_INITIALIZE_RESULT'
    };
  }

  const protocol_version = String(initRes.rpc.result.protocolVersion || '2025-06-18');
  const toolsRes = await postMcpRpc(fetchImpl, url, {
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/list',
    params: {}
  }, initRes.sessionId, timeoutMs);

  if (toolsRes.status === 401 || toolsRes.status === 403) {
    return {
      ok: true,
      status: 'AUTH_REQUIRED',
      url,
      http_status: toolsRes.status,
      protocol_kind: 'mcp',
      protocol_version,
      tools_count: 0,
      tool_names: [],
      schema_sha256: null,
      tools_fingerprint: {},
      poisoning_flags: [],
      has_critical_poisoning: false,
      has_suspicious_poisoning: false,
      reason: 'TOOLS_AUTH_REQUIRED'
    };
  }

  const tools = toolsRes.rpc?.result?.tools;
  if (!Array.isArray(tools)) {
    return {
      ok: false,
      status: 'UNREACHABLE',
      url,
      http_status: toolsRes.status,
      protocol_kind: 'mcp',
      protocol_version,
      tools_count: 0,
      tool_names: [],
      schema_sha256: null,
      tools_fingerprint: {},
      poisoning_flags: [],
      has_critical_poisoning: false,
      has_suspicious_poisoning: false,
      reason: toolsRes.error || 'NO_TOOLS_LIST_ARRAY'
    };
  }

  const snap = computeSchemaSnapshot(tools);
  return {
    ok: true,
    status: snap.poisoningFlags.length > 0 ? 'POISONING_DETECTED' : 'LIVE_OK',
    url,
    http_status: toolsRes.status,
    protocol_kind: 'mcp',
    protocol_version,
    tools_count: snap.toolsCount,
    tool_names: snap.toolNames,
    schema_sha256: snap.schemaSha256,
    tools_fingerprint: snap.toolsFingerprint,
    poisoning_flags: snap.poisoningFlags,
    has_critical_poisoning: snap.hasCritical,
    has_suspicious_poisoning: snap.hasSuspicious
  };
}
