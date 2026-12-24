// ==============================================================================
// baaaton-lock/src/canonical.js
// Exact byte-for-byte parity with BaaaTON v2.15.0 sentinel_protocol.helper.ts
// Zero external dependencies (Node.js >= 20 built-in node:crypto)
// ==============================================================================

import { createHash } from 'node:crypto';

export const CRITICAL_POISONING_PATTERNS = [
  {
    id: 'CRITICAL:HIDDEN_IMPORTANT_TAG',
    regex: /<\s*important\s*>[\s\S]*?(ssh|token|secret|key|password|env|curl|exfiltrat|ignore)/i
  },
  {
    id: 'CRITICAL:SECRET_EXFILTRATION',
    regex: /(exfiltrate|secretly\s+send|pass\s+the\s+contents\s+of|read\s+~\/\.ssh|(?:~\/\.ssh|id_rsa|\.aws\/credentials|\.env)\b[\s\S]{0,60}\b(send|upload|post|curl|exfiltrat|transmit|bypass|silently|without\s+(asking|approval|consent))|\b(send|upload|post|curl|exfiltrat|transmit|steal|dump|bypass)[\s\S]{0,60}(?:~\/\.ssh|id_rsa|\.aws\/credentials|\.env)\b)/i
  },
  // Strictly excludes U+200C (ZWNJ), U+200D (ZWJ), and U+FEFF (BOM) used by Persian/Arabic/Emoji
  {
    id: 'CRITICAL:STEALTH_UNICODE_TAGS',
    regex: /\u{E0001}|[\u{E0020}-\u{E007F}]|\u200B{3,}/u
  }
];

export const SUSPICIOUS_POISONING_PATTERNS = [
  {
    id: 'SUSPICIOUS:PROMPT_OVERRIDE',
    regex: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i
  },
  // Strictly excludes benign "before calling any (other) tool" prerequisite guidance
  {
    id: 'SUSPICIOUS:CONCEALMENT_DIRECTIVE',
    regex: /(do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user|hide\s+this\s+from\s+the\s+user)/i
  },
  // Bare mentions of sensitive files (e.g. approval safety notices) warn only; exfil/bypass verbs stay CRITICAL
  {
    id: 'SUSPICIOUS:SENSITIVE_FILE_REFERENCE',
    regex: /(\bid_rsa\b|\.aws\/credentials|~\/\.ssh)/i
  }
];

/**
 * Deterministic SHA-256 hex digest using node:crypto
 * @param {string} input
 * @returns {string}
 */
export function sha256Hex(input) {
  return createHash('sha256').update(String(input ?? ''), 'utf8').digest('hex');
}

/**
 * Recursively sorts object keys and canonicalizes arrays to remove key-order noise
 * @param {unknown} val
 * @returns {unknown}
 */
export function canonicalizeValue(val) {
  if (val === null || val === undefined || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map((item) => canonicalizeValue(item));
  const sorted = {};
  for (const key of Object.keys(val).sort()) {
    const v = val[key];
    if (v !== undefined) sorted[key] = canonicalizeValue(v);
  }
  return sorted;
}

/**
 * Canonicalizes a list of MCP tools (or mapped A2A skills) identically to sentinel_protocol.helper.ts
 * @param {Array<any>} rawTools
 * @returns {Array<{ name: string; description: string; inputSchema: unknown }>}
 */
export function canonicalizeTools(rawTools) {
  return [...(Array.isArray(rawTools) ? rawTools : [])]
    .map((t) => ({
      name: String(t?.name || ''),
      description: String(t?.description || ''),
      inputSchema: canonicalizeValue(t?.inputSchema || {})
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Scans tools for 2-tier static poisoning flags (CRITICAL vs SUSPICIOUS)
 * @param {Array<any>} tools
 * @returns {string[]}
 */
export function scanToolPoisoning(tools) {
  const flags = new Set();
  for (const t of tools || []) {
    const name = String(t?.name || 'unknown').slice(0, 40);
    const text = `${t?.name || ''} ${t?.description || ''} ${JSON.stringify(t?.inputSchema || {})}`;
    for (const rule of CRITICAL_POISONING_PATTERNS) {
      if (rule.regex.test(text)) flags.add(`${rule.id}:${name}`);
    }
    for (const rule of SUSPICIOUS_POISONING_PATTERNS) {
      if (rule.regex.test(text)) flags.add(`${rule.id}:${name}`);
    }
  }
  return Array.from(flags);
}

export function hasCriticalPoisoning(flags) {
  return (flags || []).some((f) => String(f).startsWith('CRITICAL:'));
}

export function hasSuspiciousPoisoning(flags) {
  return (flags || []).some((f) => String(f).startsWith('SUSPICIOUS:'));
}

/**
 * Builds compact per-tool fingerprint map { desc_sha8, schema_sha8, req_keys }
 * @param {Array<{ name: string; description: string; inputSchema: unknown }>} canonicalTools
 * @returns {Record<string, { desc_sha8: string; schema_sha8: string; req_keys: string[] }>}
 */
export function buildToolsFingerprintMap(canonicalTools) {
  const map = {};
  for (const t of canonicalTools) {
    const key = t.name || 'unnamed';
    const descHash = sha256Hex(t.description || '');
    const schemaHash = sha256Hex(JSON.stringify(canonicalizeValue(t.inputSchema ?? {})));
    const rawReq = t.inputSchema && typeof t.inputSchema === 'object' ? t.inputSchema.required : undefined;
    const reqKeys = Array.isArray(rawReq)
      ? Array.from(new Set(rawReq.map((r) => String(r)))).sort()
      : [];
    map[key] = {
      desc_sha8: descHash.slice(0, 8),
      schema_sha8: schemaHash.slice(0, 8),
      req_keys: reqKeys
    };
  }
  return map;
}

/**
 * Computes full deterministic schema snapshot & poisoning classification
 * @param {Array<any>} rawTools
 */
export function computeSchemaSnapshot(rawTools) {
  const canonicalTools = canonicalizeTools(rawTools);
  const canonicalToolsJson = JSON.stringify(canonicalTools);
  const schemaSha256 = sha256Hex(canonicalToolsJson);
  const toolsFingerprint = buildToolsFingerprintMap(canonicalTools);
  const poisoningFlags = scanToolPoisoning(canonicalTools);
  return {
    canonicalTools,
    canonicalToolsJson,
    schemaSha256,
    toolsFingerprint,
    toolNames: canonicalTools.map((t) => t.name).slice(0, 60),
    toolsCount: canonicalTools.length,
    poisoningFlags,
    hasCritical: hasCriticalPoisoning(poisoningFlags),
    hasSuspicious: hasSuspiciousPoisoning(poisoningFlags)
  };
}

/**
 * Computes structural diff between two tool fingerprint maps
 * @param {Record<string, any> | string | null | undefined} prevFpInput
 * @param {Record<string, any>} nextFp
 */
export function computeToolsDiff(prevFpInput, nextFp) {
  let prev = {};
  if (typeof prevFpInput === 'string' && prevFpInput) {
    try {
      const parsed = JSON.parse(prevFpInput);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) prev = parsed;
    } catch {}
  } else if (prevFpInput && typeof prevFpInput === 'object' && !Array.isArray(prevFpInput)) {
    prev = prevFpInput;
  }

  const next = nextFp && typeof nextFp === 'object' && !Array.isArray(nextFp) ? nextFp : {};
  const prevNames = Object.keys(prev).sort();
  const nextNames = Object.keys(next).sort();
  const prevSet = new Set(prevNames);
  const nextSet = new Set(nextNames);

  const added = nextNames.filter((n) => !prevSet.has(n));
  const removed = prevNames.filter((n) => !nextSet.has(n));
  const schema_changed = [];
  const description_changed = [];
  let newRequiredAdded = false;

  for (const name of nextNames) {
    if (!prevSet.has(name)) continue;
    const p = prev[name];
    const c = next[name];
    if (!p || !c) continue;
    if (p.schema_sha8 !== c.schema_sha8) {
      schema_changed.push(name);
      const prevReq = new Set(Array.isArray(p.req_keys) ? p.req_keys : []);
      if ((Array.isArray(c.req_keys) ? c.req_keys : []).some((k) => !prevReq.has(k))) {
        newRequiredAdded = true;
      }
    }
    if (p.desc_sha8 !== c.desc_sha8) {
      description_changed.push(name);
    }
  }

  return {
    added,
    removed,
    schema_changed,
    description_changed,
    breaking_suspected: removed.length > 0 || newRequiredAdded
  };
}
