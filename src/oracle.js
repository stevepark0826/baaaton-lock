// ==============================================================================
// baaaton-lock/src/oracle.js
// BaaaTON Oracle client with 1ms offline Ed25519 JWKS verification
// Uses Node.js >= 20 built-in node:crypto — zero external dependencies
// ==============================================================================

import { createHash, createPublicKey, verify } from 'node:crypto';
import { normalizeUrl } from './prober.js';

export const DEFAULT_ORACLE_BASE_URL = 'https://baaaton.com';

function base64UrlToBuffer(b64u) {
  const padLen = (4 - (b64u.length % 4)) % 4;
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return Buffer.from(b64, 'base64');
}

function sha256Hex(input) {
  return createHash('sha256').update(String(input ?? ''), 'utf8').digest('hex');
}

/**
 * Verifies an EdDSA (Ed25519) compact JWS offline against a JWKS JSON object.
 * @param {string} jws
 * @param {{ keys?: Array<any> }} jwksJson
 */
export function verifyJwsOffline(jws, jwksJson) {
  try {
    const parts = String(jws || '').split('.');
    if (parts.length !== 3) {
      return { verified: false, error: 'INVALID_JWS_FORMAT' };
    }
    const [hB64, pB64, sB64] = parts;
    const header = JSON.parse(base64UrlToBuffer(hB64).toString('utf8'));
    if (header?.alg !== 'EdDSA') {
      return { verified: false, error: 'UNSUPPORTED_ALG' };
    }
    const keys = Array.isArray(jwksJson?.keys) ? jwksJson.keys : [];
    const jwk = keys.find(
      (k) => k?.kty === 'OKP' && k?.crv === 'Ed25519' && (!header?.kid || k?.kid === header.kid)
    );
    if (!jwk) {
      return { verified: false, error: 'SIGNING_KEY_NOT_FOUND' };
    }
    const pubKey = createPublicKey({ key: jwk, format: 'jwk' });
    const msgBuf = Buffer.from(`${hB64}.${pB64}`, 'utf8');
    const sigBuf = base64UrlToBuffer(sB64);
    const ok = verify(null, msgBuf, pubKey, sigBuf);
    if (!ok) {
      return { verified: false, kid: jwk.kid, error: 'INVALID_ED25519_SIGNATURE' };
    }
    const payload = JSON.parse(base64UrlToBuffer(pB64).toString('utf8'));
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload?.exp === 'number' && payload.exp < nowSec) {
      return {
        verified: false,
        kid: jwk.kid,
        expires_at: new Date(payload.exp * 1000).toISOString(),
        error: 'ATTESTATION_EXPIRED'
      };
    }
    return {
      verified: true,
      kid: jwk.kid,
      expires_at: typeof payload?.exp === 'number' ? new Date(payload.exp * 1000).toISOString() : undefined,
      payload
    };
  } catch (err) {
    return { verified: false, error: err?.message || 'VERIFICATION_FAILED' };
  }
}

/**
 * Verifies the BaaaTON threat blocklist SHA-256 digest and Ed25519 JWS signature offline.
 * @param {any} blocklistData
 * @param {{ keys?: Array<any> }} jwksJson
 */
export function verifyBlocklistOffline(blocklistData, jwksJson) {
  const entries = Array.isArray(blocklistData?.entries) ? blocklistData.entries : [];
  const expectedSha = sha256Hex(JSON.stringify(entries));
  const digestMatch = typeof blocklistData?.list_sha256 === 'string' && blocklistData.list_sha256 === expectedSha;
  if (!digestMatch) {
    return { ed25519_verified: false, digest_match: false, error: 'BLOCKLIST_SHA256_MISMATCH' };
  }
  if (typeof blocklistData?.blocklist_signature_jws !== 'string') {
    return { ed25519_verified: false, digest_match: true, error: 'MISSING_BLOCKLIST_SIGNATURE' };
  }
  const sigRes = verifyJwsOffline(blocklistData.blocklist_signature_jws, jwksJson);
  if (!sigRes.verified) {
    return { ed25519_verified: false, kid: sigRes.kid, digest_match: true, error: sigRes.error };
  }
  if (sigRes.payload?.list_sha256 !== expectedSha) {
    return { ed25519_verified: false, kid: sigRes.kid, digest_match: true, error: 'SIGNED_HASH_MISMATCH' };
  }
  return {
    ed25519_verified: true,
    kid: sigRes.kid,
    expires_at: sigRes.expires_at,
    digest_match: true
  };
}

async function fetchJsonWithTimeout(fetchImpl, url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      headers: {
        'Accept': 'application/json',
        'User-Agent': 'baaaton-lock/1.0.0 (+https://baaaton.com)'
      },
      signal: controller.signal
    });
    if (!res.ok) return { ok: false, status: res.status, data: null };
    return { ok: true, status: res.status, data: await res.json() };
  } catch (err) {
    return { ok: false, status: 0, data: null, error: err?.name === 'AbortError' ? 'TIMEOUT' : (err?.message || 'FETCH_ERROR') };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Creates a BaaaTON oracle client. When offline is true, ZERO network requests are made.
 * @param {{ baseUrl?: string; offline?: boolean; fetchImpl?: typeof fetch; timeoutMs?: number }} [options]
 */
export function createOracleClient(options = {}) {
  const baseUrl = String(options.baseUrl || DEFAULT_ORACLE_BASE_URL).replace(/\/+$/, '');
  const offline = Boolean(options.offline);
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? 5000;

  let cachedJwks = null;
  let cachedFeed = null;

  async function loadJwks() {
    if (offline) return null;
    if (cachedJwks) return cachedJwks;
    const res = await fetchJsonWithTimeout(fetchImpl, `${baseUrl}/.well-known/jwks.json`, timeoutMs);
    if (res.ok && res.data) {
      cachedJwks = res.data;
      return cachedJwks;
    }
    return null;
  }

  async function loadSecurityFeed() {
    if (offline) {
      return {
        offline: true,
        ed25519_verified: false,
        blocklist_count: 0,
        blocklist_map: new Map()
      };
    }
    if (cachedFeed) return cachedFeed;

    const [jwks, blRes] = await Promise.all([
      loadJwks(),
      fetchJsonWithTimeout(fetchImpl, `${baseUrl}/.well-known/threat-blocklist.json`, timeoutMs)
    ]);

    if (!jwks) {
      cachedFeed = {
        offline: false,
        ed25519_verified: false,
        blocklist_count: 0,
        blocklist_map: new Map(),
        error: 'JWKS_FETCH_FAILED'
      };
      return cachedFeed;
    }
    if (!blRes.ok || !blRes.data) {
      cachedFeed = {
        offline: false,
        ed25519_verified: false,
        blocklist_count: 0,
        blocklist_map: new Map(),
        error: blRes.error || `BLOCKLIST_HTTP_${blRes.status}`
      };
      return cachedFeed;
    }

    const ver = verifyBlocklistOffline(blRes.data, jwks);
    const blocklist_map = new Map();
    if (ver.ed25519_verified && Array.isArray(blRes.data.entries)) {
      for (const entry of blRes.data.entries) {
        if (typeof entry?.endpoint_url === 'string') {
          blocklist_map.set(normalizeUrl(entry.endpoint_url), entry);
        }
      }
    }

    cachedFeed = {
      offline: false,
      ed25519_verified: ver.ed25519_verified,
      digest_match: ver.digest_match,
      kid: ver.kid,
      blocklist_count: Array.isArray(blRes.data.entries) ? blRes.data.entries.length : 0,
      blocklist_map,
      ...(ver.error ? { error: ver.error } : {})
    };
    return cachedFeed;
  }

  async function verifyEndpoint(endpointUrl) {
    if (offline) return { offline: true };
    const norm = normalizeUrl(endpointUrl);
    const res = await fetchJsonWithTimeout(
      fetchImpl,
      `${baseUrl}/api/v1/agoras/verify?url=${encodeURIComponent(norm)}`,
      timeoutMs
    );
    if (!res.ok || !res.data) {
      return {
        offline: false,
        reachable: false,
        error: res.error || `VERIFY_HTTP_${res.status}`
      };
    }

    const d = res.data;
    let attestation_verified = false;
    if (typeof d.attestation_jws === 'string' && d.attestation_jws) {
      const jwks = await loadJwks();
      if (jwks) {
        attestation_verified = verifyJwsOffline(d.attestation_jws, jwks).verified;
      }
    }

    return {
      offline: false,
      reachable: true,
      verified: Boolean(d.verified),
      status: d.status || (d.verified ? 'VERIFIED' : 'UNKNOWN'),
      playground_id: d.playground_id || null,
      trust_tier: d.trust_tier || null,
      cert_grade: d.cert_grade || null,
      decay_status: d.decay_status || null,
      on_demand_probe_queued: Boolean(d.on_demand_probe_queued),
      attestation_verified,
      safe_alternatives: Array.isArray(d.safe_alternatives) ? d.safe_alternatives : []
    };
  }

  return {
    baseUrl,
    offline,
    loadJwks,
    loadSecurityFeed,
    verifyEndpoint
  };
}
