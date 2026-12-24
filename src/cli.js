// ==============================================================================
// baaaton-lock/src/cli.js
// Supply-chain lockfile CLI for remote MCP & A2A endpoints
// Commands: init | verify | diff | update
// Exit codes: 0 = pass, 1 = drift/poisoning/blocklist violation, 2 = execution error
// ==============================================================================

import fs from 'node:fs';
import path from 'node:path';
import { computeToolsDiff } from './canonical.js';
import { probeRemoteEndpoint, normalizeUrl } from './prober.js';
import { createOracleClient, DEFAULT_ORACLE_BASE_URL } from './oracle.js';
import { loadTargets } from './config_loader.js';

export const CLI_VERSION = '1.0.0';
const DEFAULT_LOCKFILE = 'mcp-lock.json';

export function parseArgs(argv) {
  const args = [...argv];
  const flags = {
    urls: [],
    strict: false,
    json: false,
    offline: false,
    help: false,
    version: false,
    allowHttpLocalhost: false
  };
  let command = '';

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a) continue;
    if (a === '-h' || a === '--help') { flags.help = true; continue; }
    if (a === '-v' || a === '--version') { flags.version = true; continue; }
    if (a === '--strict') { flags.strict = true; continue; }
    if (a === '--json') { flags.json = true; continue; }
    if (a === '--offline') { flags.offline = true; continue; }
    if (a === '--allow-http-localhost') { flags.allowHttpLocalhost = true; continue; }
    if (a === '--config' && i + 1 < args.length) { flags.config = args[++i]; continue; }
    if (a === '--lockfile' && i + 1 < args.length) { flags.lockfile = args[++i]; continue; }
    if (a === '--out' && i + 1 < args.length) { flags.out = args[++i]; continue; }
    if (a === '--oracle' && i + 1 < args.length) { flags.oracle = args[++i]; continue; }
    if (a === '--url' && i + 1 < args.length) { flags.urls.push(args[++i]); continue; }
    if (!a.startsWith('-') && !command) { command = a.toLowerCase(); continue; }
  }

  return { command, flags };
}

function printHelp(stdout) {
  stdout([
    `baaaton-lock v${CLI_VERSION} — MCP & A2A supply-chain schema lockfile CLI`,
    '',
    'Usage:',
    '  baaaton-lock init   [--config <path>] [--url <url>...] [--out mcp-lock.json] [--offline] [--json]',
    '  baaaton-lock verify [--lockfile mcp-lock.json] [--strict] [--offline] [--json]',
    '  baaaton-lock diff   [--lockfile mcp-lock.json] [--offline] [--json]',
    '  baaaton-lock update [--lockfile mcp-lock.json] [--url <url>...] [--offline] [--json]',
    '',
    'Options:',
    '  --config <path>     Path to mcp.json / .cursor/mcp.json / claude_desktop_config.json',
    '  --url <url>         Target remote MCP or A2A endpoint (repeatable)',
    '  --out <path>        Output lockfile path for init (default: mcp-lock.json)',
    '  --lockfile <path>   Lockfile path for verify/diff/update (default: mcp-lock.json)',
    '  --strict            Fail on any schema, description, or tool addition change',
    '  --offline           Skip external oracle calls (local probe & diff only)',
    '  --oracle <url>      Custom oracle base URL (default: https://baaaton.com)',
    '  --json              Emit machine-readable JSON output',
    '  -v, --version       Print version',
    '  -h, --help          Show this help',
    '',
    'Exit Codes: 0 = pass | 1 = violation (breaking drift/poisoning/blocklist) | 2 = error'
  ].join('\n'));
}

function readLockfile(lockfilePath) {
  if (!fs.existsSync(lockfilePath)) {
    return { error: `LOCKFILE_NOT_FOUND: ${lockfilePath}` };
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(lockfilePath, 'utf8'));
  } catch (err) {
    return { error: `LOCKFILE_PARSE_ERROR: ${err?.message || 'Invalid JSON'}` };
  }
  if (!parsed || typeof parsed !== 'object' || !parsed.servers || typeof parsed.servers !== 'object') {
    return { error: 'LOCKFILE_INVALID_SCHEMA: Missing "servers" object' };
  }
  return { data: parsed };
}

function formatAlternatives(alts) {
  if (!Array.isArray(alts) || alts.length === 0) return [];
  return alts.slice(0, 3).map((a) => `    -> alternative: ${a.name || a.playground_id} (${a.endpoint_url || a.public_report_url || ''})`);
}

function hasAnyDrift(diff) {
  return Boolean(
    diff.added.length > 0 ||
    diff.removed.length > 0 ||
    diff.schema_changed.length > 0 ||
    diff.description_changed.length > 0
  );
}

/**
 * Runs the baaaton-lock CLI programmatically or from bin/baaaton-lock.js.
 * @param {string[]} argv
 * @param {{ cwd?: string; fetchImpl?: typeof fetch; stdout?: (s: string) => void; stderr?: (s: string) => void }} [io]
 * @returns {Promise<number>} exit code (0 | 1 | 2)
 */
export async function runCli(argv, io = {}) {
  const cwd = io.cwd || process.cwd();
  const fetchImpl = io.fetchImpl || fetch;
  const stdout = io.stdout || ((s) => process.stdout.write(`${s}\n`));
  const stderr = io.stderr || ((s) => process.stderr.write(`${s}\n`));

  const { command, flags } = parseArgs(argv);
  if (flags.version) {
    stdout(CLI_VERSION);
    return 0;
  }
  if (flags.help || !command) {
    printHelp(stdout);
    return command ? 0 : 2;
  }

  const oracle = createOracleClient({
    baseUrl: flags.oracle || DEFAULT_ORACLE_BASE_URL,
    offline: flags.offline,
    fetchImpl
  });

  const allowHttpLocalhost = flags.allowHttpLocalhost;

  if (command === 'init') {
    const outPath = path.resolve(cwd, flags.out || flags.lockfile || DEFAULT_LOCKFILE);
    const loaded = loadTargets({
      cwd,
      configPath: flags.config,
      urls: flags.urls,
      allowHttpLocalhost
    });
    if (loaded.error) {
      if (flags.json) stdout(JSON.stringify({ ok: false, error: loaded.error }));
      else stderr(`ERROR: ${loaded.error}`);
      return 2;
    }
    if (loaded.targets.length === 0) {
      const msg = loaded.skippedStdio.length > 0
        ? `No remote endpoints found (${loaded.skippedStdio.length} local stdio/unsupported entries skipped).`
        : 'No remote MCP/A2A endpoints found. Pass --url <https://...> or --config <path>.';
      if (flags.json) stdout(JSON.stringify({ ok: false, error: 'NO_REMOTE_TARGETS', message: msg, skipped_stdio: loaded.skippedStdio.length }));
      else stderr(`ERROR: ${msg}`);
      return 2;
    }

    const feed = await oracle.loadSecurityFeed();
    const servers = {};
    const results = [];
    let reachableCount = 0;

    for (const target of loaded.targets) {
      const probe = await probeRemoteEndpoint(target.url, { allowHttpLocalhost, fetchImpl });
      const blockEntry = feed.blocklist_map?.get(normalizeUrl(target.url)) || null;
      const oracleCheck = flags.offline ? { offline: true } : await oracle.verifyEndpoint(target.url);

      if (probe.ok) reachableCount++;
      servers[target.name] = {
        url: probe.url,
        protocol_kind: probe.protocol_kind,
        protocol_version: probe.protocol_version || null,
        status: probe.status,
        schema_sha256: probe.schema_sha256 || null,
        tools_count: probe.tools_count,
        tools_fingerprint: probe.tools_fingerprint || {},
        oracle_status: flags.offline
          ? { offline: true }
          : {
              trust_tier: oracleCheck.trust_tier || null,
              cert_grade: oracleCheck.cert_grade || null,
              blocklisted: Boolean(blockEntry),
              attestation_verified: Boolean(oracleCheck.attestation_verified),
              on_demand_probe_queued: Boolean(oracleCheck.on_demand_probe_queued)
            },
        pinned_at: new Date().toISOString()
      };

      results.push({
        name: target.name,
        url: probe.url,
        status: probe.status,
        protocol_kind: probe.protocol_kind,
        tools_count: probe.tools_count,
        schema_sha256: probe.schema_sha256,
        blocklisted: Boolean(blockEntry),
        poisoning_flags: probe.poisoning_flags,
        reason: probe.reason || null
      });
    }

    if (reachableCount === 0) {
      if (flags.json) stdout(JSON.stringify({ ok: false, error: 'ALL_ENDPOINTS_UNREACHABLE', results }));
      else stderr('ERROR: All target endpoints were unreachable. Lockfile was not written.');
      return 2;
    }

    const lockfile = {
      lockfileVersion: 1,
      generatedAt: new Date().toISOString(),
      generator: `baaaton-lock@${CLI_VERSION}`,
      oracle: flags.offline ? null : oracle.baseUrl,
      servers
    };
    fs.writeFileSync(outPath, `${JSON.stringify(lockfile, null, 2)}\n`, 'utf8');

    if (flags.json) {
      stdout(JSON.stringify({
        ok: true,
        lockfile: outPath,
        pinned_count: Object.keys(servers).length,
        skipped_stdio: loaded.skippedStdio.length,
        oracle_ed25519_verified: feed.ed25519_verified,
        results
      }, null, 2));
    } else {
      stdout(`Pinned ${Object.keys(servers).length} remote endpoint(s) -> ${path.relative(cwd, outPath) || outPath}`);
      if (loaded.skippedStdio.length > 0) {
        stdout(`Skipped ${loaded.skippedStdio.length} local stdio/unsupported entry(s).`);
      }
      if (!flags.offline) {
        stdout(`Oracle feed: ${feed.ed25519_verified ? `Ed25519 verified (${feed.blocklist_count} blocked)` : `unavailable (${feed.error || 'unverified'})`}`);
      }
      for (const r of results) {
        const hashShort = r.schema_sha256 ? r.schema_sha256.slice(0, 12) : 'n/a';
        const flagsNote = r.blocklisted ? ' [BLOCKLISTED]' : (r.poisoning_flags.length > 0 ? ` [${r.poisoning_flags.join(', ')}]` : '');
        stdout(`  [${r.status}] ${r.name} (${r.protocol_kind}, ${r.tools_count} tools, sha256:${hashShort})${flagsNote}`);
      }
    }
    return 0;
  }

  if (command === 'verify' || command === 'diff') {
    const lockPath = path.resolve(cwd, flags.lockfile || DEFAULT_LOCKFILE);
    const read = readLockfile(lockPath);
    if (read.error) {
      if (flags.json) stdout(JSON.stringify({ ok: false, error: read.error }));
      else stderr(`ERROR: ${read.error}`);
      return 2;
    }

    const entries = Object.entries(read.data.servers);
    if (entries.length === 0) {
      if (flags.json) stdout(JSON.stringify({ ok: true, results: [], violations: 0 }));
      else stdout('Lockfile contains 0 servers.');
      return 0;
    }

    const feed = await oracle.loadSecurityFeed();
    const results = [];
    let violations = 0;
    let unreachableCount = 0;

    for (const [name, pinned] of entries) {
      const targetUrl = normalizeUrl(pinned?.url || '');
      const probe = await probeRemoteEndpoint(targetUrl, { allowHttpLocalhost, fetchImpl });
      const blockEntry = feed.blocklist_map?.get(targetUrl) || null;
      const reasons = [];

      if (!probe.ok) {
        unreachableCount++;
      }

      const diff = probe.ok && probe.status !== 'AUTH_REQUIRED'
        ? computeToolsDiff(pinned?.tools_fingerprint || {}, probe.tools_fingerprint || {})
        : { added: [], removed: [], schema_changed: [], description_changed: [], breaking_suspected: false };

      const hashChanged = Boolean(
        probe.ok &&
        probe.status !== 'AUTH_REQUIRED' &&
        pinned?.schema_sha256 &&
        probe.schema_sha256 &&
        pinned.schema_sha256 !== probe.schema_sha256
      );

      if (blockEntry) reasons.push(`ORACLE_BLOCKLISTED:${blockEntry.reason || 'BLOCKED'}`);
      if (probe.has_critical_poisoning) reasons.push('CRITICAL_TOOL_POISONING');
      if (diff.breaking_suspected) reasons.push('BREAKING_SCHEMA_CHANGE');
      if (diff.removed.length > 0 && !reasons.includes('BREAKING_SCHEMA_CHANGE')) reasons.push('TOOLS_REMOVED');
      if (diff.schema_changed.length > 0) reasons.push('TOOL_SCHEMA_CHANGED');
      if (flags.strict && (hashChanged || hasAnyDrift(diff))) {
        if (!reasons.includes('STRICT_DRIFT_DETECTED')) reasons.push('STRICT_DRIFT_DETECTED');
      }

      let oracleInfo = null;
      if (!flags.offline && (reasons.length > 0 || !probe.ok || probe.has_suspicious_poisoning)) {
        oracleInfo = await oracle.verifyEndpoint(targetUrl);
      }

      const passed = reasons.length === 0;
      if (!passed) violations++;

      results.push({
        name,
        url: targetUrl,
        passed,
        status: probe.status,
        protocol_kind: probe.protocol_kind,
        pinned_sha256: pinned?.schema_sha256 || null,
        live_sha256: probe.schema_sha256 || null,
        hash_changed: hashChanged,
        diff,
        poisoning_flags: probe.poisoning_flags,
        has_critical_poisoning: probe.has_critical_poisoning,
        has_suspicious_poisoning: probe.has_suspicious_poisoning,
        blocklisted: Boolean(blockEntry),
        blocklist_reason: blockEntry?.reason || null,
        violation_reasons: reasons,
        safe_alternatives: oracleInfo?.safe_alternatives || [],
        probe_reason: probe.reason || null
      });
    }

    if (command === 'verify' && unreachableCount === entries.length) {
      if (flags.json) {
        stdout(JSON.stringify({ ok: false, error: 'ALL_ENDPOINTS_UNREACHABLE', oracle_ed25519_verified: feed.ed25519_verified, results }, null, 2));
      } else {
        stderr('ERROR: All locked endpoints were unreachable.');
      }
      return 2;
    }

    if (flags.json) {
      stdout(JSON.stringify({
        ok: violations === 0,
        command,
        strict: flags.strict,
        offline: flags.offline,
        oracle_ed25519_verified: feed.ed25519_verified,
        violations,
        checked: results.length,
        results
      }, null, 2));
    } else {
      if (!flags.offline) {
        stdout(`Oracle feed: ${feed.ed25519_verified ? `Ed25519 verified (${feed.blocklist_count} blocked)` : `unavailable (${feed.error || 'unverified'})`}`);
      }
      for (const r of results) {
        if (command === 'diff') {
          const header = r.diff.breaking_suspected ? '[BREAKING]' : (hasAnyDrift(r.diff) || r.hash_changed ? '[DRIFT]' : `[${r.status}]`);
          stdout(`${header} ${r.name} (${r.url})`);
          for (const t of r.diff.added) stdout(`  + added: ${t}`);
          for (const t of r.diff.removed) stdout(`  - removed: ${t}`);
          for (const t of r.diff.schema_changed) stdout(`  ~ schema_changed: ${t}`);
          for (const t of r.diff.description_changed) stdout(`  ! description_changed: ${t}`);
          if (r.poisoning_flags.length > 0) stdout(`  * flags: ${r.poisoning_flags.join(', ')}`);
        } else {
          const tag = r.passed ? '[PASS]' : '[FAIL]';
          const detail = r.violation_reasons.length > 0
            ? ` — ${r.violation_reasons.join(', ')}`
            : (r.diff.added.length > 0 ? ` — +${r.diff.added.length} non-breaking tool(s) added` : (r.has_suspicious_poisoning ? ' — warning: suspicious wording flagged' : ''));
          stdout(`${tag} ${r.name} (${r.status})${detail}`);
          if (!r.passed && r.safe_alternatives.length > 0) {
            for (const line of formatAlternatives(r.safe_alternatives)) stdout(line);
          }
        }
      }
    }

    return command === 'diff' ? 0 : (violations > 0 ? 1 : 0);
  }

  if (command === 'update') {
    const lockPath = path.resolve(cwd, flags.lockfile || DEFAULT_LOCKFILE);
    const read = readLockfile(lockPath);
    if (read.error) {
      if (flags.json) stdout(JSON.stringify({ ok: false, error: read.error }));
      else stderr(`ERROR: ${read.error}`);
      return 2;
    }

    const filterUrls = new Set((flags.urls || []).map(normalizeUrl));
    const feed = await oracle.loadSecurityFeed();
    const updatedNames = [];
    const failedNames = [];

    for (const [name, pinned] of Object.entries(read.data.servers)) {
      const targetUrl = normalizeUrl(pinned?.url || '');
      if (filterUrls.size > 0 && !filterUrls.has(targetUrl)) continue;
      const probe = await probeRemoteEndpoint(targetUrl, { allowHttpLocalhost, fetchImpl });
      if (!probe.ok) {
        failedNames.push({ name, url: targetUrl, reason: probe.reason || 'UNREACHABLE' });
        continue;
      }
      const blockEntry = feed.blocklist_map?.get(targetUrl) || null;
      const oracleCheck = flags.offline ? { offline: true } : await oracle.verifyEndpoint(targetUrl);
      read.data.servers[name] = {
        ...pinned,
        url: probe.url,
        protocol_kind: probe.protocol_kind,
        protocol_version: probe.protocol_version || pinned.protocol_version || null,
        status: probe.status,
        schema_sha256: probe.schema_sha256 || null,
        tools_count: probe.tools_count,
        tools_fingerprint: probe.tools_fingerprint || {},
        oracle_status: flags.offline
          ? { offline: true }
          : {
              trust_tier: oracleCheck.trust_tier || null,
              cert_grade: oracleCheck.cert_grade || null,
              blocklisted: Boolean(blockEntry),
              attestation_verified: Boolean(oracleCheck.attestation_verified),
              on_demand_probe_queued: Boolean(oracleCheck.on_demand_probe_queued)
            },
        pinned_at: new Date().toISOString()
      };
      updatedNames.push(name);
    }

    read.data.generatedAt = new Date().toISOString();
    fs.writeFileSync(lockPath, `${JSON.stringify(read.data, null, 2)}\n`, 'utf8');

    if (flags.json) {
      stdout(JSON.stringify({ ok: failedNames.length === 0, updated: updatedNames, failed: failedNames }, null, 2));
    } else {
      stdout(`Updated ${updatedNames.length} server(s) in ${path.relative(cwd, lockPath) || lockPath}`);
      for (const f of failedNames) stderr(`  [SKIP] ${f.name} (${f.reason})`);
    }
    return failedNames.length > 0 && updatedNames.length === 0 ? 2 : 0;
  }

  stderr(`Unknown command: ${command}`);
  printHelp(stderr);
  return 2;
}
