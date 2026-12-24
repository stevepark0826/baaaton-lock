// ==============================================================================
// baaaton-lock/src/config_loader.js
// Discovers MCP config files, extracts remote HTTP/SSE/A2A endpoints,
// and cleanly skips local stdio servers without error.
// ==============================================================================

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { normalizeUrl, isLocalhostHttp } from './prober.js';

function getClaudeDesktopConfigPath() {
  const home = os.homedir();
  if (process.platform === 'darwin') {
    return path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
  }
  if (process.platform === 'win32') {
    const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
    return path.join(appData, 'Claude', 'claude_desktop_config.json');
  }
  return path.join(home, '.config', 'Claude', 'claude_desktop_config.json');
}

function getDefaultConfigPaths(cwd = process.cwd()) {
  return [
    path.join(cwd, 'mcp.json'),
    path.join(cwd, '.mcp.json'),
    path.join(cwd, '.cursor', 'mcp.json'),
    getClaudeDesktopConfigPath()
  ];
}

function deriveNameFromUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    const p = u.pathname === '/' ? '' : u.pathname.replace(/^\/+|\/+$/g, '').replace(/[^a-zA-Z0-9_-]+/g, '-');
    return (p ? `${u.hostname}-${p}` : u.hostname).slice(0, 64);
  } catch {
    return urlStr.slice(0, 64);
  }
}

function extractEntryUrl(cfg) {
  if (!cfg || typeof cfg !== 'object') return null;
  for (const field of ['url', 'serverUrl', 'httpUrl', 'endpoint', 'endpoint_url']) {
    if (typeof cfg[field] === 'string' && cfg[field].trim()) {
      return cfg[field].trim();
    }
  }
  return null;
}

function isStdioEntry(cfg) {
  if (!cfg || typeof cfg !== 'object') return false;
  if (String(cfg.type || cfg.transport || '').toLowerCase() === 'stdio') return true;
  if (typeof cfg.command === 'string' && cfg.command.trim()) return true;
  if (Array.isArray(cfg.args) && cfg.args.length > 0) return true;
  return false;
}

function parseConfigEntries(parsed, sourceFile, targets, skippedStdio, seenUrls, allowHttpLocalhost) {
  const pushTarget = (name, rawUrl) => {
    const norm = normalizeUrl(rawUrl);
    if (!norm || seenUrls.has(norm)) return;
    let u;
    try { u = new URL(norm); } catch {
      skippedStdio.push({ name, reason: 'INVALID_URL', source: sourceFile });
      return;
    }
    if (u.protocol !== 'https:' && !(allowHttpLocalhost && isLocalhostHttp(u))) {
      skippedStdio.push({ name, reason: `UNSUPPORTED_PROTOCOL:${u.protocol}`, source: sourceFile });
      return;
    }
    seenUrls.add(norm);
    targets.push({ name: String(name || deriveNameFromUrl(norm)), url: norm, source: sourceFile });
  };

  if (parsed?.mcpServers && typeof parsed.mcpServers === 'object') {
    for (const [name, cfg] of Object.entries(parsed.mcpServers)) {
      const url = extractEntryUrl(cfg);
      if (url) pushTarget(name, url);
      else if (isStdioEntry(cfg)) skippedStdio.push({ name, reason: 'STDIO_LOCAL', source: sourceFile });
      else skippedStdio.push({ name, reason: 'NO_REMOTE_URL', source: sourceFile });
    }
    return;
  }

  if (Array.isArray(parsed?.servers)) {
    for (const cfg of parsed.servers) {
      const name = cfg?.name || 'server';
      const url = extractEntryUrl(cfg) || (Array.isArray(cfg?.remotes) ? cfg.remotes[0]?.url : null);
      if (url) pushTarget(name, url);
      else if (isStdioEntry(cfg)) skippedStdio.push({ name, reason: 'STDIO_LOCAL', source: sourceFile });
    }
    return;
  }

  if (parsed?.servers && typeof parsed.servers === 'object') {
    for (const [name, cfg] of Object.entries(parsed.servers)) {
      const url = extractEntryUrl(cfg);
      if (url) pushTarget(name, url);
      else if (isStdioEntry(cfg)) skippedStdio.push({ name, reason: 'STDIO_LOCAL', source: sourceFile });
      else skippedStdio.push({ name, reason: 'NO_REMOTE_URL', source: sourceFile });
    }
  }
}

/**
 * Loads remote MCP/A2A targets from --url flags, --config path, or auto-discovered config files.
 * @param {{ cwd?: string; configPath?: string; urls?: string[]; allowHttpLocalhost?: boolean }} [options]
 */
export function loadTargets(options = {}) {
  const cwd = options.cwd || process.cwd();
  const allowHttpLocalhost = Boolean(options.allowHttpLocalhost);
  const targets = [];
  const skippedStdio = [];
  const configFilesUsed = [];
  const seenUrls = new Set();

  for (const rawUrl of options.urls || []) {
    const norm = normalizeUrl(rawUrl);
    if (!norm || seenUrls.has(norm)) continue;
    let u;
    try { u = new URL(norm); } catch {
      skippedStdio.push({ name: rawUrl, reason: 'INVALID_URL', source: '--url' });
      continue;
    }
    if (u.protocol !== 'https:' && !(allowHttpLocalhost && isLocalhostHttp(u))) {
      skippedStdio.push({ name: rawUrl, reason: `UNSUPPORTED_PROTOCOL:${u.protocol}`, source: '--url' });
      continue;
    }
    seenUrls.add(norm);
    targets.push({ name: deriveNameFromUrl(norm), url: norm, source: '--url' });
  }

  if (options.configPath) {
    const resolved = path.resolve(cwd, options.configPath);
    if (!fs.existsSync(resolved)) {
      return { error: `CONFIG_NOT_FOUND: ${resolved}`, targets, skippedStdio, configFilesUsed };
    }
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    } catch (err) {
      return { error: `CONFIG_PARSE_ERROR: ${err?.message || 'Invalid JSON'}`, targets, skippedStdio, configFilesUsed };
    }
    configFilesUsed.push(resolved);
    parseConfigEntries(parsed, resolved, targets, skippedStdio, seenUrls, allowHttpLocalhost);
    return { targets, skippedStdio, configFilesUsed };
  }

  // Auto-discover only if no explicit --url was given
  if ((options.urls || []).length === 0) {
    for (const candidate of getDefaultConfigPaths(cwd)) {
      if (!fs.existsSync(candidate)) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8'));
        configFilesUsed.push(candidate);
        parseConfigEntries(parsed, candidate, targets, skippedStdio, seenUrls, allowHttpLocalhost);
      } catch {}
    }
  }

  return { targets, skippedStdio, configFilesUsed };
}
