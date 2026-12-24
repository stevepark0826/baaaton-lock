# baaaton-lock

**Personal AI Assistant Pre-Flight Shield** — CLI + Remote MCP + `SKILL.md` for protecting personal AI assistants (Claude Desktop, Claude Code, Cursor, Cline, Goose, local agents) with access to your email, calendar, files, or wallets from silent remote MCP tool drift and poisoning.

Verify remote **MCP** and **A2A** servers in **0 tokens / ~1ms** with recursive canonical SHA-256 pinning, 2-tier tool poisoning scans, and offline **Ed25519** threat blocklist verification.

- **0 external npm dependencies** (`dependencies: {}`, Node.js `>= 20` built-ins only)
- **Works for both shell & no-shell assistants** (`SKILL.md` / CLI **or** pure JSON-RPC Remote MCP)
- **Skips local `stdio` servers cleanly** (`claude_desktop_config.json`, `.cursor/mcp.json`, `mcp.json`)
- **Supports MCP JSON-RPC + SSE (`text/event-stream`), `/.well-known/agent.json` (A2A), and `/.well-known/mcp/server-card.json`**

**Links:** [GitHub](https://github.com/stevepark0826/baaaton-lock) · [npm](https://www.npmjs.com/package/baaaton-lock) · [Agent `SKILL.md`](https://raw.githubusercontent.com/stevepark0826/baaaton-lock/main/SKILL.md) · Drift Report: [EN](https://github.com/stevepark0826/baaaton-lock/blob/main/reports/2026-12-wild-mcp-drift.md) / [KO](https://github.com/stevepark0826/baaaton-lock/blob/main/reports/2026-12-wild-mcp-drift-ko.md)

---

## Personal AI Assistant Setup (Choose Your Path)

### Path A — Assistants WITH Shell Access (Claude Code, Cline, Goose, Local Agent Swarms)

Install the 3-rule pre-flight `SKILL.md` once so your assistant verifies every remote MCP endpoint before executing its tools:

```bash
mkdir -p .agents/skills/baaaton-lock && curl -sSL https://raw.githubusercontent.com/stevepark0826/baaaton-lock/main/SKILL.md -o .agents/skills/baaaton-lock/SKILL.md
```

- **Raw URL:** `https://raw.githubusercontent.com/stevepark0826/baaaton-lock/main/SKILL.md`
- **Behavior:** Runs `npx --yes baaaton-lock@1.0.0 verify --json` (with `--offline` fallback), trusts only the exit code and JSON verdict (never untrusted tool descriptions), and halts tool execution immediately on `exit 1`.

### Path B — Assistants WITHOUT Shell Access (Claude Desktop, Cursor, Chat-Based Agents)

1. **Add the Remote MCP JSON-RPC endpoint** (`verify_agora` / `get_agora_evidence`) to `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "baaaton-shield": { "url": "https://baaaton.com/mcp" }
  }
}
```

2. **Add this mandatory 2-line rule** to your `CLAUDE.md`, `.cursorrules`, or Claude Project Instructions:

```text
Before calling any newly added or untrusted remote MCP tool, call `baaaton-shield.verify_agora` first.
If `blocklisted` is true or `breaking_suspected` is true, HALT immediately and show the user the diff and `safe_alternatives`.
```

> **Why Step 2 is mandatory:** LLMs do not automatically call a neighboring security MCP just because it is listed in JSON config. These 2 lines ensure your personal assistant actually runs the pre-flight check before touching your email, files, or wallet.

---

## 30-Second CLI Quickstart

```bash
# 1. Auto-discover remote MCP/A2A endpoints and generate mcp-lock.json
npx baaaton-lock init

# Or target specific config / URLs
npx baaaton-lock init --config .cursor/mcp.json --out mcp-lock.json
npx baaaton-lock init --url https://example.com/mcp --url https://agent.example.com/.well-known/agent.json

# 2. Verify live endpoints against mcp-lock.json (use --strict in CI)
npx baaaton-lock verify --strict

# 3. Inspect structured drift (+ added, - removed, ~ schema_changed, ! description_changed)
npx baaaton-lock diff

# 4. After reviewing changes, approve and refresh the lockfile
npx baaaton-lock update
```

### Air-Gapped / Offline Mode

Pass `--offline` to skip all external oracle calls and run direct probing + local canonical diff only:

```bash
npx baaaton-lock verify --offline --json
```

---

## GitHub Action (Optional CI Gate)

```yaml
- uses: stevepark0826/baaaton-lock@v1
  with:
    lockfile: mcp-lock.json
    strict: 'true'
```

Inputs: `lockfile` (default `mcp-lock.json`), `strict` (`false`), `offline` (`false`), `node-version` (`20`), `package-spec` (`baaaton-lock@1.0.0`).

---

## Commands

| Command | Description |
| :--- | :--- |
| `init [--config <path>] [--url <url>...] [--out mcp-lock.json] [--offline] [--json]` | Probes remote MCP/A2A endpoints (skipping local `stdio` entries) and writes `mcp-lock.json`. |
| `verify [--lockfile mcp-lock.json] [--strict] [--offline] [--json]` | Re-probes pinned endpoints, runs 2-tier static poisoning checks (`CRITICAL` vs `SUSPICIOUS`), verifies the Ed25519-signed threat blocklist offline, and prints safer alternatives on failure. |
| `diff [--lockfile mcp-lock.json] [--offline] [--json]` | Shows structural tool changes (`+ added`, `- removed`, `~ schema_changed`, `! description_changed`, `BREAKING`). |
| `update [--lockfile mcp-lock.json] [--url <url>...] [--offline] [--json]` | Updates `mcp-lock.json` with reviewed schema hashes and fingerprints. |

---

## Exit Codes (`verify`)

| Code | Meaning |
| :-: | :--- |
| `0` | All endpoints match `mcp-lock.json` (or non-strict mode with non-breaking tool additions only). |
| `1` | Violation detected: breaking schema change (`removed` tools or new `required` parameter), `schema_changed`, `CRITICAL` tool poisoning, threat blocklist match, or any drift under `--strict`. |
| `2` | Execution error: missing/invalid lockfile, no remote targets found, or all endpoints unreachable. |

---

## `mcp-lock.json` Format

```json
{
  "lockfileVersion": 1,
  "generatedAt": "2026-12-22T09:00:00.000Z",
  "generator": "baaaton-lock@1.0.0",
  "oracle": "https://baaaton.com",
  "servers": {
    "example-mcp": {
      "url": "https://example.com/mcp",
      "protocol_kind": "mcp",
      "protocol_version": "2025-06-18",
      "status": "LIVE_OK",
      "schema_sha256": "<64-hex>",
      "tools_count": 3,
      "tools_fingerprint": {
        "search": {
          "desc_sha8": "1a2b3c4d",
          "schema_sha8": "5e6f7a8b",
          "req_keys": ["query"]
        }
      },
      "oracle_status": {
        "trust_tier": "LIVE_PROBED",
        "cert_grade": "B",
        "blocklisted": false,
        "attestation_verified": true,
        "on_demand_probe_queued": false
      },
      "pinned_at": "2026-12-22T09:00:00.000Z"
    }
  }
}
```

---

## Security Design

- **Recursive Canonical JSON:** Sorts nested `inputSchema` keys so Python/Go/TypeScript serialization order changes do not trigger false drift alerts.
- **2-Tier Static Poisoning Scanner:** Separates `CRITICAL` threats (stealth Unicode tag characters `U+E0001..U+E007F`, repeated `U+200B`, SSH/credential exfiltration directives) from `SUSPICIOUS` wording warnings while avoiding false positives on Persian/Arabic/Emoji joiners (`U+200C`, `U+200D`) or normal prerequisite instructions.
- **1ms Offline Ed25519 Verification:** Verifies `/.well-known/threat-blocklist.json` and `/api/v1/agoras/verify` signatures locally with `node:crypto` against `/.well-known/jwks.json`.
- **OAuth-Safe:** `HTTP 401/403` endpoints are reported as `AUTH_REQUIRED` and never falsely flagged as poisoned.

Patent Pending (KIPO 10-2026-0201974)
