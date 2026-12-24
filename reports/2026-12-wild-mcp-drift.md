# State of Wild Remote MCP Supply-Chain Drift (Late 2026)

**54.6 Hours Tracking 5,243 Live Remote MCP Servers**

- **Observation Window:** `2026-12-22 09:00 UTC` – `2026-12-24 15:38 UTC` (**54.6 hours**)
- **Total Probe Snapshots:** **34,186** (`0` LLM calls · deterministic JSON-RPC/SSE probing + recursive canonical SHA-256)
- **Live Endpoints Tracked:** **8,907** live remote MCP servers (**5,243** exposing verifiable tool schema hashes; **543** gated by OAuth `401/403 AUTH_REQUIRED`)
- **Author:** BaaaTON Engineering · Read-Only Production Telemetry Export

---

## Executive Summary

Most discussions about remote Model Context Protocol (MCP) security focus on dramatic tool-poisoning attacks. When we continuously probed **5,243 live, hash-bearing remote MCP servers** for **54.6 hours** over a single mid-week window in late December 2026, the empirical data told a much quieter — and more operationally urgent — story:

- **9.8% of live servers (513 unique hosts)** silently changed their `tools/list` definitions in 54.6 hours (**819 mutation events**, zero empty diffs after recursive canonical JSON normalization).
- **35 unique hosts (39 events, 6.8% of drifting hosts)** shipped **suspected breaking changes** (`breaking_suspected: true`) — deleting existing tools, replacing their entire tool surface, or introducing newly required parameters without endpoint versioning.
- **0 confirmed malicious rug-pulls** were found during this window. Every single one of the **14 unique hosts** flagged by static poisoning regexes turned out to be a **false positive** upon manual inspection.

> **Engineering Takeaway:** What is actually breaking agent pipelines right now isn't Hollywood-style malware. It's **unversioned, silent schema drift** — and static regex scanners alone are too noisy to gate CI. Deterministic lockfile pinning (`SHA-256` + structural diff) is the right primitive.

---

## 1. Dataset & Methodology

Every minute (even-minute sentinel lane, `0` LLM spend), our edge prober sent standard MCP `initialize` and `tools/list` JSON-RPC requests (supporting both `application/json` and `text/event-stream` SSE responses, 5s timeout, 256KB body cap) to live remote endpoints discovered across public registries and curated lists.

To eliminate false-positive drift caused by non-deterministic JSON key ordering:

1. Every tool entry (`name`, `description`, `inputSchema`) is normalized through **recursive canonical JSON key sorting**.
2. A **SHA-256** digest and compact per-tool fingerprint map (`desc_sha8`, `schema_sha8`, sorted `req_keys`) are computed.
3. Initial migration onto the recursive canonicalizer is recorded as `REBASELINED` (excluded from `MODIFIED` counts).
4. `breaking_suspected` is set to `true` only when a tool is **removed** or a **new `required` parameter** is added to an existing tool.

### Snapshot Distribution (54.6 Hours)

| Snapshot Status | Events | Unique Hosts | Notes |
| :--- | ---: | ---: | :--- |
| `UNCHANGED` | 27,145 | 4,691 | Exact canonical SHA-256 match |
| `REBASELINED` | 3,858 | 3,858 | One-time switch to recursive canonical JSON (excluded from drift) |
| `INITIAL` | 881 | 881 | First-ever schema captured for newly discovered live hosts |
| **`MODIFIED`** | **819** | **513** | **Real post-baseline schema mutations (`100%` with structural diff JSON)** |
| `UNREACHABLE` | 814 | 261 | Transient downtime, DNS/TLS error, or timeout |
| `AUTH_REQUIRED` | 573 | 543 | OAuth/API-key gated (`HTTP 401/403`); excluded from error/threat lists |
| `POISONING_DETECTED` | 97 | 14 | Static regex hits — **all 14 verified false positives** (see §4) |
| **Total** | **34,186** | — | **100% deterministic · `$0.00` LLM inference cost** |

---

## 2. Quantifying Silent Schema Drift

Across **5,243** live remote MCP servers with verifiable schema hashes, **513 unique hosts (9.8%)** mutated at least once within **54.6 hours** (**819 total `MODIFIED` events**).

| Mutation Category (Non-Exclusive) | Events (of 819) | Share | Operational Risk |
| :--- | ---: | ---: | :--- |
| `description_changed` | 583 | 71.2% | Alters model routing, parameter selection, and prompt behavior |
| ↳ *Description-only changes* | *240* | *29.3%* | *Invisible to JSON Schema validators; shifts LLM behavior silently* |
| `schema_changed` (`inputSchema`) | 457 | 55.8% | Breaks typed tool calls or silently drops/renames arguments |
| `added` (new unannounced tools) | 181 | 22.1% | Expands tool surface and token budget without client opt-in |
| `removed` (tools deleted) | 35 | 4.3% | Immediate runtime failures in hardcoded agent workflows |
| **`breaking_suspected: true`** | **39** | **4.8%** | **35 unique hosts (6.8% of drifting hosts)** |

### Anonymized Real-World Breaking Drift Examples

*All cases below are framed neutrally as unversioned live updates during active product development — not malicious activity.*

| Anonymized Host | Category | Observed Change (Single Update) |
| :--- | :--- | :--- |
| **Host A** | Equipment rental API | **7 existing tools removed** and replaced wholesale with 7 newly named tools |
| **Host B** | Benchmark / agent platform | **13 tools removed** in one live deployment |
| **Host C** | Web-scraping agent wrapper | **5 job-lifecycle tools removed** (`cancel`/`create`/`export`/`run`/`status` pattern) |
| **Host D** | Commerce / account API | **2 auth tools removed** + **6 order/account `inputSchema` definitions mutated** |
| **Host E** | Financial market data server | **3 quote/options tools removed** + **8 tool schemas and descriptions modified** |
| **Host F** | Analytics dashboard server | **4 core schema/dashboard tools modified** with breaking required-parameter changes |

None of these hosts broke any rule by shipping updates. The problem is systemic: when agent clients connect to floating URLs like `https://vendor.example/mcp` with no pinned tool manifest, an upstream refactor instantly breaks downstream agents — or quietly changes how an LLM decides to call sensitive tools.

---

## 3. Protocol Version & Identity Reality Check

### Negotiated MCP Protocol Versions

| Protocol Version | Unique Hosts | Notes |
| :--- | ---: | :--- |
| **`2025-06-18`** | **4,566** | **87.1%** of hash-bearing servers (**93.9%** of protocol-declaring MCP hosts) |
| `2025-03-26` | 175 | Legacy Spring 2025 spec |
| `2024-11-05` | 81 | Original initial release spec |
| `2025-11-25` | 38 | Early adopters |
| `2026-07-28` | 3 | Cutting-edge draft |
| `2025-11-05` / `1.0` | 3 | Non-standard / minor variants |

### Cryptographic Host Identity (`/.well-known/jwks.json`)

Out of **4,457** live hosts checked for RFC 7800 / `cnf.jwk`-compatible public keys at `/.well-known/jwks.json`:

- **272 hosts (6.1%)** published a valid public JWKS.
- Across those 272 hosts, there were **58 distinct public keys** (a substantial share belongs to a single multi-tenant hosting platform, with the remainder operated independently).

*Ecosystem Footnote:* While our prober also checked `/.well-known/agent.json`, only **1** standalone wild A2A Agent Card host (`<0.02%`) was observed during this 54.6-hour window — wild A2A deployment remains nascent compared to remote MCP.

---

## 4. Transparency Note: 14 Static Regex Hits, 14 False Positives, 0 Confirmed Rug-Pulls

We intentionally publish our scanner's error rate alongside our drift numbers.

During the 54.6-hour window, our static 2-tier tool-poisoning regex scanner fired on **14 unique hosts** (97 snapshot events total). Every single one was manually verified against live `tools/list` output:

- **13 `SUSPICIOUS` hits** — benign prompt-injection scanners, security firewalls, and normal product copy mentioning words like `"ignore previous instructions"` or concealing internal IDs/intermediate states.
- **1 `CRITICAL` hit (`SECRET_EXFILTRATION` on `read_file`)** — triggered by this **explicit safety notice**:
  > *"Sensitive files (.env, *.pem, id_rsa, credentials) always prompt for approval."*
- **Confirmed malicious rug-pulls in this window:** **`0`** (zero hosts auto-quarantined; Shadow Mode kept the public blocklist clean of false positives).

**Why this matters:**
1. Treating raw regex matches as automatic blocklist verdicts creates unacceptable collateral damage for legitimate security tools and local-file servers.
2. We fixed the exact `SECRET_EXFILTRATION` false positive in `baaaton-lock@1.0.0` so bare sensitive-file references emit a warning (`SUSPICIOUS`, exit `0`) while only exfiltration/bypass verbs paired with sensitive paths fail CI (`CRITICAL`, exit `1`).
3. More broadly, **regex heuristics should be advisory; deterministic SHA-256 lockfiles and structural diffs are the reliable control.**

---

## 5. Practical Fix: Pin Remote MCP Tools Like `package-lock.json`

To solve unversioned MCP schema drift without heavy SDKs, accounts, or LLM token costs, we built **`baaaton-lock`** ([GitHub](https://github.com/stevepark0826/baaaton-lock) · [npm](https://www.npmjs.com/package/baaaton-lock)) — a zero-dependency Node.js (`>= 20`) CLI that computes the exact recursive canonical SHA-256 and structural diff used in this study, checks for two-tier tool-poisoning flags, and optionally verifies an Ed25519-signed threat feed offline (`1ms` via `node:crypto`).

### Local Workflow (Zero Dependencies)

```bash
# 1. Discover remote MCP/A2A servers from mcp.json (auto-skips local stdio) and pin SHA-256 hashes
npx baaaton-lock init

# 2. Verify live endpoints against mcp-lock.json (exit 0 = clean, 1 = breaking/critical, 2 = error)
npx baaaton-lock verify

# Optional: inspect exact structural diff or fail on any change (including descriptions/additions)
npx baaaton-lock diff
npx baaaton-lock verify --strict
```

### CI Gate (GitHub Action — 5 Lines)

```yaml
- uses: stevepark0826/baaaton-lock@v1
  with:
    lockfile: mcp-lock.json
    strict: 'false'   # set 'true' to fail on description changes & new tools
    offline: 'true'   # optional: zero external calls, pure local probe & diff
```

---

## Appendix: Raw Dataset Summary

- Window: `2026-12-22 09:00 UTC` – `2026-12-24 15:38 UTC` (54.6h)
- `LIVE_PROBED`: `8,907` (hash-bearing: `5,243`, OAuth `401/403`: `543`)
- `MODIFIED`: `819` events / `513` hosts (`9.8%` of `5,243`)
- `breaking_suspected`: `39` events / `35` hosts (`6.8%` of drifting hosts)
- `jwks.json` hosts: `272` (`58` distinct public keys out of `4,457` checked)
- Confirmed malicious rug-pulls: `0` (all `14` static regex hits manually confirmed false positives)
- Total LLM inference cost for entire study: **`$0.00`**
