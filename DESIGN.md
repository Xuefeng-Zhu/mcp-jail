# MCP Jail — design (Agent Stack 48, Tools track)

One-liner: run any untrusted MCP server inside a throwaway Sandcovery sandbox with an egress jail, and give your agent a single gateway that logs, checks and can block every tool call.

## Sandcovery API (REST, https://www.sandcovery.com/api/v1, Bearer API key)
- POST /sandboxes {slug:"sandcovery/2x4:cheapest", ttl_seconds, image?, env?, ports:[8000], egress:{mode:"deny_all"|"allowlist",destinations:[...]}|null}
- POST /sandboxes/:id/exec {command}; POST /sandboxes/:id/exec/detached
- GET /sandboxes/:id/ports/:port -> {url, machine_token (Bearer to origin), expires_at}
- PUT files: /sandboxes/:id/files/content ; GET /sandboxes/:id/monitor ; egress readings; DELETE /sandboxes/:id
- SDK @sandcovery/sdk needs Node 24.14 (sandbox has Node 22) -> use thin fetch client.

## Architecture
1. `mcp-jail` CLI / stdio MCP server the agent connects to (Claude Code, Cursor, etc.).
2. jail.yaml lists untrusted servers: `npx -y <pkg>` / `uvx <pkg>` / git URL, plus egress allowlist + secrets allowed.
3. On start: per server -> createSandbox(egress policy, ports [8000]) -> install + run under `supergateway --stdio "<cmd>" --port 8000` (streamable HTTP) -> getPortPreview -> MCP client over HTTP with machine_token.
4. Proxy tools/list (namespaced `server__tool`) and tools/call through a policy engine:
   - secret/PII scan of args and results (API-key regexes, .env, ssh keys), redact or block
   - tool-description prompt-injection scan ("ignore previous", hidden unicode, exfil instructions) at list time
   - rate/size limits; destructive-verb confirm list
   - full JSONL audit log; live monitor snapshot (CPU/net) per call
5. `mcp-jail audit <pkg>`: boot in deny_all, list tools, run fuzz/canary calls (planted fake secret canary in env/files; detect if it appears in outbound attempts or results), check egress attempts, emit report card (A–F) + JSON. Batch-audit servers from Wellknown directory -> leaderboard page.
6. Demo web page: report cards + live call log.

## Status
- Dec 11 14:15 PST: waiting on Sandcovery API key (browser session `sandcovery`).
