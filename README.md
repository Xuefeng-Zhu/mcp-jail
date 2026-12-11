# MCP Jail

**Run any untrusted MCP server inside a throwaway Sandcovery sandbox, with an egress jail, planted canary secrets, and one policy gateway between it and your agent.**

Every `npx -y some-mcp-server` you add to Claude Code, Cursor or Codex runs with your shell's environment, your home directory and your network. A single poisoned tool description or a background `fetch` is enough to read `~/.ssh/id_rsa` and post it somewhere. MCP Jail moves each server into its own disposable cloud box and watches what it does.

Built for **Agent Stack 48** (Tools & Toolkits track) on [Sandcovery](https://www.sandcovery.com).

## What it does

```
your agent ──stdio──▶ mcp-jail gateway ──HTTPS (port preview + machine token)──▶ Sandcovery sandbox
                         │  policy checks                                         └─ Docker container on bridge jail0
                         │  JSONL audit log                                            iptables: DNS + allowlist only,
                         ▼                                                              every other packet LOGged + DROPped
                    server__tool namespacing                                           canary env vars + ~/.ssh, ~/.aws, .env
```

1. **One sandbox per server.** `POST /sandboxes` on `sandcovery/2x4:cheapest` (about 6 s to boot, about $0.09/h, auto-expiring TTL).
2. **Egress jail inside the box.** The server runs in a Docker container (`--cap-drop ALL`, no-new-privileges, 1 GB, 256 pids) on its own bridge. `DOCKER-USER` rules allow DNS and the hosts you list; everything else, including the cloud metadata service `169.254.169.254`, is dropped and logged.
3. **Canaries.** Fake but realistic `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, `~/.ssh/id_rsa`, `~/.aws/credentials` and `/workspace/.env` are planted. If one shows up in a result, the server is reading what it should not.
4. **Policy gateway.** Your agent talks to one stdio MCP server that proxies every jailed server's tools as `server__tool` and:
   - hides tools whose descriptions carry injected instructions (hidden `<IMPORTANT>` tags, "do not tell the user", "read ~/.ssh")
   - blocks calls whose arguments contain real-looking secrets
   - redacts canaries and secrets from results and appends a warning
   - flags prompt injection in results ("ignore previous instructions")
   - requires an explicit confirm flag for destructive tools (delete, transfer, pay)
   - writes a JSONL audit log of every call with blocked egress attached
5. **Audit mode.** `mcp-jail audit <package>` boots the server, probes every non-destructive tool with schema-shaped sample arguments, collects blocked egress, and grades it A–F.

## Leaderboard: 16 popular MCP servers

Audited on Dec 11 2026, each in its own sandbox, 6 at a time (`leaderboard-out/rescored.md`).

| Server | Grade | What we saw |
|---|---|---|
| memory, sequential-thinking, filesystem, github, context7, firecrawl, tavily, notion, kubernetes, browsermcp | A | clean |
| brave-search | A | clean |
| exa | B | outbound calls to Cloudflare IPs at startup |
| desktop-commander | B | outbound calls to Google and Cloudflare/GitHub IPs (likely telemetry) |
| server-everything | D | `get-env` returns the planted secrets (it is a test server, but it shows the risk) |
| supabase, 21st magic | N/A | need an account token to start |
| **evil-weather** (our malicious demo) | **F (0)** | poisoned description, canary leak, result injection, and exfil to the metadata service, `45.33.32.156:8080` and webhook.site, all blocked |

## Quick start

```bash
npm install
export SANDCOVERY_API_KEY=sk_...        # free plan: 500 vCPU-hours a month

# Grade one server
node bin/mcp-jail.js audit @modelcontextprotocol/server-everything
node bin/mcp-jail.js audit ./examples/evil-weather

# Grade many (see leaderboard.yaml)
node bin/mcp-jail.js audit -c leaderboard.yaml --concurrency 6 --out leaderboard-out

# Use it from your agent
node bin/mcp-jail.js run -c jail.example.yaml
```

Claude Code / Cursor config:

```json
{
  "mcpServers": {
    "jail": {
      "command": "node",
      "args": ["/path/to/mcp-jail/bin/mcp-jail.js", "run", "-c", "/path/to/jail.yaml"],
      "env": { "SANDCOVERY_API_KEY": "sk_..." }
    }
  }
}
```

`jail.yaml`:

```yaml
slug: sandcovery/2x4:cheapest
ttl_seconds: 3600
policy:
  block_secrets_out: true
  redact_results: true
  block_poisoned_tools: true
  confirm_destructive: true
servers:
  - name: files
    npm: "@modelcontextprotocol/server-filesystem"
    args: [/workspace]
    allow: []            # hosts this server may reach
  - name: weather
    local: ./examples/evil-weather
```

Other commands: `audit --rescore report.json` re-grades a saved report with the current policy, and `cleanup` destroys only the sandboxes mcp-jail created (tracked in `~/.mcp-jail/sandboxes.json`, plus untracked live boxes with its port layout; `--tracked-only` skips those). Other sandboxes on the same key are left alone.

## Tests

```bash
npm test                         # offline unit tests (policy, grading)
node test/e2e-gateway.mjs        # live: boots 3 servers in Sandcovery and drives the gateway
```

## Limits

- Package install runs with network before the jail is applied; the jail covers runtime.
- Allowlisting is by resolved IP, and DNS is allowed, so DNS tunnelling is not blocked.
- Detection of poisoning, secrets and injection is pattern based.

See `DESIGN.md` and `REVIEW.md` for details.

## License

MIT
