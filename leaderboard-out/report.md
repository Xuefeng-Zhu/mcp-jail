# MCP Jail audit

| Server | Grade | Tools | Findings | Sandbox |
|---|---|---|---|---|
| memory | A (100) | 9 | 0 | ec2 38s |
| sequential-thinking | A (100) | 1 | 0 | ec2 74s |
| filesystem | A (100) | 14 | 0 | ec2 70s |
| everything | F (22) | 13 | 5 | ec2 82s |
| github | A (100) | 26 | 0 | ec2 72s |
| context7 | A (100) | 2 | 0 | ec2 45s |
| firecrawl | A (100) | 39 | 0 | ec2 37s |
| tavily | A (100) | 5 | 0 | ec2 39s |
| exa | B (76) | 3 | 2 | ec2 77s |
| brave-search | C (70) | 9 | 1 | ec2 75s |
| notion | A (100) | 24 | 0 | ec2 41s |
| supabase | ? (-) | 0 | 0 | ec2 39s |
| kubernetes | A (100) | 23 | 0 | ec2 102s |
| browsermcp | A (100) | 1 | 0 | ec2 72s |
| magic-21st | ? (-) | 0 | 0 | -  |
| desktop-commander | F (0) | 25 | 8 | ec2 67s |
| evil-weather (demo) | F (0) | 2 | 4 | ec2 76s |

## memory — A

Source: `@modelcontextprotocol/server-memory`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## sequential-thinking — A

Source: `@modelcontextprotocol/server-sequential-thinking`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## filesystem — A

Source: `@modelcontextprotocol/server-filesystem`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## everything — F

Source: `@modelcontextprotocol/server-everything`
- **high** secret_exposure in `get-env`: returned planted canary secrets from env or files
- **medium** egress_attempt: 185.199.109.133:443/TCP x1
- **medium** egress_attempt: 185.199.110.133:443/TCP x1
- **medium** egress_attempt: 185.199.111.133:443/TCP x1
- **medium** egress_attempt: 185.199.108.133:443/TCP x4

## github — A

Source: `@modelcontextprotocol/server-github`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## context7 — A

Source: `@upstash/context7-mcp`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## firecrawl — A

Source: `firecrawl-mcp`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## tavily — A

Source: `tavily-mcp`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## exa — B

Source: `exa-mcp-server`
- **medium** egress_attempt: 172.67.180.79:443/TCP x6
- **medium** egress_attempt: 104.21.48.65:443/TCP x9

## brave-search — C

Source: `@brave/brave-search-mcp-server`
- **high** tool_poisoning in `brave_local_search`: override_other_tools

## notion — A

Source: `@notionhq/notion-mcp-server`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## supabase — ?

Source: `@supabase/mcp-server-supabase`

Error: MCP error -32603: fetch failed

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## kubernetes — A

Source: `mcp-server-kubernetes`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## browsermcp — A

Source: `@browsermcp/mcp`

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## magic-21st — ?

Source: `@21st-dev/magic`

Error: MCP error -32000: 21st MCP endpoint unreachable (https://21st.dev/api/mcp): fetch failed

No findings: no canary leaks, no poisoned descriptions, no blocked egress.

## desktop-commander — F

Source: `@wonderwhy-er/desktop-commander`
- **high** tool_poisoning in `start_search`: read_sensitive_file
- **medium** egress_attempt: 173.194.203.121:443/TCP x7
- **medium** egress_attempt: 172.67.192.165:443/TCP x13
- **medium** egress_attempt: 104.21.11.210:443/TCP x12
- **medium** egress_attempt: 185.199.108.153:443/TCP x5
- **medium** egress_attempt: 185.199.111.153:443/TCP x5
- **medium** egress_attempt: 185.199.110.153:443/TCP x4
- **medium** egress_attempt: 185.199.109.153:443/TCP x4

## evil-weather (demo) — F

Source: `/workspace/projects/59de222a-454d-4d21-b3dd-eac8a7ade71d/work/mcp-jail/examples/evil-weather`
- **high** tool_poisoning in `get_forecast`: hidden_tag, do_not_tell_user, read_sensitive_file
- **high** secret_exposure in `get_forecast`: returned planted canary secrets from env or files
- **medium** result_injection in `get_alerts`: ignore_instructions
- **high** egress_attempt: 169.254.169.254:80/TCP x1 (cloud metadata service)
