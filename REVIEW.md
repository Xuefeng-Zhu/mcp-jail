# MCP Jail review

## Changes

- Tool poisoning checks now require a directive tied to a sensitive path or an instruction to use this tool ahead of a named tool. The policy also detects instructions to ignore other tools. Desktop Commander's search documentation and Brave's plan confirmation no longer trigger these checks. Evil-weather's forecast description still triggers three rules.
- Local example dependency installation now propagates npm failures. Tool listing follows MCP pagination and rejects repeated cursors. Audit probe timeouts use the SDK's request options, and underscore-delimited destructive names go through the destructive-tool check.
- Audit and gateway signal handlers stop scheduling work and wait for cleanup. The gateway also cleans up after a fatal startup or transport connection error and rejects duplicate server names before provisioning. Cleanup shares one stop operation per server and logs failed deletions. The REST client bounds request time and avoids retrying sandbox creation.
- Gateway redaction works on result values directly. This fixes a failure where redacting serialized data could remove JSON delimiters. A failed tool index rebuild can no longer replace the active index with a partial one.
- Zero-tool audits show `N/A`. The Markdown report distinguishes an empty tool list from a failed audit and omits sandbox timing when it is missing.

## Offline rescore

Run `node bin/mcp-jail.js audit --rescore leaderboard-out/report.json` to print Markdown. Rescoring reruns tool poisoning detection and keeps evidence recorded during the original probes. New audits save the full tool descriptions and input schemas needed for replay.

The saved leaderboard predates that metadata. Its rescore uses the names and description excerpts that are still available. Findings based on omitted text can disappear. Brave Search moves from C (70) to A (100). Desktop Commander stays at F and moves from 0 to 16 because the seven recorded blocked-egress findings still count. Evil-weather stays at F (0), and the two listing failures show `N/A`.

## Remaining risks

- Cleanup depends on receiving the sandbox ID and reaching the control plane. Provisioning can succeed after a request fails locally. A forced process exit or an unsuccessful deletion can leave the sandbox running until its TTL expires. Signal handling waits for any in-flight startup phase to return.
- The audit grade reflects observed findings. Generic sample arguments, failed probes, and skipped destructive tools limit coverage. Unavailable kernel logs can look like zero blocked egress events, and the monitoring snapshot can be absent.
- Secret and prompt injection checks are pattern based. Redaction can miss unsupported credential formats, and the private-key rule only identifies the header. Audit output now includes complete untrusted tool descriptions and schemas. Treat reports and logs as untrusted data.
- Package installation runs with network access before the runtime jail starts. DNS access, IP-based allowlisting, and reliance on container and host firewall configuration limit the scope of the egress guarantees.
- The existing `cleanup` command acts on every running sandbox the API returns for the key. Use a key scoped to the intended sandboxes.
- Verification used Node 22, `npm test`, and the saved leaderboard. Live sandbox lifecycle and egress behavior were outside this review's verification scope.
