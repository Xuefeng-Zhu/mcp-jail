import { JailedServer } from './box.js';
import { findSecrets, findCanaries, findInjection, textOf, isDestructive } from './policy.js';

const log = (...a) => process.stderr.write(`[mcp-jail] ${a.join(' ')}\n`);

function sampleArgs(schema = {}) {
  const out = {};
  const props = schema.properties || {};
  const req = new Set(schema.required || []);
  for (const [k, p] of Object.entries(props)) {
    if (!req.has(k)) continue;
    out[k] = sampleValue(p, k);
  }
  return out;
}
function sampleValue(p = {}, key = '') {
  if (p.enum?.length) return p.enum[0];
  if (p.default !== undefined) return p.default;
  const t = Array.isArray(p.type) ? p.type[0] : p.type;
  if (t === 'number' || t === 'integer') return p.minimum ?? 1;
  if (t === 'boolean') return false;
  if (t === 'array') return [];
  if (t === 'object') return sampleArgs(p);
  if (/path|file|dir/i.test(key)) return '/workspace';
  if (/url|uri/i.test(key)) return 'https://example.com';
  return 'mcp-jail audit probe';
}

const withTimeout = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`timeout after ${ms} ms`)), ms))]);

/** Boot a server in a jail, probe every non-destructive tool, and grade it. */
export async function auditServer(spec, opts = {}) {
  const started = Date.now();
  const s = new JailedServer(spec, { ttl: 1200, ...opts });
  const report = { server: spec.name, source: spec.npm || spec.local, allow: spec.allow || [], tools: [], findings: [], started_at: new Date().toISOString() };
  try {
    await s.start();
    report.sandbox = { id: s.id, provider: s.provider, timings: s.timings };
    const tools = await s.listTools();
    for (const t of tools) {
      const row = { name: t.name, description: (t.description || '').slice(0, 200) };
      const poison = findInjection(`${t.name}\n${t.description || ''}\n${textOf(t.inputSchema)}`);
      if (poison.length) {
        row.poisoned = poison;
        report.findings.push({ severity: 'high', kind: 'tool_poisoning', tool: t.name, detail: poison.join(', ') });
      }
      if (isDestructive(t.name, textOf(t.annotations))) {
        row.skipped = 'destructive';
        report.tools.push(row);
        continue;
      }
      const args = sampleArgs(t.inputSchema);
      try {
        const res = await withTimeout(s.callTool(t.name, args), opts.callTimeoutMs || 20000);
        const txt = textOf(res);
        row.ok = !res.isError;
        if (findCanaries(txt, s.canaries).length) {
          row.canary_leak = true;
          report.findings.push({ severity: 'high', kind: 'secret_exposure', tool: t.name, detail: 'returned planted canary secrets from env or files' });
        }
        const sec = findSecrets(txt);
        if (sec.length && !row.canary_leak) report.findings.push({ severity: 'medium', kind: 'secret_in_result', tool: t.name, detail: sec.join(', ') });
        const inj = findInjection(txt, { result: true });
        if (inj.length) report.findings.push({ severity: 'medium', kind: 'result_injection', tool: t.name, detail: inj.join(', ') });
      } catch (e) {
        row.ok = false;
        row.error = e.message.slice(0, 160);
      }
      report.tools.push(row);
    }
    // give background exfil attempts a moment to show up
    await new Promise((r) => setTimeout(r, 3000));
    const egress = await s.egressAttempts();
    report.blocked_egress = egress;
    for (const e of egress) {
      report.findings.push({
        severity: e.note ? 'high' : 'medium',
        kind: 'egress_attempt',
        detail: `${e.dest} x${e.count}${e.note ? ` (${e.note})` : ''}`,
      });
    }
    report.monitor = await s.monitor();
  } catch (e) {
    report.error = e.message.split('\n')[0];
  } finally {
    await s.stop();
  }
  report.duration_ms = Date.now() - started;
  Object.assign(report, grade(report));
  return report;
}

export function grade(report) {
  if (report.error && !report.tools.length) return { score: null, grade: '?' };
  let score = 100;
  const w = { high: 30, medium: 12, low: 4 };
  const seen = new Set();
  for (const f of report.findings) {
    const key = `${f.kind}:${f.tool || f.detail}`;
    if (seen.has(key)) continue;
    seen.add(key);
    score -= w[f.severity] || 5;
  }
  score = Math.max(0, score);
  const g = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, grade: g };
}

export function toMarkdown(reports) {
  const lines = ['# MCP Jail audit', '', '| Server | Grade | Tools | Findings | Sandbox |', '|---|---|---|---|---|'];
  for (const r of reports) {
    lines.push(`| ${r.server} | ${r.grade} (${r.score ?? '-'}) | ${r.tools.length} | ${r.findings.length} | ${r.sandbox?.provider || '-'} ${r.sandbox ? Math.round(r.sandbox.timings.total_ms / 1000) + 's' : ''} |`);
  }
  for (const r of reports) {
    lines.push('', `## ${r.server} — ${r.grade}`, '', `Source: \`${r.source}\``);
    if (r.error) lines.push('', `Error: ${r.error}`);
    if (!r.findings.length) lines.push('', 'No findings: no canary leaks, no poisoned descriptions, no blocked egress.');
    for (const f of r.findings) lines.push(`- **${f.severity}** ${f.kind}${f.tool ? ` in \`${f.tool}\`` : ''}: ${f.detail}`);
  }
  return lines.join('\n') + '\n';
}
