#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { runGateway } from '../src/gateway.js';
import { auditServer, rescore, toMarkdown } from '../src/audit.js';
import { Sandcovery } from '../src/sandcovery.js';
import { trackedSandboxes, trackSandbox } from '../src/box.js';

const [cmd, ...rest] = process.argv.slice(2);
const flag = (n, d) => { const i = rest.indexOf(n); return i >= 0 ? rest[i + 1] : d; };
const usage = `mcp-jail — run untrusted MCP servers in Sandcovery sandboxes

  mcp-jail run -c jail.yaml           stdio MCP gateway for your agent
  mcp-jail audit <npm-pkg|./dir> [--allow host,host] [--name n] [--out dir]
  mcp-jail audit -c jail.yaml [--out dir]   audit every server in a config
  mcp-jail audit --rescore <report.json>   write rescored Markdown to stdout
  mcp-jail cleanup [--tracked-only]   destroy sandboxes mcp-jail created (other boxes on the key are left alone)

Needs SANDCOVERY_API_KEY.`;

function loadConfig(file) {
  const cfg = YAML.parse(fs.readFileSync(file, 'utf8'));
  const base = path.dirname(path.resolve(file));
  for (const s of cfg.servers || []) if (s.local) s.local = path.resolve(base, s.local);
  return cfg;
}

if (cmd === 'run') {
  await runGateway(loadConfig(flag('-c', 'jail.yaml')));
} else if (cmd === 'audit' && rest.includes('--rescore')) {
  try {
    if (rest.length !== 2 || rest[0] !== '--rescore') throw new Error('Usage: mcp-jail audit --rescore <report.json>');
    const reports = JSON.parse(fs.readFileSync(rest[1], 'utf8'));
    if (!Array.isArray(reports) || reports.some((report) =>
      !Array.isArray(report?.tools) || !Array.isArray(report?.findings))) {
      throw new Error('Expected an audit report array with tools and findings');
    }
    process.stdout.write(toMarkdown(reports.map(rescore)));
  } catch (error) {
    console.error(`mcp-jail: ${error.message}`);
    process.exitCode = 1;
  }
} else if (cmd === 'audit') {
  let specs;
  if (flag('-c')) specs = loadConfig(flag('-c')).servers;
  else {
    const src = rest.find((a) => !a.startsWith('-') && rest[rest.indexOf(a) - 1]?.startsWith('--') !== true);
    if (!src) { console.error(usage); process.exit(1); }
    const isLocal = src.startsWith('.') || src.startsWith('/');
    specs = [{ name: flag('--name', path.basename(src)), ...(isLocal ? { local: path.resolve(src) } : { npm: src }), allow: (flag('--allow', '') || '').split(',').filter(Boolean) }];
  }
  const conc = Number(flag('--concurrency', 6));
  if (!Number.isSafeInteger(conc) || conc < 1) throw new Error('--concurrency must be a positive integer');
  const reports = new Array(specs.length);
  const controller = new AbortController();
  function interrupt(signal) {
    process.exitCode = signal === 'SIGINT' ? 130 : 143;
    controller.abort();
  }
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', interrupt);
  let next = 0;
  try {
    const workers = await Promise.allSettled(Array.from({ length: Math.min(conc, specs.length) }, async () => {
      while (!controller.signal.aborted && next < specs.length) {
        const i = next++;
        reports[i] = await auditServer(specs[i], { signal: controller.signal });
      }
    }));
    const failed = workers.find((worker) => worker.status === 'rejected');
    if (failed) throw failed.reason;
    if (!controller.signal.aborted) {
      const out = flag('--out', 'audit-out');
      fs.mkdirSync(out, { recursive: true });
      const markdown = toMarkdown(reports);
      fs.writeFileSync(path.join(out, 'report.json'), JSON.stringify(reports, null, 2));
      fs.writeFileSync(path.join(out, 'report.md'), markdown);
      process.stdout.write(markdown);
    }
  } finally {
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', interrupt);
  }
} else if (cmd === 'cleanup') {
  // Only sandboxes mcp-jail created: ids tracked locally, plus (for crashes before tracking)
  // live boxes with exactly mcp-jail's port layout. Never touches other sandboxes on the key.
  const sc = new Sandcovery();
  const tracked = new Set(trackedSandboxes());
  const { data } = await sc.list();
  const live = data.filter((s) => s.status === 'running' || s.status === 'creating' || s.status === 'starting');
  const mine = live.filter((s) => tracked.has(s.id) || (JSON.stringify(s.ports) === '[8000]' && !process.argv.includes('--tracked-only')));
  for (const s of mine) { await sc.destroy(s.id); trackSandbox(s.id, false); console.log('destroyed', s.id); }
  for (const id of tracked) if (!live.some((s) => s.id === id)) trackSandbox(id, false);
  console.log(`${mine.length} mcp-jail sandbox(es) destroyed; ${live.length - mine.length} other sandbox(es) left alone`);
} else {
  console.log(usage);
}
