#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { runGateway } from '../src/gateway.js';
import { auditServer, toMarkdown } from '../src/audit.js';
import { Sandcovery } from '../src/sandcovery.js';

const [cmd, ...rest] = process.argv.slice(2);
const flag = (n, d) => { const i = rest.indexOf(n); return i >= 0 ? rest[i + 1] : d; };
const usage = `mcp-jail — run untrusted MCP servers in Sandcovery sandboxes

  mcp-jail run -c jail.yaml           stdio MCP gateway for your agent
  mcp-jail audit <npm-pkg|./dir> [--allow host,host] [--name n] [--out dir]
  mcp-jail audit -c jail.yaml [--out dir]   audit every server in a config
  mcp-jail cleanup                    destroy every sandbox this key started

Needs SANDCOVERY_API_KEY.`;

function loadConfig(file) {
  const cfg = YAML.parse(fs.readFileSync(file, 'utf8'));
  const base = path.dirname(path.resolve(file));
  for (const s of cfg.servers || []) if (s.local) s.local = path.resolve(base, s.local);
  return cfg;
}

if (cmd === 'run') {
  await runGateway(loadConfig(flag('-c', 'jail.yaml')));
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
  const reports = new Array(specs.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(conc, specs.length) }, async () => {
    while (next < specs.length) { const i = next++; reports[i] = await auditServer(specs[i]); }
  }));
  const out = flag('--out', 'audit-out');
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(out, 'report.json'), JSON.stringify(reports, null, 2));
  fs.writeFileSync(path.join(out, 'report.md'), toMarkdown(reports));
  process.stdout.write(toMarkdown(reports));
} else if (cmd === 'cleanup') {
  const sc = new Sandcovery();
  const { data } = await sc.list();
  for (const s of data.filter((s) => s.status === 'running')) { await sc.destroy(s.id); console.log('destroyed', s.id); }
} else {
  console.log(usage);
}
