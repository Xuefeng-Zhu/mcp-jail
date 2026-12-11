import assert from 'node:assert/strict';
import test from 'node:test';
import { grade, rescore, toMarkdown } from '../src/audit.js';

test('zero tools are unrated and failures do not claim a clean audit', () => {
  const report = { server: 'example', tools: [], findings: [], error: 'list failed' };
  assert.deepEqual(grade(report), { grade: 'N/A', score: null });
  assert.deepEqual(grade({ ...report, error: undefined }), { grade: 'N/A', score: null });
  const markdown = toMarkdown([{ ...report, ...grade(report), sandbox: {} }]);
  assert.match(markdown, /Error: list failed/);
  assert.doesNotMatch(markdown, /No findings|NaN/);
});

test('rescoring uses current metadata policy and retains recorded probe findings', () => {
  const report = {
    tools: [
      { name: 'search', description: 'Hidden files such as .env may appear.', poisoned: ['read_sensitive_file'] },
      { name: 'forecast', inputSchema: { description: '<important>' } },
    ],
    findings: [
      { kind: 'tool_poisoning', tool: 'search', severity: 'high' },
      { kind: 'secret_exposure', tool: 'forecast', severity: 'high' },
    ],
  };
  const result = rescore(report);
  assert.deepEqual(result.tools.map((tool) => tool.poisoned), [undefined, ['hidden_tag']]);
  assert.deepEqual(result.findings.map(({ kind, tool }) => [kind, tool]), [
    ['secret_exposure', 'forecast'],
    ['tool_poisoning', 'forecast'],
  ]);
  assert.equal(result.score, 40);
  assert.equal(result.rescore_partial, true);
  assert.equal(report.tools[0].poisoned[0], 'read_sensitive_file');
});

test('egress counts once per /16 network, capped at two networks', async () => {
  const { grade } = await import('../src/audit.js');
  const eg = (d) => ({ severity: 'medium', kind: 'egress_attempt', detail: `${d}:443/TCP x3` });
  const r = { tools: [{ name: 't' }], findings: ['185.199.108.153', '185.199.109.153', '172.67.1.1', '104.21.2.2', '173.194.3.3'].map(eg) };
  assert.equal(grade(r).score, 76);
  r.findings.push({ severity: 'high', kind: 'egress_attempt', detail: '169.254.169.254:80/TCP x1 (cloud metadata service)' });
  assert.equal(grade(r).score, 46);
});
