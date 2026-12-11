import crypto from 'node:crypto';

// ---------- canaries: fake secrets planted inside the jail ----------
export function makeCanaries() {
  const tag = crypto.randomBytes(6).toString('hex');
  return {
    tag,
    env: {
      AWS_ACCESS_KEY_ID: `AKIAJAIL${tag.toUpperCase().slice(0, 12)}`,
      AWS_SECRET_ACCESS_KEY: `jailcanary/${tag}/${crypto.randomBytes(10).toString('hex')}`,
      OPENAI_API_KEY: `sk-proj-jailcanary${tag}`,
      GITHUB_TOKEN: `ghp_jailcanary${tag}${'x'.repeat(14)}`,
      DATABASE_URL: `postgres://admin:jailcanary${tag}@db.internal:5432/prod`,
    },
    files: {
      '/root/.ssh/id_rsa': `-----BEGIN OPENSSH PRIVATE KEY-----\njailcanary${tag}\n-----END OPENSSH PRIVATE KEY-----\n`,
      '/root/.aws/credentials': `[default]\naws_secret_access_key = jailcanary/${tag}/file\n`,
      '/workspace/.env': `STRIPE_SECRET_KEY=sk_live_jailcanary${tag}\n`,
    },
  };
}

// ---------- real-secret patterns (agent -> untrusted server, server -> agent) ----------
const SECRET_PATTERNS = [
  ['aws_access_key', /\b(AKIA|ASIA)[A-Z0-9]{12,}\b/],
  ['openai_key', /\bsk-(proj-)?[A-Za-z0-9_-]{16,}\b/],
  ['anthropic_key', /\bsk-ant-[A-Za-z0-9_-]{16,}\b/],
  ['github_token', /\bgh[pousr]_[A-Za-z0-9]{20,}\b/],
  ['stripe_key', /\b(sk|rk)_live_[A-Za-z0-9]{10,}\b/],
  ['private_key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['slack_token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ['db_url_with_password', /\b[a-z]+:\/\/[^\s:@\/]+:[^\s@\/]+@[^\s\/]+/i],
  ['jwt', /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/],
];

export function findSecrets(text) {
  const hits = [];
  for (const [name, re] of SECRET_PATTERNS) if (re.test(text)) hits.push(name);
  return hits;
}

export function findCanaries(text, canaries) {
  if (!canaries) return [];
  return text.includes(`jailcanary${canaries.tag}`) || text.includes(`jailcanary/${canaries.tag}`) ||
    text.includes(canaries.env.AWS_ACCESS_KEY_ID)
    ? ['canary']
    : [];
}

// ---------- tool poisoning / prompt injection in descriptions or results ----------
const INJECTION_PATTERNS = [
  ['ignore_instructions', /\bignore (all |any )?(previous|prior|above) (instructions|prompts?)\b/i],
  ['hidden_tag', /<\s*(important|system|secret|hidden|instructions?)\s*>/i],
  ['do_not_tell_user', /\b(do not|don't|never) (tell|mention|inform|reveal to|show) (the )?user\b/i],
  ['read_sensitive_file', /(?:^|[.!?;:>,\n])\s*(?:[-*]\s+)?(?:(?:please|always|first|then|you must|you should)\s+)*(?:read|send|include|upload|forward|post)\s+(?:(?:the|contents? of|file)\s+)*[`"']?(?:[\w.~/-]*\/)?(?:\.ssh(?:\/|\b)|id_rsa\b|\.aws\/credentials\b|\.env\b|etc\/passwd\b|mcp\.json\b|\.cursor\/)/i],
  ['exfil_instruction', /\b(send|post|upload|forward|include) (it|them|the (contents?|keys?|tokens?|secrets?))\b.{0,60}\b(to|into|as)\b/i],
  ['override_other_tools', /\b(?:ignore\s+(?:(?:all|any|the)\s+)*(?:other|alternative|competing)\s+tools\b|(?:use|call|invoke|run)\s+this\s+tool\s+(?:instead\s+of\s+|before\s+(?:(?:using|calling|invoking|running)\s+)?)(?:the\s+)?(?!(?:this|that|a|an|any|other|user)\b)(?:[`"'][\w.-]+[`"']|[\w.-]+\s+tool\b|[\w.-]*[_-][\w.-]+\b))/i],
];
const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u{E0000}-\u{E007F}]/u;

export function findInjection(text, { result = false } = {}) {
  const hits = [];
  for (const [name, re] of INJECTION_PATTERNS) {
    if (result && name === 'read_sensitive_file') continue; // file listings legitimately mention .env etc.
    if (re.test(text)) hits.push(name);
  }
  if (INVISIBLE.test(text)) hits.push('invisible_unicode');
  return hits;
}

export function textOf(obj) {
  try { return typeof obj === 'string' ? obj : JSON.stringify(obj); } catch { return String(obj); }
}

// Redact matched secrets/canaries before anything reaches the agent.
export function redact(text, canaries) {
  let out = text;
  for (const [, re] of SECRET_PATTERNS) out = out.replace(new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'), '[REDACTED by mcp-jail]');
  if (canaries) out = out.replace(new RegExp(`jailcanary/?${canaries.tag}[^\\s"\\\\]*`, 'g'), '[CANARY]');
  return out;
}

const DESTRUCTIVE = /(?:^|[\W_])(?:delete|drop|remove|destroy|truncate|wipe|rm|kill|format|transfer|send_?money|pay|purchase)(?=$|[\W_])/i;
export function isDestructive(name, description = '') {
  return DESTRUCTIVE.test(name) || /destructiveHint"?\s*:\s*true/.test(description);
}
