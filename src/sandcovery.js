// Thin Sandcovery REST client (the official SDK needs Node 24; this runs on Node 18+).
const BASE = process.env.SANDCOVERY_BASE_URL || 'https://www.sandcovery.com/api/v1';

export class SandcoveryError extends Error {
  constructor(status, body) {
    super(`Sandcovery ${status}: ${body?.error || ''} ${body?.message || ''}`.trim());
    this.status = status;
    this.body = body;
  }
}

export class Sandcovery {
  constructor({ apiKey = process.env.SANDCOVERY_API_KEY } = {}) {
    this.apiKey = apiKey;
  }

  async req(method, path, body) {
    const headers = { 'content-type': 'application/json' };
    if (this.apiKey) headers.authorization = `Bearer ${this.apiKey}`;
    const res = await fetch(BASE + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    let json;
    try { json = text ? JSON.parse(text) : {}; } catch { json = { raw: text }; }
    if (!res.ok) throw new SandcoveryError(res.status, json);
    return json;
  }

  create(spec) { return this.req('POST', '/sandboxes', spec); }
  get(id) { return this.req('GET', `/sandboxes/${id}`); }
  list() { return this.req('GET', '/sandboxes'); }
  destroy(id) { return this.req('DELETE', `/sandboxes/${id}`); }
  exec(id, command, timeout_seconds = 110) { return this.req('POST', `/sandboxes/${id}/exec`, { command, timeout_seconds }); }
  port(id, port) { return this.req('GET', `/sandboxes/${id}/ports/${port}`); }
  monitor(id) { return this.req('GET', `/sandboxes/${id}/monitor`); }
  estimate(spec) { return this.req('POST', '/estimates', spec); }
}
