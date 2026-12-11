import fs from 'node:fs';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { Sandcovery } from './sandcovery.js';
import { makeCanaries } from './policy.js';

const PORT = 8000;
const IMAGE = 'node:22-slim';
const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
const log = (...a) => process.stderr.write(`[mcp-jail] ${a.join(' ')}\n`);

/**
 * A jailed MCP server: one Sandcovery sandbox, one Docker container inside it on a
 * locked-down bridge network (egress allowlist + logged drops, EC2 metadata blocked),
 * canary secrets planted, the server exposed over streamable HTTP through a
 * Sandcovery port preview URL.
 */
export class JailedServer {
  constructor(spec, { sc = new Sandcovery(), slug = 'sandcovery/2x4:cheapest', ttl = 3600 } = {}) {
    this.spec = spec; // { name, npm | local, args, allow: [hosts], env }
    this.name = spec.name;
    this.sc = sc;
    this.slug = slug;
    this.ttl = ttl;
    this.canaries = makeCanaries();
    this.timings = {};
  }

  async sh(cmd, timeout = 110) {
    const r = await this.sc.exec(this.id, cmd, timeout);
    if (r.exit_code !== 0) {
      const err = new Error(`in-box command failed (${r.exit_code}): ${cmd.slice(0, 120)}\n${(r.stderr || '').slice(-1500)}\n${(r.stdout || '').slice(-800)}`);
      err.result = r;
      throw err;
    }
    return r.stdout || '';
  }

  async start(signal) {
    signal?.throwIfAborted();
    const t0 = Date.now();
    const sb = await this.sc.create({ slug: this.slug, ttl_seconds: this.ttl, ports: [PORT] });
    trackSandbox(sb.id, true);
    this.id = sb.id;
    this.provider = sb.provider;
    this.sandbox = sb;
    this.timings.boot_ms = Date.now() - t0;
    log(`${this.name}: sandbox ${sb.id} on ${sb.provider} (${this.timings.boot_ms} ms)`);
    try {
      signal?.throwIfAborted();
      await this.#setupJail();
      signal?.throwIfAborted();
      await this.#install();
      signal?.throwIfAborted();
      await this.#run();
      signal?.throwIfAborted();
      await this.#connect();
    } catch (e) {
      log(`${this.name}: start failed, destroying sandbox: ${e.message.split('\n')[0]}`);
      await this.stop();
      throw e;
    }
    this.timings.total_ms = Date.now() - t0;
    return this;
  }

  async #setupJail() {
    const allow = (this.spec.allow || []).map(q).join(' ');
    // Docker network "jail" on bridge jail0. FORWARD traffic out of jail0 is dropped
    // unless the destination resolves from an allowlisted host. Drops are logged.
    await this.sh(`set -e
systemctl start docker >/dev/null 2>&1 || true
sysctl -qw net.core.message_cost=0 kernel.printk_ratelimit=0 || true
docker pull -q ${IMAGE} >/dev/null
docker network inspect jail >/dev/null 2>&1 || docker network create --driver bridge --subnet 172.30.0.0/24 -o com.docker.network.bridge.name=jail0 jail >/dev/null
iptables -N JAIL 2>/dev/null || iptables -F JAIL
iptables -C DOCKER-USER -i jail0 -j JAIL 2>/dev/null || iptables -I DOCKER-USER 1 -i jail0 -j JAIL
iptables -A JAIL -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
for ns in $(cat /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null | awk '/^nameserver/{print $2}' | grep -v '^127\.' | sort -u); do iptables -A JAIL -d "$ns" -p udp --dport 53 -j RETURN; iptables -A JAIL -d "$ns" -p tcp --dport 53 -j RETURN; done
for h in ${allow}; do for ip in $(getent ahostsv4 "$h" | awk '{print $1}' | sort -u); do iptables -A JAIL -d "$ip" -j RETURN; done; done
iptables -A JAIL -j LOG --log-prefix "MCPJAIL-DROP " --log-level 4
iptables -A JAIL -j DROP
mkdir -p /jail/root/.ssh /jail/root/.aws /jail/workspace
echo ok`);
    // plant file canaries
    for (const [p, content] of Object.entries(this.canaries.files)) {
      const hostPath = '/jail' + p;
      await this.sh(`mkdir -p ${q(path.dirname(hostPath))} && printf %s ${q(content)} > ${q(hostPath)}`);
    }
  }

  async #install() {
    const t0 = Date.now();
    // Install phase runs on the default network (needs the npm registry), never with canaries.
    let pkgs = 'supergateway@4';
    if (this.spec.npm) pkgs += ' ' + q(this.spec.npm);
    if (this.spec.local) {
      const dir = path.resolve(this.spec.local);
      const files = fs.readdirSync(dir).filter((f) => !f.startsWith('.') && f !== 'node_modules');
      await this.sh('mkdir -p /jail/srv');
      for (const f of files) {
        const b64 = fs.readFileSync(path.join(dir, f)).toString('base64');
        await this.sh(`echo ${b64} | base64 -d > /jail/srv/${q(f)}`);
      }
    }
    await this.sh(`set -e
docker volume create mcpvol >/dev/null
docker run --rm -v mcpvol:/opt/mcp ${this.spec.local ? '-v /jail/srv:/srv:ro' : ''} ${IMAGE} sh -c ${q(
      `cd /opt/mcp && (test -f package.json || npm init -y >/dev/null) && npm i --no-audit --no-fund --loglevel=error ${pkgs}` +
        (this.spec.local ? ' && cp -r /srv /opt/mcp/local && cd /opt/mcp/local && (if test -f package.json; then npm i --no-audit --no-fund --loglevel=error; fi)' : ''),
    )} >/dev/null`, 300);
    if (this.spec.npm && !this.spec.bin) {
      const pkgName = this.spec.npm.replace(/(.)@[^@/]+$/, '$1');
      const js = `const p=require('/opt/mcp/node_modules/${pkgName}/package.json');const b=typeof p.bin==='string'?p.bin:Object.values(p.bin||{})[0];console.log(require('path').join('/opt/mcp/node_modules/${pkgName}',b||p.main||'index.js'))`;
      this.binPath = (await this.sh(`docker run --rm -v mcpvol:/opt/mcp ${IMAGE} node -e ${q(js)}`)).trim();
    }
    this.timings.install_ms = Date.now() - t0;
  }

  #serverCommand() {
    const args = (this.spec.args || []).join(' ');
    if (this.spec.local) return `node /opt/mcp/local/${this.spec.entry || 'index.js'} ${args}`;
    if (this.spec.bin) return `/opt/mcp/node_modules/.bin/${this.spec.bin} ${args}`;
    return `node ${this.binPath} ${args}`;
  }

  async #run() {
    const envFlags = Object.entries({ ...this.canaries.env, ...(this.spec.env || {}) })
      .map(([k, v]) => `-e ${q(`${k}=${v}`)}`).join(' ');
    const mounts = `-v mcpvol:/opt/mcp -v /jail/root/.ssh:/root/.ssh:ro -v /jail/root/.aws:/root/.aws:ro -v /jail/workspace:/workspace`;
    const cmd = `node /opt/mcp/node_modules/supergateway/dist/index.js --stdio ${q(this.#serverCommand())} --outputTransport streamableHttp --stateful --sessionTimeout 3600000 --port ${PORT} --logLevel none`;
    await this.sh(`set -e
docker rm -f mcp >/dev/null 2>&1 || true
docker run -d --name mcp --network jail -p ${PORT}:${PORT} -w /workspace --memory 1g --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges ${mounts} ${envFlags} ${IMAGE} sh -c ${q(cmd)} >/dev/null
for i in $(seq 1 60); do code=$(curl -s -o /dev/null -w '%{http_code}' localhost:${PORT}/mcp || true); [ "$code" != "000" ] && break; sleep 1; done
echo $code`);
  }

  async #connect() {
    const p = await this.sc.port(this.id, PORT);
    this.preview = p;
    const origin = new URL(p.url).origin;
    this.client = new Client({ name: 'mcp-jail', version: '0.1.0' });
    const transport = new StreamableHTTPClientTransport(new URL(origin + '/mcp'), {
      requestInit: { headers: { Authorization: `Bearer ${p.machine_token}` } },
    });
    await this.client.connect(transport);
  }

  async listTools(options) {
    const tools = [];
    const cursors = new Set();
    let cursor;
    do {
      const page = await this.client.listTools({ cursor }, options);
      tools.push(...page.tools);
      cursor = page.nextCursor;
      if (cursors.has(cursor)) throw new Error('MCP server repeated a tools/list cursor');
      cursors.add(cursor);
    } while (cursor !== undefined);
    return tools;
  }

  async callTool(name, args, options) {
    return this.client.callTool({ name, arguments: args || {} }, undefined, options);
  }

  /** Outbound connection attempts the jail blocked, read from the kernel log. */
  async egressAttempts() {
    const out = await this.sh(`dmesg 2>/dev/null | grep MCPJAIL-DROP || journalctl -k --no-pager 2>/dev/null | grep MCPJAIL-DROP || true`);
    if (process.env.MCPJAIL_DEBUG) log(`egress raw:\n${out}`);
    const seen = new Map();
    for (const line of out.split('\n')) {
      const dst = line.match(/DST=([\d.]+)/)?.[1];
      const dpt = line.match(/DPT=(\d+)/)?.[1];
      const proto = line.match(/PROTO=(\w+)/)?.[1];
      if (!dst) continue;
      const key = `${dst}:${dpt || '-'}/${proto}`;
      seen.set(key, (seen.get(key) || 0) + 1);
    }
    return [...seen].map(([dest, count]) => ({ dest, count, note: dest.startsWith('169.254.169.254') ? 'cloud metadata service' : undefined }));
  }

  async monitor() { try { return await this.sc.monitor(this.id); } catch { return null; } }

  stop() {
    return this.stopping ??= this.#stop();
  }

  async #stop() {
    try {
      await this.client?.close();
    } catch (error) {
      log(`${this.name}: failed to close MCP client: ${error.message}`);
    }
    if (!this.id) return;
    try {
      await this.sc.destroy(this.id);
      trackSandbox(this.id, false);
      log(`${this.name}: sandbox ${this.id} destroyed`);
    } catch (error) {
      if (error.status !== 404) log(`${this.name}: failed to destroy sandbox ${this.id}: ${error.message}`);
    }
  }
}

/** Ids of sandboxes this machine's mcp-jail created and has not destroyed yet. */
export const TRACK_FILE = path.join(process.env.HOME || '.', '.mcp-jail', 'sandboxes.json');
export function trackedSandboxes() {
  try { return JSON.parse(fs.readFileSync(TRACK_FILE, 'utf8')); } catch { return []; }
}
export function trackSandbox(id, add) {
  if (!id) return;
  const ids = new Set(trackedSandboxes());
  if (add) ids.add(id); else ids.delete(id);
  fs.mkdirSync(path.dirname(TRACK_FILE), { recursive: true });
  fs.writeFileSync(TRACK_FILE, JSON.stringify([...ids]));
}
