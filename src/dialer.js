// WSS-to-TCP dialer: the second hop that reaches Cloudflare-fronted
// Minecraft servers.
//
// Why it exists: the webcraft-bridge Worker runs on Cloudflare, and Workers
// cannot dial Cloudflare's own IPs (Spectrum and proxied hosts get
// loopback-refused). A dialer on any non-Cloudflare host can. The Worker
// (or, with ?wsproxy=, the page) hands the game's WebSocket to this dialer
// over a second WebSocket, and the dialer does the raw TCP dial.
//
// Each binary WebSocket message is written verbatim to the TCP socket and
// TCP bytes come back as binary messages; nothing parses the protocol, so
// the dialer never sees tokens: after the login handshake the stream is
// encrypted between client and server.
//
// Abuse controls (mirroring the bridge Worker's posture):
// - SSRF guard: a target's host must be a public name or address. Private,
//   loopback, link-local and other non-public ranges are refused both by
//   name and, against rebinding, by resolving the name in DNS and
//   re-checking every address, then dialing the checked IP itself.
// - Origin allowlist: an absent Origin is a non-browser client and is
//   accepted (the guard above is what protects private networks); a present
//   Origin must match exactly. The bridge sends its own fixed origin, so
//   the allowlist is: the bridge's origin, and the site's page origin.
// - Per-client connect rate and concurrent caps, max frame size, idle
//   timeout. No payloads, no addresses in the logs.
//
// TLS is the platform's job (Render terminates TLS for *.onrender.com; a
// self-hosted dialer sits behind a reverse proxy). This server speaks
// plain HTTP and WS so it can live behind any of those.

import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import { pipeline } from 'node:stream';
import { WebSocketServer, createWebSocketStream } from 'ws';

// --- the address checks (same ranges as the bridge Worker judges) ----------

const HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$/;

export function parseV4(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const bytes = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    bytes.push(n);
  }
  return bytes;
}

export function isPrivateV4(b) {
  const [a, c] = b;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && c === 254) return true;
  if (a === 172 && c >= 16 && c <= 31) return true;
  if (a === 192 && c === 168) return true;
  if (a === 192 && c === 0) return true;
  if (a === 100 && c >= 64 && c <= 127) return true;
  if (a === 198 && (c === 18 || c === 19)) return true;
  if (a >= 224) return true;
  return false;
}

export function parseV6(text) {
  if (!text.includes(':')) return null;
  const zoneStripped = text.split('%')[0];
  const dbl = zoneStripped.indexOf('::');
  if (dbl !== -1 && zoneStripped.indexOf('::', dbl + 1) !== -1) return null;
  const head = dbl === -1 ? zoneStripped : zoneStripped.slice(0, dbl);
  const tail = dbl === -1 ? '' : zoneStripped.slice(dbl + 2);
  const parseGroups = (s) => {
    if (s === '') return [];
    for (const g of s.split(':')) {
      if (!/^[0-9A-Fa-f]{1,4}$/.test(g)) return null;
    }
    return s.split(':').flatMap((g) => [Number(parseInt(g, 16)) >> 8, Number(parseInt(g, 16)) & 0xff]);
  };
  const h = parseGroups(head);
  const t = parseGroups(tail);
  if (!h || !t) return null;
  const bytes = new Uint8Array(16);
  const fill = dbl === -1 ? h.length + t.length : h.length + t.length + 2;
  if (fill > 16) return null;
  bytes.set(h, 0);
  bytes.set(t, 16 - t.length);
  return bytes;
}

export function isPrivateV6(b) {
  const zeroThrough = (n) => b.slice(0, n).every((x) => x === 0);
  if (zeroThrough(10) && b[10] === 0xff && b[11] === 0xff) return isPrivateV4([b[12], b[13], b[14], b[15]]);
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && zeroThrough(8)) {
    return isPrivateV4([b[12], b[13], b[14], b[15]]);
  }
  if (zeroThrough(16)) return true;
  if (zeroThrough(15) && b[15] === 1) return true;
  if (b[0] === 0xfc || b[0] === 0xfd) return true;
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true;
  if (b[0] === 0xff) return true;
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true;
  return false;
}

export function isPrivateAddress(text) {
  const v4 = parseV4(text);
  if (v4) return isPrivateV4(v4);
  const v6 = parseV6(text);
  if (v6) return isPrivateV6(v6);
  return true;
}

export function isIpAddress(text) {
  return parseV4(text) !== null || parseV6(text) !== null;
}

export function validHost(host) {
  if (!HOSTNAME_RE.test(host)) return false;
  if (isIpAddress(host) && isPrivateAddress(host)) return false;
  const lower = host.toLowerCase();
  if (
    lower === 'localhost'
    || lower === 'localhost.localdomain'
    || lower.endsWith('.localhost')
    || lower.endsWith('.local')
    || lower.endsWith('.internal')
    || lower.endsWith('.home.arpa')
    || lower === 'metadata.google.internal'
  ) return false;
  return true;
}

/// `/tcp/<host>:<port>` (the game's form, percent-encoded by
/// encodeURIComponent) and the flatter `/tcp/<host>/<port>`. The
/// allowPrivate hook exists for tests only.
export function parseTarget(pathname, { allowPrivate = false } = {}) {
  const one = /^\/tcp\/([^/]+)$/.exec(pathname);
  const two = !one ? /^\/tcp\/([^/]+)\/(\d{1,5})$/.exec(pathname) : null;
  let host = null;
  let port = 0;
  if (one) {
    const decoded = decodeURIComponent(one[1]);
    const m = /^(\S+):(\d{1,5})$/.exec(decoded);
    if (!m) return null;
    host = m[1];
    port = Number(m[2]);
  } else if (two) {
    host = two[1];
    port = Number(two[2]);
  }
  if (!host || port < 1 || port > 65535) return null;
  if (!allowPrivate && !validHost(host)) return null;
  return { host, port };
}

// --- SRV records (RFC 8461-style, Minecraft's _minecraft._tcp form) ---------

/// One DoH SRV answer line: "priority weight port target". The target's
/// trailing dot is stripped; the port must be sane and the target must pass
/// the same name rules as a typed host.
export function parseSrvAnswer(data) {
  const m = /^(\d{1,5})\s+(\d{1,5})\s+(\d{1,5})\s+(\S+)\.?$/.exec((data ?? '').trim());
  if (!m) return null;
  const port = Number(m[3]);
  const target = m[4].replace(/\.+$/, '');
  if (port < 1 || port > 65535 || !validHost(target)) return null;
  return { target, port };
}

const srvCache = new Map(); // host -> { at, found }
const srvPending = new Map(); // host -> in-flight lookup
const SRV_TTL_MS = 300_000;

/// The SRV target for `host`, or null. Cached; concurrent callers share one
/// lookup. A host with its own SRV record is dialed at the record's target
/// and port instead of host:25565 (what the vanilla client does when the
/// player names a bare host).
export async function srvResolve(host) {
  const now = Date.now();
  const cached = srvCache.get(host);
  if (cached && now - cached.at < SRV_TTL_MS) return cached.found;
  const pending = srvPending.get(host);
  if (pending) return pending;
  const job = (async () => {
    let found = null;
    try {
      const res = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(`_minecraft._tcp.${host}`)}&type=SRV`,
        { headers: { accept: 'application/dns-json' } },
      );
      if (res.ok) {
        const json = await res.json();
        for (const answer of json.Answer ?? []) {
          if (answer.type !== 33) continue; // 33 = SRV
          const parsed = parseSrvAnswer(answer.data);
          if (parsed) {
            found = parsed;
            break; // lowest priority first: DoH answers are priority-ordered
          }
        }
      }
    } catch {
      // No SRV on a network error: the dial falls back to host:25565.
    }
    srvCache.set(host, { at: Date.now(), found });
    return found;
  })();
  srvPending.set(host, job);
  const result = await job.finally(() => srvPending.delete(host));
  return result;
}

// --- DNS: resolve and re-check (rebinding guard) ----------------------------

const resolve4 = (host) => new Promise((res, rej) => dns.resolve4(host, (e, a) => (e ? rej(e) : res(a))));
const resolve6 = (host) => new Promise((res, rej) => dns.resolve6(host, (e, a) => (e ? rej(e) : res(a))));

/// Every public address `host` resolves to, or an error. The dialer dials
/// one of the addresses it checked, never the name again.
export async function resolveChecked(host) {
  const settled = await Promise.allSettled([resolve4(host), resolve6(host)]);
  const ips = settled.flatMap((s) => (s.status === 'fulfilled' ? s.value : []));
  const public_ = ips.filter((ip) => !isPrivateAddress(ip));
  if (public_.length === 0) return { error: ips.length === 0 ? 'dns-nx' : 'private-resolved' };
  return { ips: public_ };
}

// --- the rest of the abuse controls (copied small from s3-auth-proxy) ------

export function clientIp(req, trustProxy) {
  if (trustProxy) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.length > 0) {
      const first = fwd.split(',')[0].trim();
      if (first) return first;
    }
  }
  return req.socket.remoteAddress ?? 'unknown';
}

export class RateLimiter {
  /// capacity, refillPerSec. One bucket per key.
  constructor({ capacity, refillPerSec }) {
    this.capacity = capacity;
    this.refillPerSec = refillPerSec;
    this.buckets = new Map();
  }
  take(key) {
    const now = Date.now();
    let b = this.buckets.get(key);
    if (!b) {
      b = { tokens: this.capacity, at: now };
      this.buckets.set(key, b);
    }
    b.tokens = Math.min(this.capacity, b.tokens + ((now - b.at) / 1000) * this.refillPerSec);
    b.at = now;
    if (b.tokens < 1) return { ok: false, retryAfterSec: Math.ceil((1 - b.tokens) / this.refillPerSec) };
    b.tokens -= 1;
    return { ok: true };
  }
  close() {
    clearInterval(this.gc);
  }
}

// --- the dialer --------------------------------------------------------------

/**
 * @param {object} opts
 * @param {Set<string>} opts.allowedOrigins   exact origins; absent Origin (non-browser) is allowed
 * @param {number} [opts.maxPerIp]            concurrent connections per client IP
 * @param {number} [opts.maxTotal]
 * @param {number} [opts.maxFrame]
 * @param {number} [opts.idleMs]
 * @param {number} [opts.connectTimeoutMs]
 * @param {boolean} [opts.trustProxy]         set only behind your own reverse proxy
 * @param {boolean} [opts.allowPrivateForTest] test hook: lets a loopback target through
 * @param {(rec: object) => void} [opts.log]
 */
export function createDialer(opts) {
  const cfg = {
    allowedOrigins: opts.allowedOrigins,
    maxPerIp: opts.maxPerIp ?? 4,
    maxTotal: opts.maxTotal ?? 500,
    maxFrame: opts.maxFrame ?? 2 * 1024 * 1024,
    idleMs: opts.idleMs ?? 120_000,
    connectTimeoutMs: opts.connectTimeoutMs ?? 5_000,
    trustProxy: opts.trustProxy ?? false,
    allowPrivateForTest: opts.allowPrivateForTest ?? false,
    log: opts.log ?? ((rec) => console.log(JSON.stringify(rec))),
  };
  const connectRate = new RateLimiter({ capacity: 10, refillPerSec: 10 / 60 });
  const perIp = new Map();
  let total = 0;

  const server = http.createServer((req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true,"proxy":"egress-dialer"}');
      return;
    }
    res.writeHead(426, { 'Content-Type': 'text/plain' });
    res.end('WebSocket upgrade required');
  });

  const wss = new WebSocketServer({ noServer: true, maxPayload: cfg.maxFrame, perMessageDeflate: false });

  function reject(socket, code, text, extraHeaders = '') {
    socket.write(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n${extraHeaders}\r\n`);
    socket.destroy();
  }

  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {});
    // An absent Origin is a non-browser client: it hides nothing and cannot
    // forge anything, and the SSRF guard is what protects private networks.
    // A present Origin must match the allowlist exactly.
    const origin = req.headers['origin'];
    if (origin && !cfg.allowedOrigins.has(origin)) return reject(socket, 403, 'Forbidden');

    let target;
    try {
      target = parseTarget(new URL(req.url ?? '/', 'http://x.invalid').pathname, { allowPrivate: cfg.allowPrivateForTest });
    } catch {
      return reject(socket, 400, 'Bad Request');
    }
    if (!target) return reject(socket, 404, 'Not Found');

    const ip = clientIp(req, cfg.trustProxy);
    const rl = connectRate.take(ip);
    if (!rl.ok) return reject(socket, 429, 'Too Many Requests', `Retry-After: ${rl.retryAfterSec}\r\n`);
    if (total >= cfg.maxTotal) return reject(socket, 503, 'Service Unavailable');
    const cur = perIp.get(ip) ?? 0;
    if (cur >= cfg.maxPerIp) return reject(socket, 429, 'Too Many Requests');

    wss.handleUpgrade(req, socket, head, async (ws) => {
      cfg.log({ evt: 'open' });
      perIp.set(ip, cur + 1);
      total++;
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        total--;
        const n = (perIp.get(ip) ?? 1) - 1;
        if (n <= 0) perIp.delete(ip);
        else perIp.set(ip, n);
      };
      const t0 = performance.now();
      let bytesUp = 0;
      let bytesDown = 0;
      let lastActive = Date.now();
      // Create the duplex stream FIRST, before any await: the browser may
      // send its first packets during the lookups below, and messages that
      // arrive with no reader are dropped. The duplex buffers them (with
      // backpressure) until the pipelines attach. No 'data' listener yet:
      // one would start flowing mode and spill the buffered chunks.
      const wsStream = createWebSocketStream(ws);

      // A bare-host join (the game dials host:25565) follows the host's
      // _minecraft._tcp SRV record when there is one, exactly as the vanilla
      // client does for a typed bare host. Only the default port consults
      // SRV: an explicit non-25565 port is the player's own choice.
      if (target.port === 25565 && !isIpAddress(target.host)) {
        const srv = await srvResolve(target.host);
        if (srv) {
          cfg.log({ evt: 'srv', from: target.host, to: srv.target, port: srv.port });
          target = { host: srv.target, port: srv.port };
        }
      }

      // SSRF guard, rebinding-proof: resolve the name, re-check every
      // address, dial the checked IP. A literal address is judged as itself.
      let dial;
      if (isIpAddress(target.host)) {
        if (!cfg.allowPrivateForTest && isPrivateAddress(target.host)) {
          release();
          cfg.log({ evt: 'reject', why: 'private-target' });
          ws.close(1008, 'private target');
          return;
        }
        dial = target.host;
      } else {
        const resolved = await resolveChecked(target.host).catch((e) => ({ error: `dns:${String(e?.code ?? e).slice(0, 60)}` }));
        if ('error' in resolved) {
          release();
          cfg.log({ evt: 'reject', why: resolved.error, host: target.host });
          ws.close(1011, resolved.error);
          return;
        }
        dial = resolved.ips[0];
      }

      const tcp = new net.Socket();
      tcp.setNoDelay(true);
      // Keep the upstream alive through quiet stretches: a NAT or state
      // firewall between here and the server must not reap an idle dial, and
      // a dead peer is learned about in 15 s instead of never.
      tcp.setKeepAlive(true, 15_000);
      const connectTimer = setTimeout(() => tcp.destroy(new Error('connect timeout')), cfg.connectTimeoutMs);

      let finished = false;
      // The FIRST terminal signal names the side that died, and the close
      // record reports it: the page leg (a close event or error on the ws),
      // the upstream (an error, or a clean FIN on the tcp socket), or the
      // dialer itself (idle). This has to be an order-of-events record, not
      // a read of which callback won a race: when the upstream dies, node's
      // pipeline teardown destroys the page leg's stream too, so the ws
      // close event (1006) can fire before a pipeline callback does, and a
      // naive read would blame a page that never closed. `mark` takes the
      // first side only; later signals, whatever they are, cannot rename it.
      let first = null;
      const brief = (e) => String(e?.code ?? e?.message ?? e).slice(0, 60);
      const mark = (side, detail) => { if (!first) first = { side, detail }; };
      // How long the books stay open for the ws close event after a stream
      // already ended: through a reverse proxy the close frame can land a
      // moment after the duplex EOFs, and the code is the evidence.
      const CLOSE_EVIDENCE_GRACE_MS = 1_000;
      const done = () => {
        if (finished) return;
        // A caller with no first end yet (a pipeline completing before the
        // socket events run) waits the grace: the ws close event, which
        // names the code, is on its way.
        if (!first) return void setTimeout(() => {
          mark('page', pageFrame ? { why: 'ws-closed', rec: pageFrame } : { why: 'ws-closed' });
          done();
        }, CLOSE_EVIDENCE_GRACE_MS);
        finished = true;
        clearTimeout(connectTimer);
        clearInterval(idle);
        release();
        tcp.destroy();
        const side = first?.side;
        if (ws.readyState === ws.OPEN || ws.readyState === ws.CONNECTING) {
          ws.close(side === 'upstream' ? 1011 : 1000);
          setTimeout(() => ws.terminate(), 3_000).unref();
        } else {
          wsStream.destroy();
        }
        // The page leg's own testimony when it gave it: the close code and
        // reason (1000/1001 is a close something on the page asked for,
        // 1005/1006 is the socket dropping with no frame: browser, reverse
        // proxy or network), or the ws error (a frame over maxPayload says
        // 1009). How long the session sat without data when it ended tells
        // an idle-stretch kill from one mid-stream.
        const detail = first?.detail ?? {};
        // No payloads in the logs: event kind, reason, byte counts, ms.
        cfg.log({
          evt: 'close', why: detail.why, up: bytesUp, down: bytesDown, ms: Math.round(performance.now() - t0),
          idleAgoMs: Math.max(0, Date.now() - lastActive),
          ...detail.rec,
        });
      };

      const idle = setInterval(() => {
        if (Date.now() - lastActive > cfg.idleMs) {
          mark('idle', { why: 'idle' });
          done();
        }
      }, 5_000);
      idle.unref();

      tcp.once('connect', () => {
        cfg.log({ evt: 'dial-ok', ms: Math.round(performance.now() - t0) });
        clearTimeout(connectTimer);
        wsStream.on('data', (c) => { bytesUp += c.length; lastActive = Date.now(); });
        tcp.on('data', (c) => { bytesDown += c.length; lastActive = Date.now(); });
        // A pipeline's completion is not evidence of which side died: when
        // one stream dies, node tears the other down with the same error,
        // and a pipeline finishes when EITHER of its ends does. The raw
        // socket events (tcp end/error, ws close/error) are the only
        // naming evidence; a pipeline callback just closes the books, and
        // `done` defers when nothing named a side yet.
        pipeline(wsStream, tcp, () => done());
        pipeline(tcp, wsStream, () => done());
      });
      // The upstream died with an error (a reset, a timeout): name it here,
      // before any pipeline teardown can make it look like a page close.
      tcp.once('error', (e) => {
        mark('upstream', { why: 'tcp-error', rec: { pipe: brief(e) } });
        cfg.log({ evt: 'tcp-error', detail: brief(e) });
        done();
      });
      // A clean FIN from the upstream (the server, or something on its path,
      // closed the TCP connection): the same naming, no error to report.
      // But a FIN after the page's close frame landed means the page closed
      // first and the upstream's end (ours, or the server's) followed it;
      // the frame is the earlier word.
      tcp.once('end', () => {
        if (pageFrame) mark('page', { why: 'ws-closed', rec: pageFrame });
        else mark('upstream', { why: 'tcp-closed' });
        done();
      });
      // The page's close frame, the moment it arrives off the wire. The ws
      // close EVENT waits for the close handshake to finish, and a reverse
      // proxy between here and the page can stretch that past an upstream
      // event; the frame itself is the page's own word that it meant to
      // close, and it is evidence the moment it lands.
      let pageFrame = null;
      try {
        ws._receiver?.on('conclude', (code, reason) => {
          pageFrame = {
            wsCode: code,
            wsReason: Buffer.isBuffer(reason) ? reason.toString('utf8').slice(0, 120) : '',
            wsClean: code !== 1005 && code !== 1006,
          };
        });
      } catch {}
      // The page leg errored first (a frame over maxPayload closes with
      // 1009): the error detail rides the close record.
      ws.once('error', (e) => {
        mark('page', { why: 'ws-error', rec: { wsErr: brief(e) } });
        done();
      });
      ws.once('close', (code, reason) => {
        // A 1006 (or 1005) means the socket dropped with no close frame:
        // the browser killed it, caddy dropped it, or the network broke
        // between the page and here. Anything else is a close something on
        // the page asked for, with the code and reason it gave.
        const clean = code !== 1005 && code !== 1006;
        mark('page', {
          why: 'ws-closed',
          rec: pageFrame ?? {
            wsCode: code,
            wsReason: Buffer.isBuffer(reason) ? reason.toString('utf8').slice(0, 120) : String(reason ?? '').slice(0, 120),
            wsClean: clean,
          },
        });
        done();
      });
      tcp.connect({ host: dial, port: target.port });
    });
  });

  server.on('close', () => connectRate.close());
  server.stats = () => ({ total, perIp: new Map(perIp) });
  return server;
}
