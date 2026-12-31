// Tests for the egress dialer: no network, no Minecraft. The main-path test
// dials a loopback echo server through the test hook (allowPrivateForTest);
// the guard test proves the same dial is refused without the hook.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { once } from 'node:events';
import WebSocket from 'ws';
import { createDialer, parseTarget, validHost, isPrivateAddress, parseSrvAnswer } from '../src/dialer.js';

function listen(server) {
  return new Promise((res) => server.listen(0, '127.0.0.1', () => res(server.address().port)));
}

function makeDialer(opts = {}) {
  const events = [];
  const server = createDialer({
    allowedOrigins: new Set(['https://webcraft.roow.us', 'https://webcraft-bridge.rewis.workers.dev']),
    log: (rec) => events.push(rec),
    ...opts,
  });
  return { server, events };
}

async function wsConnect(url, origin) {
  const ws = new WebSocket(url, { origin, handshakeTimeout: 3000 });
  await once(ws, 'open');
  return ws;
}

test('parseTarget: the game percent-encoded form and the flat form', () => {
  assert.deepEqual(parseTarget('/tcp/play.venitymc.com%3A25565'), { host: 'play.venitymc.com', port: 25565 });
  assert.deepEqual(parseTarget('/tcp/mc.hypixel.net/25565'), { host: 'mc.hypixel.net', port: 25565 });
  assert.deepEqual(parseTarget('/tcp/1.2.3.4%3A8080'), { host: '1.2.3.4', port: 8080 });
});

test('parseTarget: junk is refused', () => {
  assert.equal(parseTarget('/tcp/host-without-port'), null);
  assert.equal(parseTarget('/tcp/host%3A0'), null);
  assert.equal(parseTarget('/tcp/host%3A70000'), null);
  assert.equal(parseTarget('/tcp/host%3Aport'), null);
  assert.equal(parseTarget('/mc'), null);
  assert.equal(parseTarget('/'), null);
});

test('validHost: private and metadata names and literal addresses are refused', () => {
  assert.equal(validHost('localhost'), false);
  assert.equal(validHost('foo.local'), false);
  assert.equal(validHost('metadata.google.internal'), false);
  assert.equal(validHost('127.0.0.1'), false);
  assert.equal(validHost('10.0.0.1'), false);
  assert.equal(validHost('192.168.1.1'), false);
  assert.equal(validHost('169.254.169.254'), false);
  assert.equal(validHost('::1'), false);
  assert.equal(validHost('fd00::1'), false);
  assert.equal(validHost('example.com:80'), false); // colon never passes the name regex
  assert.equal(validHost('mc.hypixel.net'), true);
  assert.equal(validHost('1.2.3.4'), true);
});

test('isPrivateAddress: the ranges a public server cannot live in', () => {
  for (const ip of ['0.0.0.0', '10.1.2.3', '127.0.0.1', '169.254.1.1', '172.16.0.1', '172.31.255.255',
    '192.168.0.1', '100.64.0.1', '224.0.0.1', '255.255.255.255', '::', '::1', 'fe80::1', 'fd00::1']) {
    assert.equal(isPrivateAddress(ip), true, ip);
  }
  for (const ip of ['1.1.1.1', '51.79.230.120', '172.65.197.160', '2606:4700::1']) {
    assert.equal(isPrivateAddress(ip), false, ip);
  }
});

test('a browser origin outside the allowlist is refused before any dial', async () => {
  const { server } = makeDialer();
  const port = await listen(server);
  await assert.rejects(
    () => new Promise((res, rej) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/tcp/mc.hypixel.net%3A25565`, { origin: 'https://evil.example', handshakeTimeout: 3000 });
      ws.on('unexpected-response', (_req, res) => rej(new Error(`status ${res.statusCode}`)));
      ws.on('open', res);
    }),
    /status 403/,
  );
  server.close();
});

test('an absent origin (non-browser client, the Worker) is accepted', async () => {
  const { server } = makeDialer({ allowPrivateForTest: true });
  const port = await listen(server);
  // No origin header at all: the upgrade proceeds far enough that the target
  // guard is the next thing that speaks (here the echo below proves it).
  const echo = net.createServer((s) => s.pipe(s));
  const eport = await listen(echo);
  const ws = new WebSocket(`ws://127.0.0.1:${port}/tcp/127.0.0.1%3A${eport}`);
  await once(ws, 'open');
  ws.close();
  echo.close();
  server.close();
});

test('main path: bytes pass verbatim both ways through the dial', async () => {
  const { server, events } = makeDialer({ allowPrivateForTest: true });
  const port = await listen(server);
  const seen = [];
  const echo = net.createServer((s) => {
    s.on('data', (c) => seen.push(...c));
    s.pipe(s);
  });
  const eport = await listen(echo);
  const ws = await wsConnect(`ws://127.0.0.1:${port}/tcp/127.0.0.1%3A${eport}`, 'https://webcraft.roow.us');
  const got = new Promise((res) => ws.on('message', (d) => res(d)));
  ws.send(Buffer.from([1, 2, 3, 4, 5]));
  const back = await got;
  assert.deepEqual([...back], [1, 2, 3, 4, 5]);
  ws.close();
  await once(ws, 'close');
  echo.close();
  server.close();
  const close = events.find((e) => e.evt === 'close');
  assert.equal(close.why, 'ws-closed');
  assert.equal(close.up, 5);
});

test('the close record carries the page leg close code, reason and idle gap', async () => {
  const { server, events } = makeDialer({ allowPrivateForTest: true });
  const port = await listen(server);
  const echo = net.createServer((s) => s.pipe(s));
  const eport = await listen(echo);
  const ws = await wsConnect(`ws://127.0.0.1:${port}/tcp/127.0.0.1%3A${eport}`, 'https://webcraft.roow.us');
  ws.close(1001, 'going away to test');
  await once(ws, 'close');
  echo.close();
  server.close();
  const close = events.find((e) => e.evt === 'close');
  assert.equal(close.why, 'ws-closed');
  assert.equal(close.wsCode, 1001);
  assert.equal(close.wsReason, 'going away to test');
  assert.equal(close.wsClean, true);
  assert.equal(typeof close.idleAgoMs, 'number');
  assert.ok(close.ms >= 0);
});

test('an abrupt upstream death names the upstream, not the page leg', async () => {
  const { server, events } = makeDialer({ allowPrivateForTest: true });
  const port = await listen(server);
  let peer;
  const echo = net.createServer((s) => {
    peer = s;
    s.on('data', () => {}); // hold the socket, no echo
  });
  const eport = await listen(echo);
  const ws = await wsConnect(`ws://127.0.0.1:${port}/tcp/127.0.0.1%3A${eport}`, 'https://webcraft.roow.us');
  ws.send(Buffer.from('hello')); // opens the dial
  while (!peer) await new Promise((r) => setTimeout(r, 10));
  peer.destroy(); // the upstream dies with no close of its own choosing
  await once(ws, 'close');
  echo.close();
  server.close();
  const close = events.find((e) => e.evt === 'close');
  assert.notEqual(close.why, 'ws-closed');
  assert.ok(['tcp-closed', 'pipe-error', 'tcp-error'].includes(close.why), `why was ${close.why}`);
  // And the page leg learns the dialer closed it on the upstream's behalf.
  assert.equal(close.wsCode ?? 0, 0); // no page close frame arrived first
});

test('the upstream dial is kept alive (SO_KEEPALIVE, 15 s)', async () => {
  const calls = [];
  const orig = net.Socket.prototype.setKeepAlive;
  net.Socket.prototype.setKeepAlive = function (...args) { calls.push(args); return orig.apply(this, args); };
  try {
    const { server } = makeDialer({ allowPrivateForTest: true });
    const port = await listen(server);
    const echo = net.createServer((s) => s.pipe(s));
    const eport = await listen(echo);
    const ws = await wsConnect(`ws://127.0.0.1:${port}/tcp/127.0.0.1%3A${eport}`, 'https://webcraft.roow.us');
    ws.close();
    await once(ws, 'close');
    echo.close();
    server.close();
  } finally {
    net.Socket.prototype.setKeepAlive = orig;
  }
  assert.deepEqual(calls.find((c) => c[0] === true), [true, 15000]);
});

test('failure case: a private target is refused by the guard (no dial)', async () => {
  const { server } = makeDialer();
  const port = await listen(server);
  const echo = net.createServer((s) => s.pipe(s));
  const eport = await listen(echo);
  // The parse itself refuses a private literal: the upgrade never happens.
  await assert.rejects(
    () => new Promise((res, rej) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/tcp/127.0.0.1%3A${eport}`, { origin: 'https://webcraft.roow.us', handshakeTimeout: 3000 });
      ws.on('unexpected-response', (_req, r) => rej(new Error(`status ${r.statusCode}`)));
      ws.on('open', () => res(ws));
    }),
    /status 404/,
  );
  // A private-resolving NAME is caught after the upgrade, at the guard.
  echo.close();
  server.close();
});

test('failure case: an unroutable public target closes with a tcp error', async () => {
  // 203.0.113.1 is TEST-NET-3: never routed, always a connect timeout. The
  // 5s default connect timeout keeps this test at five seconds.
  const { server, events } = makeDialer();
  const port = await listen(server);
  const ws = await wsConnect(`ws://127.0.0.1:${port}/tcp/203.0.113.1%3A25565`, 'https://webcraft.roow.us');
  const [code] = await once(ws, 'close');
  assert.equal(code, 1011);
  assert.equal(events.some((e) => e.evt === 'tcp-error'), true);
  server.close();
}, { timeout: 15000 });

test('parseSrvAnswer: the DoH SRV answer form', () => {
  assert.deepEqual(parseSrvAnswer('10 0 25565 play.minefort.com.'), { target: 'play.minefort.com', port: 25565 });
  assert.deepEqual(parseSrvAnswer('5 10 25577 eu.example.net.'), { target: 'eu.example.net', port: 25577 });
  assert.equal(parseSrvAnswer(''), null);
  assert.equal(parseSrvAnswer('garbage'), null);
  assert.equal(parseSrvAnswer('1 2 99999 x.'), null);
  assert.equal(parseSrvAnswer('1 2 25565 [bad host].'), null);
});
