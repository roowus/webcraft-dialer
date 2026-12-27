# Egress dialer: the second hop to Cloudflare-fronted Minecraft servers

The game's joins ride a WebSocket-to-TCP bridge. The bridge Worker runs on
Cloudflare, and Workers cannot dial Cloudflare's own IPs (Spectrum-fronted
hosts like Hypixel and Pika, and any proxied target: the dial gets
loopback-refused; see `docs/findings.md`, "egress audit"). This service is
the second hop: it runs on any non-Cloudflare host, takes the game's
WebSocket, and does the raw TCP dial itself.

```
browser page --WSS--> bridge Worker (Cloudflare) --outbound WSS--> dialer --TCP--> server
browser page --WSS---------------------------------------------> dialer            (page-straight, ?wsproxy=)
```

The dialer accepts the same `/tcp/<host>:<port>` paths and speaks the same
verbatim byte-passing WebSocket protocol as the bridge Worker, with the same
discipline: exact-match Origin allowlist (an absent Origin is a non-browser
client and is allowed; a present one must match), SSRF guard (private,
loopback, link-local and metadata names and addresses refused; names are
resolved in DNS and every answer re-checked, then the checked IP is dialed,
so rebinding cannot swap the endpoint), per-IP connect rate and concurrent
caps, max frame size, idle timeout, and logs that carry no payloads and no
addresses.

It also resolves `_minecraft._tcp` SRV records (DoH): a bare-host join on
the default port follows the record, like the vanilla client does for a
typed bare host.

Zero Node dependencies except `ws`. TLS is the platform's (Render
terminates HTTPS for `*.onrender.com`; self-hosting sits behind a reverse
proxy).

```bash
npm install
npm test          # 10 tests, no network, no Mojang files

# run for real
ALLOWED_ORIGINS=https://webcraft-bridge.rewis.workers.dev,https://webcraft.roow.us \
  node src/dialer-main.js     # :8080 (Render sets PORT)

# render.yaml in this directory deploys the same thing on Render's free plan
```

Where it ran for the 2026-12-27 evidence: locally (127.0.0.1:8790) as the
stand-in for the free host. Production needs the owner to create the free
Render service (or another always-on host); then one line on the bridge
Worker (`SECOND_HOP`) or one `?wsproxy=` value points the page at it. See
`docs/findings.md`, "egress dialer" section, for the candidate comparison
and the measurements.
