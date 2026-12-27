// CLI entry for the egress dialer. On Render the platform sets PORT and
// terminates TLS in front of this process.
//
//   ALLOWED_ORIGINS  required, comma-separated exact origins (the bridge's
//                    origin and the site's page origin)
//   PORT / HOST      default 8080 / 0.0.0.0 (Render's contract)
//   MAX_PER_IP       default 4 concurrent connections per client IP
//   CONNECT_BURST / CONNECT_PER_MIN   per-IP new-connection token bucket (default 10 / 10)
//   TRUST_PROXY      "1" only behind your own reverse proxy that sets X-Forwarded-For

import { createDialer, RateLimiter } from './dialer.js';
import { parseOrigins } from './origins.js';

const allowedOrigins = parseOrigins(process.env.ALLOWED_ORIGINS);
if (allowedOrigins.size === 0) {
  console.error('ALLOWED_ORIGINS is required (exact origins, comma-separated)');
  process.exit(2);
}
const server = createDialer({
  allowedOrigins,
  maxPerIp: Number(process.env.MAX_PER_IP ?? 4),
  trustProxy: process.env.TRUST_PROXY === '1',
  connectRate: {
    capacity: Number(process.env.CONNECT_BURST ?? 10),
    refillPerSec: Number(process.env.CONNECT_PER_MIN ?? 10) / 60,
  },
});
const port = Number(process.env.PORT ?? 8080);
const host = process.env.HOST ?? '0.0.0.0';
server.listen(port, host, () => {
  console.log(JSON.stringify({ level: 'info', msg: 'egress dialer listening', host, port }));
});
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close(() => process.exit(0)));
export { RateLimiter };
