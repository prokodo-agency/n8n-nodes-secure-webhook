import * as ipaddr from 'ipaddr.js';

/**
 * Best-effort client IP extraction with support for reverse proxies.
 *
 * How it works:
 * - If you trust N proxy hops (e.g., Cloudflare + Nginx = 2), we read the
 *   X-Forwarded-For (XFF) list from **left (client) → right (closest proxy)**,
 *   then pick the address that sits "N hops behind" the rightmost proxy.
 *   Practically: index = xff.length - 1 - trustedHops.
 * - If XFF is missing/empty (or trustedHops === 0), fall back to:
 *   - RFC 7239 `Forwarded: for=...` (simple parse),
 *   - `x-real-ip`,
 *   - `req.socket.remoteAddress`.
 *
 * Notes:
 * - We strip ports (e.g., "1.2.3.4:5678").
 * - We normalize IPv6-mapped IPv4 (::ffff:1.2.3.4) to plain IPv4.
 * - We do not guarantee the IP is public; upstream allow/deny checks handle that.
 */
export function getClientIp(req: any, trustedHops = 0): string | undefined {
  const stripPort = (s: string) => s.replace(/:\d+$/, '');
  const normalize = (s: string) => {
    try {
      if (ipaddr.isValid(s)) {
        const a = ipaddr.parse(s);
        if (a.kind() === 'ipv6' && (a as any).isIPv4MappedAddress?.()) {
          return (a as any).toIPv4Address().toString();
        }
        // Normalize ::1 to 127.0.0.1 as a convenience for local dev
        const norm = a.toString();
        return norm === '::1' ? '127.0.0.1' : norm;
      }
    } catch {}
    return s;
  };

  // 1) Prefer X-Forwarded-For when we trust proxies
  if (trustedHops > 0) {
    const xffRaw = req.headers['x-forwarded-for'] as string | undefined;
    const xff = xffRaw?.split(',').map(s => stripPort(s.trim())).filter(Boolean);
    if (xff?.length) {
      const idx = Math.max(0, xff.length - 1 - trustedHops);
      return normalize(xff[idx] || xff[0]);
    }
  }

  // 2) RFC 7239 Forwarded: for=...
  const fwd = req.headers['forwarded'] as string | undefined;
  if (fwd) {
    const m = /for=\s*("?)(\[?[a-fA-F0-9:.\u0025]+\]?)(?::\d+)?\1/i.exec(fwd);
    if (m?.[2]) {
      return normalize(stripPort(m[2]));
    }
  }

  // 3) x-real-ip (often set by Nginx)
  const xri = req.headers['x-real-ip'] as string | undefined;
  if (xri) return normalize(stripPort(xri.trim()));

  // 4) Fallback to the socket address
  const ra = req.socket?.remoteAddress as string | undefined;
  return ra ? normalize(stripPort(ra)) : undefined;
}

/**
 * Checks whether a given IP matches **any** of the provided CIDR strings.
 *
 * - Accepts IPv4 and IPv6 ranges (e.g., "192.0.2.0/24", "2001:db8::/32").
 * - Also accepts **single IPs** (no slash) by treating them as /32 or /128.
 * - Normalizes IPv6-mapped IPv4 so "ipMatchesAny('::ffff:1.2.3.4', ['1.2.3.4/32'])" works.
 * - Returns false on invalid inputs instead of throwing.
 */
export function ipMatchesAny(ip: string, cidrs: string[]): boolean {
  try {
    // Normalize target address first.
    let addr = ip;
    if (ipaddr.isValid(ip)) {
      const a = ipaddr.parse(ip);
      if (a.kind() === 'ipv6' && (a as any).isIPv4MappedAddress?.()) {
        addr = (a as any).toIPv4Address().toString();
      } else {
        addr = a.toString();
      }
    }

    const parsedAddr = ipaddr.parse(addr);

    return cidrs.some((cidr) => {
      const [range, bitsStr] = cidr.split('/');
      if (!ipaddr.isValid(range)) return false;

      const net = ipaddr.parse(range);
      const defaultBits = net.kind() === 'ipv6' ? 128 : 32;
      const bits = Number.isFinite(parseInt(bitsStr as any, 10))
        ? parseInt(bitsStr as any, 10)
        : defaultBits;

      return parsedAddr.match(net, bits);
    });
  } catch {
    return false;
  }
}
