import Redis from 'ioredis';

/**
 * RedisNonceStore
 * ----------------
 * Replay protection backed by Redis.
 * Stores a nonce key with NX (only if not exists) and a short TTL.
 * If the key already exists, the nonce was seen before → reject.
 *
 * Key format:  <ns>nonce:<nonce>
 * - Keep `ns` ending with ":" (e.g., "n8n:securewebhook:") so keys are grouped.
 * - Consider hashing very long nonces upstream if you fear unbounded key size.
 */
export class RedisNonceStore {
  constructor(private r: Redis, private ns: string) {}

  /**
   * Accept a nonce only once for the given TTL.
   * Uses Redis `SET key value PX <ttlMs> NX` (atomic):
   *  - PX: TTL in ms
   *  - NX: only set if key does not already exist
   *
   * @returns true if stored (first use), false if it already existed.
   */
  async addOnce(nonce: string, ttlMs: number): Promise<boolean> {
    const key = `${this.ns}nonce:${nonce}`;
    const ok = await this.r.set(key, '1', 'PX', ttlMs, 'NX');
    return ok === 'OK';
  }
}

/**
 * LUA_HIT
 * -------
 * Atomic fixed-window rate-limit script:
 * 1) INCR bucket
 * 2) If first hit → set TTL to window length
 * 3) Return current count and remaining TTL (ms)
 *
 * Advantages:
 * - Single round-trip (EVALSHA) and race-free.
 * - No extra PTTL call required in client code.
 */
const LUA_HIT = `
local key      = KEYS[1]
local windowMs = tonumber(ARGV[1])
local limit    = tonumber(ARGV[2])

-- increment bucket for this window
local count = redis.call('INCR', key)

-- if first hit, set TTL to window length
if count == 1 then
  redis.call('PEXPIRE', key, windowMs)
end

-- remaining time in this window (ms)
local ttl = redis.call('PTTL', key)

-- return [count, ttlMs]
return { count, ttl }
`;

/**
 * RedisRateLimiterLua
 * -------------------
 * Fixed-window limiter implemented via an atomic Lua script.
 * Bucket key rotates per-window: <ns>rate:<rawKey>:<windowIndex>
 *
 * Notes:
 * - `script('LOAD', ...)` caches the Lua script and returns a SHA1.
 * - We call `evalsha` for performance; if Redis restarts (NOSCRIPT),
 *   we fallback to `eval` once and reload the script SHA.
 */
export class RedisRateLimiterLua {
  // Cache the script SHA between calls (null until loaded)
  private sha: string | null = null;

  constructor(private r: Redis, private ns: string) {}

  /**
   * Ensure the Lua script is loaded and return its SHA.
   * Some ioredis typings return `unknown` for script('LOAD'), so we cast to string.
   */
  private async loadScript(): Promise<string> {
    if (this.sha) return this.sha;
    this.sha = (await (this.r as any).script('LOAD', LUA_HIT)) as string;
    return this.sha;
  }

  /**
   * Record a hit for `rawKey` within a fixed window (`windowMs`).
   * If the counter exceeds `max`, reject and include a Retry-After estimate.
   *
   * @returns { allowed, retryAfterSec? }
   *   - allowed=false → caller should throttle for roughly `retryAfterSec` seconds
   */
  async hit(
    rawKey: string,
    windowMs: number,
    max: number,
  ): Promise<{ allowed: boolean; retryAfterSec?: number }> {
    // Compute the window index from wall-clock time (e.g., floor(now/window))
    const windowIndex = Math.floor(Date.now() / windowMs);
    const bucketKey = `${this.ns}rate:${rawKey}:${windowIndex}`;

    const sha = await this.loadScript();
    let res: [number, number];

    try {
      // Fast path: run the cached script
      res = (await (this.r as any).evalsha(sha, 1, bucketKey, windowMs, max)) as [number, number];
    } catch (e: any) {
      // If Redis lost the script cache (e.g., restart), run EVAL once and reload SHA
      if (String(e?.message || '').includes('NOSCRIPT')) {
        res = (await (this.r as any).eval(LUA_HIT, 1, bucketKey, windowMs, max)) as [number, number];
        this.sha = (await (this.r as any).script('LOAD', LUA_HIT)) as string;
      } else {
        throw e;
      }
    }

    const count = Number(res?.[0] ?? 0);
    const ttlMs = Number(res?.[1] ?? -1);

    if (count > max) {
      // Rough Retry-After based on remaining TTL (fallback to window length if TTL unknown)
      const retryAfterSec = ttlMs > 0 ? Math.ceil(ttlMs / 1000) : Math.ceil(windowMs / 1000);
      return { allowed: false, retryAfterSec };
    }
    return { allowed: true };
  }
}

/**
 * createRedis
 * -----------
 * Simple Redis factory:
 * - `lazyConnect: false` so we fail fast on misconfig
 * - `maxRetriesPerRequest: 2` to avoid long stalls in webhook path
 *
 * Tune with:
 * - `enableAutoPipelining`, `connectTimeout`, TLS options (for rediss://), etc.
 */
export function createRedis(url: string): Redis {
  return new Redis(url, {
    lazyConnect: false,
    maxRetriesPerRequest: 2, // fail fast in webhook path
    // enableAutoPipelining: true,
    // connectTimeout: 3000,
    // tls: { /* TLS options if using rediss:// and custom CA */ },
  });
}
