import { TokenBucketLimiter } from './rate';
import { NonceStore } from './replay';
import { createRedis, RedisNonceStore, RedisRateLimiterLua } from './redis';

/**
 * State façade for rate limiting + replay protection.
 *
 * - Uses **Redis** implementations when `useRedis` is true (HA/cluster-safe).
 * - Falls back to **in-memory** implementations when Redis is disabled/unavailable.
 *
 * Design:
 *  - Rate limit:
 *      • Redis → fixed-window limiter via atomic Lua (fast, single RTT).
 *      • Memory → token-bucket limiter (smoother bursts).
 *    We accept the same caller params (`windowMs`, `max`) and map them to the
 *    token-bucket model under the hood so the API stays consistent.
 *
 *  - Nonce (replay):
 *      • Redis → SET NX PX (atomic, per-nonce TTL).
 *      • Memory → LRU-backed store (single-process).
 */

// In-memory singletons reused across calls
const memRate = new TokenBucketLimiter();
const memNonces = new NonceStore();

/**
 * Record a rate-limit hit.
 *
 * @param useRedis   If true, use Redis-backed limiter; else in-memory.
 * @param redisUrl   Redis connection URL (redis:// or rediss://). Ignored if useRedis=false.
 * @param redisNs    Namespace prefix for Redis keys, e.g. "n8n:securewebhook:".
 * @param key        Bucket key (e.g., client IP). Consider normalizing/hashing upstream.
 * @param windowMs   Fixed-window length (used directly by Redis limiter).
 * @param max        Max hits per window (Redis). For in-memory token-bucket we map:
 *                    - capacity = max
 *                    - refillPerSec = max / (windowMs/1000)
 *
 * @returns { allowed, retryAfterSec? }
 */
export async function rateHit(
  useRedis: boolean,
  redisUrl: string | undefined,
  redisNs: string,
  key: string,
  windowMs: number,
  max: number,
) {
  if (useRedis && redisUrl) {
    const r = createRedis(redisUrl);
    try {
      const rl = new RedisRateLimiterLua(r, redisNs);
      return await rl.hit(key, windowMs, max);
    } finally {
      r.disconnect();
    }
  }

  // In-memory path: translate fixed-window params → token-bucket params
  // capacity = max (burst), refill = max per window duration (avg rate)
  const capacity = Math.max(1, Math.floor(max));
  const refillPerSec = Math.max(0.001, max / Math.max(1, windowMs / 1000));

  return memRate.hit(key, capacity, refillPerSec);
}

/**
 * Add a nonce once (replay protection).
 *
 * @param useRedis True → Redis-backed nonce store; false → in-memory.
 * @param redisUrl Redis connection URL (ignored when useRedis=false).
 * @param redisNs  Namespace for Redis keys (trail with ":" for hygiene).
 * @param nonce    Unique, unguessable value from client (prefer random 16–32 bytes hex).
 * @param ttlMs    Time-to-live for nonce acceptance window (ms).
 *
 * @returns true if nonce accepted (first use), false if seen before.
 */
export async function addNonceOnce(
  useRedis: boolean,
  redisUrl: string | undefined,
  redisNs: string,
  nonce: string,
  ttlMs: number,
) {
  if (useRedis && redisUrl) {
    const r = createRedis(redisUrl);
    try {
      const ns = new RedisNonceStore(r, redisNs);
      return await ns.addOnce(nonce, ttlMs);
    } finally {
      r.disconnect();
    }
  }
  return memNonces.addOnce(nonce);
}
