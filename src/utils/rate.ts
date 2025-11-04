import { LRUCache } from 'lru-cache';

type BucketTB = { tokens: number; last: number };

/**
 * TokenBucketLimiter
 * ------------------
 * In-memory **token bucket** rate limiter (burst-friendly).
 *
 * Concepts
 * - capacity:     maximum number of tokens the bucket can hold (burst size).
 * - refillPerSec: steady refill rate (tokens/second), i.e., average throughput.
 * - cost:         each `hit()` consumes 1 token; if < 1 token available → reject.
 *
 * Behavior
 * - On each hit, we:
 *    1) compute elapsed time since last check,
 *    2) refill tokens = min(capacity, tokens + elapsed * refillPerSec),
 *    3) if tokens >= 1 → consume 1 and allow, else reject and return retry-after.
 *
 * Notes
 * - This is **per-process** (memory). For HA/cluster, use a Redis-based limiter.
 * - LRUCache TTL is to garbage-collect idle buckets (not the rate window).
 */
export class TokenBucketLimiter {
  private cache: LRUCache<string, BucketTB>;

  /**
   * @param maxEntries Maximum number of distinct keys kept in memory.
   *                   Set high enough to prevent churn for many unique IPs/IDs.
   */
  constructor(maxEntries = 100_000) {
    // Per-entry TTL (~5 minutes) lets idle buckets age out automatically.
    this.cache = new LRUCache<string, BucketTB>({ max: maxEntries, ttl: 5 * 60_000 });
  }

  /**
   * Consume one token for the given `key`.
   *
   * @param key          Rate limit bucket identifier (e.g., client IP or API key).
   * @param capacity     Max tokens (burst size).
   * @param refillPerSec Refill rate in tokens per second (average rate).
   *
   * @returns { allowed, retryAfterSec? }
   *   - allowed=false includes an estimate for when the next token is available.
   */
  hit(
    key: string,
    capacity: number,
    refillPerSec: number,
  ): { allowed: boolean; retryAfterSec?: number } {
    const now = Date.now();

    // Initialize bucket at "full" capacity on first sight.
    const bucket = this.cache.get(key) ?? { tokens: capacity, last: now };

    // 1) Refill tokens according to time passed since `last`.
    const elapsedSec = Math.max(0, (now - bucket.last) / 1000);
    bucket.tokens = Math.min(capacity, bucket.tokens + elapsedSec * refillPerSec);
    bucket.last = now;

    // 2) If we have at least 1 token, consume it and allow.
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      // Refresh LRU entry; TTL here is only for idle eviction.
      this.cache.set(key, bucket, { ttl: 5 * 60_000 });
      return { allowed: true };
    }

    // 3) Otherwise, compute when one full token will be available again.
    const needed = 1 - bucket.tokens;                 // fractional shortfall (0..1)
    const retryAfterSec = Math.ceil(needed / refillPerSec);
    this.cache.set(key, bucket, { ttl: 5 * 60_000 });
    return { allowed: false, retryAfterSec };
  }
}
