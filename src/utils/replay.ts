import { LRUCache } from 'lru-cache';

/**
 * NonceStore
 * ----------
 * Simple in-memory, LRU-backed **replay protection** store.
 *
 * - A nonce is accepted **only once** during its TTL window.
 * - We keep just the set membership (nonce → true) — no payload.
 * - Eviction is handled by `lru-cache` via per-entry TTL and max size.
 *
 * Caveats:
 * - Per-process only (not shared across instances). For HA/cluster, use Redis
 *   (see `RedisNonceStore`) so all nodes see the same nonce decisions.
 */
export class NonceStore {
  private cache: LRUCache<string, true>;

  /**
   * @param max    Max number of nonces to keep in memory (LRU will evict older).
   * @param ttlMs  Time-to-live for each nonce; after this it can be reused.
   *               Pick a value ≥ your max timestamp skew + a small buffer.
   */
  constructor(max = 50_000, ttlMs = 6 * 60 * 1000) {
    this.cache = new LRUCache<string, true>({ max, ttl: ttlMs });
  }

  /**
   * Add `nonce` if not present; return false if it already exists.
   * This is the **only-once** decision point for replay protection.
   */
  addOnce(nonce: string): boolean {
    if (this.cache.has(nonce)) return false;
    this.cache.set(nonce, true);
    return true;
  }
}

/**
 * validateTimestamp
 * -----------------
 * Validate a UNIX timestamp (in **seconds**, as a 10-digit string) against an
 * allowed clock skew window.
 *
 * @param tsStr       Timestamp string (e.g., from header "x-timestamp").
 * @param maxSkewSec  Allowed absolute difference between now and `tsStr`.
 *
 * Returns:
 *  - true  → timestamp present, well-formed, and within skew window
 *  - false → missing / malformed / outside of allowed skew
 *
 * Notes:
 * - Use together with a **nonce** for robust replay defense.
 * - Ensure servers have NTP/time sync; choose `maxSkewSec` accordingly
 *   (common values: 120–300 seconds).
 */
export function validateTimestamp(tsStr: string | undefined, maxSkewSec: number): boolean {
  if (!tsStr || !/^\d{10}$/.test(tsStr)) return false; // require 10-digit UNIX seconds
  const ts = parseInt(tsStr, 10);
  const nowSec = Math.floor(Date.now() / 1000);
  return Math.abs(nowSec - ts) <= maxSkewSec;
}
