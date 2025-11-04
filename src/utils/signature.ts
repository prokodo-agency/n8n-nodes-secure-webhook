import { createHash, createHmac } from 'crypto';

export type SigAlgo = 'sha256' | 'sha512';

/**
 * hashBody
 * --------
 * Compute a lowercase-hex digest of the raw request body.
 *
 * Why:
 *  - For the "extended" signature mode you want to sign a stable representation
 *    of the body. Hashing the raw bytes (before JSON parsing) avoids any issues
 *    with whitespace, key order, or encoding differences.
 *
 * @param buf  Raw body bytes (exactly what arrived on the wire).
 * @param algo Hash algorithm ('sha256' default, 'sha512' optional).
 */
export function hashBody(buf: Buffer, algo: SigAlgo = 'sha256'): string {
  return createHash(algo).update(buf).digest('hex');
}

/**
 * canonicalizeQuery
 * -----------------
 * Canonicalize the query string for signing:
 *  1) Parse the query parameters.
 *  2) Sort by key (ASCII/localeCompare).
 *  3) Percent-encode keys and values.
 *  4) Join as "k=v&k2=v2" (no leading '?').
 *
 * Notes:
 *  - We feed a **dummy origin** to URL() because `req.url` is path+query only.
 *  - Duplicate keys: URLSearchParams preserves order of appearance. If you need
 *    a stricter policy (e.g., sort also by value, or merge dups), adjust here.
 *  - Spaces are encoded as `%20` (not '+') since we use encodeURIComponent.
 *
 * @param rawUrl The request URL path (with query), e.g. "/hook?a=1&b=2".
 */
export function canonicalizeQuery(rawUrl: string): string {
  // `rawUrl` is a path+query; attach a dummy origin to make URL() happy.
  const u = new URL(rawUrl, 'http://dummy.local');
  const params = Array.from(u.searchParams.entries()).sort(([a], [b]) => a.localeCompare(b));
  return params
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
}

/**
 * extendedBaseString
 * ------------------
 * Build the canonical "base string" for HMAC signing (extended mode).
 *
 * Format (newline-delimited):
 *   METHOD_UPPER
 *   PATHNAME
 *   CANONICAL_QUERY   (empty string if no query)
 *   TIMESTAMP_UNIX    (as string)
 *   NONCE
 *   BODY_HASH_HEX     (sha256/sha512 over raw body bytes)
 *
 * Example:
 *   POST
 *   /webhook
 *   a=1&b=two
 *   1700001234
 *   8b0f4c...
 *   9f86d081884c7d659a2fe...
 *
 * Notes:
 *  - `rawUrl` should be exactly what the server saw (path+query) to avoid
 *    signature drift behind proxies or rewrites.
 *  - Method is uppercased to be case-insensitive.
 *  - This scheme defends against request smuggling of query params and
 *    method/path tampering, not just body changes.
 */
export function extendedBaseString(
  method: string,
  rawUrl: string,
  ts: string,
  nonce: string,
  bodyHashHex: string,
): string {
  const u = new URL(rawUrl, 'http://dummy.local');
  const path = u.pathname;
  const q = canonicalizeQuery(rawUrl);
  return `${method.toUpperCase()}\n${path}\n${q}\n${ts}\n${nonce}\n${bodyHashHex}`;
}

/**
 * hmacHex
 * -------
 * Produce a lowercase-hex HMAC over `input` with the given secret and algorithm.
 *
 * Tips:
 *  - Compare the resulting hex using a constant-time comparator (e.g., your
 *    `constantTimeEqHex`) to avoid timing side channels.
 *  - For key rotation, compute HMAC with the current secret; if it fails and a
 *    previous secret exists, allow within a short overlap window.
 */
export function hmacHex(input: string | Buffer, secret: string, algo: SigAlgo): string {
  return createHmac(algo, secret).update(input).digest('hex');
}
