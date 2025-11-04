/**
 * Shape of an audit event emitted by the secure webhook.
 *
 * - `ts`:   ISO timestamp when the event was produced (server time).
 * - `rid`:  Correlation/request ID (returned to the caller via `x-request-id`).
 * - `ip`:   (Optional) Best-effort client IP after proxy hops.
 * - `profile`: Which security profile handled the request (e.g., "hmac", "jwks", "combo", "apikey").
 * - `outcome`: "accept" if the request passed validation, "reject" otherwise.
 * - `reason`:  (Optional) Short machine-readable rejection reason (e.g., "rate_limited", "bad_signature").
 */
export type AuditEvent = {
  ts: string;
  rid: string;
  ip?: string;
  profile: string;
  outcome: 'accept' | 'reject';
  reason?: string;
};

/**
 * Send an audit event to a remote HTTPS endpoint.
 *
 * Design notes:
 * - "Best-effort": intentionally swallows network/HTTP errors to avoid impacting the main request path.
 * - Uses native `fetch` when available (Node 18+). Falls back to `node-fetch` if missing.
 * - Sends a compact JSON body without request payload to avoid leaking sensitive data.
 * - Optional Bearer token can be provided for simple authentication at the audit endpoint.
 *
 * @param url   Destination URL (HTTPS hmac) that accepts JSON POSTs.
 * @param token Optional Bearer token to attach as `Authorization: Bearer <token>`.
 * @param ev    The audit event payload.
 */
export async function auditHttps(
  url: string,
  token: string | undefined,
  ev: AuditEvent,
): Promise<void> {
  try {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (token) headers['authorization'] = `Bearer ${token}`;

    // Prefer native fetch (Node 18+). If not present, lazily import node-fetch.
    const f: typeof fetch | undefined = (globalThis as any).fetch;
    const resp =
      (await (f
        ? f(url, { method: 'POST', headers, body: JSON.stringify(ev) })
        // Casts are to keep TS calm when mixing ESM/CJS interop and generic `any` responses.
        : (await import('node-fetch')).default(url as any, {
            method: 'POST',
            headers,
            body: JSON.stringify(ev),
          }) as any));

    // Consume body and ignore result. We intentionally do not throw here:
    // the audit path must not break the primary webhook flow.
    await resp?.text?.().catch(() => {});
  } catch {
    // Swallow all errors by design (best-effort auditing).
  }
}
