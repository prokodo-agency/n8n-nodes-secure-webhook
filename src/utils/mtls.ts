/**
 * Strict mTLS header check:
 * - Requires subject header when `allowRegex` is provided.
 * - Trims whitespace; still fails closed on regex errors.
 */
export function checkMtlsHeaders(
  req: any,
  verifyHeader = 'x-ssl-client-verify',
  subjectHeader = 'x-ssl-client-dn',
  allowRegex?: string,
): { ok: boolean; reason?: string } {
  const v = String(req.headers?.[verifyHeader] ?? '').trim().toUpperCase();
  if (v !== 'SUCCESS') return { ok: false, reason: 'mtls_verify_failed' };

  if (allowRegex) {
    const dn = String(req.headers?.[subjectHeader] ?? '').trim();
    if (!dn) return { ok: false, reason: 'mtls_subject_missing' };
    try {
      const rx = new RegExp(allowRegex);
      if (!rx.test(dn)) return { ok: false, reason: 'mtls_subject_blocked' };
    } catch {
      return { ok: false, reason: 'mtls_subject_regex_error' };
    }
  }
  return { ok: true };
}
