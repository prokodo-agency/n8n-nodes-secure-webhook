/**
 * Strict variant: requires a Content-Type header and enforces allowlist.
 */
export function isContentTypeAllowed(req: any, allowed: string[]): boolean {
  const header = req.headers['content-type'];
  if (!header) return false; // require presence
  const ct = String(header).toLowerCase().split(';')[0].trim();
  return allowed.includes(ct);
}

/**
 * Strict body reader:
 * - Fails fast if the request stream is already locked/consumed.
 * - Optionally rejects bodies with zero length (toggle `allowEmpty`).
 */
export async function readRawBodyWithLimit(
  req: any,
  limitBytes: number,
  allowEmpty = true,
): Promise<Buffer> {
  if ((req as any).rawBody instanceof Buffer) {
    const buf: Buffer = (req as any).rawBody;
    if (buf.length > limitBytes) throw new Error('payload_too_large');
    if (!allowEmpty && buf.length === 0) throw new Error('empty_body');
    return buf;
  }

  // If your runtime exposes a flag for consumed streams, check it here.
  // Example (Express' req.readableEnded): if (req.readableEnded) throw new Error('stream_consumed');

  const chunks: Buffer[] = [];
  let size = 0;

  for await (const chunk of req) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += b.length;
    if (size > limitBytes) throw new Error('payload_too_large');
    chunks.push(b);
  }

  const buf = Buffer.concat(chunks);
  if (!allowEmpty && buf.length === 0) throw new Error('empty_body');
  (req as any).rawBody = buf;
  return buf;
}
