/**
 * Secure Webhook (2025) — n8n Trigger
 *
 * This trigger implements modern webhook hardening patterns:
 * - Content-Type allowlist + body size cap
 * - Per-IP rate limiting
 * - Replay protection (timestamp + nonce)
 * - HMAC over raw body (or extended base string) with dual-key rotation
 * - Optional IP allow/deny (combo profile)
 * - Optional JWT (JWKS) verification
 * - Optional mTLS verification via proxy headers
 * - Optional audit export (HTTPS), payload excluded
 *
 * It uses a small “state façade” (state.ts) to choose Redis vs. in-memory for
 * rate limiting and replay storage, keeping this file readable.
 */

import type { INodeType, IWebhookFunctions } from 'n8n-workflow';
import { randomUUID, timingSafeEqual } from 'crypto';
import { createRemoteJWKSet, jwtVerify } from 'jose';

import { NODE_DESCRIPTION } from './Webhook.const';
import { constantTimeEqHex } from '../../utils/ct';
import { getClientIp, ipMatchesAny } from '../../utils/ip';
import { isContentTypeAllowed, readRawBodyWithLimit } from '../../utils/body';
import { validateTimestamp } from '../../utils/replay';
import { extendedBaseString, hashBody, hmacHex } from '../../utils/signature';
import { checkMtlsHeaders } from '../../utils/mtls';
import { auditHttps } from '../../utils/audit';
import { rateHit, addNonceOnce } from '../../utils/state';

// constant-time string equality für beliebige UTF-8-Strings
function safeEq(a: string, b: string): boolean {
  const A = Buffer.from(a, 'utf8');
  const B = Buffer.from(b, 'utf8');
  if (A.length !== B.length) return false;
  try { return timingSafeEqual(A, B); } catch { return false; }
}

export class WebhookBase implements INodeType {
  description = NODE_DESCRIPTION;

  async webhook(this: IWebhookFunctions) {
    const req = this.getRequestObject();
    const res = this.getResponseObject();

    // -------------------------------------------------------------------------
    // 1) Read configuration (declared in Webhook.const.ts)
    // -------------------------------------------------------------------------
    const profile = this.getNodeParameter('profile', 0) as 'hmac'|'jwks'|'apikey'|'combo';
    const trustedProxyHops = this.getNodeParameter('trustedProxyHops', 0) as number;
    const bodyLimit = this.getNodeParameter('bodyLimit', 0) as number;
    const allowedCTs = (this.getNodeParameter('allowedContentTypes', 0) as string)
      .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    const rateMax = this.getNodeParameter('rateMax', 0) as number;

    const tsHeader = (this.getNodeParameter('tsHeader', 0) as string).toLowerCase();
    const nonceHeader = (this.getNodeParameter('nonceHeader', 0) as string).toLowerCase();
    const maxSkew = this.getNodeParameter('maxSkew', 0) as number;

    const sigHeader = (['hmac','combo'].includes(profile))
      ? (this.getNodeParameter('sigHeader', 0) as string).toLowerCase()
      : '';
    const signatureMode = (['hmac','combo'].includes(profile))
      ? (this.getNodeParameter('signatureMode', 0) as 'body'|'extended')
      : 'body';
    const requireStaticHeaderWithHmac = (['hmac','combo'].includes(profile))
      ? (this.getNodeParameter('requireStaticHeaderWithHmac', 0) as boolean)
      : false;
    const hmacAlgo = (['hmac','combo'].includes(profile))
      ? (this.getNodeParameter('hmacAlgo', 0) as 'sha256'|'sha512')
      : 'sha256';
    const previousSecret = (['hmac','combo'].includes(profile))
      ? ((this.getNodeParameter('previousSecret', 0) as string) || '')
      : '';
    const dualKeyWindowMin = (['hmac','combo'].includes(profile))
      ? (this.getNodeParameter('dualKeyWindowMin', 0) as number)
      : 0;

    const ipAllow = profile === 'combo'
      ? (this.getNodeParameter('ipAllow', 0) as string).split(',').map((s) => s.trim()).filter(Boolean)
      : [];
    const ipDeny = profile === 'combo'
      ? (this.getNodeParameter('ipDeny', 0) as string).split(',').map((s) => s.trim()).filter(Boolean)
      : [];

    const jwtIss = profile === 'jwks' ? (this.getNodeParameter('jwtIss', 0) as string) || undefined : undefined;
    const jwtAud = profile === 'jwks' ? (this.getNodeParameter('jwtAud', 0) as string) || undefined : undefined;
    const jwksCooldownMs = profile === 'jwks' ? (this.getNodeParameter('jwksCooldownMs', 0) as number) : 60_000;
    const jwksTimeoutMs = profile === 'jwks' ? (this.getNodeParameter('jwksTimeoutMs', 0) as number) : 3_000;

    const requireMtlsHeader = this.getNodeParameter('requireMtlsHeader', 0) as boolean;
    const mtlsVerifyHeader = this.getNodeParameter('mtlsVerifyHeader', 0) as string;
    const mtlsSubjectHeader = this.getNodeParameter('mtlsSubjectHeader', 0) as string;
    const mtlsSubjectAllow = (this.getNodeParameter('mtlsSubjectAllow', 0) as string) || '';

    const useRedis = this.getNodeParameter('useRedis', 0) as boolean;
    const redisUrl = (this.getNodeParameter('redisUrl', 0) as string) || '';
    const redisNs = (this.getNodeParameter('redisNs', 0) as string) || 'n8n:securewebhook:';

    const auditMode = this.getNodeParameter('auditMode', 0) as 'none'|'https';
    const auditUrl = (this.getNodeParameter('auditUrl', 0) as string) || '';
    const auditToken = (this.getNodeParameter('auditToken', 0) as string) || '';

    // -------------------------------------------------------------------------
    // 2) Input hygiene: Content-Type allowlist + body size cap
    // -------------------------------------------------------------------------
    if (!isContentTypeAllowed(req, allowedCTs)) {
      res.statusCode = 415;
      return { webhookResponse: { error: 'unsupported_content_type' } };
    }

    let raw: Buffer;
    try {
      raw = await readRawBodyWithLimit(req, bodyLimit);
    } catch {
      res.statusCode = 413;
      return { webhookResponse: { error: 'payload_too_large' } };
    }

    // -------------------------------------------------------------------------
    // 3) Abuse protection: per-IP rate limiting (60s window)
    // -------------------------------------------------------------------------
    // Roh-IP (kann leer/undefined sein, je nach Proxy-Setup)
    const ipRaw = getClientIp(req, trustedProxyHops);
    // Fallback-Kette: X-Real-IP → Socket-IP → 'unknown'
    const ipSafe =
      (ipRaw && ipRaw.trim()) ||
      (String(req.headers['x-real-ip'] || '').trim()) ||
      (req.socket?.remoteAddress ? String(req.socket.remoteAddress).trim() : '') ||
      'unknown';

    {
      const hit = await rateHit(useRedis, redisUrl, redisNs, ipSafe, 60_000, rateMax);
      if (!hit.allowed) {
        if (hit.retryAfterSec) res.setHeader('retry-after', hit.retryAfterSec);
        if (auditMode === 'https' && auditUrl) {
          await auditHttps(auditUrl, auditToken || undefined, {
            ts: new Date().toISOString(), rid: '', ip: ipSafe, profile, outcome: 'reject', reason: 'rate_limited',
          });
        }
        // Manuelle Antwort schreiben, danach n8n nichts mehr senden lassen
        res.statusCode = 429;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'rate_limited' }));
        // @ts-ignore
        return { noWebhookResponse: true };
      }
    }

    // -------------------------------------------------------------------------
    // 4) Replay protection: timestamp + nonce (one-time use)
    // -------------------------------------------------------------------------
    const tsStr = (req.headers[tsHeader] as string | undefined)?.trim();
    const nonce = (req.headers[nonceHeader] as string | undefined)?.trim();

    if (!validateTimestamp(tsStr, maxSkew)) {
      if (auditMode === 'https' && auditUrl) {
        await auditHttps(auditUrl, auditToken || undefined, {
          ts: new Date().toISOString(), rid: '', ip: ipSafe, profile, outcome: 'reject', reason: 'bad_or_missing_timestamp',
        });
      }
      res.statusCode = 401;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'bad_or_missing_timestamp' }));
      // @ts-ignore
      return { noWebhookResponse: true };
    }

    const replayOk = nonce
      ? await addNonceOnce(useRedis, redisUrl, redisNs, nonce, (maxSkew + 60) * 1000) // TTL ~ skew + small buffer
      : false;

    if (!replayOk) {
      if (auditMode === 'https' && auditUrl) {
        await auditHttps(auditUrl, auditToken || undefined, {
          ts: new Date().toISOString(), rid: '', ip: ipSafe, profile, outcome: 'reject', reason: 'replay_detected',
        });
      }
      res.statusCode = 401;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'replay_detected' }));
      // @ts-ignore
      return { noWebhookResponse: true };
    }

    // -------------------------------------------------------------------------
    // 5) Correlation ID for logs/tracing
    // -------------------------------------------------------------------------
    const rid = (req.headers['x-request-id'] as string) || randomUUID();
    res.setHeader('x-request-id', rid);

    // -------------------------------------------------------------------------
    // 6) Optional mTLS proof from reverse proxy (defense-in-depth)
    // -------------------------------------------------------------------------
    if (requireMtlsHeader) {
      const mtls = checkMtlsHeaders(req, mtlsVerifyHeader, mtlsSubjectHeader, mtlsSubjectAllow);
      if (!mtls.ok) {
        // erst auditieren (Fehler blockiert Response nicht)
        if (auditMode === 'https' && auditUrl) {
          try {
            await auditHttps(auditUrl, auditToken || undefined, {
              ts: new Date().toISOString(), rid, ip: ipSafe, profile, outcome: 'reject', reason: mtls.reason,
            });
          } catch { /* ignore audit errors */ }
        }
        // eigene Antwort schreiben, damit n8n KEIN 200 zurückschickt
        const body = JSON.stringify({ error: mtls.reason || 'mtls_failed' });
        try {
          res.statusCode = 401;
          res.setHeader('content-type', 'application/json; charset=utf-8');
          res.setHeader('content-length', Buffer.byteLength(body));
          res.end(body);
        } catch { /* ignore */ }
        // @ts-ignore
        return { noWebhookResponse: true };
      }
    }

    // -------------------------------------------------------------------------
    // 7) Optional IP policy (combo profile)
    // -------------------------------------------------------------------------
    if (profile === 'combo' && ipSafe !== 'unknown') {
      if (ipDeny.length && ipMatchesAny(ipSafe, ipDeny)) {
        res.statusCode = 403;
        if (auditMode === 'https' && auditUrl) {
          await auditHttps(auditUrl, auditToken || undefined, {
            ts: new Date().toISOString(), rid, ip: ipSafe, profile, outcome: 'reject', reason: 'ip_denied',
          });
        }
        return { webhookResponse: { error: 'ip_denied' } };
      }
      if (ipAllow.length && !ipMatchesAny(ipSafe, ipAllow)) {
        res.statusCode = 403;
        if (auditMode === 'https' && auditUrl) {
          await auditHttps(auditUrl, auditToken || undefined, {
            ts: new Date().toISOString(), rid, ip: ipSafe, profile, outcome: 'reject', reason: 'ip_not_allowed',
          });
        }
        return { webhookResponse: { error: 'ip_not_allowed' } };
      }
    }

    // Optional: statischer Header zusätzlich zu HMAC/COMBO
    if ((profile === 'hmac' || profile === 'combo') && requireStaticHeaderWithHmac) {
      const name = String(this.getNodeParameter('staticHeaderName', 0) as string).toLowerCase().trim();
      const expected = String(this.getNodeParameter('staticHeaderValue', 0) as string);
      const incoming = String((req.headers[name] as string | undefined) ?? '');
      if (!name || !expected || !incoming || incoming !== expected) {
        if (auditMode === 'https' && auditUrl) {
          await auditHttps(auditUrl, auditToken || undefined, {
            ts: new Date().toISOString(), rid: '', ip: ipSafe, profile, outcome: 'reject', reason: 'bad_static_header',
          });
        }
        res.statusCode = 401;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'bad_static_header' }));
        // @ts-ignore
        return { noWebhookResponse: true };
      }
    }

    // -------------------------------------------------------------------------
    // 8) Authentication per profile (HMAC/JWT/API Key)
    // -------------------------------------------------------------------------
    if (profile === 'hmac' || profile === 'combo') {
      // HMAC: expect header like "x-signature: sha256=<hex>"
      const sigRaw = (req.headers[sigHeader] as string | undefined) || '';
      const [algo, theirs] = sigRaw.split('=');

      if ((algo || '').toLowerCase() !== hmacAlgo) {
        res.statusCode = 401;
        if (auditMode === 'https' && auditUrl) {
          await auditHttps(auditUrl, auditToken || undefined, {
            ts: new Date().toISOString(), rid, ip: ipSafe, profile, outcome: 'reject', reason: 'bad_signature_algo',
          });
        }
        return { webhookResponse: { error: 'bad_signature_algo' } };
      }

      // Load current secret from n8n credentials
      const creds = (await this.getCredentials('hmacSharedSecretApi').catch(() => null)) as { secret?: string } | null;
      if (!creds?.secret) {
        res.statusCode = 500;
        return { webhookResponse: { error: 'server_misconfig' } };
      }

      // Build base string:
      // - body mode: raw body only (compatibility)
      // - extended mode: method + path + canonical query + ts + nonce + sha(body)
      const ts = tsStr!; // already validated
      const base = (signatureMode === 'extended')
        ? extendedBaseString(req.method || 'POST', req.url || '/', ts, nonce!, hashBody(raw, hmacAlgo))
        : (raw as unknown as string | Buffer);

      // Verify current secret
      const curHex = hmacHex(base, creds.secret, hmacAlgo);
      let ok = !!theirs && constantTimeEqHex(curHex, theirs);

      // If current fails and a previous secret exists, accept within the overlap window
      if (!ok && previousSecret) {
        const windowSec = Math.max(0, (dualKeyWindowMin || 0) * 60);
        const tsSec = parseInt(ts, 10);
        const nowSec = Math.floor(Date.now() / 1000);
        if (nowSec - tsSec <= windowSec) {
          const prevHex = hmacHex(base, previousSecret, hmacAlgo);
          ok = !!theirs && constantTimeEqHex(prevHex, theirs);
        }
      }

      if (!ok) {
        res.statusCode = 401;
        if (auditMode === 'https' && auditUrl) {
          await auditHttps(auditUrl, auditToken || undefined, {
            ts: new Date().toISOString(), rid, ip: ipSafe, profile, outcome: 'reject', reason: 'bad_signature',
          });
        }
        return { webhookResponse: { error: 'bad_signature' } };
      }
    } else if (profile === 'jwks') {
      // JWT (JWKS): verify Authorization: Bearer <token>
      const creds = (await this.getCredentials('jwtJwksApi').catch(() => null)) as { jwksUrl?: string } | null;
      if (!creds?.jwksUrl) {
        res.statusCode = 500;
        return { webhookResponse: { error: 'server_misconfig' } };
      }

      const auth = (req.headers['authorization'] as string | undefined) || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
      if (!token) {
        res.statusCode = 401;
        return { webhookResponse: { error: 'missing_bearer' } };
      }

      try {
        const JWKS = createRemoteJWKSet(new URL(creds.jwksUrl), {
          cooldownDuration: jwksCooldownMs,
          timeoutDuration: jwksTimeoutMs,
        });
        await jwtVerify(token, JWKS, { issuer: jwtIss, audience: jwtAud });
      } catch {
        res.statusCode = 401;
        if (auditMode === 'https' && auditUrl) {
          await auditHttps(auditUrl, auditToken || undefined, {
            ts: new Date().toISOString(), rid, ip: ipSafe, profile, outcome: 'reject', reason: 'invalid_token',
          });
        }
        return { webhookResponse: { error: 'invalid_token' } };
      }
    } else if (profile === 'apikey') {
      // Static API key in a header (least secure; good for internal)
      const creds = (await this.getCredentials('apiKeyHeaderApi').catch(() => null)) as {
        headerName?: string; value?: string
      } | null;
      if (!creds?.headerName || !creds?.value) {
        res.statusCode = 500;
        return { webhookResponse: { error: 'server_misconfig' } };
      }

      const headerKey = String(creds.headerName).toLowerCase().trim();
      const expected  = String(creds.value).trim();
      const incoming  = String((req.headers[headerKey] as string | undefined) ?? '').trim();

      if (!incoming || !safeEq(incoming, expected)) {
        res.statusCode = 401;
        if (auditMode === 'https' && auditUrl) {
          await auditHttps(auditUrl, auditToken || undefined, {
            ts: new Date().toISOString(), rid, ip: ipSafe, profile, outcome: 'reject', reason: 'bad_api_key',
          });
        }
        return { webhookResponse: { error: 'bad_api_key' } };
      }
    }

    // -------------------------------------------------------------------------
    // 9) Success — emit payload + small meta (headers are included for downstream)
    //    Note: we put meta into JSON (NOT into INodeExecutionData.metadata).
    // -------------------------------------------------------------------------
    const parsed = this.getBodyData();
    const out = {
      _secureMeta: { requestId: rid, ip: ipSafe, profile, headers: req.headers as Record<string,string> },
      payload: parsed,
    };

    if (auditMode === 'https' && auditUrl) {
      await auditHttps(auditUrl, auditToken || undefined, {
        ts: new Date().toISOString(), rid, ip: ipSafe, profile, outcome: 'accept',
      });
    }

    return {
      workflowData: [[{ json: out, binary: {}, pairedItem: { item: 0 } }]],
      webhookResponse: { ok: true, requestId: rid, receivedAt: new Date().toISOString() },
    };
  }
}
