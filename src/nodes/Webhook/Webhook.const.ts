import type { INodeTypeDescription } from 'n8n-workflow';

export const NODE_DESCRIPTION: INodeTypeDescription = {
  displayName: 'Secure Webhook',
  name: 'prokodoSecureWebhook',
  group: ['trigger'],
  version: 1,
  icon: 'file:prokodo_icon.png',
  iconColor: 'blue',
  description:
    'Secure webhook trigger with HMAC/JWT auth, replay protection, IP filtering, and per-IP rate limiting. Defaults are safe for public endpoints.',
  defaults: { name: 'Secure Webhook' },
  inputs: [],
  outputs: ['main'],

  // Credentials used by the different profiles
  credentials: [
    { name: 'hmacSharedSecretApi', required: false },
    { name: 'jwtJwksApi', required: false },
    { name: 'apiKeyHeaderApi', required: false },
  ],

  // Trigger’s HTTP interface
  webhooks: [
    {
      name: 'default',
      httpMethod: 'POST',
      responseMode: 'onReceived',
      path: '={{ $parameter["path"] }}',
      isFullPath: true,
    },
  ],

  properties: [
    // --- Core profile selection ------------------------------------------------
    {
      displayName: 'Security Profile',
      name: 'profile',
      type: 'options',
      default: 'hmac',
      description:
        'Choose the auth/protection profile. “HMAC” is a secure default for most public webhooks. ' +
        '“JWT (JWKS)” fits enterprise/IdP (Auth0/Okta/OIDC). “API Key” is simplest but least robust. ' +
        '“Combo” extends HMAC with IP allow/deny (CIDR).',
      options: [
        {
          name: 'HMAC (Timestamp + Nonce)',
          value: 'hmac',
          description:
            'Best default: HMAC signature over raw body (or Extended mode) + replay protection (timestamp + nonce).',
        },
        {
          name: 'JWT (JWKS)',
          value: 'jwks',
          description:
            'Verifies Authorization: Bearer <JWT> against a JWKS URL (Auth0/Okta/OIDC). Optional issuer/audience checks.',
        },
        {
          name: 'Simple API Key',
          value: 'apikey',
          description:
            'Checks a static API key in a header. Easy but recommended only for internal/trusted clients.',
        },
        {
          name: 'Combo (HMAC + IP allowlist)',
          value: 'combo',
          description:
            'Same as HMAC, plus IP allow/deny (CIDR) for extra hardening (e.g., partner VPNs).',
        },
      ],
    },

    // --- Webhook path ----------------------------------------------------------
    {
      displayName: 'Webhook Path',
      name: 'path',
      type: 'string',
      default: 'secure',
      placeholder: 'secure',
      description:
        'Unique webhook path segment(s) without a leading slash. ' +
        'Examples: "secure", "hooks/prokodo/secure". Must be unique across active workflows.',
    },

    // --- Shared safety controls (kept minimal; safe defaults) -----------------
    {
      displayName: 'Trusted Proxy Hops',
      name: 'trustedProxyHops',
      type: 'number',
      default: 2,
      description:
        'Number of **trusted proxies** in front of n8n (e.g., Cloudflare + Nginx = 2). ' +
        'Used to correctly extract the client IP from “X-Forwarded-For”. ' +
        '0 = ignore XFF and use the socket IP directly.',
    },
    {
      displayName: 'Max Body (bytes)',
      name: 'bodyLimit',
      type: 'number',
      default: 1_048_576,
      description:
        'Maximum allowed raw body size in bytes. Requests over this limit are rejected with 413. ' +
        'Default: 1 MB. Note: Compressed bodies should be decompressed **upstream**.',
    },
    {
      displayName: 'Allowed Content-Types',
      name: 'allowedContentTypes',
      type: 'string',
      default: 'application/json,application/x-www-form-urlencoded',
      description:
        'Comma-separated allowlist of content types. The header **must** be present, otherwise 415. ' +
        'Examples: "application/json", "application/x-www-form-urlencoded".',
    },
    {
      displayName: 'Rate Limit / Minute (per IP)',
      name: 'rateMax',
      type: 'number',
      default: 120,
      description:
        'Maximum requests per IP every 60 seconds. With Redis (optional) it’s cluster-safe, otherwise per-process. ' +
        'On exceed: 429 + Retry-After.',
    },

    // --- Replay protection -----------------------------------------------------
    {
      displayName: 'Timestamp Header',
      name: 'tsHeader',
      type: 'string',
      default: 'x-timestamp',
      description:
        'Header with UNIX time in **seconds** (10 digits). Example: x-timestamp: 1730611200. ' +
        'Used together with a nonce for replay defense.',
    },
    {
      displayName: 'Nonce Header',
      name: 'nonceHeader',
      type: 'string',
      default: 'x-nonce',
      description:
        'One-time, unpredictable value per request (e.g., UUID v4 or 16–32 bytes hex). ' +
        'Is locked for roughly “Max Skew” duration (plus small buffer).',
    },
    {
      displayName: 'Max Skew (seconds)',
      name: 'maxSkew',
      type: 'number',
      default: 300,
      description:
        'Allowed clock skew between client and server. ' +
        'Recommendation: 120–300 s. Too large weakens replay defense; too small causes false positives.',
    },

    // --- HMAC options (hmac/combo) -------------------------------------------
    {
      displayName: 'HMAC Signature Header',
      name: 'sigHeader',
      type: 'string',
      default: 'x-signature',
      description:
        'Header name for the HMAC signature, e.g., "x-signature: sha256=<hex>". ' +
        'The algorithm prefix must match the selected HMAC algorithm.',
      displayOptions: { show: { profile: ['hmac', 'combo'] } },
    },
    {
      displayName: 'HMAC Algorithm',
      name: 'hmacAlgo',
      type: 'options',
      default: 'sha256',
      description:
        'HMAC hash algorithm. SHA256 is fast and sufficient; SHA512 is stronger but larger. ' +
        'Client and server must use the same algorithm.',
      options: [
        { name: 'SHA256', value: 'sha256' },
        { name: 'SHA512', value: 'sha512' },
      ],
      displayOptions: { show: { profile: ['hmac', 'combo'] } },
    },

    // --- IP policies (combo only) ---------------------------------------------
    {
      displayName: 'IP Allow (CIDR, comma-separated)',
      name: 'ipAllow',
      type: 'string',
      default: '',
      description:
        'Only allow these networks/IPs (CIDR), e.g., "203.0.113.0/24,2001:db8::/32,198.51.100.10/32". ' +
        'Leave empty to allow all. Checked **after** deny.',
      displayOptions: { show: { profile: ['combo'] } },
    },
    {
      displayName: 'IP Deny (CIDR, comma-separated)',
      name: 'ipDeny',
      type: 'string',
      default: '',
      description:
        'Block these networks/IPs (CIDR). Deny applies **before** allow. ' +
        'Example: "0.0.0.0/0" blocks all IPv4 (testing only).',
      displayOptions: { show: { profile: ['combo'] } },
    },

    // --- Optional: additional static header alongside HMAC/COMBO --------------
    {
      displayName: 'Require Additional Static Header',
      name: 'requireStaticHeaderWithHmac',
      type: 'boolean',
      default: false,
      description:
        'Enforce a static header/value in addition to HMAC (defense-in-depth).',
      displayOptions: { show: { profile: ['hmac', 'combo'] } },
    },
    {
      displayName: 'Static Header Name',
      name: 'staticHeaderName',
      type: 'string',
      default: 'x-api-key',
      description: 'Header name that must be present in addition to HMAC.',
      displayOptions: { show: { profile: ['hmac', 'combo'], requireStaticHeaderWithHmac: [true] } },
    },
    {
      displayName: 'Static Header Value',
      name: 'staticHeaderValue',
      type: 'string',
      typeOptions: { password: true },
      default: '',
      description: 'Expected header value (plaintext/secret).',
      displayOptions: { show: { profile: ['hmac', 'combo'], requireStaticHeaderWithHmac: [true] } },
    },

    // --- JWT (JWKS) options ----------------------------------------------------
    {
      displayName: 'JWT: Expected Issuer (optional)',
      name: 'jwtIss',
      type: 'string',
      default: '',
      description:
        'Expected "iss" value in the JWT (e.g., https://your-tenant.auth0.com/). ' +
        'Leave empty to allow any issuer (not recommended).',
      displayOptions: { show: { profile: ['jwks'] } },
    },
    {
      displayName: 'JWT: Audience (optional)',
      name: 'jwtAud',
      type: 'string',
      default: '',
      description:
        'Expected "aud" value in the JWT (your API identity). ' +
        'Leave empty to allow any audience (not recommended).',
      displayOptions: { show: { profile: ['jwks'] } },
    },

    // --- Help text for users ---------------------------------------------------
    {
      displayName: 'How to Use (Read-only)',
      name: 'help',
      type: 'hidden',
      default: '',
      description:
        'HMAC: Send "x-timestamp", "x-nonce", "x-signature" (e.g., sha256=<hex(HMAC(body))>). ' +
        'Extended mode additionally signs method, path, and query. ' +
        'JWT: Send "Authorization: Bearer <token>". ' +
        'API Key: Send the configured header (e.g., "x-api-key").',
    },

    // --- Enterprise: HMAC extras ----------------------------------------------
    {
      displayName: 'Signature Mode',
      name: 'signatureMode',
      type: 'options',
      default: 'body',
      description:
        '"Body only" signs the raw body (compatible but less strict). ' +
        '"Extended" signs **method, path, sorted query, timestamp, nonce, and body hash** — stronger against tampering.',
      options: [
        { name: 'Body only (compatible)', value: 'body' },
        { name: 'Extended (Method+Path+Query+Body)', value: 'extended' },
      ],
      displayOptions: { show: { profile: ['hmac', 'combo'] } },
    },
    {
      displayName: 'Dual-Key Rotation: Previous Secret',
      name: 'previousSecret',
      type: 'string',
      typeOptions: { password: true },
      default: '',
      description:
        'Optional predecessor secret for rolling key rotation. ' +
        'Accepted only within the “Dual-Key Window” below.',
      displayOptions: { show: { profile: ['hmac', 'combo'] } },
    },
    {
      displayName: 'Dual-Key Window (minutes)',
      name: 'dualKeyWindowMin',
      type: 'number',
      default: 60,
      description:
        'Overlap window for key rotation. Within this window, the previous secret is accepted. ' +
        'Recommendation: keep short (e.g., 15–120 min).',
      displayOptions: { show: { profile: ['hmac', 'combo'] } },
    },

    // --- Enterprise: Redis (HA) -----------------------------------------------
    {
      displayName: 'Enable Redis (Replay & Rate)',
      name: 'useRedis',
      type: 'boolean',
      default: false,
      description:
        'Enables Redis for replay protection (nonce) and rate limiting (Lua, fixed window). ' +
        'Recommended for HA/cluster. If “false”, in-memory fallbacks are used.',
    },
    {
      displayName: 'Redis URL',
      name: 'redisUrl',
      type: 'string',
      default: 'redis://localhost:6379',
      description:
        'Connection URL to Redis (redis:// or rediss:// for TLS). ' +
        'Example: rediss://user:pass@redis.example.com:6380',
      displayOptions: { show: { useRedis: [true] } },
    },
    {
      displayName: 'Redis Namespace',
      name: 'redisNs',
      type: 'string',
      default: 'n8n:securewebhook:',
      description:
        'Key namespace prefix for Redis. Ideally end with a colon (e.g., "n8n:securewebhook:").',
      displayOptions: { show: { useRedis: [true] } },
    },

    // --- Enterprise: JWKS robustness ------------------------------------------
    {
      displayName: 'JWKS Cooldown (ms)',
      name: 'jwksCooldownMs',
      type: 'number',
      default: 60000,
      description:
        'Minimum interval between JWKS fetches (cache/cooldown). ' +
        'Higher = less network load but slower key rotation.',
      displayOptions: { show: { profile: ['jwks'] } },
    },
    {
      displayName: 'JWKS Fetch Timeout (ms)',
      name: 'jwksTimeoutMs',
      type: 'number',
      default: 3000,
      description:
        'Timeout for retrieving JWKS keys. ' +
        'Too short may cause false alarms under network latency.',
      displayOptions: { show: { profile: ['jwks'] } },
    },

    // --- Enterprise: mTLS behind proxy ----------------------------------------
    {
      displayName: 'Require mTLS (check proxy headers)',
      name: 'requireMtlsHeader',
      type: 'boolean',
      default: false,
      description:
        'Requires proof from the upstream proxy (e.g., Nginx/Envoy) that mTLS succeeded. ' +
        'Validates headers like "x-ssl-client-verify: SUCCESS" and optional subject matches.',
    },
    {
      displayName: 'mTLS Verify Header',
      name: 'mtlsVerifyHeader',
      type: 'string',
      default: 'x-ssl-client-verify',
      description:
        'Header name the proxy sets on successful mTLS. ' +
        'Default: "x-ssl-client-verify" with value "SUCCESS".',
      displayOptions: { show: { requireMtlsHeader: [true] } },
    },
    {
      displayName: 'mTLS Subject Header (optional)',
      name: 'mtlsSubjectHeader',
      type: 'string',
      default: 'x-ssl-client-dn',
      description:
        'Header containing the Distinguished Name (DN) of the client certificate, e.g., "CN=partner.example". ' +
        'Can be restricted via regex (next field).',
      displayOptions: { show: { requireMtlsHeader: [true] } },
    },
    {
      displayName: 'Subject Allow Regex (optional)',
      name: 'mtlsSubjectAllow',
      type: 'string',
      default: '',
      description:
        'Regex that the DN must satisfy, e.g., "^CN=partner\\.". ' +
        'On regex errors, the check **fails closed**.',
      displayOptions: { show: { requireMtlsHeader: [true] } },
    },

    // --- Enterprise: Audit export ---------------------------------------------
    {
      displayName: 'Audit Export',
      name: 'auditMode',
      type: 'options',
      default: 'none',
      description:
        'Controls optional export of **metadata** (without payload) to an HTTPS endpoint. ' +
        '“HTTPS POST” sends events like accept/reject including reason.',
      options: [
        { name: 'None', value: 'none' },
        { name: 'HTTPS POST', value: 'https' },
      ],
    },
    {
      displayName: 'Audit Endpoint URL',
      name: 'auditUrl',
      type: 'string',
      default: '',
      description:
        'Target URL for audit export (HTTPS, expects JSON POST). ' +
        'Only relevant if “Audit Export” = HTTPS POST.',
      displayOptions: { show: { auditMode: ['https'] } },
    },
    {
      displayName: 'Audit Bearer Token (optional)',
      name: 'auditToken',
      type: 'string',
      typeOptions: { password: true },
      default: '',
      description:
        'Optional bearer token for the audit endpoint. ' +
        'Sent as "Authorization: Bearer <token>".',
      displayOptions: { show: { auditMode: ['https'] } },
    },
  ],
};
