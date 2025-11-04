import type { INodeTypeDescription } from 'n8n-workflow';
import { WebhookBase as BaseWebhook } from './Webhook.base';
import { NODE_DESCRIPTION as BASE } from './Webhook.const';

function variant(base: INodeTypeDescription): INodeTypeDescription {
  return {
    ...base,
    name: 'prokodoSecureWebhookJwks',
    displayName: 'Secure Webhook (JWT/JWKS)',
    credentials: [{ name: 'jwtJwksApi', required: true }],
    properties: base.properties.map((p) =>
      p.name === 'profile' ? { ...p, type: 'hidden', default: 'jwks' } : p,
    ),
  };
}

export const NODE_DESCRIPTION_JWKS: INodeTypeDescription = variant(BASE);

export class WebhookJwks extends BaseWebhook {
  description = NODE_DESCRIPTION_JWKS;
}