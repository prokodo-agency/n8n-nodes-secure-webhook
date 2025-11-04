import type { INodeTypeDescription } from 'n8n-workflow';
import { WebhookBase as BaseWebhook } from './Webhook.base';
import { NODE_DESCRIPTION as BASE } from './Webhook.const';

function variant(base: INodeTypeDescription): INodeTypeDescription {
  return {
    ...base,
    name: 'prokodoSecureWebhookHmac',
    displayName: 'Secure Webhook (HMAC)',
    credentials: [{ name: 'hmacSharedSecretApi', required: true }],
    properties: base.properties.map((p) =>
      p.name === 'profile' ? { ...p, type: 'hidden', default: 'hmac' } : p,
    ),
  };
}

export const NODE_DESCRIPTION_HMAC: INodeTypeDescription = variant(BASE);

export class WebhookHmac extends BaseWebhook {
  description = NODE_DESCRIPTION_HMAC;
}