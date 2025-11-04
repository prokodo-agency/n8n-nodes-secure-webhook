import type { INodeTypeDescription } from 'n8n-workflow';
import { WebhookBase as BaseWebhook } from './Webhook.base';
import { NODE_DESCRIPTION as BASE } from './Webhook.const';

function variant(base: INodeTypeDescription): INodeTypeDescription {
  return {
    ...base,
    name: 'prokodoSecureWebhookCombo',
    displayName: 'Secure Webhook (HMAC Combo)',
    credentials: [{ name: 'hmacSharedSecretApi', required: true }],
    properties: base.properties.map((p) =>
      p.name === 'profile' ? { ...p, type: 'hidden', default: 'combo' } : p,
    ),
  };
}

export const NODE_DESCRIPTION_COMBO: INodeTypeDescription = variant(BASE);

export class WebhookCombo extends BaseWebhook {
  description = NODE_DESCRIPTION_COMBO;
}