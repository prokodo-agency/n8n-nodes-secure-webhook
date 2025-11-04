import type { INodeTypeDescription } from 'n8n-workflow';
import { WebhookBase as BaseWebhook } from './Webhook.base';
import { NODE_DESCRIPTION as BASE } from './Webhook.const';

function variant(
  base: INodeTypeDescription,
  hiddenProfile: 'apikey',
  creds: INodeTypeDescription['credentials'],
  name: string,
  displayName: string,
): INodeTypeDescription {
  return {
    ...base,
    name,
    displayName,
    credentials: creds,
    properties: base.properties.map((p) =>
      p.name === 'profile' ? { ...p, type: 'hidden', default: hiddenProfile } : p,
    ),
  };
}

export const NODE_DESCRIPTION_APIKEY: INodeTypeDescription = variant(
  BASE,
  'apikey',
  [{ name: 'apiKeyHeaderApi', required: true }],
  'prokodoSecureWebhookApiKey',
  'Secure Webhook (API Key)',
);

export class WebhookApiKey extends BaseWebhook {
  description = NODE_DESCRIPTION_APIKEY;
}