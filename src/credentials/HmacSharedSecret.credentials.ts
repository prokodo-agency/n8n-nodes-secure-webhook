import { ICredentialType, INodeProperties, Icon } from 'n8n-workflow';

export class HmacSharedSecret implements ICredentialType {
  name = 'hmacSharedSecretApi';
  displayName = 'HMAC Shared Secret';
  documentationUrl = 'https://datatracker.ietf.org/doc/html/rfc2104';
  icon = { light: 'file:prokodo_icon.png', dark: 'file:prokodo_icon.png' } as Icon;

  properties: INodeProperties[] = [
    {
      displayName: 'Secret',
      name: 'secret',
      type: 'string',
      typeOptions: { password: true },
      default: '',
      placeholder: 'paste-your-hmac-secret',
      description:
        'Shared secret used to compute/verify the HMAC signature. Rotate regularly. Combine with Dual-Key Window in the node.',
    },
  ];
}
