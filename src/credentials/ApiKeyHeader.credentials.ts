import { ICredentialType, INodeProperties, Icon } from 'n8n-workflow';

export class ApiKeyHeader implements ICredentialType {
  /** MUST match what the node references via this.getCredentials('<name>') */
  name = 'apiKeyHeaderApi';
  displayName = 'API Key (Header)';
  documentationUrl = 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers';
  icon = { light: 'file:prokodo_icon.png', dark: 'file:prokodo_icon.png' } as Icon;

  properties: INodeProperties[] = [
    {
      displayName: 'Header Name',
      name: 'headerName',
      type: 'string',
      default: 'x-api-key',
      placeholder: 'x-api-key',
      description: 'HTTP header that will carry the static API key.',
    },
    {
      displayName: 'Value',
      name: 'value',
      type: 'string',
      typeOptions: { password: true },
      default: '',
      placeholder: 'your-secret-key',
      description: 'Static API key value to expect from clients.',
    },
  ];
}
