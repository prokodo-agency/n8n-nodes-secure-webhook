import { ICredentialType, INodeProperties, Icon } from 'n8n-workflow';

export class JwtJwks implements ICredentialType {
  name = 'jwtJwksApi';
  displayName = 'JWT (JWKS)';
  documentationUrl = 'https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata';
  icon = { light: 'file:prokodo_icon.png', dark: 'file:prokodo_icon.png' } as Icon;

  properties: INodeProperties[] = [
    {
      displayName: 'JWKS URL',
      name: 'jwksUrl',
      type: 'string',
      default: '',
      placeholder: 'https://YOUR_DOMAIN/.well-known/jwks.json',
      description:
        'Public JWKS endpoint of your IdP (Auth0/Okta/Keycloak/OIDC). The node caches keys with the configured cooldown.',
    },
  ];
}
