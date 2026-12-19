import type { AuthSession } from '@ankhorage/contracts/auth';

import type { CognitoAuthConfig, CognitoJwtVerifier } from '../../../../types/cognito.js';

/*** Verify a refreshed Cognito access token and retain its rotated-or-retained refresh credential. */
export async function resolveCognitoProtectedSessionAsync(
  config: CognitoAuthConfig,
  verifyJwt: CognitoJwtVerifier,
  tokens: {
    readonly AccessToken?: string;
    readonly ExpiresIn?: number;
    readonly RefreshToken?: string;
    readonly TokenType?: string;
  },
  credential: { readonly refreshToken: string },
): Promise<AuthSession | null> {
  if (!tokens.AccessToken || !tokens.ExpiresIn || tokens.ExpiresIn <= 0) return null;
  const claims = await verifyJwt(tokens.AccessToken, 'access');
  if (!claims.sub) return null;
  return {
    accessToken: tokens.AccessToken,
    expiresAt: (config.now ?? Date.now)() + tokens.ExpiresIn * 1000,
    refreshToken: tokens.RefreshToken ?? credential.refreshToken,
    tokenType: tokens.TokenType ?? 'Bearer',
    user: { id: claims.sub },
  };
}
