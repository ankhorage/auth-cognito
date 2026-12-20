import { createCognitoAuthAdapter as createInjectedCognitoAuthAdapter } from './features/auth/adapters/cognito/createCognitoAuthAdapter.js';
import { createCognitoJwtVerifier } from './features/auth/adapters/cognito/createCognitoJwtVerifier.js';
import { createCognitoOAuthValues } from './features/auth/adapters/cognito/createCognitoOAuthValues.js';
import type { CognitoAuthConfig } from './types/cognito.js';

/*** Compose the standard Node or browser Cognito adapter with its default secure host capabilities. */
export function createDefaultCognitoAuthAdapter(config: CognitoAuthConfig) {
  return createInjectedCognitoAuthAdapter({
    ...config,
    verifyJwt:
      config.verifyJwt ??
      createCognitoJwtVerifier(config.public.userPoolId, config.public.clientId),
    oauthValues: config.oauthValues ?? createCognitoOAuthValues(),
    createAttemptId: config.createAttemptId ?? (() => crypto.randomUUID()),
  });
}
