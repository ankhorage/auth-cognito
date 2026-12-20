import type { CognitoAuthAdapter } from './features/auth/adapters/cognito/createCognitoAuthAdapter.js';
import { createCognitoAuthAdapter as createInjectedCognitoAuthAdapter } from './features/auth/adapters/cognito/createCognitoAuthAdapter.js';
import type { CognitoNativeAuthConfig } from './types/cognito.js';

export type { CognitoAuthAdapter } from './features/auth/adapters/cognito/createCognitoAuthAdapter.js';

/*** Compose Cognito for a native host with explicitly injected JWT and OAuth cryptographic capabilities. */
export function createCognitoAuthAdapter(config: CognitoNativeAuthConfig): CognitoAuthAdapter {
  return createInjectedCognitoAuthAdapter(config);
}
export type {
  CognitoAuthorizationAttempt,
  CognitoAuthorizationAttemptStore,
  CognitoJwtVerifier,
  CognitoNativeAuthConfig,
  CognitoOAuthValues,
  CognitoPublicConfig,
  CognitoSessionStore,
  CognitoVerifiedClaims,
} from './types/cognito.js';
