export { createDefaultCognitoAuthAdapter as createCognitoAuthAdapter } from './createDefaultCognitoAuthAdapter.js';
export { confirmCognitoPasswordResetAsync } from './features/auth/adapters/cognito/confirmCognitoPasswordResetAsync.js';
export { confirmCognitoSignUpAsync } from './features/auth/adapters/cognito/confirmCognitoSignUpAsync.js';
export type { CognitoAuthAdapter } from './features/auth/adapters/cognito/createCognitoAuthAdapter.js';
export type {
  CognitoAuthConfig,
  CognitoAuthorizationAttempt,
  CognitoAuthorizationAttemptStore,
  CognitoJwtVerifier,
  CognitoNativeAuthConfig,
  CognitoOAuthValues,
  CognitoPasswordResetCompletionInput,
  CognitoPublicConfig,
  CognitoSessionStore,
  CognitoSignUpConfirmationInput,
  CognitoVerifiedClaims,
} from './types/cognito.js';
