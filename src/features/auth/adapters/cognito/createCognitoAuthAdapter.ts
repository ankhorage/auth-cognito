import type {
  AuthPort,
  CreateProtectedClientSessionLifecycle,
  ProtectedClientSessionLifecyclePort,
} from '@ankhorage/auth';
import type {
  AuthResult,
  AuthSession,
  AuthUser,
  PasswordResetInput,
  SignInInput,
  SignOutInput,
  SignUpInput,
} from '@ankhorage/contracts/auth';
import type { AuthenticationResultType } from '@aws-sdk/client-cognito-identity-provider';
import {
  ForgotPasswordCommand,
  GetTokensFromRefreshTokenCommand,
  GlobalSignOutCommand,
  InitiateAuthCommand,
  RevokeTokenCommand,
  SignUpCommand,
} from '@aws-sdk/client-cognito-identity-provider';

import type { CognitoAuthConfig, CognitoJwtVerifier } from '../../../../types/cognito.js';
import { cognitoAuthFailure } from './cognitoAuthFailure.js';
import { createCognitoOAuthHandlers } from './createCognitoOAuthHandlers.js';
import { createCognitoProtectedClientSessionLifecycle } from './createCognitoProtectedClientSessionLifecycle.js';
import { createCognitoSessionContext } from './createCognitoSessionContext.js';

export type CognitoAuthAdapter = AuthPort & {
  readonly createProtectedClientSessionLifecycle?: CreateProtectedClientSessionLifecycle;
  readonly protectedClientSession?: ProtectedClientSessionLifecyclePort;
};

/*** Implement the portable AuthPort through host-owned Cognito verification and cryptographic boundaries. */
export function createCognitoAuthAdapter(config: CognitoAuthConfig): CognitoAuthAdapter {
  if (!config.public.clientId || !config.public.userPoolId || !config.public.region) {
    throw new Error('Cognito User Pool, region, and app client must be configured.');
  }
  if (!config.verifyJwt || !config.oauthValues || !config.createAttemptId) {
    throw new Error(
      'Cognito JWT verification, OAuth cryptography, and authorization attempt IDs must be configured.',
    );
  }
  const { verifyJwt, oauthValues } = config;
  const context = createCognitoSessionContext(config);
  const oauth = createCognitoOAuthHandlers(
    { ...config, sessions: context },
    verifyJwt,
    oauthValues,
    config.createAttemptId,
  );
  const adapter: AuthPort = {
    signIn: (input) => signInAsync(config, context, verifyJwt, input),
    signUp: (input) => signUpAsync(config, input),
    signOut: (input) => signOutAsync(config, context, input),
    getSession: () => getSessionAsync(context, verifyJwt),
    refreshSession: () => refreshSessionAsync(config, context, verifyJwt),
    requestPasswordReset: (input) => requestPasswordResetAsync(config, input),
    verifyOtp: () => Promise.resolve(cognitoAuthFailure<AuthSession>('otp_session_unavailable')),
    startAuthorization: oauth.start,
    completeAuthorization: oauth.complete,
  };
  return { ...adapter, ...createProtectedClientSessionComposition(config, context, verifyJwt) };
}

/*** Sign in through a supported Cognito password flow and verify its actual JWT. */
async function signInAsync(
  config: CognitoAuthConfig,
  context: ReturnType<typeof createCognitoSessionContext>,
  verifyJwt: CognitoJwtVerifier,
  input: SignInInput,
): Promise<AuthResult<AuthSession>> {
  if (!input.password) return cognitoAuthFailure('password_required');
  try {
    const result = await config.client.send(
      new InitiateAuthCommand({
        AuthFlow: 'USER_PASSWORD_AUTH',
        ClientId: config.public.clientId,
        AuthParameters: { USERNAME: input.identifier.value, PASSWORD: input.password },
      }),
    );
    if (!result.AuthenticationResult) return cognitoAuthFailure('challenge_required');
    const session = await resolveVerifiedSession(
      result.AuthenticationResult,
      verifyJwt,
      now(config),
    );
    await context.write(session);
    return { ok: true, data: session };
  } catch {
    return cognitoAuthFailure('authentication_failed');
  }
}

/*** Return a Cognito user after signup without fabricating a session for an unconfirmed account. */
async function signUpAsync(
  config: CognitoAuthConfig,
  input: SignUpInput,
): Promise<AuthResult<AuthUser>> {
  if (!input.password) return cognitoAuthFailure('password_required');
  try {
    const result = await config.client.send(
      new SignUpCommand({
        ClientId: config.public.clientId,
        Username: input.identifier.value,
        Password: input.password,
        UserAttributes: identifierAttributes(input),
      }),
    );
    if (!result.UserSub) return cognitoAuthFailure('provider_error');
    return {
      ok: true,
      data: {
        id: result.UserSub,
        ...(input.identifier.kind === 'email' ? { email: input.identifier.value } : {}),
        ...(input.identifier.kind === 'phone' ? { phone: input.identifier.value } : {}),
        ...(input.identifier.kind === 'username' ? { username: input.identifier.value } : {}),
      },
    };
  } catch {
    return cognitoAuthFailure('registration_failed');
  }
}

/*** Translate the supported Cognito username attributes into their real provider names. */
function identifierAttributes(input: SignUpInput) {
  if (input.identifier.kind === 'username') return [];
  return [
    {
      Name: input.identifier.kind === 'phone' ? 'phone_number' : 'email',
      Value: input.identifier.value,
    },
  ];
}

/*** Revoke the current token or globally sign out, retaining the host's storage boundary. */
async function signOutAsync(
  config: CognitoAuthConfig,
  context: ReturnType<typeof createCognitoSessionContext>,
  input?: SignOutInput,
): Promise<AuthResult> {
  context.invalidateCommit();
  try {
    const session = await context.read();
    if (session?.accessToken) {
      if (input?.allDevices) {
        await config.client.send(new GlobalSignOutCommand({ AccessToken: session.accessToken }));
      } else if (session.refreshToken) {
        await config.client.send(
          new RevokeTokenCommand({ ClientId: config.public.clientId, Token: session.refreshToken }),
        );
      }
    }
    await context.clear();
    return { ok: true };
  } catch {
    return cognitoAuthFailure('sign_out_failed');
  }
}

/*** Validate any host-persisted user identity against the signed Cognito subject. */
async function getSessionAsync(
  context: ReturnType<typeof createCognitoSessionContext>,
  verifyJwt: CognitoJwtVerifier,
): Promise<AuthResult<AuthSession | null>> {
  try {
    const session = await context.read();
    if (session === null) return { ok: true, data: null };
    const claims = await verifyJwt(session.accessToken, 'access');
    return claims.sub === session.user.id
      ? { ok: true, data: session }
      : cognitoAuthFailure('invalid_session');
  } catch {
    return cognitoAuthFailure('invalid_session');
  }
}

/*** Refresh Cognito tokens using the rotation-safe token exchange API. */
async function refreshSessionAsync(
  config: CognitoAuthConfig,
  context: ReturnType<typeof createCognitoSessionContext>,
  verifyJwt: CognitoJwtVerifier,
): Promise<AuthResult<AuthSession | null>> {
  try {
    const commit = context.captureCommit();
    const previous = await context.read();
    if (!previous?.refreshToken) return cognitoAuthFailure('refresh_unavailable');
    const result = await config.client.send(
      new GetTokensFromRefreshTokenCommand({
        ClientId: config.public.clientId,
        RefreshToken: previous.refreshToken,
        ...(config.public.deviceKey === undefined ? {} : { DeviceKey: config.public.deviceKey }),
      }),
    );
    if (!result.AuthenticationResult) return cognitoAuthFailure('refresh_failed');
    const session = await resolveVerifiedSession(
      result.AuthenticationResult,
      verifyJwt,
      now(config),
      previous.refreshToken,
    );
    if (session.user.id !== previous.user.id) return cognitoAuthFailure('invalid_session');
    await context.write(session, commit);
    return { ok: true, data: session };
  } catch {
    return cognitoAuthFailure('refresh_failed');
  }
}

/*** Initiate the provider's reset flow without exposing provider exception payloads. */
async function requestPasswordResetAsync(
  config: CognitoAuthConfig,
  input: PasswordResetInput,
): Promise<AuthResult> {
  try {
    await config.client.send(
      new ForgotPasswordCommand({
        ClientId: config.public.clientId,
        Username: input.identifier.value,
      }),
    );
    return { ok: true };
  } catch {
    return cognitoAuthFailure('password_reset_failed');
  }
}

/*** Validate the Cognito access JWT and derive the stable subject, never an email as identity. */
async function resolveVerifiedSession(
  tokens: AuthenticationResultType,
  verifyJwt: NonNullable<CognitoAuthConfig['verifyJwt']>,
  issuedAt: number,
  previousRefreshToken?: string,
): Promise<AuthSession> {
  if (!tokens.AccessToken || !tokens.ExpiresIn || tokens.ExpiresIn <= 0) {
    throw new Error('Cognito did not provide an access token with an expiration.');
  }
  const claims = await verifyJwt(tokens.AccessToken, 'access');
  if (!claims.sub) throw new Error('Cognito subject is missing.');
  return {
    accessToken: tokens.AccessToken,
    ...(tokens.RefreshToken || previousRefreshToken
      ? { refreshToken: tokens.RefreshToken ?? previousRefreshToken }
      : {}),
    expiresAt: issuedAt + tokens.ExpiresIn * 1000,
    tokenType: tokens.TokenType ?? 'Bearer',
    user: { id: claims.sub },
  };
}

/*** Centralize time in milliseconds for session and OAuth expiration. */
function now(config: CognitoAuthConfig): number {
  return (config.now ?? Date.now)();
}

/*** Compose configured or deferred protected lifecycle access without changing the AuthPort contract. */
function createProtectedClientSessionComposition(
  config: CognitoAuthConfig,
  context: ReturnType<typeof createCognitoSessionContext>,
  verifyJwt: CognitoJwtVerifier,
): Pick<CognitoAuthAdapter, 'createProtectedClientSessionLifecycle' | 'protectedClientSession'> {
  const { protectedClientSession } = config;
  if (protectedClientSession === undefined) return {};
  if ('mode' in protectedClientSession) {
    let bound = false;
    return {
      createProtectedClientSessionLifecycle: (dependencies) => {
        if (bound) throw new Error('A protected client-session lifecycle is already bound.');
        bound = true;
        return createCognitoProtectedClientSessionLifecycle(
          config,
          context,
          verifyJwt,
          dependencies,
        );
      },
    };
  }
  return {
    protectedClientSession: createCognitoProtectedClientSessionLifecycle(
      config,
      context,
      verifyJwt,
      protectedClientSession,
    ),
  };
}
