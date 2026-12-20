import { expect, test } from 'bun:test';

import { createConfig, createSessionStore } from './cognitoTestSupport.test.js';
import { createCognitoAuthAdapter } from './native.js';
import type { CognitoNativeAuthConfig } from './types/cognito.js';

/*** Compose the native entrypoint with host-provided cryptography and verify protected sessions. */
function createNativeConfig(
  overrides: Partial<CognitoNativeAuthConfig> = {},
): CognitoNativeAuthConfig {
  return {
    ...createConfig(),
    verifyJwt: () => Promise.resolve({ sub: 'native-user' }),
    oauthValues: {
      createRandomToken: () => 'native-token',
      createPkceChallengeAsync: () => Promise.resolve('native-challenge'),
    },
    createAttemptId: () => 'native-attempt',
    ...overrides,
  };
}

test('composes the native adapter from injected JWT verification and PKCE cryptography', async () => {
  const sessions = createSessionStore();
  await sessions.write({ accessToken: 'native-signed-token', user: { id: 'native-user' } });
  const adapter = createCognitoAuthAdapter(createNativeConfig({ sessions }));

  expect(await adapter.getSession()).toMatchObject({
    ok: true,
    data: { user: { id: 'native-user' } },
  });

  const started = await adapter.startAuthorization({
    provider: 'google',
    redirectUri: 'https://grossmeister.example.test/callback',
  });
  expect(started).toMatchObject({ ok: true });
  if (!started.ok) throw new Error('Expected native authorization to start.');
  const url = new URL(started.data.authorizationUrl);
  expect(url.searchParams.get('code_challenge')).toBe('native-challenge');
  expect(url.searchParams.get('state')).toBe('native-token');
  expect(url.searchParams.get('nonce')).toBe('native-token');
});

test('rejects a native protected session whose verified subject belongs to another account', async () => {
  const sessions = createSessionStore();
  await sessions.write({ accessToken: 'native-signed-token', user: { id: 'other-account' } });
  const adapter = createCognitoAuthAdapter(createNativeConfig({ sessions }));

  expect(await adapter.getSession()).toMatchObject({
    ok: false,
    error: { code: 'invalid_session' },
  });
});
