import type { ProtectedStorePort } from '@ankhorage/store';
import { CognitoIdentityProviderClient } from '@aws-sdk/client-cognito-identity-provider';
import { expect, test } from 'bun:test';

import { createConfig, createSessionStore } from './cognitoTestSupport.test.js';
import { createCognitoAuthAdapter } from './index.js';

const PROTECTED_SESSION_KEY = 'ankhorage.cognito-auth.protected-session';

/*** Create a deterministic Cognito transport that issues a rotated refresh token. */
function createRefreshClient(commands: string[] = []) {
  return new CognitoIdentityProviderClient({
    region: 'eu-central-1',
    credentials: { accessKeyId: 'test', secretAccessKey: 'test' },
    requestHandler: {
      handle: (request: { readonly headers?: Readonly<Record<string, unknown>> }) => {
        const command = request.headers?.['x-amz-target'];
        if (typeof command === 'string') commands.push(command);
        return Promise.resolve({
          response: {
            statusCode: 200,
            headers: { 'content-type': 'application/x-amz-json-1.1' },
            body: new TextEncoder().encode(
              JSON.stringify({
                AuthenticationResult: {
                  AccessToken: 'access-rotated',
                  ExpiresIn: 3600,
                  RefreshToken: 'refresh-rotated',
                  TokenType: 'Bearer',
                },
              }),
            ),
          },
        });
      },
    },
  });
}

/*** Delay one Cognito refresh so lifecycle invalidation can prove late results do not reattach. */
function createDeferredRefreshClient() {
  const started = Promise.withResolvers<void>();
  const response = Promise.withResolvers<void>();
  const client = new CognitoIdentityProviderClient({
    region: 'eu-central-1',
    credentials: { accessKeyId: 'test', secretAccessKey: 'test' },
    requestHandler: {
      handle: async (request: { readonly headers?: Readonly<Record<string, unknown>> }) => {
        const command = request.headers?.['x-amz-target'];
        if (typeof command === 'string' && command.endsWith('.GetTokensFromRefreshToken')) {
          started.resolve();
          await response.promise;
        }
        return {
          response: {
            statusCode: 200,
            headers: { 'content-type': 'application/x-amz-json-1.1' },
            body: new TextEncoder().encode(
              JSON.stringify({
                AuthenticationResult: {
                  AccessToken: 'access-late',
                  ExpiresIn: 3600,
                  RefreshToken: 'refresh-late',
                },
              }),
            ),
          },
        };
      },
    },
  });
  return { client, release: response.resolve, started: started.promise };
}

/*** Provide an account-scoped protected store without any ordinary-storage fallback. */
function createProtectedStore(initial: Record<string, string> = {}) {
  const values = new Map(Object.entries(initial));
  const store: ProtectedStorePort = {
    protection: { atRest: 'platform-protected', authentication: 'required' },
    read: (key) => ({ ok: true, data: values.get(key) }),
    remove: (key) => {
      values.delete(key);
      return { ok: true, data: undefined };
    },
    write: (key, value) => {
      values.set(key, value);
      return { ok: true, data: undefined };
    },
  };
  return { store, values };
}

/*** Return the deferred factory only when the adapter explicitly selected protected-session mode. */
function requireLifecycleFactory(adapter: ReturnType<typeof createCognitoAuthAdapter>) {
  if (adapter.createProtectedClientSessionLifecycle === undefined) {
    throw new Error('Expected a deferred protected client-session lifecycle factory.');
  }
  return adapter.createProtectedClientSessionLifecycle;
}

test('restores only in the foreground through Cognito and rotates the protected refresh credential', async () => {
  const protectedStore = createProtectedStore({
    [PROTECTED_SESSION_KEY]: JSON.stringify({ accountId: 'player-1', refreshToken: 'refresh-old' }),
  });
  const sessions = createSessionStore();
  await sessions.write({ accessToken: 'ordinary-access', user: { id: 'player-1' } });
  const commands: string[] = [];
  const adapter = createCognitoAuthAdapter(
    createConfig({
      client: createRefreshClient(commands),
      protectedClientSession: { expectedAccountId: 'player-1', store: protectedStore.store },
      sessions,
    }),
  );
  const lifecycle = adapter.protectedClientSession;
  if (lifecycle === undefined) throw new Error('Expected configured protected lifecycle.');

  expect(await adapter.getSession()).toEqual({ ok: true, data: null });
  expect(await lifecycle.restore({ interaction: 'background' })).toEqual({
    status: 'interaction_required',
  });
  expect(commands).toEqual([]);
  expect(await lifecycle.restore({ interaction: 'foreground' })).toEqual({
    status: 'restored',
    user: { id: 'player-1' },
  });
  expect(protectedStore.values.get(PROTECTED_SESSION_KEY)).toContain('refresh-rotated');
  expect(protectedStore.values.get(PROTECTED_SESSION_KEY)).not.toContain('access-rotated');
  expect(await adapter.getSession()).toMatchObject({
    ok: true,
    data: { user: { id: 'player-1' }, accessToken: 'access-rotated' },
  });
  expect(await sessions.read()).toMatchObject({ accessToken: 'ordinary-access' });
  expect(commands).toEqual(['AWSCognitoIdentityProviderService.GetTokensFromRefreshToken']);
});

test('persists only a matching deferred account after opt-in and clears it without server revocation', async () => {
  const protectedStore = createProtectedStore();
  const sessions = createSessionStore();
  const adapter = createCognitoAuthAdapter(
    createConfig({
      client: createRefreshClient(),
      protectedClientSession: { mode: 'deferred' },
      sessions,
    }),
  );
  const lifecycle = requireLifecycleFactory(adapter)({
    expectedAccountId: 'player-1',
    store: protectedStore.store,
  });

  expect(
    await adapter.signIn({
      identifier: { kind: 'email', value: 'player@example.org' },
      password: 'S3cure-password!',
    }),
  ).toMatchObject({ ok: true, data: { user: { id: 'player-1' } } });
  expect(await sessions.read()).toBeNull();
  expect(await lifecycle.optIn({ accountId: 'other-account' })).toEqual({
    status: 'account_mismatch',
  });
  expect(await lifecycle.optIn({ accountId: 'player-1' })).toEqual({ status: 'enabled' });
  expect(protectedStore.values.get(PROTECTED_SESSION_KEY)).toContain('refresh-rotated');
  expect(await lifecycle.suspend()).toEqual({ status: 'suspended' });
  expect(await adapter.getSession()).toEqual({ ok: true, data: null });
  expect(await lifecycle.clear({ reason: 'disabled' })).toEqual({ status: 'cleared' });
  expect(protectedStore.values.has(PROTECTED_SESSION_KEY)).toBeFalse();
});

test('clears mismatched protected credentials before issuing a provider refresh', async () => {
  const protectedStore = createProtectedStore({
    [PROTECTED_SESSION_KEY]: JSON.stringify({
      accountId: 'other-account',
      refreshToken: 'refresh-old',
    }),
  });
  const commands: string[] = [];
  const adapter = createCognitoAuthAdapter(
    createConfig({
      client: createRefreshClient(commands),
      protectedClientSession: { expectedAccountId: 'player-1', store: protectedStore.store },
    }),
  );
  const lifecycle = adapter.protectedClientSession;
  if (lifecycle === undefined) throw new Error('Expected configured protected lifecycle.');

  expect(await lifecycle.restore({ interaction: 'foreground' })).toEqual({
    status: 'account_mismatch',
  });
  expect(protectedStore.values.has(PROTECTED_SESSION_KEY)).toBeFalse();
  expect(commands).toEqual([]);
});

test('does not reattach a late AuthPort refresh after protected session clear', async () => {
  const protectedStore = createProtectedStore();
  const deferred = createDeferredRefreshClient();
  const adapter = createCognitoAuthAdapter(
    createConfig({
      client: deferred.client,
      protectedClientSession: { expectedAccountId: 'player-1', store: protectedStore.store },
    }),
  );
  const lifecycle = adapter.protectedClientSession;
  if (lifecycle === undefined) throw new Error('Expected configured protected lifecycle.');

  await adapter.signIn({
    identifier: { kind: 'email', value: 'player@example.org' },
    password: 'S3cure-password!',
  });
  const refresh = adapter.refreshSession();
  await deferred.started;
  expect(await lifecycle.clear({ reason: 'sign_out' })).toEqual({ status: 'cleared' });
  deferred.release();
  expect(await refresh).toMatchObject({ ok: true, data: { accessToken: 'access-late' } });
  expect(await adapter.getSession()).toEqual({ ok: true, data: null });
});
