import type {
  ProtectedClientSessionLifecycleDependencies,
  ProtectedClientSessionLifecyclePort,
  ProtectedClientSessionRestoreResult,
} from '@ankhorage/auth';
import type { AuthSession } from '@ankhorage/contracts/auth';
import { GetTokensFromRefreshTokenCommand } from '@aws-sdk/client-cognito-identity-provider';

import type { CognitoAuthConfig, CognitoJwtVerifier } from '../../../../types/cognito.js';
import type { CognitoSessionContext } from './createCognitoSessionContext.js';
import {
  type CognitoProtectedCredential,
  parseCognitoProtectedCredential,
} from './parseCognitoProtectedCredential.js';
import { resolveCognitoProtectedSessionAsync } from './resolveCognitoProtectedSessionAsync.js';

const PROTECTED_SESSION_KEY = 'ankhorage.cognito-auth.protected-session';

/*** Create the protected Cognito client-session lifecycle over the paired private session context. */
export function createCognitoProtectedClientSessionLifecycle(
  config: CognitoAuthConfig,
  context: CognitoSessionContext,
  verifyJwt: CognitoJwtVerifier,
  dependencies: ProtectedClientSessionLifecycleDependencies,
): ProtectedClientSessionLifecyclePort {
  const state = createProtectedSessionState(context, dependencies);
  return {
    clear: () => clearProtectedClientSession(context, dependencies, state.clear),
    optIn: createOptInOperation(context, dependencies, state),
    restore: createRestoreOperation(config, context, verifyJwt, dependencies, state),
    suspend: () => {
      state.suspend();
      context.replace(null);
      return Promise.resolve({ status: 'suspended' as const });
    },
  };
}

/*** Coordinate protected credential persistence with session commits from the paired AuthPort. */
function createProtectedSessionState(
  context: CognitoSessionContext,
  dependencies: ProtectedClientSessionLifecycleDependencies,
) {
  let enabled = false;
  let generation = 0;
  let clearGeneration: number | undefined;
  const start = () => {
    generation += 1;
    clearGeneration = undefined;
    return generation;
  };
  const invalidate = (reason: 'clear' | 'suspend') => {
    enabled = false;
    generation += 1;
    clearGeneration = reason === 'clear' ? generation : undefined;
    context.invalidateCommit();
  };
  context.setProtectedPersistence(async (session) => {
    if (session === null) {
      invalidate('clear');
      await removeProtectedCredential(dependencies);
      return true;
    }
    if (session.user.id !== dependencies.expectedAccountId) {
      invalidate('clear');
      await removeProtectedCredential(dependencies);
      return true;
    }
    if (!enabled) return true;
    const writeGeneration = start();
    await writeProtectedCredential(dependencies, session);
    return await completeProtectedWrite(
      dependencies,
      generation === writeGeneration,
      clearGeneration,
    );
  });
  return {
    clear: () => invalidate('clear'),
    enable: () => {
      enabled = true;
    },
    isCurrent: (candidate: number) => candidate === generation,
    start,
    suspend: () => invalidate('suspend'),
    completeWrite: async (writeGeneration: number) =>
      await completeProtectedWrite(dependencies, generation === writeGeneration, clearGeneration),
  };
}

/*** Persist a matching authenticated Cognito refresh credential after explicit user opt-in. */
function createOptInOperation(
  context: CognitoSessionContext,
  dependencies: ProtectedClientSessionLifecycleDependencies,
  state: ReturnType<typeof createProtectedSessionState>,
): ProtectedClientSessionLifecyclePort['optIn'] {
  return async (input) => {
    if (!hasRequiredProtection(dependencies)) return { status: 'protection_unsatisfied' };
    const session = await context.read().catch(() => null);
    if (session === null) return { status: 'not_authenticated' };
    if (input.accountId !== dependencies.expectedAccountId || session.user.id !== input.accountId) {
      return { status: 'account_mismatch' };
    }
    const writeGeneration = state.start();
    try {
      await writeProtectedCredential(dependencies, session);
      if (!(await state.completeWrite(writeGeneration))) return cancelledResult();
      state.enable();
      return { status: 'enabled' };
    } catch {
      return failedResult();
    }
  };
}

/*** Restore only in the foreground, then verify and rotate the protected Cognito refresh credential. */
function createRestoreOperation(
  config: CognitoAuthConfig,
  context: CognitoSessionContext,
  verifyJwt: CognitoJwtVerifier,
  dependencies: ProtectedClientSessionLifecycleDependencies,
  state: ReturnType<typeof createProtectedSessionState>,
): ProtectedClientSessionLifecyclePort['restore'] {
  return async (input) => {
    if (input.interaction === 'background') return { status: 'interaction_required' };
    if (!hasRequiredProtection(dependencies)) return { status: 'protection_unsatisfied' };
    const generation = state.start();
    const credential = await readProtectedCredential(dependencies);
    if (!state.isCurrent(generation)) return cancelledResult();
    if (!credential.ok) return credential.result;
    if (credential.data === undefined) return { status: 'not_enabled' };
    if (credential.data.accountId !== dependencies.expectedAccountId) {
      return await clearMismatchedProtectedCredential(context, dependencies, state.clear);
    }
    return await restoreCognitoSession(
      config,
      context,
      verifyJwt,
      dependencies,
      credential.data,
      state,
      generation,
    );
  };
}

/*** Clear the protected credential even if protected authentication availability has changed. */
async function clearProtectedClientSession(
  context: CognitoSessionContext,
  dependencies: ProtectedClientSessionLifecycleDependencies,
  disable: () => void,
) {
  disable();
  context.replace(null);
  try {
    const result = await dependencies.store.remove(PROTECTED_SESSION_KEY);
    return result.ok ? { status: 'cleared' as const } : failedResult();
  } catch {
    return failedResult();
  }
}

/*** Refresh a protected credential with Cognito and attach only a verified expected account. */
async function restoreCognitoSession(
  config: CognitoAuthConfig,
  context: CognitoSessionContext,
  verifyJwt: CognitoJwtVerifier,
  dependencies: ProtectedClientSessionLifecycleDependencies,
  credential: CognitoProtectedCredential,
  state: ReturnType<typeof createProtectedSessionState>,
  generation: number,
): Promise<ProtectedClientSessionRestoreResult> {
  try {
    const result = await config.client.send(
      new GetTokensFromRefreshTokenCommand({
        ClientId: config.public.clientId,
        RefreshToken: credential.refreshToken,
        ...(config.public.deviceKey === undefined ? {} : { DeviceKey: config.public.deviceKey }),
      }),
    );
    if (!state.isCurrent(generation)) return cancelledResult();
    if (!result.AuthenticationResult) return rejectedResult();
    const session = await resolveCognitoProtectedSessionAsync(
      config,
      verifyJwt,
      result.AuthenticationResult,
      credential,
    );
    if (!state.isCurrent(generation)) return cancelledResult();
    if (session === null) return rejectedResult();
    if (session.user.id !== dependencies.expectedAccountId) {
      return await clearMismatchedProtectedCredential(context, dependencies, state.clear);
    }
    const writeGeneration = state.start();
    await writeProtectedCredential(dependencies, session);
    if (!(await state.completeWrite(writeGeneration))) return cancelledResult();
    state.enable();
    context.replace(session);
    return { status: 'restored', user: { id: session.user.id } };
  } catch {
    return failedResult();
  }
}

/*** Preserve suspended credentials and remove a late credential write after a clear transition. */
async function completeProtectedWrite(
  dependencies: ProtectedClientSessionLifecycleDependencies,
  isCurrent: boolean,
  clearGeneration: number | undefined,
): Promise<boolean> {
  if (isCurrent) return true;
  if (clearGeneration !== undefined) await removeProtectedCredential(dependencies);
  return false;
}

/*** Remove a protected credential that belongs to a different expected account. */
async function clearMismatchedProtectedCredential(
  context: CognitoSessionContext,
  dependencies: ProtectedClientSessionLifecycleDependencies,
  disable: () => void,
): Promise<ProtectedClientSessionRestoreResult> {
  disable();
  context.replace(null);
  try {
    const result = await dependencies.store.remove(PROTECTED_SESSION_KEY);
    return result.ok ? { status: 'account_mismatch' } : failedResult();
  } catch {
    return failedResult();
  }
}

/*** Read and validate an opaque protected-store credential without exposing it in lifecycle outcomes. */
async function readProtectedCredential(
  dependencies: ProtectedClientSessionLifecycleDependencies,
): Promise<
  | { readonly data: CognitoProtectedCredential | undefined; readonly ok: true }
  | { readonly ok: false; readonly result: ProtectedClientSessionRestoreResult }
> {
  try {
    const result = await dependencies.store.read(PROTECTED_SESSION_KEY);
    if (!result.ok) {
      return {
        ok: false,
        result:
          result.error.code === 'unavailable' ? { status: 'access_unavailable' } : failedResult(),
      };
    }
    const credential = parseCognitoProtectedCredential(result.data);
    return credential === null && result.data !== undefined
      ? { ok: false, result: failedResult() }
      : { ok: true, data: credential ?? undefined };
  } catch {
    return { ok: false, result: failedResult() };
  }
}

/*** Persist only a resumable Cognito refresh credential in the authenticated protected store. */
async function writeProtectedCredential(
  dependencies: ProtectedClientSessionLifecycleDependencies,
  session: AuthSession,
): Promise<void> {
  if (session.user.id !== dependencies.expectedAccountId || session.refreshToken === undefined) {
    throw new Error('The current Cognito session is not resumable for the expected account.');
  }
  const result = await dependencies.store.write(
    PROTECTED_SESSION_KEY,
    JSON.stringify({ accountId: session.user.id, refreshToken: session.refreshToken }),
  );
  if (!result.ok) throw new Error('The protected Cognito credential could not be persisted.');
}

/*** Remove a protected credential without requiring currently available biometric access. */
async function removeProtectedCredential(
  dependencies: ProtectedClientSessionLifecycleDependencies,
): Promise<void> {
  const result = await dependencies.store.remove(PROTECTED_SESSION_KEY);
  if (!result.ok) throw new Error('The protected Cognito credential could not be cleared.');
}

/*** Require host-declared local authentication before protected persistence or restore. */
function hasRequiredProtection(dependencies: ProtectedClientSessionLifecycleDependencies): boolean {
  return dependencies.store.protection.authentication === 'required';
}

/*** Return a credential-free lifecycle failure. */
function failedResult() {
  return { status: 'failed' as const, error: { code: 'operation_failed' as const } };
}

/*** Report lifecycle work invalidated by a newer suspend, clear, logout, or account transition. */
function cancelledResult() {
  return { status: 'cancelled' as const };
}

/*** Normalize a provider rejection without surfacing raw provider details. */
function rejectedResult() {
  return { status: 'rejected' as const, error: { code: 'provider_rejected' as const } };
}
