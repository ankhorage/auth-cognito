import type { AuthSession } from '@ankhorage/contracts/auth';

import type { CognitoAuthConfig } from '../../../../types/cognito.js';

export interface CognitoSessionContext {
  readonly captureCommit: () => number;
  readonly clear: () => Promise<void>;
  readonly invalidateCommit: () => void;
  readonly isCommitCurrent: (candidate: number) => boolean;
  readonly read: () => Promise<AuthSession | null>;
  readonly replace: (session: AuthSession | null) => void;
  readonly setProtectedPersistence: (persistence: CognitoProtectedSessionPersistence) => void;
  readonly write: (session: AuthSession, expectedCommit?: number) => Promise<void>;
}

type CognitoProtectedSessionPersistence = (session: AuthSession | null) => Promise<boolean>;

/*** Create the private session context shared by Cognito AuthPort and protected lifecycle operations. */
export function createCognitoSessionContext(config: CognitoAuthConfig): CognitoSessionContext {
  let commit = 0;
  let loaded = false;
  let session: AuthSession | null = null;
  let protectedPersistence: CognitoProtectedSessionPersistence | undefined;
  const protectedMode = config.protectedClientSession !== undefined;
  const replace = (next: AuthSession | null) => {
    session = next;
    loaded = true;
  };
  const read = async () => {
    if (loaded) return session;
    loaded = true;
    if (protectedMode) return session;
    session = await config.sessions.read();
    return session;
  };
  const write = async (next: AuthSession, expectedCommit?: number) => {
    if (expectedCommit !== undefined && expectedCommit !== commit) return;
    if (protectedPersistence !== undefined) {
      const shouldAttach = await protectedPersistence(next);
      if (!shouldAttach) return;
    } else if (!protectedMode) await config.sessions.write(next);
    if (expectedCommit === undefined || expectedCommit === commit) replace(next);
  };
  const clear = async () => {
    commit += 1;
    replace(null);
    if (protectedPersistence !== undefined) {
      await protectedPersistence(null);
      return;
    }
    if (!protectedMode) await config.sessions.clear();
  };
  return {
    captureCommit: () => commit,
    clear,
    invalidateCommit: () => {
      commit += 1;
    },
    isCommitCurrent: (candidate) => candidate === commit,
    read,
    replace,
    setProtectedPersistence: (persistence) => {
      protectedPersistence = persistence;
    },
    write,
  };
}
