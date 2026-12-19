export interface CognitoProtectedCredential {
  readonly accountId: string;
  readonly refreshToken: string;
}

/*** Parse only complete account-bound protected Cognito refresh credentials. */
export function parseCognitoProtectedCredential(
  value: string | undefined,
): CognitoProtectedCredential | null {
  if (value === undefined) return null;
  try {
    const parsed: unknown = JSON.parse(value);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    if (!('accountId' in parsed) || !('refreshToken' in parsed)) return null;
    if (typeof parsed.accountId !== 'string' || typeof parsed.refreshToken !== 'string')
      return null;
    if (parsed.accountId.length === 0 || parsed.refreshToken.length === 0) return null;
    return { accountId: parsed.accountId, refreshToken: parsed.refreshToken };
  } catch {
    return null;
  }
}
