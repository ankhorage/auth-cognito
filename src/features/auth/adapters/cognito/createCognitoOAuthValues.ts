/*** Create private Cognito OAuth token and response-value operations. */
export function createCognitoOAuthValues() {
  return { isTokenResponse, pkceChallenge, randomToken };
}

/*** Generate a cryptographically random base64url PKCE verifier, state, or nonce. */
function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '');
}

/*** Bind the authorization code to its originating client with an S256 challenge. */
async function pkceChallenge(verifier: string): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)),
  );
  return btoa(String.fromCharCode(...digest))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '');
}

/*** Decode an untrusted token response without accepting incomplete or malformed sessions. */
function isTokenResponse(value: unknown): value is {
  readonly access_token: string;
  readonly id_token: string;
  readonly refresh_token?: string;
  readonly expires_in: number;
} {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  if (!('access_token' in value) || typeof value.access_token !== 'string') return false;
  if (!('id_token' in value) || typeof value.id_token !== 'string') return false;
  if (
    !('expires_in' in value) ||
    typeof value.expires_in !== 'number' ||
    !Number.isFinite(value.expires_in) ||
    value.expires_in <= 0
  )
    return false;
  return !('refresh_token' in value) || typeof value.refresh_token === 'string';
}
