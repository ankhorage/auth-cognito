/*** Create private Cognito OAuth token and response-value operations. */
export function createCognitoOAuthValues() {
  return { createPkceChallengeAsync, createRandomToken };
}

/*** Generate a cryptographically random base64url PKCE verifier, state, or nonce. */
function createRandomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '');
}

/*** Bind the authorization code to its originating client with an S256 challenge. */
async function createPkceChallengeAsync(verifier: string): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)),
  );
  return btoa(String.fromCharCode(...digest))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/u, '');
}
