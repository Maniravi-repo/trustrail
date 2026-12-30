// OAuth 2.0 Authorization Code + PKCE (S256) authentication client (closes F-20).
// Never uses the deprecated OAuth password grant and stores tokens in page memory only.

export const DEFAULT_TENANT_ID = '7e1e20b3-1ae6-4c7b-817e-d55ddb388801';
export const LOCAL_USERS = [
  { username: 'local-admin', label: 'Local Admin (ADMIN)', id: '9f558318-7569-4942-bd59-ab7fa23a4f5b' },
  { username: 'finance-approver', label: 'Finance Approver (FINANCE)', id: '3fa385ad-23ac-4d7f-b13f-1a761c6ad805' },
] as const;

const PKCE_VERIFIER_KEY = 'trustrail.pkce.verifier';
const PKCE_STATE_KEY = 'trustrail.pkce.state';
const PKCE_TENANT_KEY = 'trustrail.pkce.tenant';
const viteEnv = ((import.meta as { env?: Record<string, string | undefined> }).env) ?? {};
const OIDC_CLIENT_ID = viteEnv.VITE_OIDC_CLIENT_ID ?? 'trustrail-console';
const OIDC_BASE_URL = (viteEnv.VITE_OIDC_BASE_URL ?? '/oidc').replace(/\/+$/, '');

export interface Session {
  username: string;
  accessToken: string;
  tenantId: string;
  subject: string;
  expiresAt: number;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomBase64Url(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function computeS256Challenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}

function decodeJwtPayload(token: string): Record<string, unknown> {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Unexpected JWT format returned by issuer.');
  }
  const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  return JSON.parse(atob(padded)) as Record<string, unknown>;
}

function currentRedirectUri(): string {
  return `${window.location.origin}${window.location.pathname}`;
}

export async function startPkceLogin(tenantId = DEFAULT_TENANT_ID, loginHint?: string): Promise<void> {
  const verifier = randomBase64Url(48);
  const state = randomBase64Url(24);
  const challenge = await computeS256Challenge(verifier);

  sessionStorage.setItem(PKCE_VERIFIER_KEY, verifier);
  sessionStorage.setItem(PKCE_STATE_KEY, state);
  sessionStorage.setItem(PKCE_TENANT_KEY, tenantId.trim() || DEFAULT_TENANT_ID);

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: OIDC_CLIENT_ID,
    redirect_uri: currentRedirectUri(),
    scope: 'openid profile email',
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });
  if (loginHint && loginHint.trim()) {
    params.set('login_hint', loginHint.trim());
  }
  window.location.assign(`${OIDC_BASE_URL}/protocol/openid-connect/auth?${params.toString()}`);
}

export async function completePkceCallback(): Promise<Session | null> {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code');
  const returnedState = params.get('state');
  const oauthError = params.get('error');

  if (!code && !oauthError) {
    return null;
  }

  const clearUrl = () => {
    window.history.replaceState({}, document.title, window.location.pathname);
  };
  const clearPkceState = () => {
    sessionStorage.removeItem(PKCE_VERIFIER_KEY);
    sessionStorage.removeItem(PKCE_STATE_KEY);
    sessionStorage.removeItem(PKCE_TENANT_KEY);
  };

  if (oauthError) {
    const description = params.get('error_description') ?? oauthError;
    clearPkceState();
    clearUrl();
    throw new Error(`SSO sign-in denied: ${description}`);
  }

  const expectedState = sessionStorage.getItem(PKCE_STATE_KEY);
  const verifier = sessionStorage.getItem(PKCE_VERIFIER_KEY);
  const storedTenant = sessionStorage.getItem(PKCE_TENANT_KEY) ?? DEFAULT_TENANT_ID;
  clearPkceState();
  clearUrl();

  if (!expectedState || !returnedState || expectedState !== returnedState || !verifier) {
    throw new Error('SSO state mismatch or missing PKCE verifier. Please sign in again.');
  }

  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: OIDC_CLIENT_ID,
    code: code as string,
    redirect_uri: currentRedirectUri(),
    code_verifier: verifier,
  });

  const response = await fetch(`${OIDC_BASE_URL}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });

  const text = await response.text();
  if (!response.ok) {
    throw new Error(`PKCE token exchange failed (${response.status}): ${text || response.statusText}`);
  }
  const data = JSON.parse(text) as { access_token: string; expires_in?: number };
  const claims = decodeJwtPayload(data.access_token);
  const claimTenant = typeof claims.tenant_id === 'string' ? claims.tenant_id : storedTenant;
  const subject = typeof claims.sub === 'string' ? claims.sub : 'sso-user';
  const username = typeof claims.preferred_username === 'string' ? claims.preferred_username : subject;

  return {
    username,
    accessToken: data.access_token,
    tenantId: claimTenant,
    subject,
    expiresAt: Date.now() + (data.expires_in ?? 300) * 1000,
  };
}
