export const DEFAULT_TENANT_ID = '7e1e20b3-1ae6-4c7b-817e-d55ddb388801';
export const LOCAL_USERS = [
  { username: 'local-admin', label: 'Local Admin (ADMIN)', id: '9f558318-7569-4942-bd59-ab7fa23a4f5b' },
  { username: 'finance-approver', label: 'Finance Approver (FINANCE)', id: '3fa385ad-23ac-4d7f-b13f-1a761c6ad805' },
] as const;

export interface Session {
  username: string;
  accessToken: string;
  tenantId: string;
  subject: string;
  expiresAt: number;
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

export async function signInWithKeycloak(
  username: string,
  password: string,
  tenantId = DEFAULT_TENANT_ID,
): Promise<Session> {
  const body = new URLSearchParams({
    grant_type: 'password',
    client_id: 'trustrail-local-cli',
    username,
    password,
  });

  const response = await fetch('/oidc/protocol/openid-connect/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });

  const text = await response.text();
  if (!response.ok) {
    throw new Error(`Sign-in failed (${response.status}): ${text || response.statusText}`);
  }
  const data = JSON.parse(text) as { access_token: string; expires_in?: number };
  const claims = decodeJwtPayload(data.access_token);
  const claimTenant = typeof claims.tenant_id === 'string' ? claims.tenant_id : tenantId;
  const subject = typeof claims.sub === 'string' ? claims.sub : username;

  return {
    username,
    accessToken: data.access_token,
    tenantId: claimTenant,
    subject,
    expiresAt: Date.now() + (data.expires_in ?? 300) * 1000,
  };
}
