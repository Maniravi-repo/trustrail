/**
 * Generates a sandbox SHA-256 hex fingerprint representing a keyed HMAC output
 * from a trusted upstream onboarding system. Raw account numbers are never sent
 * to the TrustRail API.
 */
export async function computeSandboxFingerprint(rawValue: string): Promise<string> {
  const encoded = new TextEncoder().encode(`trustrail-sandbox-hmac:${rawValue.trim()}`);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function shortHash(value: string | null | undefined, keep = 14): string {
  if (!value) return '—';
  if (value.length <= keep + 8) return value;
  return `${value.slice(0, keep)}…${value.slice(-6)}`;
}
