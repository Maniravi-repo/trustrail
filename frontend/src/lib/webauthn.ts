import type { WebAuthnChallengeResponse } from './api';

function fromBase64Url(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function toBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function ensureWebAuthnSupport(): void {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('This browser does not support WebAuthn passkeys.');
  }
}

export async function performRegistrationCeremony(
  challenge: WebAuthnChallengeResponse,
): Promise<Record<string, unknown>> {
  ensureWebAuthnSupport();
  const rawOpts = (challenge.options.publicKey ?? challenge.options) as Record<string, unknown>;
  const user = rawOpts.user as Record<string, unknown>;
  const excludeCredentials = rawOpts.excludeCredentials as Array<Record<string, unknown>> | undefined;

  const publicKey: PublicKeyCredentialCreationOptions = {
    ...(rawOpts as unknown as PublicKeyCredentialCreationOptions),
    challenge: fromBase64Url(String(rawOpts.challenge)),
    user: {
      ...(user as unknown as PublicKeyCredentialUserEntity),
      id: fromBase64Url(String(user.id)),
    },
    excludeCredentials: excludeCredentials?.map((item) => ({
      ...(item as unknown as PublicKeyCredentialDescriptor),
      id: fromBase64Url(String(item.id)),
    })),
  };

  const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!credential) {
    throw new Error('No passkey credential returned by authenticator.');
  }
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON),
      attestationObject: toBase64Url(response.attestationObject),
      transports: typeof response.getTransports === 'function' ? response.getTransports() : undefined,
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  };
}

export async function performAssertionCeremony(
  challenge: WebAuthnChallengeResponse,
): Promise<Record<string, unknown>> {
  ensureWebAuthnSupport();
  const rawOpts = (challenge.options.publicKey ?? challenge.options) as Record<string, unknown>;
  const allowCredentials = rawOpts.allowCredentials as Array<Record<string, unknown>> | undefined;

  const publicKey: PublicKeyCredentialRequestOptions = {
    ...(rawOpts as unknown as PublicKeyCredentialRequestOptions),
    challenge: fromBase64Url(String(rawOpts.challenge)),
    allowCredentials: allowCredentials?.map((item) => ({
      ...(item as unknown as PublicKeyCredentialDescriptor),
      id: fromBase64Url(String(item.id)),
    })),
  };

  const credential = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!credential) {
    throw new Error('No passkey assertion returned by authenticator.');
  }
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON),
      authenticatorData: toBase64Url(response.authenticatorData),
      signature: toBase64Url(response.signature),
      userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  };
}
