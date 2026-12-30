import { createPublicKey, randomUUID, sign, verify, type KeyObject } from 'node:crypto';

export type DecisionOutcome = 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';

export interface TrustRailClientConfig {
  baseUrl: string;
  tenantId: string;
  getAccessToken: () => string | Promise<string>;
}

export interface PaymentActionInput {
  type: 'INVOICE_PAYMENT';
  supplierId: string;
  bankAccountId: string;
  invoiceReference: string;
  amount: number;
  currency: string;
  businessReference?: string;
}

export interface AuthorizationRequestInput {
  agentId: string;
  mandateId: string;
  integrationId: string;
  action: PaymentActionInput;
  context?: Record<string, string>;
  idempotencyKey?: string;
  agentAssertion?: string;
}

export interface DecisionReceipt {
  receiptId: string;
  payload: Record<string, unknown>;
  signature: string;
  keyId: string;
}

export interface AuthorizationDecision {
  decisionId: string;
  decision: DecisionOutcome;
  reasonCodes: string[];
  transactionHash: string;
  approvalRequestId: string | null;
  authorizationToken: string | null;
  expiresAt: string;
  receipt: DecisionReceipt;
  issuedAt: string;
}

export interface ConsumeInput {
  authorizationToken: string;
  transactionHash: string;
  integrationId: string;
  idempotencyKey?: string;
}

export interface ConsumeResult {
  decisionId: string;
  transactionHash: string;
  consumedAt: string;
}

export interface ExecutionConfirmationInput {
  decisionId: string;
  executionReference: string;
  executionStatus: 'SUCCEEDED' | 'FAILED' | 'UNKNOWN';
  evidence?: Record<string, unknown>;
  idempotencyKey?: string;
}

export interface ExecutionReceipt {
  id: string;
  authorizationRequestId: string;
  executionReference: string;
  executionStatus: string;
  executionEvidence: Record<string, unknown>;
  receivedAt: string;
}

export interface ReceiptSigningKey {
  keyId: string;
  algorithm: string;
  publicKeyX509Base64: string;
  createdAt: string;
  retiredAt: string | null;
}

export class TrustRailApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: string,
  ) {
    super(`TrustRail API ${status}: ${body}`);
    this.name = 'TrustRailApiError';
  }
}

export interface AgentAssertionOptions {
  agentId: string;
  keyId: string;
  privateKey: KeyObject;
  audience?: string;
  lifetimeSeconds?: number;
  /** Optional SHA-256 hex hash of canonical request body (`req_hash`, required in production). */
  requestHash?: string;
}

/**
 * Mints a short-lived Ed25519 compact JWT (`X-Agent-Assertion`) for agent
 * service authentication against `POST /api/v1/authorization/decisions`.
 * Always includes a single-use `jti` and binds `req_hash` when provided.
 */
export function createAgentAssertion(options: AgentAssertionOptions): string {
  const lifetime = options.lifetimeSeconds ?? 120;
  if (lifetime <= 0 || lifetime > 300) {
    throw new Error('lifetimeSeconds must be between 1 and 300.');
  }
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(
    JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: options.keyId }),
    'utf8',
  ).toString('base64url');
  const payload: Record<string, unknown> = {
    iss: options.agentId,
    sub: options.agentId,
    aud: options.audience ?? 'trustrail-api',
    jti: randomUUID(),
    iat: now,
    exp: now + lifetime,
  };
  if (options.requestHash) {
    payload.req_hash = options.requestHash;
  }
  const claims = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = `${header}.${claims}`;
  const signature = sign(null, Buffer.from(signingInput, 'ascii'), options.privateKey).toString(
    'base64url',
  );
  return `${signingInput}.${signature}`;
}

function canonicalizeTopLevel(payload: Record<string, unknown>): string {
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(payload).sort()) {
    sorted[key] = payload[key];
  }
  return JSON.stringify(sorted);
}

/**
 * Verifies a TrustRail Ed25519 decision receipt offline using the retained
 * X.509 DER (base64) public key.
 */
export function verifyReceiptSignature(
  receipt: DecisionReceipt,
  publicKeyX509Base64: string,
): boolean {
  try {
    const publicKey = createPublicKey({
      key: Buffer.from(publicKeyX509Base64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const canonical = Buffer.from(canonicalizeTopLevel(receipt.payload), 'utf8');
    const signature = Buffer.from(receipt.signature, 'base64url');
    return verify(null, canonical, publicKey, signature);
  } catch {
    return false;
  }
}

export class TrustRailClient {
  private readonly baseUrl: string;

  constructor(private readonly config: TrustRailClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/+$/, '');
  }

  async evaluateAction(input: AuthorizationRequestInput): Promise<AuthorizationDecision> {
    const headers: Record<string, string> = {
      'Idempotency-Key': input.idempotencyKey ?? `tr-eval-${randomUUID()}`,
    };
    if (input.agentAssertion) {
      headers['X-Agent-Assertion'] = input.agentAssertion;
    }
    return this.request<AuthorizationDecision>('/api/v1/authorization/decisions', {
      method: 'POST',
      headers,
      body: {
        agentId: input.agentId,
        mandateId: input.mandateId,
        integrationId: input.integrationId,
        action: input.action,
        context: input.context ?? {},
      },
    });
  }

  async consumeAuthorization(input: ConsumeInput): Promise<ConsumeResult> {
    return this.request<ConsumeResult>('/api/v1/executions/consume', {
      method: 'POST',
      headers: {
        'Idempotency-Key': input.idempotencyKey ?? `tr-consume-${randomUUID()}`,
      },
      body: {
        authorizationToken: input.authorizationToken,
        transactionHash: input.transactionHash,
        integrationId: input.integrationId,
      },
    });
  }

  async confirmExecution(input: ExecutionConfirmationInput): Promise<ExecutionReceipt> {
    return this.request<ExecutionReceipt>('/api/v1/executions/confirm', {
      method: 'POST',
      headers: {
        'Idempotency-Key': input.idempotencyKey ?? `tr-confirm-${randomUUID()}`,
      },
      body: {
        decisionId: input.decisionId,
        executionReference: input.executionReference,
        executionStatus: input.executionStatus,
        evidence: input.evidence ?? {},
      },
    });
  }

  async getSigningKey(keyId: string): Promise<ReceiptSigningKey> {
    return this.request<ReceiptSigningKey>(
      `/api/v1/receipts/keys/${encodeURIComponent(keyId)}`,
    );
  }

  async verifyReceiptOffline(receipt: DecisionReceipt): Promise<boolean> {
    const key = await this.getSigningKey(receipt.keyId);
    return verifyReceiptSignature(receipt, key.publicKeyX509Base64);
  }

  private async request<T>(
    path: string,
    options: {
      method?: string;
      headers?: Record<string, string>;
      body?: unknown;
    } = {},
  ): Promise<T> {
    const token = await this.config.getAccessToken();
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      'X-Tenant-ID': this.config.tenantId,
      ...(options.headers ?? {}),
    };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const response = await fetch(`${this.baseUrl}${path}`, {
      method: options.method ?? 'GET',
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
    const text = await response.text();
    if (!response.ok) {
      throw new TrustRailApiError(response.status, text || response.statusText);
    }
    return JSON.parse(text) as T;
  }
}
