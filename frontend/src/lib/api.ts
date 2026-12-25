import type { Session } from './auth';

export interface AgentResponse {
  id: string;
  agentKey: string;
  name: string;
  ownerUserId: string;
  framework: string | null;
  environment: 'DEV' | 'STAGING' | 'PROD';
  status: 'ACTIVE' | 'SUSPENDED' | 'REVOKED';
  createdAt: string;
  revokedAt: string | null;
}

export interface SupplierResponse {
  id: string;
  supplierKey: string;
  name: string;
  countryCode: string;
  status: 'ACTIVE' | 'BLOCKED';
  createdAt: string;
}

export interface BankAccountResponse {
  id: string;
  supplierId: string;
  maskedAccount: string | null;
  bankCountry: string;
  currency: string;
  verificationStatus: 'PENDING' | 'VERIFIED' | 'REJECTED';
  verifiedBy: string | null;
  verifiedAt: string | null;
  status: 'ACTIVE' | 'REVOKED';
  createdAt: string;
}

export interface IntegrationResponse {
  id: string;
  clientId: string;
  name: string;
  status: 'ACTIVE' | 'SUSPENDED';
  createdAt: string;
}

export interface MandateResponse {
  id: string;
  mandateKey: string;
  agentId: string;
  principalUserId: string;
  actionType: 'INVOICE_PAYMENT';
  status: 'DRAFT' | 'PENDING_APPROVAL' | 'ACTIVE' | 'REVOKED' | 'EXPIRED';
  maxAmount: number;
  maxPerTransaction: number;
  currency: string;
  allowedSupplierIds: string[];
  humanApprovalAbove: number | null;
  validFrom: string;
  expiresAt: string;
  createdBy: string;
  approvedBy: string | null;
  createdAt: string;
  signingKeyId: string | null;
}

export interface DecisionReceipt {
  receiptId: string;
  payload: Record<string, unknown>;
  signature: string;
  keyId: string;
}

export interface AuthorizationDecisionResponse {
  decisionId: string;
  decision: 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';
  reasonCodes: string[];
  transactionHash: string;
  approvalRequestId: string | null;
  authorizationToken: string | null;
  expiresAt: string;
  receipt: DecisionReceipt;
  issuedAt: string;
}

export interface ApprovalSummary {
  id: string;
  authorizationRequestId: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED';
  requestedBy: string;
  agentId: string;
  mandateId: string;
  integrationId: string;
  supplierId: string;
  supplierName: string;
  bankAccountId: string;
  maskedAccount: string | null;
  invoiceReference: string;
  actionType: string;
  amount: number;
  currency: string;
  decision: string;
  transactionHash: string;
  expiresAt: string;
}

export interface ReceiptVerificationResponse {
  receiptId: string;
  verified: boolean;
  keyId: string;
  message: string;
}

export interface ReceiptSigningKeyResponse {
  keyId: string;
  algorithm: string;
  publicKeyX509Base64: string;
  createdAt: string;
  retiredAt: string | null;
}

export interface PolicySetResponse {
  id: string;
  name: string;
  version: number;
  status: 'DRAFT' | 'ACTIVE' | 'ARCHIVED';
  rules: Record<string, unknown>;
  createdBy: string;
  createdAt: string;
}

export interface AuditEventResponse {
  id: string;
  chainSeq: number;
  actorType: string;
  actorId: string | null;
  eventType: string;
  resourceType: string;
  resourceId: string;
  eventPayload: Record<string, unknown>;
  previousEventHash: string | null;
  eventHash: string;
  occurredAt: string;
}

export interface WebAuthnChallengeResponse {
  challengeId: string;
  options: Record<string, unknown>;
}

export class ApiError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
  }
}

export function newIdempotencyKey(prefix: string): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

export async function apiRequest<T>(
  session: Session,
  path: string,
  options: {
    method?: string;
    body?: unknown;
    idempotencyKey?: string;
  } = {},
): Promise<T> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${session.accessToken}`,
    'X-Tenant-ID': session.tenantId,
  };
  if (options.idempotencyKey) {
    headers['Idempotency-Key'] = options.idempotencyKey;
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const response = await fetch(`/api/v1${path}`, {
    method: options.method ?? 'GET',
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });

  const text = await response.text();
  if (!response.ok) {
    let detail = text || response.statusText;
    try {
      const parsed = JSON.parse(text) as { message?: string; error?: string };
      detail = parsed.message || parsed.error || detail;
    } catch {
      // keep raw text
    }
    throw new ApiError(response.status, `${response.status}: ${detail}`);
  }
  return (text ? JSON.parse(text) : undefined) as T;
}
