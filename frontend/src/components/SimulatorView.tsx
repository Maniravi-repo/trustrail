import { useEffect, useState, type FormEvent } from 'react';
import {
  apiRequest,
  newIdempotencyKey,
  type AgentResponse,
  type AuthorizationDecisionResponse,
  type BankAccountResponse,
  type IntegrationResponse,
  type MandateResponse,
  type ReceiptSigningKeyResponse,
  type ReceiptVerificationResponse,
  type SupplierResponse,
} from '../lib/api';
import type { Session } from '../lib/auth';
import { shortHash } from '../lib/crypto';
import type { DemoPreset } from './OverviewView';
import {
  IconCheckCircle,
  IconClock,
  IconPlay,
  IconShield,
  IconXCircle,
} from './Icons';

interface SimulatorViewProps {
  session: Session;
  agents: AgentResponse[];
  suppliers: SupplierResponse[];
  bankAccountsBySupplier: Record<string, BankAccountResponse[]>;
  mandates: MandateResponse[];
  integrations: IntegrationResponse[];
  initialPreset?: DemoPreset | null;
  onPresetConsumed?: () => void;
  onDecisionCreated: (decision: AuthorizationDecisionResponse) => void;
  onOpenApprovals: () => void;
  onUnauthorized: () => void;
}

const REASON_LABELS: Record<string, string> = {
  AGENT_INACTIVE: 'AI agent is suspended or revoked',
  MANDATE_NOT_ACTIVE: 'Mandate is not active',
  MANDATE_EXPIRED: 'Mandate has expired',
  SUPPLIER_NOT_AUTHORIZED_BY_MANDATE: 'Supplier is outside mandate scope',
  BANK_ACCOUNT_UNVERIFIED: 'Destination bank account is not verified',
  BANK_ACCOUNT_SUPPLIER_MISMATCH: 'Bank account belongs to a different supplier',
  BANK_ACCOUNT_IN_COOLING_OFF: 'Changed bank account is in cooling-off period',
  AMOUNT_EXCEEDS_MANDATE_LIMIT: 'Amount exceeds mandate transaction limit',
  AMOUNT_EXCEEDS_REMAINING_MANDATE_LIMIT: 'Insufficient remaining mandate budget',
  AMOUNT_EXCEEDS_POLICY_LIMIT: 'Amount exceeds active policy cap',
  DUPLICATE_INVOICE_REFERENCE: 'Duplicate invoice reference detected',
  SUSPICIOUS_INVOICE_CHARACTERS: 'Suspicious / homoglyph characters in invoice',
  SUPPLIER_DAILY_VELOCITY_EXCEEDED: 'Supplier 24h velocity threshold exceeded',
  INTEGRATION_CIRCUIT_OPEN_UNKNOWN_RATE: 'Rail paused by safety circuit breaker',
  HUMAN_APPROVAL_REQUIRED: 'Requires independent WebAuthn passkey approval',
};

export function SimulatorView({
  session,
  agents,
  suppliers,
  bankAccountsBySupplier,
  mandates,
  integrations,
  initialPreset,
  onPresetConsumed,
  onDecisionCreated,
  onOpenApprovals,
  onUnauthorized,
}: SimulatorViewProps) {
  const allAccounts = suppliers.flatMap((s) =>
    (bankAccountsBySupplier[s.id] ?? []).map((acc) => ({ supplier: s, account: acc })),
  );
  const activeMandates = mandates.filter((m) => m.status === 'ACTIVE');
  const defaultMandate = activeMandates[0] ?? mandates[0];
  const defaultAgent = agents.find((a) => a.status === 'ACTIVE') ?? agents[0];
  const defaultIntegration = integrations.find((i) => i.status === 'ACTIVE') ?? integrations[0];
  const defaultSupplier =
    suppliers.find((s) => defaultMandate?.allowedSupplierIds.includes(s.id)) ?? suppliers[0];
  const defaultVerifiedAccount =
    (defaultSupplier ? bankAccountsBySupplier[defaultSupplier.id] : [])?.find(
      (a) => a.verificationStatus === 'VERIFIED' && a.status === 'ACTIVE',
    ) ?? allAccounts[0]?.account;

  const [agentId, setAgentId] = useState(defaultAgent?.id ?? '');
  const [mandateId, setMandateId] = useState(defaultMandate?.id ?? '');
  const [integrationId, setIntegrationId] = useState(defaultIntegration?.clientId ?? '');
  const [supplierId, setSupplierId] = useState(defaultSupplier?.id ?? '');
  const [bankAccountId, setBankAccountId] = useState(defaultVerifiedAccount?.id ?? '');
  const [invoiceRef, setInvoiceRef] = useState(`INV-${new Date().getFullYear()}-1001`);
  const [amount, setAmount] = useState('1200.00');
  const [currency, setCurrency] = useState(defaultMandate?.currency ?? 'USD');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AuthorizationDecisionResponse | null>(null);
  const [verification, setVerification] = useState<ReceiptVerificationResponse | null>(null);
  const [signingKey, setSigningKey] = useState<ReceiptSigningKeyResponse | null>(null);

  function applyPreset(kind: DemoPreset) {
    setError(null);
    setVerification(null);
    setSigningKey(null);
    const mandate = activeMandates[0] ?? mandates[0];
    if (mandate) {
      setMandateId(mandate.id);
      setAgentId(mandate.agentId);
      setCurrency(mandate.currency);
    }
    const allowedSupplier =
      suppliers.find((s) => mandate?.allowedSupplierIds.includes(s.id)) ?? suppliers[0];
    if (allowedSupplier) {
      setSupplierId(allowedSupplier.id);
    }
    if (defaultIntegration) {
      setIntegrationId(defaultIntegration.clientId);
    }

    const supplierAccounts = allowedSupplier ? bankAccountsBySupplier[allowedSupplier.id] ?? [] : [];
    const verified = supplierAccounts.find(
      (a) => a.verificationStatus === 'VERIFIED' && a.status === 'ACTIVE',
    );
    const unverified = supplierAccounts.find(
      (a) => a.verificationStatus !== 'VERIFIED' || a.status !== 'ACTIVE',
    );
    const otherSupplierAccount = allAccounts.find(
      (entry) => allowedSupplier && entry.supplier.id !== allowedSupplier.id,
    )?.account;

    const maxTx = mandate ? Number(mandate.maxPerTransaction) : 5000;
    const threshold = mandate?.humanApprovalAbove != null ? Number(mandate.humanApprovalAbove) : null;
    const suffix = Math.floor(1000 + Math.random() * 9000);

    if (kind === 'allow') {
      setBankAccountId(verified?.id ?? bankAccountId);
      const safeAmount = threshold != null ? Math.max(1, Math.min(threshold * 0.5, maxTx * 0.4)) : maxTx * 0.25;
      setAmount(safeAmount.toFixed(2));
      setInvoiceRef(`INV-OK-${suffix}`);
    } else if (kind === 'wrong-account') {
      setBankAccountId(otherSupplierAccount?.id ?? unverified?.id ?? bankAccountId);
      const safeAmount = threshold != null ? Math.min(threshold * 0.8, maxTx * 0.5) : maxTx * 0.5;
      setAmount(safeAmount.toFixed(2));
      setInvoiceRef(`INV-BAD-ACCT-${suffix}`);
    } else if (kind === 'over-limit') {
      setBankAccountId(verified?.id ?? bankAccountId);
      setAmount((maxTx + 1000).toFixed(2));
      setInvoiceRef(`INV-OVER-${suffix}`);
    } else {
      setBankAccountId(verified?.id ?? bankAccountId);
      const approvalAmount =
        threshold != null ? Math.min(maxTx, threshold + Math.max(1, (maxTx - threshold) * 0.5)) : maxTx * 0.9;
      setAmount(approvalAmount.toFixed(2));
      setInvoiceRef(`INV-STEPUP-${suffix}`);
    }
  }

  useEffect(() => {
    if (initialPreset) {
      applyPreset(initialPreset);
      onPresetConsumed?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialPreset]);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setVerification(null);
    setSigningKey(null);
    try {
      const decision = await apiRequest<AuthorizationDecisionResponse>(
        session,
        '/authorization/decisions',
        {
          method: 'POST',
          idempotencyKey: newIdempotencyKey('console-decision'),
          body: {
            agentId,
            mandateId,
            integrationId,
            action: {
              type: 'INVOICE_PAYMENT',
              supplierId,
              bankAccountId,
              invoiceReference: invoiceRef.trim(),
              amount: Number(amount),
              currency: currency.trim().toUpperCase(),
              businessReference: invoiceRef.trim(),
            },
            context: {
              source: 'trustrail-console-simulator',
            },
          },
        },
      );
      setResult(decision);
      onDecisionCreated(decision);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Authorization evaluation failed.';
      if (message.startsWith('401:')) {
        onUnauthorized();
        return;
      }
      setError(message);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyReceipt() {
    if (!result) return;
    setError(null);
    try {
      const [ver, key] = await Promise.all([
        apiRequest<ReceiptVerificationResponse>(session, '/receipts/verify', {
          method: 'POST',
          body: { receiptId: result.receipt.receiptId },
        }),
        apiRequest<ReceiptSigningKeyResponse>(
          session,
          `/receipts/keys/${encodeURIComponent(result.receipt.keyId)}`,
        ),
      ]);
      setVerification(ver);
      setSigningKey(key);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not verify receipt.');
    }
  }

  const missingSetup =
    agents.length === 0 || suppliers.length === 0 || allAccounts.length === 0 || activeMandates.length === 0 || integrations.length === 0;

  const codes = result?.reasonCodes ?? [];
  const checkIdentity = result
    ? !codes.includes('AGENT_INACTIVE') && !codes.includes('MANDATE_NOT_ACTIVE') && !codes.includes('MANDATE_EXPIRED')
    : true;
  const checkBeneficiary = result
    ? !codes.some((c) => c.includes('SUPPLIER_NOT_AUTHORIZED') || c.includes('BANK_ACCOUNT'))
    : true;
  const checkLimits = result
    ? !codes.some((c) => c.includes('AMOUNT_EXCEEDS') || c.includes('VELOCITY') || c.includes('DUPLICATE') || c.includes('SUSPICIOUS') || c.includes('CIRCUIT'))
    : true;
  const needsStepUp = result?.decision === 'REQUIRE_APPROVAL';

  return (
    <div className="sim-layout">
      {/* LEFT: REQUEST BUILDER */}
      <div className="card">
        <h2>Simulate AI Agent Payment Request</h2>
        <p className="card-desc">
          Pick a one-click scenario below or customize fields manually to test how TrustRail enforces
          mandates, supplier verification, and policy limits in real time.
        </p>

        {missingSetup && (
          <div className="alert alert-info" style={{ marginBottom: 14 }}>
            Make sure you have at least 1 active <strong>Agent</strong>, <strong>Supplier</strong> (with
            a verified account), <strong>Integration</strong>, and <strong>ACTIVE Mandate</strong>.
          </div>
        )}

        <div className="preset-row" style={{ marginBottom: 18 }}>
          <button type="button" className="preset-btn" onClick={() => applyPreset('allow')}>
            <strong style={{ color: '#065f46' }}><IconCheckCircle size={13} /> Routine invoice</strong>
            <span>Verified account, within limit → ALLOW</span>
          </button>
          <button type="button" className="preset-btn preset-danger" onClick={() => applyPreset('wrong-account')}>
            <strong style={{ color: '#991b1b' }}><IconXCircle size={13} /> Wrong bank account</strong>
            <span>Tampered beneficiary → DENY</span>
          </button>
          <button type="button" className="preset-btn preset-danger" onClick={() => applyPreset('over-limit')}>
            <strong style={{ color: '#991b1b' }}><IconXCircle size={13} /> Over mandate limit</strong>
            <span>Exceeds spending cap → DENY</span>
          </button>
          <button type="button" className="preset-btn preset-warn" onClick={() => applyPreset('approval')}>
            <strong style={{ color: '#92400e' }}><IconClock size={13} /> High-value payment</strong>
            <span>Above threshold → STEP-UP</span>
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="sim-agent">AI Agent</label>
              <select id="sim-agent" value={agentId} onChange={(e) => setAgentId(e.target.value)} required>
                <option value="">Select agent…</option>
                {agents.map((agent) => (
                  <option key={agent.id} value={agent.id}>
                    {agent.name} ({agent.status})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="sim-mandate">Mandate</label>
              <select id="sim-mandate" value={mandateId} onChange={(e) => setMandateId(e.target.value)} required>
                <option value="">Select mandate…</option>
                {mandates.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.mandateKey} — {m.currency} {m.maxPerTransaction}/{m.maxAmount} ({m.status})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="sim-supplier">Supplier</label>
              <select id="sim-supplier" value={supplierId} onChange={(e) => setSupplierId(e.target.value)} required>
                <option value="">Select supplier…</option>
                {suppliers.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.supplierKey})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="sim-account">Destination Bank Account</label>
              <select id="sim-account" value={bankAccountId} onChange={(e) => setBankAccountId(e.target.value)} required>
                <option value="">Select bank account…</option>
                {allAccounts.map(({ supplier, account }) => (
                  <option key={account.id} value={account.id}>
                    {supplier.name} — {account.maskedAccount ?? 'masked'} ({account.currency},{' '}
                    {account.verificationStatus})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="sim-integration">Downstream Integration</label>
              <select id="sim-integration" value={integrationId} onChange={(e) => setIntegrationId(e.target.value)} required>
                <option value="">Select integration…</option>
                {integrations.map((item) => (
                  <option key={item.id} value={item.clientId}>
                    {item.name} ({item.clientId})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="sim-invoice">Invoice Reference</label>
              <input id="sim-invoice" className="mono" value={invoiceRef} onChange={(e) => setInvoiceRef(e.target.value)} required />
            </div>

            <div className="field">
              <label htmlFor="sim-amount">Amount</label>
              <input
                id="sim-amount"
                type="number"
                step="0.01"
                min="0.01"
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label htmlFor="sim-currency">Currency</label>
              <input
                id="sim-currency"
                className="mono"
                value={currency}
                maxLength={3}
                onChange={(e) => setCurrency(e.target.value.toUpperCase())}
                required
              />
            </div>
          </div>

          {error && <div className="alert alert-error" style={{ marginTop: 14 }}>{error}</div>}

          <div className="btn-row">
            <button type="submit" className="btn btn-primary" disabled={busy} style={{ padding: '10px 20px' }}>
              <IconPlay size={14} />
              {busy ? 'Evaluating controls…' : 'Evaluate Payment Action'}
            </button>
          </div>
        </form>
      </div>

      {/* RIGHT: LIVE VERDICT PANEL */}
      <div className="card">
        <h2>Authorization Verdict</h2>
        <p className="card-desc">
          Deterministic policy outcome with cryptographic Ed25519 receipt.
        </p>

        {!result ? (
          <div className="empty-state" style={{ padding: '44px 20px' }}>
            <div style={{ display: 'inline-flex', padding: 12, borderRadius: 12, background: 'var(--accent-soft)', color: 'var(--accent-dark)', marginBottom: 12 }}>
              <IconShield size={26} />
            </div>
            <div style={{ fontWeight: 700, color: 'var(--text)', marginBottom: 4 }}>
              Ready to evaluate
            </div>
            <div>
              Choose a scenario preset on the left and click <strong>Evaluate Payment Action</strong> to see
              the live decision, security checks, and signed receipt.
            </div>
          </div>
        ) : (
          <>
            <div className={`decision-banner ${result.decision.toLowerCase()}`}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                <div>
                  <div className="decision-title">
                    {result.decision === 'ALLOW' && <IconCheckCircle size={22} />}
                    {result.decision === 'DENY' && <IconXCircle size={22} />}
                    {result.decision === 'REQUIRE_APPROVAL' && <IconClock size={22} />}
                    {result.decision.replace('_', ' ')}
                  </div>
                  <div style={{ fontSize: 12.5, marginTop: 4, opacity: 0.9 }}>
                    {result.decision === 'ALLOW' && 'All checks passed. A short-lived Ed25519 execution token was issued.'}
                    {result.decision === 'DENY' && 'Blocked before reaching the finance system. No execution token issued.'}
                    {result.decision === 'REQUIRE_APPROVAL' && 'Escalated to VerifyMe. Independent passkey sign-off required.'}
                  </div>
                </div>
                {result.decision === 'REQUIRE_APPROVAL' && (
                  <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenApprovals}>
                    Open Approvals
                  </button>
                )}
              </div>
            </div>

            <div className="check-list">
              <div className={`check-item ${checkIdentity ? 'check-pass' : 'check-fail'}`}>
                <div className="check-item-left">
                  {checkIdentity ? <IconCheckCircle size={15} /> : <IconXCircle size={15} />}
                  Agent Identity &amp; Active Mandate
                </div>
                <span className="mono" style={{ fontSize: 11 }}>{checkIdentity ? 'PASS' : 'BLOCKED'}</span>
              </div>
              <div className={`check-item ${checkBeneficiary ? 'check-pass' : 'check-fail'}`}>
                <div className="check-item-left">
                  {checkBeneficiary ? <IconCheckCircle size={15} /> : <IconXCircle size={15} />}
                  Verified Supplier Bank Account
                </div>
                <span className="mono" style={{ fontSize: 11 }}>{checkBeneficiary ? 'MATCH' : 'REJECTED'}</span>
              </div>
              <div className={`check-item ${checkLimits ? (needsStepUp ? 'check-warn' : 'check-pass') : 'check-fail'}`}>
                <div className="check-item-left">
                  {!checkLimits ? <IconXCircle size={15} /> : needsStepUp ? <IconClock size={15} /> : <IconCheckCircle size={15} />}
                  Limits, Velocity &amp; Policy Rules
                </div>
                <span className="mono" style={{ fontSize: 11 }}>
                  {!checkLimits ? 'EXCEEDED' : needsStepUp ? 'STEP-UP' : 'PASS'}
                </span>
              </div>
            </div>

            {result.reasonCodes.length > 0 && (
              <div style={{ marginBottom: 14 }}>
                <h3>Reason Codes</h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {result.reasonCodes.map((code) => (
                    <div key={code} style={{ fontSize: 12.5, display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span className={`badge badge-${result.decision.toLowerCase()}`}>{code}</span>
                      <span style={{ color: 'var(--text-muted)' }}>{REASON_LABELS[code] ?? ''}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <dl className="kv" style={{ paddingTop: 12, borderTop: '1px solid var(--border)' }}>
              <dt>Decision ID</dt>
              <dd className="mono">{shortHash(result.decisionId, 16)}</dd>
              <dt>Transaction Hash</dt>
              <dd className="mono" title={result.transactionHash}>{shortHash(result.transactionHash, 20)}</dd>
              <dt>Policy Version</dt>
              <dd className="mono">v{String(result.receipt.payload.policyVersion ?? 1)}</dd>
              <dt>Receipt Key ID</dt>
              <dd className="mono">{result.receipt.keyId}</dd>
            </dl>

            <div className="btn-row">
              <button type="button" className="btn btn-secondary btn-sm" onClick={handleVerifyReceipt}>
                <IconShield size={13} />
                Verify Ed25519 Receipt
              </button>
            </div>

            {verification && (
              <div
                className={`alert ${verification.verified ? 'alert-success' : 'alert-error'}`}
                style={{ marginTop: 12 }}
              >
                <strong>{verification.verified ? 'Signature VALID' : 'Signature INVALID'}</strong>{' '}
                — {verification.message}
                {signingKey && (
                  <div className="mono" style={{ marginTop: 4, fontSize: 11 }}>
                    {signingKey.algorithm} pubkey: {shortHash(signingKey.publicKeyX509Base64, 24)}
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
