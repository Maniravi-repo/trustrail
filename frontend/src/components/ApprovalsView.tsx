import { useState } from 'react';
import {
  apiRequest,
  type ApprovalSummary,
  type AuthorizationDecisionResponse,
  type WebAuthnChallengeResponse,
} from '../lib/api';
import type { Session } from '../lib/auth';
import { shortHash } from '../lib/crypto';
import { performAssertionCeremony, performRegistrationCeremony } from '../lib/webauthn';
import { IconCheckCircle, IconFingerprint, IconShield, IconXCircle } from './Icons';

interface ApprovalsViewProps {
  session: Session;
  approvals: ApprovalSummary[];
  onRefresh: () => Promise<void>;
  onUnauthorized: () => void;
}

export function ApprovalsView({
  session,
  approvals,
  onRefresh,
  onUnauthorized,
}: ApprovalsViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [enrolling, setEnrolling] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function handleEnrollPasskey() {
    setEnrolling(true);
    setError(null);
    setNotice(null);
    try {
      const challenge = await apiRequest<WebAuthnChallengeResponse>(
        session,
        '/auth/webauthn/registration-challenges',
        { method: 'POST' },
      );
      const credential = await performRegistrationCeremony(challenge);
      await apiRequest(session, '/auth/webauthn/credentials', {
        method: 'POST',
        body: { challengeId: challenge.challengeId, credential },
      });
      setNotice(`Passkey enrolled for ${session.username}. You can now approve mandates and high-value actions.`);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Passkey enrollment failed.';
      if (message.startsWith('401:')) {
        onUnauthorized();
        return;
      }
      setError(message);
    } finally {
      setEnrolling(false);
    }
  }

  async function handleDecision(approval: ApprovalSummary, decision: 'APPROVE' | 'REJECT') {
    setBusyId(approval.id);
    setError(null);
    setNotice(null);
    try {
      const challenge = await apiRequest<WebAuthnChallengeResponse>(
        session,
        `/approvals/${approval.id}/challenges`,
        { method: 'POST', body: { decision } },
      );
      const assertion = await performAssertionCeremony(challenge);
      const path = decision === 'APPROVE' ? 'approve' : 'reject';
      const result = await apiRequest<AuthorizationDecisionResponse>(
        session,
        `/approvals/${approval.id}/${path}`,
        {
          method: 'POST',
          body: { challengeId: challenge.challengeId, assertion },
        },
      );
      await onRefresh();
      setNotice(
        `Action ${approval.invoiceReference} ${decision === 'APPROVE' ? 'approved' : 'rejected'} via passkey → final decision: ${result.decision}.`,
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Approval action failed.';
      if (message.startsWith('401:')) {
        onUnauthorized();
        return;
      }
      setError(message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-success">{notice}</div>}

      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
          <div>
            <h2>VerifyMe — Pending Human Approvals ({approvals.length})</h2>
            <p className="card-desc" style={{ marginBottom: 0 }}>
              Every approval is bound to the exact invoice, masked bank account, amount, and transaction hash.
              Requester self-approval is blocked by the backend.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={enrolling}
            onClick={() => void handleEnrollPasskey()}
          >
            <IconFingerprint size={15} />
            {enrolling ? 'Registering passkey…' : `Enroll Passkey (${session.username})`}
          </button>
        </div>
      </div>

      {approvals.length === 0 ? (
        <div className="card">
          <div className="empty-state">
            <div style={{ display: 'inline-flex', padding: 10, borderRadius: 11, background: 'var(--allow-bg)', color: 'var(--allow-text)', marginBottom: 10 }}>
              <IconShield size={22} />
            </div>
            <div style={{ fontWeight: 700, color: 'var(--text)', marginBottom: 3 }}>All clear — no pending approvals</div>
            <div>Trigger a <strong>High-value payment</strong> in the Simulator to create a step-up approval request.</div>
          </div>
        </div>
      ) : (
        <div className="grid-2">
          {approvals.map((item) => (
            <div key={item.id} className="card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
                <div>
                  <h3 style={{ margin: 0 }}>{item.invoiceReference}</h3>
                  <div style={{ fontSize: 12, color: 'var(--text-subtle)' }}>
                    {item.supplierName} · <span className="mono">{item.maskedAccount ?? 'masked'}</span>
                  </div>
                </div>
                <span className={`badge badge-${item.status.toLowerCase()}`}>{item.status}</span>
              </div>

              <div style={{ fontSize: 28, fontWeight: 800, letterSpacing: '-0.03em', margin: '14px 0' }}>
                {item.currency} {Number(item.amount).toLocaleString(undefined, { minimumFractionDigits: 2 })}
              </div>

              <dl className="kv">
                <dt>Transaction Hash</dt>
                <dd className="mono" title={item.transactionHash}>{shortHash(item.transactionHash, 18)}</dd>
                <dt>Integration</dt>
                <dd className="mono">{item.integrationId}</dd>
                <dt>Expires At</dt>
                <dd className="mono">{item.expiresAt}</dd>
              </dl>

              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busyId === item.id || item.status !== 'PENDING'}
                  onClick={() => void handleDecision(item, 'APPROVE')}
                >
                  <IconCheckCircle size={13} />
                  Approve with Passkey
                </button>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={busyId === item.id || item.status !== 'PENDING'}
                  onClick={() => void handleDecision(item, 'REJECT')}
                >
                  <IconXCircle size={13} />
                  Reject with Passkey
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
