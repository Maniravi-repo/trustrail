import { useState, type FormEvent } from 'react';
import {
  apiRequest,
  newIdempotencyKey,
  type AgentResponse,
  type MandateResponse,
  type SupplierResponse,
  type WebAuthnChallengeResponse,
} from '../lib/api';
import type { Session } from '../lib/auth';
import { performAssertionCeremony } from '../lib/webauthn';
import { IconLock } from './Icons';

interface MandatesViewProps {
  session: Session;
  agents: AgentResponse[];
  suppliers: SupplierResponse[];
  mandates: MandateResponse[];
  onRefresh: () => Promise<void>;
  onUnauthorized: () => void;
}

export function MandatesView({
  session,
  agents,
  suppliers,
  mandates,
  onRefresh,
  onUnauthorized,
}: MandatesViewProps) {
  const [agentId, setAgentId] = useState(agents.find((a) => a.status === 'ACTIVE')?.id ?? '');
  const [selectedSuppliers, setSelectedSuppliers] = useState<string[]>(
    suppliers[0] ? [suppliers[0].id] : [],
  );
  const [currency, setCurrency] = useState('USD');
  const [maxAmount, setMaxAmount] = useState('5000');
  const [maxPerTransaction, setMaxPerTransaction] = useState('5000');
  const [humanApprovalAbove, setHumanApprovalAbove] = useState('3000');
  const [validDays, setValidDays] = useState('30');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function toggleSupplier(id: string) {
    setSelectedSuppliers((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  }

  async function runAction(label: string, action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await action();
      await onRefresh();
      setNotice(label);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Mandate action failed.';
      if (message.startsWith('401:')) {
        onUnauthorized();
        return;
      }
      setError(message);
    } finally {
      setBusy(false);
    }
  }

  function handleCreate(event: FormEvent) {
    event.preventDefault();
    const targetAgent = agentId || agents.find((a) => a.status === 'ACTIVE')?.id;
    const scope = selectedSuppliers.length > 0 ? selectedSuppliers : suppliers[0] ? [suppliers[0].id] : [];
    if (!targetAgent || scope.length === 0) {
      setError('Select an active agent and at least one allowed supplier.');
      return;
    }
    const now = new Date();
    const expires = new Date(now.getTime() + Number(validDays) * 86_400_000);
    void runAction('Draft mandate created. Submit it for independent passkey approval.', async () => {
      await apiRequest(session, '/mandates', {
        method: 'POST',
        idempotencyKey: newIdempotencyKey('console-mandate'),
        body: {
          agentId: targetAgent,
          actionType: 'INVOICE_PAYMENT',
          currency: currency.trim().toUpperCase(),
          maxAmount: Number(maxAmount),
          maxPerTransaction: Number(maxPerTransaction),
          allowedSupplierIds: scope,
          humanApprovalAbove: humanApprovalAbove ? Number(humanApprovalAbove) : null,
          validFrom: now.toISOString(),
          expiresAt: expires.toISOString(),
        },
      });
    });
  }

  function handleApproveWithPasskey(mandate: MandateResponse) {
    void runAction(`Mandate ${mandate.mandateKey} approved with WebAuthn passkey and activated.`, async () => {
      const challenge = await apiRequest<WebAuthnChallengeResponse>(
        session,
        `/mandates/${mandate.id}/approval-challenges`,
        { method: 'POST' },
      );
      const assertion = await performAssertionCeremony(challenge);
      await apiRequest(session, `/mandates/${mandate.id}/approve`, {
        method: 'POST',
        body: {
          challengeId: challenge.challengeId,
          assertion,
        },
      });
    });
  }

  const supplierName = (id: string) => suppliers.find((s) => s.id === id)?.name ?? id.slice(0, 8);
  const agentName = (id: string) => agents.find((a) => a.id === id)?.name ?? id.slice(0, 8);

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-success">{notice}</div>}

      <div className="card">
        <h2>Create IntentLock Mandate</h2>
        <p className="card-desc">
          Define bounded financial authority for an AI agent. Activation requires approval by a
          different tenant user verified with a WebAuthn passkey.
        </p>

        <form onSubmit={handleCreate}>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="mnd-agent">AI Agent</label>
              <select
                id="mnd-agent"
                value={agentId || agents.find((a) => a.status === 'ACTIVE')?.id || ''}
                onChange={(e) => setAgentId(e.target.value)}
                required
              >
                <option value="">Select active agent…</option>
                {agents.filter((a) => a.status === 'ACTIVE').map((a) => (
                  <option key={a.id} value={a.id}>{a.name} ({a.agentKey})</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="mnd-currency">Currency</label>
              <input id="mnd-currency" maxLength={3} value={currency} onChange={(e) => setCurrency(e.target.value.toUpperCase())} required />
            </div>
            <div className="field">
              <label htmlFor="mnd-max">Total Mandate Limit</label>
              <input id="mnd-max" type="number" step="0.01" min="0.01" value={maxAmount} onChange={(e) => setMaxAmount(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="mnd-pertx">Max Per Transaction</label>
              <input id="mnd-pertx" type="number" step="0.01" min="0.01" value={maxPerTransaction} onChange={(e) => setMaxPerTransaction(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="mnd-threshold">Human Approval Above</label>
              <input id="mnd-threshold" type="number" step="0.01" min="0" value={humanApprovalAbove} onChange={(e) => setHumanApprovalAbove(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="mnd-days">Valid For (days)</label>
              <input id="mnd-days" type="number" min="1" max="365" value={validDays} onChange={(e) => setValidDays(e.target.value)} required />
            </div>

            <div className="field full">
              <label>Allowed Suppliers</label>
              {suppliers.length === 0 ? (
                <div style={{ color: '#64748b', fontSize: 12 }}>Register a supplier in Registry first.</div>
              ) : (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
                  {suppliers.map((s) => (
                    <label
                      key={s.id}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 6,
                        padding: '7px 12px',
                        borderRadius: 9,
                        border: selectedSuppliers.includes(s.id) ? '1.5px solid var(--accent)' : '1px solid var(--border-strong)',
                        cursor: 'pointer',
                        background: selectedSuppliers.includes(s.id) ? 'var(--accent-soft)' : '#fff',
                        fontWeight: selectedSuppliers.includes(s.id) ? 600 : 500,
                        transition: 'border-color 0.14s ease, background 0.14s ease',
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={selectedSuppliers.includes(s.id)}
                        onChange={() => toggleSupplier(s.id)}
                      />
                      <span>{s.name}</span>
                    </label>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="btn-row">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <IconLock size={14} />
              Create Draft Mandate
            </button>
          </div>
        </form>
      </div>

      <div className="card">
        <h2>Mandates ({mandates.length})</h2>
        <p className="card-desc">
          Submit a draft mandate, then switch to an independent approver account (e.g.{' '}
          <code>finance-approver</code>) to sign it with WebAuthn.
        </p>

        {mandates.length === 0 ? (
          <div className="empty-state">No mandates created yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Mandate</th>
                  <th>Limits</th>
                  <th>Suppliers</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {mandates.map((m) => (
                  <tr key={m.id}>
                    <td>
                      <strong className="mono">{m.mandateKey}</strong>
                      <div style={{ fontSize: 12, color: '#64748b' }}>Agent: {agentName(m.agentId)}</div>
                    </td>
                    <td>
                      <div>{m.currency} {m.maxPerTransaction} / tx · {m.maxAmount} total</div>
                      <div style={{ fontSize: 12, color: '#64748b' }}>
                        Approval above: {m.humanApprovalAbove ?? 'none'}
                      </div>
                    </td>
                    <td>
                      {m.allowedSupplierIds.map((sid) => (
                        <span key={sid} className="badge badge-info" style={{ marginRight: 4 }}>
                          {supplierName(sid)}
                        </span>
                      ))}
                    </td>
                    <td>
                      <span className={`badge badge-${m.status.toLowerCase()}`}>{m.status}</span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {m.status === 'DRAFT' && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={busy}
                            onClick={() =>
                              void runAction(`Submitted ${m.mandateKey} for approval.`, () =>
                                apiRequest(session, `/mandates/${m.id}/submit`, { method: 'POST' }),
                              )
                            }
                          >
                            Submit
                          </button>
                        )}
                        {m.status === 'PENDING_APPROVAL' && (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={busy}
                            onClick={() => handleApproveWithPasskey(m)}
                          >
                            Approve (Passkey)
                          </button>
                        )}
                        {m.status === 'ACTIVE' && (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={busy}
                            onClick={() =>
                              void runAction(`Revoked ${m.mandateKey}.`, () =>
                                apiRequest(session, `/mandates/${m.id}/revoke`, { method: 'POST' }),
                              )
                            }
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
