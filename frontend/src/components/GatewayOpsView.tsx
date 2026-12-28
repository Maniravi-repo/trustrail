import { useState, type FormEvent } from 'react';
import { IconAlert, IconCheckCircle, IconRefresh, IconServer, IconShield } from './Icons';

interface GatewayStatus {
  gatewayId: string;
  localKeyId: string;
  maxSinglePayment: number;
  dailyCeiling: number;
  entityDailyCeiling: number;
  tenantDailyCeiling: number;
  tenantEpochs: Record<string, number>;
  mandateEpochs: Record<string, number>;
  pendingOutboxCount: number;
  deadLetterOutboxCount: number;
}

interface OutboxRecord {
  jti: string;
  decisionId: string;
  executionReference: string;
  executionStatus: string;
  idempotencyKey: string;
  status: string;
  attempts: number;
  maxAttempts: number;
  nextAttemptAt: string;
  lastError: string | null;
}

interface LedgerEntry {
  jti: string;
  tenantId: string;
  entityId: string;
  mandateId: string;
  amount: number;
  currency: string;
  executionReference: string;
  status: string;
  updatedAt: string;
}

interface GatewayOpsViewProps {
  defaultOperatorId: string;
}

export function GatewayOpsView({ defaultOperatorId }: GatewayOpsViewProps) {
  const [gatewayBaseUrl, setGatewayBaseUrl] = useState('/gateway');
  const [gatewayAuthToken, setGatewayAuthToken] = useState('');
  const [status, setStatus] = useState<GatewayStatus | null>(null);
  const [uncertain, setUncertain] = useState<LedgerEntry[]>([]);
  const [deadLetters, setDeadLetters] = useState<OutboxRecord[]>([]);
  const [requeueJti, setRequeueJti] = useState<string | null>(null);
  const [operatorId, setOperatorId] = useState(defaultOperatorId);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function gwRequest<T>(path: string, init?: { method?: string; body?: unknown }): Promise<T> {
    if (!gatewayAuthToken.trim()) {
      throw new Error('Enter the X-Gateway-Auth operator token first (kept in memory only).');
    }
    const base = gatewayBaseUrl.trim().replace(/\/+$/, '');
    const headers: Record<string, string> = {
      'X-Gateway-Auth': gatewayAuthToken.trim(),
    };
    if (init?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const response = await fetch(`${base}/v1${path}`, {
      method: init?.method ?? 'GET',
      headers,
      body: init?.body === undefined ? undefined : JSON.stringify(init.body),
    });
    const text = await response.text();
    if (!response.ok) {
      let detail = text || response.statusText;
      try {
        const parsed = JSON.parse(text) as { message?: string; error?: string };
        detail = parsed.message || parsed.error || detail;
      } catch {
        // preserve raw text
      }
      throw new Error(`${response.status}: ${detail}`);
    }
    return (text ? JSON.parse(text) : undefined) as T;
  }

  async function loadAll() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const [st, unk, dlq] = await Promise.all([
        gwRequest<GatewayStatus>('/status'),
        gwRequest<LedgerEntry[]>('/executions/uncertain?limit=50'),
        gwRequest<OutboxRecord[]>('/outbox/dead-letter?limit=50'),
      ]);
      setStatus(st);
      setUncertain(unk);
      setDeadLetters(dlq);
      setNotice('Gateway operational telemetry refreshed.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reach customer enforcement gateway.');
    } finally {
      setBusy(false);
    }
  }

  async function handleFlushOutbox() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await gwRequest<{ sent: number; pendingRemaining: number; deadLetterCount: number }>(
        '/outbox/flush',
        { method: 'POST' },
      );
      setNotice(
        `Outbox flushed: ${res.sent} sent, ${res.pendingRemaining} pending, ${res.deadLetterCount} dead-letter.`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to flush outbox.');
    } finally {
      setBusy(false);
    }
  }

  async function handleReconcile(jti: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const entry = await gwRequest<LedgerEntry>(`/executions/${encodeURIComponent(jti)}/reconcile`, {
        method: 'POST',
      });
      setNotice(`Reconciled ${jti}: status is now ${entry.status}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reconciliation call failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRequeueSubmit(event: FormEvent) {
    event.preventDefault();
    if (!requeueJti) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await gwRequest<OutboxRecord>(`/outbox/dead-letter/${encodeURIComponent(requeueJti)}/requeue`, {
        method: 'POST',
        body: { operatorId: operatorId.trim(), reason: reason.trim() },
      });
      setNotice(`Requeued confirmation for ${requeueJti} (cloud confirmation ONLY — payment not re-executed).`);
      setRequeueJti(null);
      setReason('');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to requeue dead-letter record.');
    } finally {
      setBusy(false);
    }
  }

  const healthy =
    status !== null && status.deadLetterOutboxCount === 0 && uncertain.length === 0;

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-success">{notice}</div>}

      <div className="card">
        <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <IconServer size={17} style={{ color: 'var(--accent-dark)' }} />
          Gateway Connection
        </h2>
        <p className="card-desc">
          Connect directly to a Customer Enforcement Gateway (<code>/gateway/v1/*</code>). The{' '}
          <code>X-Gateway-Auth</code> token stays strictly in React memory and is never persisted to browser storage.
        </p>
        <form
          className="form-grid"
          onSubmit={(e) => {
            e.preventDefault();
            void loadAll();
          }}
        >
          <div className="field">
            <label htmlFor="gw-ops-url">Gateway Base Path / URL</label>
            <input
              id="gw-ops-url"
              className="mono"
              value={gatewayBaseUrl}
              onChange={(e) => setGatewayBaseUrl(e.target.value)}
              placeholder="/gateway"
              required
            />
          </div>
          <div className="field">
            <label htmlFor="gw-ops-tok">X-Gateway-Auth Token (memory only)</label>
            <input
              id="gw-ops-tok"
              type="password"
              autoComplete="off"
              value={gatewayAuthToken}
              onChange={(e) => setGatewayAuthToken(e.target.value)}
              placeholder="Paste gateway operator token"
              required
            />
          </div>
          <div className="field full" style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
              <IconRefresh size={13} /> Load Gateway Telemetry
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={busy || !status}
              onClick={() => void handleFlushOutbox()}
            >
              Flush Confirmation Outbox
            </button>
          </div>
        </form>
      </div>

      {status && (
        <div className="grid-2">
          <div className="card">
            <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <IconShield size={17} style={{ color: 'var(--accent-dark)' }} />
              Gateway Posture
              <span className={`badge badge-${healthy ? 'active' : 'pending'}`} style={{ marginLeft: 'auto' }}>
                {healthy ? 'Healthy' : 'Action Required'}
              </span>
            </h2>
            <div className="table-wrap">
              <table>
                <tbody>
                  <tr><th>Gateway ID</th><td className="mono">{status.gatewayId}</td></tr>
                  <tr><th>Co-Signing Key ID</th><td className="mono">{status.localKeyId}</td></tr>
                  <tr><th>Max Single Payment</th><td className="mono">{status.maxSinglePayment}</td></tr>
                  <tr><th>Daily Ceiling (Global / Entity / Tenant)</th><td className="mono">{status.dailyCeiling} / {status.entityDailyCeiling} / {status.tenantDailyCeiling}</td></tr>
                  <tr><th>Pending Outbox</th><td className="mono">{status.pendingOutboxCount}</td></tr>
                  <tr>
                    <th>Dead-Letter Outbox</th>
                    <td className="mono">
                      <span className={`badge badge-${status.deadLetterOutboxCount > 0 ? 'revoked' : 'active'}`}>
                        {status.deadLetterOutboxCount}
                      </span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <IconCheckCircle size={17} style={{ color: 'var(--accent-dark)' }} />
              Monotonic Revocation Floors
            </h2>
            <p className="card-desc">
              Highest committed tenant and mandate revocation epochs. Stale or rolled-back pushes are rejected with HTTP <code>409</code>.
            </p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Scope</th><th>ID</th><th>Epoch Floor</th></tr>
                </thead>
                <tbody>
                  {Object.entries(status.tenantEpochs).map(([id, epoch]) => (
                    <tr key={`t-${id}`}><td>TENANT</td><td className="mono">{id}</td><td className="mono">{epoch}</td></tr>
                  ))}
                  {Object.entries(status.mandateEpochs).map(([id, epoch]) => (
                    <tr key={`m-${id}`}><td>MANDATE</td><td className="mono">{id}</td><td className="mono">{epoch}</td></tr>
                  ))}
                  {Object.keys(status.tenantEpochs).length === 0 && Object.keys(status.mandateEpochs).length === 0 && (
                    <tr><td colSpan={3} style={{ color: 'var(--text-subtle)' }}>No revocation floors recorded yet.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      <div className="card">
        <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <IconAlert size={17} style={{ color: 'var(--approve-text)' }} />
          Uncertain Executions ({uncertain.length})
        </h2>
        <p className="card-desc">
          Payments in <code>UNKNOWN</code>, <code>EXECUTING</code>, or <code>CONSUMED</code> state (oldest first).{' '}
          <strong>Never blindly re-issue an uncertain payment</strong> — query the downstream bank/ERP status first.
        </p>
        {uncertain.length === 0 ? (
          <div className="empty-state">No uncertain executions.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>JTI / Ref</th>
                  <th>Status</th>
                  <th>Amount</th>
                  <th>Updated</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {uncertain.map((e) => (
                  <tr key={e.jti}>
                    <td>
                      <div className="mono"><strong>{e.jti}</strong></div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-subtle)' }}>{e.executionReference}</div>
                    </td>
                    <td><span className="badge badge-pending">{e.status}</span></td>
                    <td className="mono">{e.currency} {e.amount}</td>
                    <td className="mono" style={{ fontSize: 11 }}>{e.updatedAt}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={busy}
                        onClick={() => void handleReconcile(e.jti)}
                      >
                        Reconcile
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <IconAlert size={17} style={{ color: 'var(--deny-text)' }} />
          Dead-Letter Confirmation Outbox ({deadLetters.length})
        </h2>
        <p className="card-desc">
          Cloud confirmation receipts that exhausted automatic retries. Requeueing retries{' '}
          <strong>cloud confirmation ONLY</strong> using the original idempotency key — it never re-executes the payment.
        </p>
        {deadLetters.length === 0 ? (
          <div className="empty-state">No dead-letter confirmations.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>JTI / Idempotency Key</th>
                  <th>Outcome</th>
                  <th>Attempts</th>
                  <th>Last Error</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {deadLetters.map((rec) => (
                  <tr key={rec.jti}>
                    <td>
                      <div className="mono"><strong>{rec.jti}</strong></div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-subtle)' }}>{rec.idempotencyKey}</div>
                    </td>
                    <td><span className="badge badge-info">{rec.executionStatus}</span></td>
                    <td className="mono">{rec.attempts} / {rec.maxAttempts}</td>
                    <td style={{ fontSize: 12, maxWidth: 280 }}>{rec.lastError ?? '—'}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={busy}
                        onClick={() => {
                          setRequeueJti(rec.jti);
                          setReason('');
                        }}
                      >
                        Requeue Confirmation
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {requeueJti && (
          <form onSubmit={(e) => void handleRequeueSubmit(e)} className="form-grid" style={{ marginTop: 16 }}>
            <div className="field">
              <label htmlFor="req-op">Operator ID (audit trail)</label>
              <input id="req-op" className="mono" value={operatorId} onChange={(e) => setOperatorId(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="req-reason">Incident Ticket / Reason</label>
              <input id="req-reason" placeholder="INC-2026-42 cloud restored" value={reason} onChange={(e) => setReason(e.target.value)} required />
            </div>
            <div className="field full" style={{ display: 'flex', gap: 8 }}>
              <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                Confirm Requeue ({requeueJti})
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setRequeueJti(null)}>
                Cancel
              </button>
            </div>
          </form>
        )}
      </div>
    </>
  );
}
