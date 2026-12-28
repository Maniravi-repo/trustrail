import { useEffect, useState, type FormEvent } from 'react';
import { apiRequest, type SupplierResponse } from '../lib/api';
import type { Session } from '../lib/auth';
import { IconAlert, IconLock, IconReceipt, IconServer, IconShield } from './Icons';

export interface SecurityIncident {
  id: string;
  severity: string;
  category: string;
  title: string;
  detail: string | null;
  status: string;
  createdAt: string;
}

export interface SecurityAlert {
  id: string;
  incidentId: string;
  channel: string;
  status: string;
  payload: Record<string, unknown>;
  createdAt: string;
}

export interface GatewayInstance {
  id: string;
  gatewayId: string;
  name: string;
  endpointUrl: string | null;
  status: string;
  lastSyncedEpoch: number;
  createdAt: string;
}

export interface BusinessObligation {
  id: string;
  supplierId: string;
  normalizedInvoiceRef: string;
  billingPeriod: string;
  milestoneKey: string;
  originalAmount: number;
  currency: string;
  status: string;
  createdAt: string;
}

export interface ReconciliationFeed {
  rail: string;
  currency: string;
  lastCursor: string | null;
  lastClosingBalance: number | null;
  feedHealth: string;
  lastFetchedAt: string | null;
}

interface SecurityViewProps {
  session: Session;
  incidents: SecurityIncident[];
  feeds: ReconciliationFeed[];
  suppliers: SupplierResponse[];
  onRefresh: () => Promise<void>;
  onUnauthorized: () => void;
}

export function SecurityView({
  session,
  incidents,
  feeds,
  suppliers,
  onRefresh,
  onUnauthorized,
}: SecurityViewProps) {
  const [targetType, setTargetType] = useState<'TENANT' | 'AGENT' | 'MANDATE' | 'SUPPLIER'>('TENANT');
  const [targetId, setTargetId] = useState('');
  const [reason, setReason] = useState('Suspected credential compromise');
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [gateways, setGateways] = useState<GatewayInstance[]>([]);
  const [obligations, setObligations] = useState<BusinessObligation[]>([]);
  const [gwId, setGwId] = useState('');
  const [gwName, setGwName] = useState('');
  const [gwUrl, setGwUrl] = useState('https://gateway.example.com');
  const [obSupplierId, setObSupplierId] = useState(suppliers[0]?.id ?? '');
  const [obInvoice, setObInvoice] = useState('');
  const [obPeriod, setObPeriod] = useState('2026-12');
  const [obMilestone, setObMilestone] = useState('FULL');
  const [obAmount, setObAmount] = useState('1000.00');
  const [obCurrency, setObCurrency] = useState('USD');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function loadV9Extras() {
    try {
      const [alertList, gatewayList, obligationList] = await Promise.all([
        apiRequest<SecurityAlert[]>(session, '/security/alerts?limit=50').catch(() => [] as SecurityAlert[]),
        apiRequest<GatewayInstance[]>(session, '/gateways').catch(() => [] as GatewayInstance[]),
        apiRequest<BusinessObligation[]>(session, '/obligations').catch(() => [] as BusinessObligation[]),
      ]);
      setAlerts(alertList);
      setGateways(gatewayList);
      setObligations(obligationList);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to load V9 security data.';
      if (message.startsWith('401:')) {
        onUnauthorized();
      }
    }
  }

  useEffect(() => {
    void loadV9Extras();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.tenantId, incidents.length]);

  useEffect(() => {
    if (!obSupplierId && suppliers.length > 0) {
      setObSupplierId(suppliers[0].id);
    }
  }, [suppliers, obSupplierId]);

  async function runAction(label: string, action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await action();
      await Promise.all([onRefresh(), loadV9Extras()]);
      setNotice(label);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Security operation failed.';
      if (message.startsWith('401:')) {
        onUnauthorized();
        return;
      }
      setError(message);
    } finally {
      setBusy(false);
    }
  }

  function handleFreeze(event: FormEvent) {
    event.preventDefault();
    void runAction(`Emergency lockdown triggered for ${targetType}.`, async () => {
      await apiRequest(session, '/security/freeze', {
        method: 'POST',
        body: {
          targetType,
          targetId: targetType === 'TENANT' ? null : targetId.trim(),
          reason: reason.trim(),
        },
      });
    });
  }

  function handleSimulateUnmatchedFeed() {
    const suffix = Math.floor(1000 + Math.random() * 9000);
    const existing = feeds.find((f) => f.rail === 'BANK_TRANSFER');
    const opening = existing?.lastClosingBalance ?? 10000;
    const closing = opening - 750;
    void runAction('Simulated unmatched SFTP debit ingested — incident created and rail frozen.', async () => {
      await apiRequest(session, '/reconciliation/bank-feed', {
        method: 'POST',
        body: {
          rail: 'BANK_TRANSFER',
          currency: 'USD',
          cursor: `demo-cur-${suffix}`,
          expectedPreviousCursor: existing?.lastCursor ?? null,
          openingBalance: opening,
          closingBalance: closing,
          entries: [
            {
              bankTxRef: `SFTP-BYPASS-${suffix}`,
              direction: 'DEBIT',
              amount: 750,
              currency: 'USD',
              beneficiaryFingerprint: 'fp-unmatched-sftp',
              occurredAt: new Date().toISOString(),
            },
          ],
        },
      });
    });
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-success">{notice}</div>}

      <div className="grid-2">
        <div className="card">
          <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconLock size={17} style={{ color: 'var(--deny-text)' }} /> Emergency Lockdown</h2>
          <p className="card-desc">
            Immediately revoke active mandates, agents, or suppliers and bump <code>revocation_epoch</code>.
            Tenant admins retain read access to audit and reconciliation.
          </p>
          <form onSubmit={handleFreeze} className="form-grid">
            <div className="field">
              <label htmlFor="freeze-type">Target Scope</label>
              <select
                id="freeze-type"
                value={targetType}
                onChange={(e) => setTargetType(e.target.value as 'TENANT' | 'AGENT' | 'MANDATE' | 'SUPPLIER')}
              >
                <option value="TENANT">Entire Tenant (freeze all mandates &amp; feeds)</option>
                <option value="AGENT">Single Agent (revoke + kill credentials)</option>
                <option value="MANDATE">Single Mandate (revoke + bump epoch)</option>
                <option value="SUPPLIER">Single Supplier (block supplier)</option>
              </select>
            </div>
            {targetType !== 'TENANT' && (
              <div className="field">
                <label htmlFor="freeze-id">Target UUID</label>
                <input id="freeze-id" className="mono" value={targetId} onChange={(e) => setTargetId(e.target.value)} required />
              </div>
            )}
            <div className="field full">
              <label htmlFor="freeze-reason">Reason</label>
              <input id="freeze-reason" value={reason} onChange={(e) => setReason(e.target.value)} required />
            </div>
            <div className="field full">
              <button type="submit" className="btn btn-danger" disabled={busy}>
                Trigger Emergency Freeze
              </button>
            </div>
          </form>
        </div>

        <div className="card">
          <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconShield size={17} style={{ color: 'var(--accent-dark)' }} /> Bank-Feed Reconciliation Health</h2>
          <p className="card-desc">
            Independent read-only bank statement matching. Any unmatched SFTP/portal debit or balance
            mismatch marks the rail <code>FAILED</code> and blocks new authorizations.
          </p>
          {feeds.length === 0 ? (
            <div className="empty-state" style={{ marginBottom: 12 }}>No bank feeds ingested yet.</div>
          ) : (
            <div className="table-wrap" style={{ marginBottom: 12 }}>
              <table>
                <thead>
                  <tr>
                    <th>Rail</th>
                    <th>Health</th>
                    <th>Balance</th>
                    <th>Cursor</th>
                  </tr>
                </thead>
                <tbody>
                  {feeds.map((f) => (
                    <tr key={f.rail}>
                      <td className="mono"><strong>{f.rail}</strong></td>
                      <td>
                        <span className={`badge badge-${f.feedHealth === 'HEALTHY' ? 'active' : 'revoked'}`}>
                          {f.feedHealth}
                        </span>
                      </td>
                      <td className="mono">{f.currency} {f.lastClosingBalance ?? '—'}</td>
                      <td className="mono">{f.lastCursor ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={handleSimulateUnmatchedFeed}>
            Simulate Unmatched SFTP Payout (Demo)
          </button>
        </div>
      </div>

      <div className="card">
        <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconAlert size={17} style={{ color: 'var(--approve-text)' }} /> Security Incidents ({incidents.length})</h2>
        <p className="card-desc">
          Automatically raised on unmatched/mismatched payouts, feed failures, and emergency freezes.
        </p>
        {incidents.length === 0 ? (
          <div className="empty-state">No security incidents recorded.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Category</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr key={inc.id}>
                    <td><span className="badge badge-revoked">{inc.severity}</span></td>
                    <td>
                      <strong>{inc.title}</strong>
                      {inc.detail && <div style={{ fontSize: 12, color: 'var(--text-subtle)' }}>{inc.detail}</div>}
                    </td>
                    <td className="mono">{inc.category}</td>
                    <td>
                      <span className={`badge badge-${inc.status === 'RESOLVED' ? 'active' : 'pending'}`}>
                        {inc.status}
                      </span>
                    </td>
                    <td>
                      {inc.status !== 'RESOLVED' && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={busy}
                          onClick={() =>
                            void runAction('Incident marked resolved.', () =>
                              apiRequest(session, `/security/incidents/${inc.id}/resolve`, {
                                method: 'POST',
                                body: { note: 'Reviewed via TrustRail Console' },
                              }),
                            )
                          }
                        >
                          Resolve
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="grid-2">
        <div className="card">
          <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconServer size={17} style={{ color: 'var(--accent-dark)' }} /> Customer Enforcement Gateways ({gateways.length})</h2>
          <p className="card-desc">
            Register standalone dual-root gateway instances (<code>gateway/customer-enforcement</code>) and disable compromised nodes.
          </p>
          <form
            className="form-grid"
            style={{ marginBottom: 14 }}
            onSubmit={(e) => {
              e.preventDefault();
              void runAction(`Gateway ${gwId.trim()} registered.`, async () => {
                await apiRequest(session, '/gateways', {
                  method: 'POST',
                  body: { gatewayId: gwId.trim(), name: gwName.trim(), endpointUrl: gwUrl.trim() || null },
                });
                setGwId('');
                setGwName('');
              });
            }}
          >
            <div className="field">
              <label htmlFor="gw-id">Gateway ID</label>
              <input id="gw-id" className="mono" placeholder="gw-prod-1" value={gwId} onChange={(e) => setGwId(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="gw-name">Name</label>
              <input id="gw-name" placeholder="Primary Customer Gateway" value={gwName} onChange={(e) => setGwName(e.target.value)} required />
            </div>
            <div className="field full">
              <label htmlFor="gw-url">Endpoint URL</label>
              <input id="gw-url" className="mono" value={gwUrl} onChange={(e) => setGwUrl(e.target.value)} />
            </div>
            <div className="field full">
              <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>Register Gateway</button>
            </div>
          </form>

          {gateways.length === 0 ? (
            <div className="empty-state">No customer gateways registered yet.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Gateway ID</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {gateways.map((gw) => (
                    <tr key={gw.id}>
                      <td>
                        <div className="mono"><strong>{gw.gatewayId}</strong></div>
                        <div style={{ fontSize: 12, color: 'var(--text-subtle)' }}>{gw.name}</div>
                      </td>
                      <td>
                        <span className={`badge badge-${gw.status === 'ACTIVE' ? 'active' : 'revoked'}`}>
                          {gw.status}
                        </span>
                      </td>
                      <td>
                        {gw.status === 'ACTIVE' && (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={busy}
                            onClick={() =>
                              void runAction(`Gateway ${gw.gatewayId} disabled.`, () =>
                                apiRequest(session, `/gateways/${gw.id}/disable`, { method: 'POST' }),
                              )
                            }
                          >
                            Disable
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconReceipt size={17} style={{ color: 'var(--accent-dark)' }} /> Business Obligations ({obligations.length})</h2>
          <p className="card-desc">
            Track normalized supplier invoices by billing period and milestone to prevent duplicate payments.
          </p>
          <form
            className="form-grid"
            style={{ marginBottom: 14 }}
            onSubmit={(e) => {
              e.preventDefault();
              void runAction(`Obligation ${obInvoice.trim()} registered.`, async () => {
                await apiRequest(session, '/obligations', {
                  method: 'POST',
                  body: {
                    supplierId: obSupplierId,
                    invoiceReference: obInvoice.trim(),
                    billingPeriod: obPeriod.trim(),
                    milestoneKey: obMilestone.trim(),
                    originalAmount: Number(obAmount),
                    currency: obCurrency.trim().toUpperCase(),
                  },
                });
                setObInvoice('');
              });
            }}
          >
            <div className="field">
              <label htmlFor="ob-sup">Supplier</label>
              <select id="ob-sup" value={obSupplierId} onChange={(e) => setObSupplierId(e.target.value)} required>
                {suppliers.map((s) => (
                  <option key={s.id} value={s.id}>{s.name}</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="ob-inv">Invoice Ref</label>
              <input id="ob-inv" className="mono" placeholder="INV-2026-1001" value={obInvoice} onChange={(e) => setObInvoice(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="ob-period">Billing Period</label>
              <input id="ob-period" className="mono" value={obPeriod} onChange={(e) => setObPeriod(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="ob-mile">Milestone</label>
              <input id="ob-mile" className="mono" value={obMilestone} onChange={(e) => setObMilestone(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="ob-amt">Amount</label>
              <input id="ob-amt" type="number" step="0.01" min="0.01" value={obAmount} onChange={(e) => setObAmount(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="ob-cur">Currency</label>
              <input id="ob-cur" className="mono" maxLength={3} value={obCurrency} onChange={(e) => setObCurrency(e.target.value)} required />
            </div>
            <div className="field full">
              <button type="submit" className="btn btn-primary btn-sm" disabled={busy || suppliers.length === 0}>
                Register Obligation
              </button>
            </div>
          </form>

          {obligations.length === 0 ? (
            <div className="empty-state">No business obligations recorded.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Normalized Invoice</th>
                    <th>Period / Milestone</th>
                    <th>Amount</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {obligations.map((ob) => (
                    <tr key={ob.id}>
                      <td className="mono"><strong>{ob.normalizedInvoiceRef}</strong></td>
                      <td className="mono">{ob.billingPeriod} / {ob.milestoneKey}</td>
                      <td className="mono">{ob.currency} {ob.originalAmount}</td>
                      <td><span className="badge badge-info">{ob.status}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconAlert size={17} style={{ color: 'var(--text-muted)' }} /> Queued Security Alerts ({alerts.length})</h2>
        <p className="card-desc">
          Alert records queued for outbound webhook/SIEM delivery (no external HTTP dispatcher configured in sandbox).
        </p>
        {alerts.length === 0 ? (
          <div className="empty-state">No security alerts queued.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Channel</th>
                  <th>Status</th>
                  <th>Title</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((al) => (
                  <tr key={al.id}>
                    <td className="mono">{al.channel}</td>
                    <td><span className="badge badge-pending">{al.status}</span></td>
                    <td>{String(al.payload?.title ?? al.incidentId)}</td>
                    <td className="mono" style={{ fontSize: 11 }}>{al.createdAt}</td>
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
