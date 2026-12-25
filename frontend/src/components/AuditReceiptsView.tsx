import { useEffect, useState, type FormEvent } from 'react';
import {
  apiRequest,
  type AuditEventResponse,
  type DecisionReceipt,
  type ReceiptSigningKeyResponse,
  type ReceiptVerificationResponse,
} from '../lib/api';
import type { Session } from '../lib/auth';
import { shortHash } from '../lib/crypto';
import { IconKey, IconRefresh, IconShield } from './Icons';

interface AuditReceiptsViewProps {
  session: Session;
  auditEvents: AuditEventResponse[];
  recentReceiptIds: string[];
  onRefresh: () => Promise<void>;
  onUnauthorized: () => void;
}

export function AuditReceiptsView({
  session,
  auditEvents,
  recentReceiptIds,
  onRefresh,
  onUnauthorized,
}: AuditReceiptsViewProps) {
  const [receiptId, setReceiptId] = useState(recentReceiptIds[0] ?? '');
  const [receipt, setReceipt] = useState<DecisionReceipt | null>(null);
  const [verification, setVerification] = useState<ReceiptVerificationResponse | null>(null);
  const [signingKey, setSigningKey] = useState<ReceiptSigningKeyResponse | null>(null);
  const [checkpoints, setCheckpoints] = useState<Array<{
    id: string;
    chainSeq: number;
    eventHash: string;
    keyId: string;
    signature: string;
    createdAt: string;
  }>>([]);
  const [cpBusy, setCpBusy] = useState(false);
  const [cpNotice, setCpNotice] = useState<string | null>(null);
  const [filterText, setFilterText] = useState('');
  const [error, setError] = useState<string | null>(null);

  const normalizedFilter = filterText.trim().toLowerCase();
  const visibleEvents = normalizedFilter
    ? auditEvents.filter(
        (ev) =>
          ev.eventType.toLowerCase().includes(normalizedFilter) ||
          ev.resourceType.toLowerCase().includes(normalizedFilter) ||
          ev.actorType.toLowerCase().includes(normalizedFilter) ||
          ev.eventHash.toLowerCase().includes(normalizedFilter),
      )
    : auditEvents;

  function exportAuditJson() {
    const payload = {
      exportedAt: new Date().toISOString(),
      tenantId: session.tenantId,
      chainIntact,
      checkpointCount: checkpoints.length,
      checkpoints,
      events: visibleEvents,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `trustrail-audit-export-${session.tenantId.slice(0, 8)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  async function loadCheckpoints() {
    try {
      const list = await apiRequest<Array<{
        id: string;
        chainSeq: number;
        eventHash: string;
        keyId: string;
        signature: string;
        createdAt: string;
      }>>(session, '/audit/checkpoints?limit=20');
      setCheckpoints(list);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to load audit checkpoints.';
      if (message.startsWith('401:')) {
        onUnauthorized();
      }
    }
  }

  useEffect(() => {
    void loadCheckpoints();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.tenantId]);

  async function createCheckpoint() {
    setError(null);
    setCpNotice(null);
    setCpBusy(true);
    try {
      const cp = await apiRequest<{ chainSeq: number; keyId: string }>(session, '/audit/checkpoints', {
        method: 'POST',
      });
      setCpNotice(`Signed checkpoint created at chain_seq ${cp.chainSeq} (key ${cp.keyId}).`);
      await loadCheckpoints();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Checkpoint creation failed.';
      if (message.startsWith('401:')) {
        onUnauthorized();
        return;
      }
      setError(message);
    } finally {
      setCpBusy(false);
    }
  }

  async function inspectReceipt(targetId: string) {
    setError(null);
    setReceipt(null);
    setVerification(null);
    setSigningKey(null);
    try {
      const rec = await apiRequest<DecisionReceipt>(session, `/receipts/${encodeURIComponent(targetId)}`);
      const [ver, key] = await Promise.all([
        apiRequest<ReceiptVerificationResponse>(session, '/receipts/verify', {
          method: 'POST',
          body: { receiptId: targetId },
        }),
        apiRequest<ReceiptSigningKeyResponse>(session, `/receipts/keys/${encodeURIComponent(rec.keyId)}`),
      ]);
      setReceipt(rec);
      setVerification(ver);
      setSigningKey(key);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Receipt lookup failed.';
      if (message.startsWith('401:')) {
        onUnauthorized();
        return;
      }
      setError(message);
    }
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (receiptId.trim()) {
      void inspectReceipt(receiptId.trim());
    }
  }

  const chainIntact = auditEvents.every((event, index) => {
    if (index === auditEvents.length - 1) return true;
    const older = auditEvents[index + 1];
    return event.chainSeq > older.chainSeq && event.previousEventHash === older.eventHash;
  });

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        <h2>Decision Receipt Inspector (Ed25519)</h2>
        <p className="card-desc">
          Retrieve and cryptographically verify any stored decision receipt against its retained signing key.
        </p>

        <form onSubmit={handleSubmit} style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div className="field" style={{ flex: 1, minWidth: 280 }}>
            <label htmlFor="rcpt-id">Receipt ID</label>
            <input
              id="rcpt-id"
              className="mono"
              value={receiptId}
              onChange={(e) => setReceiptId(e.target.value)}
              placeholder="UUID of a decision receipt"
              required
            />
          </div>
          <button type="submit" className="btn btn-primary">
            <IconShield size={14} />
            Inspect &amp; Verify
          </button>
        </form>

        {recentReceiptIds.length > 0 && (
          <div style={{ marginTop: 10, display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
            <span style={{ fontSize: 12, color: '#64748b' }}>Recent:</span>
            {recentReceiptIds.slice(0, 5).map((id) => (
              <button
                key={id}
                type="button"
                className="btn btn-secondary btn-sm mono"
                onClick={() => {
                  setReceiptId(id);
                  void inspectReceipt(id);
                }}
              >
                {shortHash(id, 8)}
              </button>
            ))}
          </div>
        )}

        {receipt && verification && (
          <div style={{ marginTop: 16 }}>
            <div className={`alert ${verification.verified ? 'alert-success' : 'alert-error'}`} style={{ marginBottom: 12 }}>
              <strong>{verification.verified ? 'VALID Ed25519 SIGNATURE' : 'INVALID SIGNATURE'}</strong> —{' '}
              {verification.message} (key <code>{verification.keyId}</code>)
              {signingKey && (
                <div className="mono" style={{ fontSize: 11, marginTop: 4 }}>
                  Public key ({signingKey.algorithm}): {shortHash(signingKey.publicKeyX509Base64, 28)}
                </div>
              )}
            </div>
            <div className="code-box">{JSON.stringify(receipt, null, 2)}</div>
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
          <div>
            <h2>Hash-Chained Audit Timeline</h2>
            <p className="card-desc" style={{ marginBottom: 0 }}>
              <span className={`chain-dot ${chainIntact ? 'chain-ok' : 'chain-bad'}`} />
              {auditEvents.length === 0
                ? 'No audit events recorded yet.'
                : chainIntact
                  ? `Chain intact across ${auditEvents.length} events (ordered by monotonic chain_seq).`
                  : 'Chain link mismatch detected — inspect event hashes.'}
            </p>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <input
              type="search"
              aria-label="Filter audit events"
              placeholder="Filter event, resource, hash…"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              style={{
                border: '1px solid var(--border-strong)',
                borderRadius: 7,
                padding: '5px 10px',
                fontSize: 12.5,
                minWidth: 200,
              }}
            />
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={visibleEvents.length === 0}
              onClick={exportAuditJson}
            >
              Export JSON
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={cpBusy || auditEvents.length === 0}
              onClick={() => void createCheckpoint()}
            >
              <IconKey size={13} />
              {cpBusy ? 'Signing…' : 'Create Signed Checkpoint'}
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => { void onRefresh(); void loadCheckpoints(); }}>
              <IconRefresh size={13} />
              Refresh
            </button>
          </div>
        </div>

        {cpNotice && <div className="alert alert-success">{cpNotice}</div>}

        {checkpoints.length > 0 && (
          <div style={{ marginBottom: 16 }}>
            <h3 style={{ fontSize: 13, marginBottom: 8 }}>Signed Audit Checkpoints (WORM Export Ready)</h3>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Event Hash</th>
                    <th>Key ID</th>
                    <th>Signature</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {checkpoints.map((cp) => (
                    <tr key={cp.id}>
                      <td className="mono">{cp.chainSeq}</td>
                      <td className="mono" title={cp.eventHash}>{shortHash(cp.eventHash, 12)}</td>
                      <td className="mono">{cp.keyId}</td>
                      <td className="mono" title={cp.signature}>{shortHash(cp.signature, 12)}</td>
                      <td className="mono" style={{ fontSize: 11 }}>{cp.createdAt}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {auditEvents.length === 0 ? (
          <div className="empty-state">No audit events yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Event</th>
                  <th>Resource</th>
                  <th>Actor</th>
                  <th>Event Hash</th>
                  <th>Prev Hash</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {visibleEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono">{ev.chainSeq}</td>
                    <td><strong>{ev.eventType}</strong></td>
                    <td>
                      <div className="mono">{ev.resourceType}</div>
                      <div className="mono" style={{ color: 'var(--text-subtle)', fontSize: 11 }}>{shortHash(ev.resourceId, 8)}</div>
                    </td>
                    <td className="mono">{ev.actorType}</td>
                    <td className="mono" title={ev.eventHash}>{shortHash(ev.eventHash, 10)}</td>
                    <td className="mono" title={ev.previousEventHash ?? ''}>{shortHash(ev.previousEventHash, 10)}</td>
                    <td className="mono" style={{ fontSize: 11 }}>{ev.occurredAt}</td>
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
