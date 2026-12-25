import { useState, type FormEvent } from 'react';
import { apiRequest, type PolicySetResponse } from '../lib/api';
import type { Session } from '../lib/auth';
import { IconSliders } from './Icons';

interface PoliciesViewProps {
  session: Session;
  policies: PolicySetResponse[];
  onRefresh: () => Promise<void>;
  onUnauthorized: () => void;
}

export function PoliciesView({
  session,
  policies,
  onRefresh,
  onUnauthorized,
}: PoliciesViewProps) {
  const [name, setName] = useState('default-finance-policy');
  const [humanApprovalAbove, setHumanApprovalAbove] = useState('1500');
  const [maxPerTransaction, setMaxPerTransaction] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function runAction(label: string, action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await action();
      await onRefresh();
      setNotice(label);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Policy operation failed.';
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
    const rules: Record<string, unknown> = {
      requireActiveAgent: true,
      requireActiveMandate: true,
      requireVerifiedSupplier: true,
      requireVerifiedBankAccount: true,
      requireExactBankAccountMatch: true,
      denyExpiredMandate: true,
    };
    if (humanApprovalAbove.trim() !== '') {
      rules.humanApprovalAbove = Number(humanApprovalAbove);
    }
    if (maxPerTransaction.trim() !== '') {
      rules.maxPerTransaction = Number(maxPerTransaction);
    }
    void runAction(`Draft policy version created for "${name.trim()}". Click Activate to enforce it.`, async () => {
      await apiRequest(session, '/policies', {
        method: 'POST',
        body: { name: name.trim(), rules },
      });
    });
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-success">{notice}</div>}

      <div className="card">
        <h2>Create Versioned Policy Set</h2>
        <p className="card-desc">
          Tenant policies run inside TrustRail&apos;s deterministic <code>PolicyEvaluator</code>.
          Policies can <strong>tighten</strong> (lower) a mandate&apos;s human-approval threshold
          or cap transaction amounts — they can never loosen limits beyond the signed mandate.
        </p>

        <form onSubmit={handleCreate}>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="pol-name">Policy Name</label>
              <input id="pol-name" value={name} onChange={(e) => setName(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="pol-threshold">Human Approval Above (optional)</label>
              <input
                id="pol-threshold"
                type="number"
                step="0.01"
                min="0"
                value={humanApprovalAbove}
                onChange={(e) => setHumanApprovalAbove(e.target.value)}
                placeholder="e.g. 1500"
              />
            </div>
            <div className="field">
              <label htmlFor="pol-max">Max Per Transaction Cap (optional)</label>
              <input
                id="pol-max"
                type="number"
                step="0.01"
                min="0"
                value={maxPerTransaction}
                onChange={(e) => setMaxPerTransaction(e.target.value)}
                placeholder="Leave blank to use mandate limit"
              />
            </div>
          </div>

          <div className="btn-row">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <IconSliders size={14} />
              Create Draft Policy Version
            </button>
          </div>
        </form>
      </div>

      <div className="card">
        <h2>Policy Sets ({policies.length})</h2>
        <p className="card-desc">
          Activating a version automatically archives the prior active version of the same name.
          Every authorization decision and Ed25519 receipt records the exact <code>policySetId</code>{' '}
          and <code>policyVersion</code> applied.
        </p>

        {policies.length === 0 ? (
          <div className="empty-state">No policy sets defined yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Version</th>
                  <th>Status</th>
                  <th>Rules</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((pol) => (
                  <tr key={pol.id}>
                    <td>
                      <strong className="mono">{pol.name}</strong>
                      <div className="mono" style={{ fontSize: 11, color: '#64748b' }}>
                        {pol.id.slice(0, 8)}…
                      </div>
                    </td>
                    <td className="mono">v{pol.version}</td>
                    <td>
                      <span className={`badge badge-${pol.status === 'ACTIVE' ? 'active' : pol.status === 'DRAFT' ? 'draft' : 'info'}`}>
                        {pol.status}
                      </span>
                    </td>
                    <td>
                      <div className="mono" style={{ fontSize: 11.5 }}>
                        {Object.entries(pol.rules)
                          .filter(([k]) => k === 'humanApprovalAbove' || k === 'maxPerTransaction')
                          .map(([k, v]) => `${k}=${String(v)}`)
                          .join(' · ') || 'defaults only'}
                      </div>
                    </td>
                    <td>
                      {pol.status !== 'ACTIVE' && (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={busy}
                          onClick={() =>
                            void runAction(
                              `Activated ${pol.name} v${pol.version}. Re-run the Simulator to see it enforced.`,
                              () => apiRequest(session, `/policies/${pol.id}/activate`, { method: 'POST' }),
                            )
                          }
                        >
                          Activate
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
    </>
  );
}
