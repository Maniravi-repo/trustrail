import { useState, type FormEvent } from 'react';
import {
  apiRequest,
  type AgentResponse,
  type BankAccountResponse,
  type IntegrationResponse,
  type SupplierResponse,
} from '../lib/api';
import { LOCAL_USERS, type Session } from '../lib/auth';
import { computeSandboxFingerprint } from '../lib/crypto';
import { IconBot, IconBuilding, IconCheckCircle, IconServer, IconShield } from './Icons';

interface RegistryViewProps {
  session: Session;
  agents: AgentResponse[];
  suppliers: SupplierResponse[];
  bankAccountsBySupplier: Record<string, BankAccountResponse[]>;
  integrations: IntegrationResponse[];
  onRefresh: () => Promise<void>;
  onUnauthorized: () => void;
}

export function RegistryView({
  session,
  agents,
  suppliers,
  bankAccountsBySupplier,
  integrations,
  onRefresh,
  onUnauthorized,
}: RegistryViewProps) {
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [agentKey, setAgentKey] = useState('ap-agent-001');
  const [agentName, setAgentName] = useState('Accounts Payable Agent');
  const [ownerUserId, setOwnerUserId] = useState<string>(LOCAL_USERS[0].id);

  const [supplierKey, setSupplierKey] = useState('abc-supplies');
  const [supplierName, setSupplierName] = useState('ABC Supplies Inc.');
  const [countryCode, setCountryCode] = useState('US');

  const [acctSupplierId, setAcctSupplierId] = useState(suppliers[0]?.id ?? '');
  const [acctLabel, setAcctLabel] = useState('ACCT-VERIFIED-9042');
  const [acctMasked, setAcctMasked] = useState('****9042');
  const [acctCurrency, setAcctCurrency] = useState('USD');

  const [clientId, setClientId] = useState('trustrail-local-integration');
  const [integrationName, setIntegrationName] = useState('Local Mock AP Integration');

  async function runAction(label: string, action: () => Promise<void>) {
    setError(null);
    setNotice(null);
    try {
      await action();
      await onRefresh();
      setNotice(label);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Operation failed.';
      if (message.startsWith('401:')) {
        onUnauthorized();
        return;
      }
      setError(message);
    }
  }

  function handleRegisterAgent(event: FormEvent) {
    event.preventDefault();
    void runAction('Agent registered.', async () => {
      await apiRequest(session, '/agents', {
        method: 'POST',
        body: {
          agentKey: agentKey.trim(),
          name: agentName.trim(),
          ownerUserId,
          framework: 'CUSTOM',
          environment: 'DEV',
        },
      });
    });
  }

  function handleRegisterSupplier(event: FormEvent) {
    event.preventDefault();
    void runAction('Supplier registered.', async () => {
      const created = await apiRequest<SupplierResponse>(session, '/suppliers', {
        method: 'POST',
        body: {
          supplierKey: supplierKey.trim(),
          name: supplierName.trim(),
          countryCode: countryCode.trim().toUpperCase(),
        },
      });
      setAcctSupplierId(created.id);
    });
  }

  function handleAddBankAccount(event: FormEvent) {
    event.preventDefault();
    const targetSupplier = acctSupplierId || suppliers[0]?.id;
    if (!targetSupplier) {
      setError('Register a supplier first.');
      return;
    }
    void runAction('Bank account fingerprint added (status: PENDING verification).', async () => {
      const fingerprint = await computeSandboxFingerprint(acctLabel);
      await apiRequest(session, `/suppliers/${targetSupplier}/bank-accounts`, {
        method: 'POST',
        body: {
          accountFingerprint: fingerprint,
          maskedAccount: acctMasked.trim(),
          bankCountry: 'US',
          currency: acctCurrency.trim().toUpperCase(),
          evidenceReference: `sandbox-onboarding:${acctMasked.trim()}`,
        },
      });
    });
  }

  function handleRegisterIntegration(event: FormEvent) {
    event.preventDefault();
    void runAction('Integration client registered.', async () => {
      await apiRequest(session, '/integrations', {
        method: 'POST',
        body: { clientId: clientId.trim(), name: integrationName.trim() },
      });
    });
  }

  return (
    <>
      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-success">{notice}</div>}

      <div className="grid-2">
        <div className="card">
          <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconBot size={17} style={{ color: 'var(--accent-dark)' }} /> Agent Passport Registry</h2>
          <p className="card-desc">Register AI agents with accountable human owners. Revoked agents are denied immediately.</p>
          <form onSubmit={handleRegisterAgent} className="form-grid" style={{ marginBottom: 16 }}>
            <div className="field">
              <label htmlFor="reg-agent-key">Agent Key</label>
              <input id="reg-agent-key" value={agentKey} onChange={(e) => setAgentKey(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="reg-agent-name">Name</label>
              <input id="reg-agent-name" value={agentName} onChange={(e) => setAgentName(e.target.value)} required />
            </div>
            <div className="field full">
              <label htmlFor="reg-agent-owner">Accountable Owner</label>
              <select id="reg-agent-owner" value={ownerUserId} onChange={(e) => setOwnerUserId(e.target.value)}>
                {LOCAL_USERS.map((u) => (
                  <option key={u.id} value={u.id}>{u.label}</option>
                ))}
              </select>
            </div>
            <div className="field full">
              <button type="submit" className="btn btn-primary btn-sm">Register Agent</button>
            </div>
          </form>

          {agents.length === 0 ? (
            <div className="empty-state">No agents registered yet.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {agents.map((agent) => (
                    <tr key={agent.id}>
                      <td>
                        <strong>{agent.name}</strong>
                        <div className="mono" style={{ color: 'var(--text-subtle)' }}>{agent.agentKey}</div>
                      </td>
                      <td>
                        <span className={`badge badge-${agent.status.toLowerCase()}`}>{agent.status}</span>
                      </td>
                      <td>
                        {agent.status === 'ACTIVE' && (
                          <div style={{ display: 'flex', gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() =>
                                void runAction(`Suspended ${agent.name}.`, () =>
                                  apiRequest(session, `/agents/${agent.id}/suspend`, { method: 'POST' }),
                                )
                              }
                            >
                              Suspend
                            </button>
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              onClick={() =>
                                void runAction(`Revoked ${agent.name}.`, () =>
                                  apiRequest(session, `/agents/${agent.id}/revoke`, { method: 'POST' }),
                                )
                              }
                            >
                              Revoke
                            </button>
                          </div>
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
          <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconServer size={17} style={{ color: 'var(--accent-dark)' }} /> Integration Clients</h2>
          <p className="card-desc">OIDC service clients allowed to consume one-time tokens and confirm execution.</p>
          <form onSubmit={handleRegisterIntegration} className="form-grid" style={{ marginBottom: 16 }}>
            <div className="field">
              <label htmlFor="reg-int-id">OIDC Client ID</label>
              <input id="reg-int-id" value={clientId} onChange={(e) => setClientId(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="reg-int-name">Display Name</label>
              <input id="reg-int-name" value={integrationName} onChange={(e) => setIntegrationName(e.target.value)} required />
            </div>
            <div className="field full">
              <button type="submit" className="btn btn-primary btn-sm">Register Integration</button>
            </div>
          </form>

          {integrations.length === 0 ? (
            <div className="empty-state">No integrations registered yet.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Integration</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {integrations.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <strong>{item.name}</strong>
                        <div className="mono" style={{ color: 'var(--text-subtle)' }}>{item.clientId}</div>
                      </td>
                      <td><span className={`badge badge-${item.status.toLowerCase()}`}>{item.status}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <h2 style={{ display: 'flex', alignItems: 'center', gap: 8 }}><IconBuilding size={17} style={{ color: 'var(--accent-dark)' }} /> Suppliers &amp; Verified Bank Accounts</h2>
        <p className="card-desc">
          Only hashed account fingerprints are stored — never full bank account numbers. An account
          must be out-of-band <strong>VERIFIED</strong> by finance before payments are authorized.
        </p>

        <div className="grid-2" style={{ marginBottom: 18 }}>
          <form onSubmit={handleRegisterSupplier} className="form-grid">
            <h3 style={{ gridColumn: '1 / -1', margin: 0 }}>Add Supplier</h3>
            <div className="field">
              <label htmlFor="sup-key">Supplier Key</label>
              <input id="sup-key" value={supplierKey} onChange={(e) => setSupplierKey(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="sup-name">Supplier Name</label>
              <input id="sup-name" value={supplierName} onChange={(e) => setSupplierName(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="sup-country">Country (ISO-2)</label>
              <input id="sup-country" maxLength={2} value={countryCode} onChange={(e) => setCountryCode(e.target.value.toUpperCase())} required />
            </div>
            <div className="field" style={{ justifyContent: 'flex-end' }}>
              <button type="submit" className="btn btn-primary btn-sm">Add Supplier</button>
            </div>
          </form>

          <form onSubmit={handleAddBankAccount} className="form-grid">
            <h3 style={{ gridColumn: '1 / -1', margin: 0 }}>Add Bank Account Fingerprint</h3>
            <div className="field">
              <label htmlFor="acct-sup">Supplier</label>
              <select id="acct-sup" value={acctSupplierId || suppliers[0]?.id || ''} onChange={(e) => setAcctSupplierId(e.target.value)} required>
                {suppliers.length === 0 && <option value="">No suppliers</option>}
                {suppliers.map((s) => (
                  <option key={s.id} value={s.id}>{s.name}</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="acct-raw">Sandbox Account Ref (hashed locally)</label>
              <input id="acct-raw" value={acctLabel} onChange={(e) => setAcctLabel(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="acct-masked">Masked Suffix</label>
              <input id="acct-masked" value={acctMasked} onChange={(e) => setAcctMasked(e.target.value)} required />
            </div>
            <div className="field">
              <label htmlFor="acct-curr">Currency</label>
              <input id="acct-curr" maxLength={3} value={acctCurrency} onChange={(e) => setAcctCurrency(e.target.value.toUpperCase())} required />
            </div>
            <div className="field full">
              <button type="submit" className="btn btn-secondary btn-sm" disabled={suppliers.length === 0}>
                Add Account Fingerprint
              </button>
            </div>
          </form>
        </div>

        {suppliers.length === 0 ? (
          <div className="empty-state">No suppliers registered yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Supplier</th>
                  <th>Bank Accounts</th>
                </tr>
              </thead>
              <tbody>
                {suppliers.map((supplier) => {
                  const accounts = bankAccountsBySupplier[supplier.id] ?? [];
                  return (
                    <tr key={supplier.id}>
                      <td>
                        <strong>{supplier.name}</strong>
                        <div className="mono" style={{ color: 'var(--text-subtle)' }}>
                          {supplier.supplierKey} · {supplier.countryCode}
                        </div>
                      </td>
                      <td>
                        {accounts.length === 0 ? (
                          <span style={{ color: 'var(--text-subtle)', fontSize: 12 }}>No bank accounts yet</span>
                        ) : (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                            {accounts.map((acc) => (
                              <div
                                key={acc.id}
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  justifyContent: 'space-between',
                                  gap: 10,
                                  padding: '8px 12px',
                                  background: 'var(--surface-muted)',
                                  borderRadius: 9,
                                  border: '1px solid var(--border)',
                                }}
                              >
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                  <span className="mono" style={{ fontWeight: 600 }}>{acc.maskedAccount ?? 'masked'}</span>
                                  <span style={{ color: 'var(--text-subtle)', fontSize: 12 }}>({acc.currency})</span>
                                  <span className={`badge badge-${acc.verificationStatus.toLowerCase()}`}>
                                    {acc.verificationStatus === 'VERIFIED' && <IconCheckCircle size={11} />}
                                    {acc.verificationStatus}
                                  </span>
                                </div>
                                {acc.verificationStatus === 'PENDING' && (
                                  <button
                                    type="button"
                                    className="btn btn-primary btn-sm"
                                    onClick={() =>
                                      void runAction(`Verified bank account ${acc.maskedAccount}.`, () =>
                                        apiRequest(session, `/bank-accounts/${acc.id}/verify`, { method: 'POST' }),
                                      )
                                    }
                                  >
                                    <IconShield size={13} />
                                    Verify Out-of-Band
                                  </button>
                                )}
                              </div>
                            ))}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
