import { useState, type FormEvent } from 'react';
import { DEFAULT_TENANT_ID, LOCAL_USERS, signInWithKeycloak, type Session } from '../lib/auth';
import { IconCheckCircle, IconFingerprint, IconLock, IconServer, IconShield } from './Icons';

interface LoginViewProps {
  onAuthenticated: (session: Session) => void;
}

const ROLE_META: Record<string, { title: string; subtitle: string }> = {
  'local-admin': {
    title: 'Admin (Maker)',
    subtitle: 'Manage agents, mandates & simulate payments',
  },
  'finance-approver': {
    title: 'Approver (Checker)',
    subtitle: 'Passkey sign-off on high-value actions',
  },
};

export function LoginView({ onAuthenticated }: LoginViewProps) {
  const [username, setUsername] = useState<string>(LOCAL_USERS[0].username);
  const [password, setPassword] = useState('');
  const [tenantId, setTenantId] = useState(DEFAULT_TENANT_ID);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const session = await signInWithKeycloak(username.trim(), password, tenantId.trim());
      setPassword('');
      onAuthenticated(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to sign in.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="login-split">
      {/* LEFT EXECUTIVE HERO PANEL */}
      <section className="login-hero">
        <div className="brand" style={{ padding: 0, position: 'relative', zIndex: 1 }}>
          <div className="brand-mark">
            <IconShield size={20} />
          </div>
          <div>
            <div className="brand-name" style={{ fontSize: 18 }}>TrustRail</div>
            <div className="brand-sub">AI Financial Control Plane</div>
          </div>
        </div>

        <div className="login-hero-content">
          <div className="hero-eyebrow">Enterprise Authorization Infrastructure</div>
          <h1>Stop unauthorized AI payments before money moves.</h1>
          <p className="login-hero-lead">
            TrustRail sits between autonomous AI agents and your enterprise finance systems —
            enforcing cryptographic mandates, verified beneficiaries, passkey approvals, and
            tamper-evident receipts.
          </p>

          <div className="login-pillars">
            <div className="login-pillar">
              <div className="login-pillar-icon"><IconLock size={17} /></div>
              <div>
                <strong>IntentLock Mandates</strong>
                <span>Bound every agent by exact suppliers, amounts, currencies, and expiry windows.</span>
              </div>
            </div>
            <div className="login-pillar">
              <div className="login-pillar-icon"><IconServer size={17} /></div>
              <div>
                <strong>Dual-Root Enforcement</strong>
                <span>Your local gateway enforces spending ceilings and replay locks — bank keys never leave your network.</span>
              </div>
            </div>
            <div className="login-pillar">
              <div className="login-pillar-icon"><IconFingerprint size={17} /></div>
              <div>
                <strong>VerifyMe &amp; Ed25519 Evidence</strong>
                <span>Independent WebAuthn passkey step-up bound to hash-chained, verifiable decision receipts.</span>
              </div>
            </div>
          </div>

          <div className="receipt-preview" aria-hidden="true">
            <div className="receipt-preview-head">
              <span className="mono">Decision Receipt · Ed25519</span>
              <span className="badge badge-allow">
                <IconCheckCircle size={11} /> VERIFIED
              </span>
            </div>
            <div className="receipt-preview-grid">
              <div>
                <span>Decision</span>
                <strong style={{ color: '#5eead4' }}>ALLOW</strong>
              </div>
              <div>
                <span>Amount</span>
                <strong>USD 1,200.00</strong>
              </div>
              <div>
                <span>Beneficiary</span>
                <strong>****9042 ✓</strong>
              </div>
            </div>
          </div>
        </div>

        <div style={{ fontSize: 12, color: '#64748b', position: 'relative', zIndex: 1 }}>
          Sandbox environment · No real funds moved · Bank account numbers never stored
        </div>
      </section>

      {/* RIGHT SIGN-IN PANEL */}
      <section className="login-panel">
        <div className="login-card">
          <h2>Welcome back</h2>
          <p style={{ color: 'var(--text-subtle)', marginTop: 0, marginBottom: 22, fontSize: 13.5 }}>
            Choose a local workspace role to explore TrustRail. Access tokens remain in page memory only.
          </p>

          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="field">
              <label>Workspace Role (Separation of Duties)</label>
              <div className="role-grid">
                {LOCAL_USERS.map((user) => {
                  const meta = ROLE_META[user.username] ?? { title: user.label, subtitle: user.username };
                  const selected = username === user.username;
                  return (
                    <button
                      key={user.username}
                      type="button"
                      className={`role-chip ${selected ? 'selected' : ''}`}
                      onClick={() => setUsername(user.username)}
                    >
                      <strong>{meta.title}</strong>
                      <span>{meta.subtitle}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="field">
              <label htmlFor="login-password">Password</label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter local Keycloak password"
                required
              />
            </div>

            <button
              type="button"
              className="advanced-toggle"
              onClick={() => setShowAdvanced((v) => !v)}
            >
              {showAdvanced ? '▾ Hide advanced tenant settings' : '▸ Advanced tenant settings'}
            </button>

            {showAdvanced && (
              <div className="field">
                <label htmlFor="login-tenant">Tenant ID</label>
                <input
                  id="login-tenant"
                  className="mono"
                  value={tenantId}
                  onChange={(e) => setTenantId(e.target.value)}
                  required
                />
              </div>
            )}

            {error && <div className="alert alert-error">{error}</div>}

            <button
              type="submit"
              className="btn btn-primary"
              disabled={loading}
              style={{ marginTop: 4, padding: '11px 16px', fontSize: 14 }}
            >
              {loading ? 'Signing in…' : `Sign in as ${username}`}
            </button>
          </form>

          <div
            style={{
              marginTop: 20,
              paddingTop: 16,
              borderTop: '1px solid var(--border)',
              fontSize: 12,
              color: 'var(--text-subtle)',
              lineHeight: 1.55,
            }}
          >
            <strong>Demo tip:</strong> Sign in as <code>local-admin</code> to run payment scenarios,
            then switch to <code>finance-approver</code> to passkey-approve escalated transactions.
          </div>
        </div>
      </section>
    </div>
  );
}
