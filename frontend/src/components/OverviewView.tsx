import type {
  AgentResponse,
  ApprovalSummary,
  AuditEventResponse,
  BankAccountResponse,
  MandateResponse,
  PolicySetResponse,
  SupplierResponse,
} from '../lib/api';
import { shortHash } from '../lib/crypto';
import type { ReconciliationFeed, SecurityIncident } from './SecurityView';
import {
  IconAlert,
  IconArrowRight,
  IconBot,
  IconBuilding,
  IconCheckCircle,
  IconClock,
  IconFingerprint,
  IconLock,
  IconPlay,
  IconReceipt,
  IconServer,
  IconShield,
  IconXCircle,
} from './Icons';

export type ConsoleTab = 'overview' | 'simulator' | 'registry' | 'mandates' | 'policies' | 'approvals' | 'security' | 'gateway-ops' | 'audit';
export type DemoPreset = 'allow' | 'wrong-account' | 'over-limit' | 'approval';

interface OverviewViewProps {
  agents: AgentResponse[];
  suppliers: SupplierResponse[];
  bankAccountsBySupplier: Record<string, BankAccountResponse[]>;
  mandates: MandateResponse[];
  policies: PolicySetResponse[];
  approvals: ApprovalSummary[];
  incidents: SecurityIncident[];
  feeds: ReconciliationFeed[];
  auditEvents: AuditEventResponse[];
  onNavigate: (tab: ConsoleTab) => void;
  onLaunchDemo: (preset: DemoPreset) => void;
}

function humanizeEventType(type: string): string {
  return type
    .toLowerCase()
    .split('_')
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

export function OverviewView({
  agents,
  suppliers,
  bankAccountsBySupplier,
  mandates,
  policies,
  approvals,
  incidents,
  feeds,
  auditEvents,
  onNavigate,
  onLaunchDemo,
}: OverviewViewProps) {
  const activeAgents = agents.filter((a) => a.status === 'ACTIVE').length;
  const activeMandates = mandates.filter((m) => m.status === 'ACTIVE');
  const activePolicy = policies.find((p) => p.status === 'ACTIVE');
  const allAccounts = Object.values(bankAccountsBySupplier).flat();
  const verifiedAccounts = allAccounts.filter(
    (a) => a.verificationStatus === 'VERIFIED' && a.status === 'ACTIVE',
  ).length;
  const openIncidents = incidents.filter((i) => i.status !== 'RESOLVED').length;
  const failedFeeds = feeds.filter((f) => f.feedHealth === 'FAILED').length;
  const chainIntact = auditEvents.every((event, index) => {
    if (index === auditEvents.length - 1) return true;
    const older = auditEvents[index + 1];
    return event.chainSeq > older.chainSeq && event.previousEventHash === older.eventHash;
  });

  const totalMandateLimit = activeMandates.reduce((sum, m) => sum + Number(m.maxAmount), 0);
  const primaryCurrency = activeMandates[0]?.currency ?? 'USD';

  return (
    <>
      {/* HERO BANNER */}
      <section className="hero-banner">
        <div className="hero-eyebrow">
          <IconShield size={13} />
          High-Assurance AI Payment Governance
        </div>
        <h2>AI proposes. TrustRail authorizes. Your gateway enforces.</h2>
        <p>
          Give autonomous finance agents safe spending power without handing them bank credentials.
          Every payment request is cryptographically checked against human mandates, verified supplier
          accounts, and dual-root policy controls before money can move.
        </p>

        <div className="hero-actions">
          <button type="button" className="btn btn-hero-light" onClick={() => onLaunchDemo('wrong-account')}>
            <IconPlay size={14} />
            Run Live Fraud-Block Demo
          </button>
          <button type="button" className="btn btn-hero-ghost" onClick={() => onNavigate('simulator')}>
            Open Payment Simulator
            <IconArrowRight size={14} />
          </button>
        </div>

        <div className="pipeline" aria-label="TrustRail four-stage enforcement architecture">
          <div className="pipeline-step">
            <div className="pipeline-step-icon"><IconBot size={16} /></div>
            <strong>1. AI Agent Proposes</strong>
            <span>{activeAgents} active agent{activeAgents === 1 ? '' : 's'} — zero direct bank keys</span>
          </div>
          <div className="pipeline-arrow"><IconArrowRight size={16} /></div>
          <div className="pipeline-step">
            <div className="pipeline-step-icon"><IconShield size={16} /></div>
            <strong>2. TrustRail Authorizes</strong>
            <span>Mandates, policy v{activePolicy?.version ?? 1}, Ed25519 receipts</span>
          </div>
          <div className="pipeline-arrow"><IconArrowRight size={16} /></div>
          <div className="pipeline-step">
            <div className="pipeline-step-icon"><IconServer size={16} /></div>
            <strong>3. Dual-Root Gateway</strong>
            <span>Local ceiling, replay lock &amp; fencing token</span>
          </div>
          <div className="pipeline-arrow"><IconArrowRight size={16} /></div>
          <div className="pipeline-step">
            <div className="pipeline-step-icon"><IconBuilding size={16} /></div>
            <strong>4. Bank / ERP Executes</strong>
            <span>Independent statement reconciliation</span>
          </div>
        </div>
      </section>

      {/* KPI STRIP */}
      <div className="grid-4">
        <button type="button" className="stat-card" onClick={() => onNavigate('registry')}>
          <div className="stat-top">
            <span className="stat-label">Active AI Agents</span>
            <div className="stat-icon"><IconBot size={16} /></div>
          </div>
          <div className="stat-value">{activeAgents}</div>
          <div className="stat-meta">{agents.length} total registered identities</div>
        </button>

        <button type="button" className="stat-card" onClick={() => onNavigate('registry')}>
          <div className="stat-top">
            <span className="stat-label">Verified Bank Accounts</span>
            <div className="stat-icon blue"><IconBuilding size={16} /></div>
          </div>
          <div className="stat-value">{verifiedAccounts}</div>
          <div className="stat-meta">Across {suppliers.length} supplier{suppliers.length === 1 ? '' : 's'} (masked only)</div>
        </button>

        <button type="button" className="stat-card" onClick={() => onNavigate('mandates')}>
          <div className="stat-top">
            <span className="stat-label">Active Mandate Exposure</span>
            <div className="stat-icon"><IconLock size={16} /></div>
          </div>
          <div className="stat-value">
            {activeMandates.length > 0
              ? `${primaryCurrency} ${totalMandateLimit.toLocaleString(undefined, { maximumFractionDigits: 0 })}`
              : '0'}
          </div>
          <div className="stat-meta">{activeMandates.length} signed active mandate{activeMandates.length === 1 ? '' : 's'}</div>
        </button>

        <button type="button" className="stat-card" onClick={() => onNavigate(openIncidents > 0 ? 'security' : 'approvals')}>
          <div className="stat-top">
            <span className="stat-label">{openIncidents > 0 ? 'Open Security Incidents' : 'Pending Approvals'}</span>
            <div className={`stat-icon ${openIncidents > 0 ? 'rose' : 'amber'}`}>
              {openIncidents > 0 ? <IconAlert size={16} /> : <IconFingerprint size={16} />}
            </div>
          </div>
          <div className="stat-value">{openIncidents > 0 ? openIncidents : approvals.length}</div>
          <div className="stat-meta">
            {openIncidents > 0 ? `${failedFeeds} rail${failedFeeds === 1 ? '' : 's'} frozen` : 'WebAuthn passkey step-up queue'}
          </div>
        </button>
      </div>

      {/* CLIENT DEMO LAUNCHER */}
      <div>
        <div style={{ marginBottom: 10, display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}>
          <h2 style={{ margin: 0, fontSize: 16, fontWeight: 700, letterSpacing: '-0.015em' }}>
            One-Click Client Scenarios
          </h2>
          <span style={{ fontSize: 12.5, color: 'var(--text-subtle)' }}>
            Choose a scenario to jump directly into the live authorization simulator
          </span>
        </div>
        <div className="grid-3">
          <button type="button" className="demo-card" onClick={() => onLaunchDemo('allow')}>
            <span className="badge badge-allow" style={{ alignSelf: 'flex-start' }}>
              <IconCheckCircle size={12} /> ALLOW
            </span>
            <strong style={{ fontSize: 14.5 }}>Routine Supplier Payment</strong>
            <span style={{ fontSize: 12.5, color: 'var(--text-subtle)' }}>
              Verified bank account within mandate limits receives a short-lived Ed25519 receipt instantly.
            </span>
            <span className="demo-card-cta">Try in Simulator <IconArrowRight size={13} /></span>
          </button>

          <button type="button" className="demo-card" onClick={() => onLaunchDemo('wrong-account')}>
            <span className="badge badge-deny" style={{ alignSelf: 'flex-start' }}>
              <IconXCircle size={12} /> DENY
            </span>
            <strong style={{ fontSize: 14.5 }}>Wrong Bank Account Attack</strong>
            <span style={{ fontSize: 12.5, color: 'var(--text-subtle)' }}>
              Simulates an agent hijacked or tricked into paying an unverified or mismatched beneficiary account.
            </span>
            <span className="demo-card-cta">Watch TrustRail Block It <IconArrowRight size={13} /></span>
          </button>

          <button type="button" className="demo-card" onClick={() => onLaunchDemo('approval')}>
            <span className="badge badge-require_approval" style={{ alignSelf: 'flex-start' }}>
              <IconClock size={12} /> STEP-UP
            </span>
            <strong style={{ fontSize: 14.5 }}>High-Value Human Approval</strong>
            <span style={{ fontSize: 12.5, color: 'var(--text-subtle)' }}>
              Amounts above policy threshold pause cleanly until an independent approver signs with a passkey.
            </span>
            <span className="demo-card-cta">Trigger Step-Up <IconArrowRight size={13} /></span>
          </button>
        </div>
      </div>

      {/* SECURITY POSTURE & RECENT AUDIT */}
      <div className="grid-2">
        <div className="card">
          <h2>System Trust Posture</h2>
          <p className="card-desc">Live summary of core cryptographic and operational controls.</p>
          <div className="check-list" style={{ marginBottom: 0 }}>
            <div className={`check-item ${chainIntact ? 'check-pass' : 'check-fail'}`}>
              <div className="check-item-left">
                {chainIntact ? <IconCheckCircle size={15} /> : <IconXCircle size={15} />}
                Hash-Chained Audit Log
              </div>
              <span className="mono" style={{ fontSize: 11.5 }}>
                {auditEvents.length === 0 ? 'EMPTY' : chainIntact ? `INTACT (${auditEvents.length})` : 'CHECK'}
              </span>
            </div>
            <div className={`check-item ${failedFeeds === 0 ? 'check-pass' : 'check-fail'}`}>
              <div className="check-item-left">
                {failedFeeds === 0 ? <IconCheckCircle size={15} /> : <IconAlert size={15} />}
                Bank-Feed Reconciliation
              </div>
              <span className="mono" style={{ fontSize: 11.5 }}>
                {feeds.length === 0 ? 'STANDBY' : failedFeeds === 0 ? 'HEALTHY' : `${failedFeeds} FAILED`}
              </span>
            </div>
            <div className="check-item check-pass">
              <div className="check-item-left">
                <IconShield size={15} />
                Deterministic Policy Engine
              </div>
              <span className="mono" style={{ fontSize: 11.5 }}>
                {activePolicy ? `${activePolicy.name} v${activePolicy.version}` : 'MANDATE DEFAULTS'}
              </span>
            </div>
            <div className={`check-item ${openIncidents === 0 ? 'check-pass' : 'check-warn'}`}>
              <div className="check-item-left">
                {openIncidents === 0 ? <IconCheckCircle size={15} /> : <IconAlert size={15} />}
                Security Incident Queue
              </div>
              <span className="mono" style={{ fontSize: 11.5 }}>
                {openIncidents === 0 ? 'ALL CLEAR' : `${openIncidents} OPEN`}
              </span>
            </div>
          </div>
        </div>

        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
            <h2>Recent Activity</h2>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => onNavigate('audit')}>
              <IconReceipt size={13} />
              View All
            </button>
          </div>
          <p className="card-desc">Latest immutable-style audit events recorded for this tenant.</p>

          {auditEvents.length === 0 ? (
            <div className="empty-state">No activity yet. Run a scenario in the Simulator to generate signed evidence.</div>
          ) : (
            <div className="pulse-list">
              {auditEvents.slice(0, 5).map((ev) => (
                <div key={ev.id} className="pulse-item">
                  <div>
                    <strong>{humanizeEventType(ev.eventType)}</strong>
                    <span>
                      {ev.resourceType} · <code style={{ fontSize: 10.5 }}>{shortHash(ev.eventHash, 8)}</code>
                    </span>
                  </div>
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-subtle)' }}>
                    #{ev.chainSeq}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
