import { useCallback, useEffect, useState } from 'react';
import {
  apiRequest,
  type AgentResponse,
  type ApprovalSummary,
  type AuditEventResponse,
  type AuthorizationDecisionResponse,
  type BankAccountResponse,
  type IntegrationResponse,
  type MandateResponse,
  type PolicySetResponse,
  type SupplierResponse,
} from './lib/api';
import { completePkceCallback, type Session } from './lib/auth';
import { ApprovalsView } from './components/ApprovalsView';
import { AuditReceiptsView } from './components/AuditReceiptsView';
import {
  IconAlert,
  IconFingerprint,
  IconLayers,
  IconLock,
  IconLogOut,
  IconOverview,
  IconPlay,
  IconReceipt,
  IconRefresh,
  IconServer,
  IconShield,
  IconSliders,
} from './components/Icons';
import { GatewayOpsView } from './components/GatewayOpsView';
import { LoginView } from './components/LoginView';
import { MandatesView } from './components/MandatesView';
import { OverviewView, type ConsoleTab, type DemoPreset } from './components/OverviewView';
import { PoliciesView } from './components/PoliciesView';
import { RegistryView } from './components/RegistryView';
import { SecurityView, type ReconciliationFeed, type SecurityIncident } from './components/SecurityView';
import { SimulatorView } from './components/SimulatorView';

const TAB_TITLES: Record<ConsoleTab, { title: string; sub: string }> = {
  overview: {
    title: 'Executive Overview',
    sub: 'Live control-plane posture, four-stage enforcement flow, and one-click client demos.',
  },
  simulator: {
    title: 'Action Simulator',
    sub: 'Test ALLOW, DENY (wrong bank account / over-limit), and STEP-UP decisions live.',
  },
  registry: {
    title: 'Identity & Beneficiary Registry',
    sub: 'Manage AI agents, out-of-band verified supplier accounts, and integration clients.',
  },
  mandates: {
    title: 'IntentLock Mandates',
    sub: 'Create, submit, passkey-approve, and revoke bounded AI spending authority.',
  },
  policies: {
    title: 'Deterministic Policies',
    sub: 'Version and activate finance policy rules enforced by PolicyEvaluator.',
  },
  approvals: {
    title: 'VerifyMe Approvals',
    sub: 'Independent WebAuthn passkey step-up bound to exact transaction hashes.',
  },
  security: {
    title: 'Security & Reconciliation',
    sub: 'Emergency lockdown, gateways, business obligations, bank-feed health, and alerts.',
  },
  'gateway-ops': {
    title: 'Gateway Ops & Recovery',
    sub: 'Live dual-root status, monotonic revocation floors, uncertain payments, and audited DLQ requeue.',
  },
  audit: {
    title: 'Audit & Receipts',
    sub: 'Inspect Ed25519 decision receipts, WORM checkpoints, and the hash-chained log.',
  },
};

export default function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [tab, setTab] = useState<ConsoleTab>('overview');
  const [pendingPreset, setPendingPreset] = useState<DemoPreset | null>(null);
  const [agents, setAgents] = useState<AgentResponse[]>([]);
  const [suppliers, setSuppliers] = useState<SupplierResponse[]>([]);
  const [bankAccountsBySupplier, setBankAccountsBySupplier] = useState<Record<string, BankAccountResponse[]>>({});
  const [mandates, setMandates] = useState<MandateResponse[]>([]);
  const [policies, setPolicies] = useState<PolicySetResponse[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationResponse[]>([]);
  const [approvals, setApprovals] = useState<ApprovalSummary[]>([]);
  const [incidents, setIncidents] = useState<SecurityIncident[]>([]);
  const [feeds, setFeeds] = useState<ReconciliationFeed[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventResponse[]>([]);
  const [recentReceiptIds, setRecentReceiptIds] = useState<string[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

  const handleUnauthorized = useCallback(() => {
    setSession(null);
    setLoadError(null);
  }, []);

  const refreshAll = useCallback(async (activeSession?: Session) => {
    const current = activeSession ?? session;
    if (!current) return;
    setLoadError(null);
    try {
      const [agentList, supplierList, mandateList, policyList, integrationList, approvalList, auditList, incidentList, reconStatus] =
        await Promise.all([
          apiRequest<AgentResponse[]>(current, '/agents'),
          apiRequest<SupplierResponse[]>(current, '/suppliers'),
          apiRequest<MandateResponse[]>(current, '/mandates'),
          apiRequest<PolicySetResponse[]>(current, '/policies').catch(() => [] as PolicySetResponse[]),
          apiRequest<IntegrationResponse[]>(current, '/integrations'),
          apiRequest<ApprovalSummary[]>(current, '/approvals/pending').catch(() => [] as ApprovalSummary[]),
          apiRequest<AuditEventResponse[]>(current, '/audit/events?limit=100').catch(() => [] as AuditEventResponse[]),
          apiRequest<SecurityIncident[]>(current, '/security/incidents?limit=50').catch(() => [] as SecurityIncident[]),
          apiRequest<{ feeds: ReconciliationFeed[] }>(current, '/reconciliation/status').catch(() => ({ feeds: [] as ReconciliationFeed[] })),
        ]);

      const accountEntries = await Promise.all(
        supplierList.map(async (s) => {
          const accounts = await apiRequest<BankAccountResponse[]>(
            current,
            `/suppliers/${s.id}/bank-accounts`,
          );
          return [s.id, accounts] as const;
        }),
      );

      setAgents(agentList);
      setSuppliers(supplierList);
      setBankAccountsBySupplier(Object.fromEntries(accountEntries));
      setMandates(mandateList);
      setPolicies(policyList);
      setIntegrations(integrationList);
      setApprovals(approvalList);
      setIncidents(incidentList);
      setFeeds(reconStatus.feeds ?? []);
      setAuditEvents(auditList);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to load TrustRail state.';
      if (message.startsWith('401:')) {
        handleUnauthorized();
        return;
      }
      setLoadError(message);
    }
  }, [session, handleUnauthorized]);

  useEffect(() => {
    void completePkceCallback()
      .then((completed) => {
        if (completed) {
          setSession(completed);
          setTab('overview');
        }
      })
      .catch((err) => {
        setLoadError(err instanceof Error ? err.message : 'SSO sign-in failed.');
      });
  }, []);

  useEffect(() => {
    if (session) {
      void refreshAll(session);
    }
  }, [session, refreshAll]);

  function handleDecisionCreated(decision: AuthorizationDecisionResponse) {
    setRecentReceiptIds((prev) => [decision.receipt.receiptId, ...prev.filter((id) => id !== decision.receipt.receiptId)]);
    void refreshAll();
  }

  function handleLaunchDemo(preset: DemoPreset) {
    setPendingPreset(preset);
    setTab('simulator');
  }

  if (!session) {
    return (
      <LoginView
        onAuthenticated={(newSession) => {
          setSession(newSession);
          setTab('overview');
        }}
      />
    );
  }

  const header = TAB_TITLES[tab];
  const openIncidentsCount = incidents.filter((i) => i.status !== 'RESOLVED').length;
  const initials = session.username
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join('');

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <IconShield size={19} />
          </div>
          <div>
            <div className="brand-name">TrustRail</div>
            <div className="brand-sub">Control Plane v0.1</div>
          </div>
        </div>

        <nav className="nav">
          <div className="nav-group">
            <div className="nav-group-label">Control Plane</div>
            <button type="button" className={`nav-item ${tab === 'overview' ? 'active' : ''}`} onClick={() => setTab('overview')}>
              <span className="nav-item-main"><IconOverview size={16} /> Overview</span>
            </button>
            <button type="button" className={`nav-item ${tab === 'simulator' ? 'active' : ''}`} onClick={() => setTab('simulator')}>
              <span className="nav-item-main"><IconPlay size={16} /> Simulator</span>
            </button>
          </div>

          <div className="nav-group">
            <div className="nav-group-label">Governance</div>
            <button type="button" className={`nav-item ${tab === 'registry' ? 'active' : ''}`} onClick={() => setTab('registry')}>
              <span className="nav-item-main"><IconLayers size={16} /> Registry</span>
              <span className="nav-count">{agents.length + suppliers.length}</span>
            </button>
            <button type="button" className={`nav-item ${tab === 'mandates' ? 'active' : ''}`} onClick={() => setTab('mandates')}>
              <span className="nav-item-main"><IconLock size={16} /> Mandates</span>
              <span className="nav-count">{mandates.length}</span>
            </button>
            <button type="button" className={`nav-item ${tab === 'policies' ? 'active' : ''}`} onClick={() => setTab('policies')}>
              <span className="nav-item-main"><IconSliders size={16} /> Policies</span>
              <span className="nav-count">{policies.length}</span>
            </button>
          </div>

          <div className="nav-group">
            <div className="nav-group-label">Protection &amp; Audit</div>
            <button type="button" className={`nav-item ${tab === 'approvals' ? 'active' : ''}`} onClick={() => setTab('approvals')}>
              <span className="nav-item-main"><IconFingerprint size={16} /> Approvals</span>
              <span className={`nav-count ${approvals.length > 0 ? 'warn' : ''}`}>{approvals.length}</span>
            </button>
            <button type="button" className={`nav-item ${tab === 'security' ? 'active' : ''}`} onClick={() => setTab('security')}>
              <span className="nav-item-main"><IconAlert size={16} /> Security</span>
              <span className={`nav-count ${openIncidentsCount > 0 ? 'alert' : ''}`}>{openIncidentsCount}</span>
            </button>
            <button type="button" className={`nav-item ${tab === 'gateway-ops' ? 'active' : ''}`} onClick={() => setTab('gateway-ops')}>
              <span className="nav-item-main"><IconServer size={16} /> Gateway Ops</span>
            </button>
            <button type="button" className={`nav-item ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>
              <span className="nav-item-main"><IconReceipt size={16} /> Audit &amp; Receipts</span>
              <span className="nav-count">{auditEvents.length}</span>
            </button>
          </div>
        </nav>

        <div className="sidebar-footer">
          <div className="user-pill">
            <div className="user-avatar">{initials || 'TR'}</div>
            <div style={{ minWidth: 0 }}>
              <strong>{session.username}</strong>
              <span className="mono" style={{ fontSize: 10.5, color: '#94a3b8' }}>
                Tenant {session.tenantId.slice(0, 8)}…
              </span>
            </div>
          </div>
          <button type="button" className="signout-btn" onClick={handleUnauthorized}>
            <IconLogOut size={14} />
            Switch Role / Sign Out
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div>
            <h1>{header.title}</h1>
            <div className="topbar-sub">{header.sub}</div>
          </div>
          <div className="topbar-actions">
            <span className={`live-pill ${openIncidentsCount > 0 ? 'warn' : ''}`}>
              <span className="live-dot" />
              {openIncidentsCount > 0 ? `${openIncidentsCount} Open Incident${openIncidentsCount === 1 ? '' : 's'}` : 'Controls Active'}
            </span>
            <span className="badge badge-info">Sandbox</span>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void refreshAll()}>
              <IconRefresh size={13} />
              Refresh
            </button>
          </div>
        </header>

        <main className="content" key={tab}>
          {loadError && <div className="alert alert-error">{loadError}</div>}

          {tab === 'overview' && (
            <OverviewView
              agents={agents}
              suppliers={suppliers}
              bankAccountsBySupplier={bankAccountsBySupplier}
              mandates={mandates}
              policies={policies}
              approvals={approvals}
              incidents={incidents}
              feeds={feeds}
              auditEvents={auditEvents}
              onNavigate={setTab}
              onLaunchDemo={handleLaunchDemo}
            />
          )}

          {tab === 'simulator' && (
            <SimulatorView
              session={session}
              agents={agents}
              suppliers={suppliers}
              bankAccountsBySupplier={bankAccountsBySupplier}
              mandates={mandates}
              integrations={integrations}
              initialPreset={pendingPreset}
              onPresetConsumed={() => setPendingPreset(null)}
              onDecisionCreated={handleDecisionCreated}
              onOpenApprovals={() => setTab('approvals')}
              onUnauthorized={handleUnauthorized}
            />
          )}

          {tab === 'registry' && (
            <RegistryView
              session={session}
              agents={agents}
              suppliers={suppliers}
              bankAccountsBySupplier={bankAccountsBySupplier}
              integrations={integrations}
              onRefresh={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}

          {tab === 'mandates' && (
            <MandatesView
              session={session}
              agents={agents}
              suppliers={suppliers}
              mandates={mandates}
              onRefresh={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}

          {tab === 'policies' && (
            <PoliciesView
              session={session}
              policies={policies}
              onRefresh={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}

          {tab === 'approvals' && (
            <ApprovalsView
              session={session}
              approvals={approvals}
              onRefresh={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}

          {tab === 'security' && (
            <SecurityView
              session={session}
              incidents={incidents}
              feeds={feeds}
              suppliers={suppliers}
              onRefresh={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}

          {tab === 'gateway-ops' && (
            <GatewayOpsView defaultOperatorId={session.username} />
          )}

          {tab === 'audit' && (
            <AuditReceiptsView
              session={session}
              auditEvents={auditEvents}
              recentReceiptIds={recentReceiptIds}
              onRefresh={refreshAll}
              onUnauthorized={handleUnauthorized}
            />
          )}
        </main>
      </div>
    </div>
  );
}
