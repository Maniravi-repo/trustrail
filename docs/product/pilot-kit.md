# TrustRail — Design Partner & Sandbox Pilot Kit

Use this 1-page kit alongside the live console (`http://localhost:5173`) during customer discovery calls with CFOs, Controllers, Heads of AP, CISOs, and AI implementation consultancies.

## 1. Two-minute live demo script
1. **Frame the problem (20s):** *"Your AI agent can read an invoice and initiate payment — what stops it from paying a spoofed or unverified bank account, or exceeding delegated spend?"*
2. **Show the control plane (`http://localhost:5173`, seeded via `infra/local/seed-demo-scenario.sql`):**
   - Click **Authorized invoice** → **`ALLOW`** (verified account `****9042`, within `$5,000` mandate & `$3,000` threshold, Ed25519 receipt + short-lived token).
   - Click **Wrong / unverified account** → **`DENY`** (`BANK_ACCOUNT_SUPPLIER_MISMATCH` / `BANK_ACCOUNT_UNVERIFIED` — no token issued).
   - Click **Exceeds mandate limit** → **`DENY`** (`AMOUNT_EXCEEDS_MANDATE_LIMIT`).
   - Click **High-value payment** → **`REQUIRE_APPROVAL`** → switch to `finance-approver` → **Approvals** → approve with WebAuthn passkey bound to the exact invoice, masked account, and transaction hash.
3. **Close with proof:** Open **Audit & Receipts**, verify the Ed25519 signature, and point out the intact `chain_seq` hash chain. Emphasize: *TrustRail does not hold money or replace your ERP.*

## 2. Discovery interview questions (20 min)
1. Where are you piloting or planning AI agents/automation in AP, procurement, or treasury today?
2. When an agent or script prepares a supplier payment or bank-detail change, what stops it from exceeding authority right now?
3. How do you verify supplier bank-account changes today — and where does that process break?
4. Who owns approval exceptions, and how do you prove afterwards what was authorized vs. executed?
5. If an independent sandbox authorization API could wrap one AP workflow in 4 weeks without replacing your ERP or bank, which workflow hurts most?

## 3. 4-week paid sandbox pilot checklist
- [ ] Pick **one** workflow (default: AI-assisted supplier invoice payment authorization).
- [ ] Define 1 agent, 2–3 test suppliers (verified + unverified account), 1 active mandate, and 1 tenant `policy_set`.
- [ ] Integrate the caller via `@trustrail/sdk` (`X-Agent-Assertion` Ed25519 key registered in `agent_credentials`).
- [ ] Wire downstream sandbox adapter to `/api/v1/executions/consume` and `/api/v1/executions/confirm`.
- [ ] Run passkey step-up approval test with a separate approver (confirm self-approval returns `403`).
- [ ] Export decision receipts + hash-chained audit events for security/finance review.
- [ ] Confirm production prerequisites before live use: KMS/HSM `DecisionSigner`, managed Postgres + non-superuser RLS role, `TRUSTRAIL_LOCAL_HELPERS_ENABLED=false`, external security review.
