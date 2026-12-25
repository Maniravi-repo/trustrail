# TrustRail

TrustRail is an authorization control plane for AI-initiated enterprise actions. v0.1 focuses on a sandbox supplier-invoice payment authorization workflow. TrustRail does not hold funds or initiate payments.

## Core rule
An agent may propose an action; TrustRail independently determines whether the exact action is authorized. The finance system remains responsible for execution.

## v0.1 outcomes
- `ALLOW`: exact action satisfies identity, mandate, supplier, account, and policy controls.
- `DENY`: a mandatory control fails.
- `REQUIRE_APPROVAL`: mandatory controls pass, but policy requires independent human approval.

## Stack
- Java 21, Spring Boot 3, PostgreSQL, Flyway
- React + TypeScript console in `frontend/` (7 tabs: Simulator, Registry, Mandates, Policies, Approvals, Security, Audit & Receipts; Vite dev proxy on `localhost:5173`)
- OIDC for users; separate service identity for agents
- WebAuthn/passkeys for high-risk human approval
- Deterministic Java policy evaluator behind an interface
- JWS receipts with asymmetric keys; KMS in hosted environments
- Docker for local development

## Repository layout
- `docs/architecture`: architecture, flows, decisions
- `docs/database`: schema and invariants
- `docs/api/openapi.yaml`: initial API contract
- `docs/security`: threat model
- `backend/src/main/resources/db/migration`: Flyway migrations (`V1`–`V9`)
- `gateway/customer-enforcement`: standalone dual-root customer enforcement gateway (file-backed & Postgres HA ledgers)
- `frontend/`: React + TypeScript control-plane console
- `sdk/typescript/`: zero-dependency `@trustrail/sdk` TypeScript client
- `infra/compose.full.yaml`: full-stack compose profile (Postgres, Keycloak, backend, customer gateway, frontend)
- `infra/local`: local Docker Compose, Keycloak seed, and demo scenario scripts

## Local sandbox quickstart
1. Start PostgreSQL and Keycloak from the repository root and apply the local OIDC seed:
   ```powershell
   docker compose -f infra/local/compose.yaml up -d
   Get-Content -Raw infra/local/seed-local-oidc.sql | docker compose -f infra/local/compose.yaml exec -T postgres psql -U trustrail -d trustrail -v ON_ERROR_STOP=1
   ```
2. Load the one-command sandbox demo scenario (`infra/local/seed-demo-scenario.sql`):
   ```powershell
   Get-Content -Raw infra/local/seed-demo-scenario.sql | docker compose -f infra/local/compose.yaml exec -T postgres psql -U trustrail -d trustrail -v ON_ERROR_STOP=1
   ```
3. Start the API (`backend/`) on port `8081` with `OIDC_ISSUER_URI=http://localhost:8082/realms/trustrail-local` and `WEBAUTHN_ALLOWED_ORIGINS=http://localhost:8081,http://localhost:5173` (see `backend/README.md`).
   - Static local helper HTML pages (`/local-*.html`) are **disabled by default** and served only when `TRUSTRAIL_LOCAL_HELPERS_ENABLED=true`.
4. Start the console (`frontend/`) with `npm.cmd install && npm.cmd run dev` and open `http://localhost:5173` (Vite proxies `/api` to `localhost:8081` and `/oidc` to `localhost:8082/realms/trustrail-local`).

## First workflow
1. Register an accountable agent identity.
2. Register a supplier and independently verify a bank-account reference.
3. Create and approve a bounded mandate.
4. Agent (or mandate principal) submits a normalized payment action, optionally authenticated with `X-Agent-Assertion` (`PRIVATE_KEY_JWT` Ed25519).
5. TrustRail evaluates identity, mandate, supplier, account, amount, currency, expiry, and the tenant's active versioned policy set via the deterministic `PolicyEvaluator` interface (`DefaultPolicyEvaluator`).
6. TrustRail issues a transaction-bound decision receipt (recording `policySetId` and `policyVersion`).
7. Authorized integration consumes one-time authorization before execution (verifying the Ed25519 JWT against retained public keys in `decision_signing_keys`).
8. Integration reports execution outcome separately (`EXECUTED` on `SUCCEEDED`, `EXECUTION_FAILED` on `FAILED`, leaving `CONSUMED` on `UNKNOWN`). Mandate reservation accounting automatically releases expired-but-unconsumed `AUTHORIZED` tokens and confirmed `EXECUTION_FAILED` requests.

## Important limitations
- No payment initiation or custody.
- No storage of full bank account numbers or payment credentials.
- No autonomous supplier account verification.
- No AI-generated policy decisions.
- Sandbox-first; production requires independent security review and operational controls.

See `docs/` for the architecture, schema, API, and threat model.
