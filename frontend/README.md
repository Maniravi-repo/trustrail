# TrustRail Console (v0.1)

Thin React + TypeScript console for demonstrating the **Wrong Supplier Bank Account Prevention** workflow against the local TrustRail API and Keycloak realm.

## Prerequisites
- PostgreSQL + Keycloak running (`docker compose -f infra/local/compose.yaml up -d`)
- Local seed applied (`infra/local/seed-local-oidc.sql`)
- Backend running on `http://localhost:8081` with WebAuthn allowed origin including `http://localhost:5173`:

```powershell
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-21.0.12'
$env:PORT = '8081'
$env:OIDC_ISSUER_URI = 'http://localhost:8082/realms/trustrail-local'
$env:OIDC_AUDIENCE = 'trustrail-api'
$env:WEBAUTHN_ALLOWED_ORIGINS = 'http://localhost:8081,http://localhost:5173'
.\mvnw.cmd spring-boot:run
```

## Run locally

```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```

Open `http://localhost:5173`. Vite proxies `/api` to `http://localhost:8081` and `/oidc` to `http://localhost:8082/realms/trustrail-local`, so access tokens stay in page memory with no CORS configuration required.

## Demo flow
1. Sign in as `local-admin` (Registry → add agent, integration client, supplier, verified bank account, and a second unverified or alternate supplier account).
2. Mandates → create a draft mandate (e.g. `$5,000` max, human approval above `$3,000`) and click **Submit**.
3. Sign out and sign in as `finance-approver`.
4. Approvals → click **Enroll Passkey**, then Mandates → click **Approve (Passkey)**.
5. Simulator → test **Authorized invoice (`ALLOW`)**, **Wrong / unverified account (`DENY`)**, **Exceeds mandate limit (`DENY`)**, and **High-value payment (`REQUIRE_APPROVAL`)**.
6. Approve or reject the pending high-value action with your passkey in Approvals.
7. Audit & Receipts → inspect Ed25519 signature verification and verify the monotonic `chain_seq` hash chain.
