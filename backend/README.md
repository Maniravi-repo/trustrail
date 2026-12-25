# TrustRail API

The backend foundation uses Java 21, Spring Boot 3.5.16, PostgreSQL, and Flyway. The existing `V1__initial_schema.sql` migration runs automatically at startup.

## Run locally

Start PostgreSQL and the local Keycloak development issuer from the repository root:

```powershell
docker compose -f infra/local/compose.yaml up -d
Get-Content -Raw infra/local/seed-local-oidc.sql | docker compose -f infra/local/compose.yaml exec -T postgres psql -U trustrail -d trustrail -v ON_ERROR_STOP=1
```

The local issuer is at `http://localhost:8082/realms/trustrail-local`. It creates the `trustrail-api` audience client, the `trustrail-local-cli` public client, and a confidential `trustrail-local-integration` service client. The service client uses the local-only secret `TrustRail-Integration-Local-Only-2026!` and issues `tenant_id` and `integration_id` claims for local integration work. It also creates `local-admin` and `finance-approver`, both with the local-only password `TrustRail-Local-Only-2026!`. The Keycloak admin console is at `http://localhost:8082/admin/`, with `kc-admin` / `kc-local-only` by default.

Then start the API from this directory:

```powershell
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-21.0.12'
$env:PORT = '8081'
$env:OIDC_ISSUER_URI = 'http://localhost:8082/realms/trustrail-local'
$env:OIDC_AUDIENCE = 'trustrail-api'
.\mvnw.cmd spring-boot:run
```

The wrapper downloads the configured Maven distribution; a separate Maven installation is not required. The health endpoint is `http://localhost:8081/actuator/health`.

To obtain a local access token:

```powershell
$tokenResponse = Invoke-RestMethod -Method Post `
  -Uri 'http://localhost:8082/realms/trustrail-local/protocol/openid-connect/token' `
  -ContentType 'application/x-www-form-urlencoded' `
  -Body @{ grant_type = 'password'; client_id = 'trustrail-local-cli'; username = 'local-admin'; password = 'TrustRail-Local-Only-2026!' }
$accessToken = $tokenResponse.access_token
```

List agents with the token and tenant header:

```powershell
Invoke-RestMethod -Method Get `
  -Uri 'http://localhost:8081/api/v1/agents' `
  -Headers @{ Authorization = "Bearer $accessToken"; 'X-Tenant-ID' = '7e1e20b3-1ae6-4c7b-817e-d55ddb388801' }
```

The local database settings can be overridden with `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD`. Never use the local default password outside development.

## OIDC and tenant access

Set `OIDC_ISSUER_URI` to the issuer that signs user access tokens before calling any API endpoint. `OIDC_AUDIENCE` defaults to `trustrail-api`. Tokens must include that audience, a UUID `tenant_id` claim, and a `sub` value matching an active `users.external_subject` row. Requests also require `X-Tenant-ID` to match the token tenant. The caller's role is read from the database.

Without `OIDC_ISSUER_URI`, only `/actuator/health` is accessible and all API routes are denied. The local tenant and user can be provisioned with `infra/local/seed-local-oidc.sql`; production tenants and users must be provisioned through a trusted administrative process. PostgreSQL row-level security is scoped inside each transaction with `app.tenant_id`.

Agent registration and lifecycle changes require an `ADMIN` or `FINANCE` user. All active tenant roles may list agents. A revoked agent cannot be suspended, and agent lifecycle changes are appended to the tenant audit chain.

## Supplier Passport

`ADMIN` and `FINANCE` users can register a supplier with `POST /api/v1/suppliers`, add a bank-account fingerprint with `POST /api/v1/suppliers/{supplierId}/bank-accounts`, and record an out-of-band finance verification with `POST /api/v1/bank-accounts/{bankAccountId}/verify`. Supplier and account changes are tenant-scoped and written to the same hash-chained audit log.

The bank-account endpoint accepts a keyed HMAC fingerprint from a trusted onboarding service and never returns the fingerprint. It does not accept full account numbers. The verify endpoint records the acting user and timestamp; it does not independently confirm ownership with a bank.

## Mandates and passkeys

`ADMIN` and `FINANCE` users can create a draft mandate with `POST /api/v1/mandates` and an `Idempotency-Key`, then submit it with `POST /api/v1/mandates/{mandateId}/submit`. Approval is restricted to a different tenant user and requires a registered WebAuthn passkey with user verification. Register a passkey using `POST /api/v1/auth/webauthn/registration-challenges`, then complete the browser `navigator.credentials.create()` ceremony and send its returned credential to `POST /api/v1/auth/webauthn/credentials`. The approval flow starts with `POST /api/v1/mandates/{mandateId}/approval-challenges` and finishes with `POST /api/v1/mandates/{mandateId}/approve`.

Set `WEBAUTHN_RP_ID` and `WEBAUTHN_ALLOWED_ORIGINS` to the browser origin used by the application. Local defaults are RP ID `localhost` and origin `http://localhost:8081`. WebAuthn challenges expire after five minutes, are single-use, and are bound to the canonical mandate payload. The approver's authenticator assertion is stored as the mandate signature.

For local passkey setup, start the API with `$env:TRUSTRAIL_LOCAL_HELPERS_ENABLED = 'true'`, open `http://localhost:8081/local-passkey-enrollment.html`, sign in as `finance-approver`, and choose **Register passkey**. The helper keeps the API token in page memory and uses the local Keycloak and API endpoints only. Local helper pages are disabled by default outside development.

For the local passkey approval check, open `http://localhost:8081/local-mandate-approval.html`, sign in as `finance-approver`, enter the UUID of the pending test mandate, review its limits, and choose **Approve this mandate with passkey**. This helper is for local testing; it does not initiate a payment.

For a local action-approval check, open `http://localhost:8081/local-action-approval.html`, sign in as `finance-approver`, enter a pending approval request UUID, review its invoice and amount, then choose **Approve this action with passkey**. The helper does not consume the authorization token or execute a payment.

## Authorization decisions

The mandate principal can submit an exact payment action to `POST /api/v1/authorization/decisions` with `X-Tenant-ID` and `Idempotency-Key`. Register the downstream OIDC client first with `POST /api/v1/integrations` using an `ADMIN` or `FINANCE` user. An active matching mandate, agent, supplier, integration, and verified supplier bank account are required for `ALLOW`. The endpoint returns a signed five-minute receipt for every decision and an Ed25519 transaction token only for `ALLOW`. A configured `humanApprovalAbove` threshold creates a pending approval request. An independent `ADMIN` or `FINANCE` user starts `POST /api/v1/approvals/{id}/challenges` with `{"decision":"APPROVE"}` or `{"decision":"REJECT"}`, completes the browser `navigator.credentials.get()` flow, then posts the result to the matching `/approve` or `/reject` route.

An integration consumes an allowed token at `POST /api/v1/executions/consume`. Its OIDC service token must contain the registered client ID in `azp` and a trusted `integration_id` claim equal to `azp`; configure this claim only for service clients in the identity provider. The same integration ID must be present in the authorization decision and consume request. Consumption validates the exact transaction hash and uses an idempotency key before downstream execution. After the payment adapter reports its result, post `decisionId`, `executionReference`, `executionStatus`, and bounded evidence to `POST /api/v1/executions/confirm` with a new idempotency key.

Decision receipts can be retrieved with `GET /api/v1/receipts/{receiptId}` and checked with `POST /api/v1/receipts/verify`. Integrations can retrieve the public key by `keyId` from `GET /api/v1/receipts/keys/{keyId}`. The database retains public keys across rotations.

For local development, the API uses an ephemeral Ed25519 signing key when `TRUSTRAIL_AUTHORIZATION_SIGNING_KEY_PKCS8_BASE64` is unset. The database retains its public key for receipt verification, but a token from a stopped process cannot be consumed after restart. For production, set matching `TRUSTRAIL_AUTHORIZATION_SIGNING_KEY_PKCS8_BASE64` and `TRUSTRAIL_AUTHORIZATION_SIGNING_PUBLIC_KEY_X509_BASE64` values with a stable `TRUSTRAIL_AUTHORIZATION_SIGNING_KEY_ID`. Production signing should use a KMS/HSM-backed signer.
