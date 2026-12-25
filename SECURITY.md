# Security Policy

## Scope & Current Status
TrustRail (`v0.1.0-SNAPSHOT`) is a sandbox **financial action authorization and enforcement control plane**. It does **not** hold funds, store full bank account numbers, or execute live bank payments.

Do not deploy TrustRail with real funds until the production prerequisites in [docs/security/residual-risks.md](docs/security/residual-risks.md) and [docs/security/security-requirements.md](docs/security/security-requirements.md) are complete (KMS/HSM keys, mTLS, external WORM audit archive, bank-channel isolation, and independent penetration testing).

## Explicit Trust Boundaries
- AI agents, prompts, and LLM outputs are untrusted request originators.
- Customer-side enforcement (`gateway/customer-enforcement`) requires `ledger-mode=postgres`, pinned cloud public keys, `X-Gateway-Auth`, and mTLS termination in production.
- Alternative bank/ERP payout channels (e.g., SFTP batches, treasury portals) outside TrustRail must be restricted or continuously monitored via `POST /api/v1/reconciliation/bank-feed`.

## Reporting a Vulnerability
Please keep this repository private and report security issues directly to the repository owner with reproduction steps and affected component/file paths. Never commit secrets, private keys, tokens, or real account data.
