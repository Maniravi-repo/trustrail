# Local development

The local PostgreSQL service is defined in `compose.yaml`. Defaults are for local development only:

- database: `trustrail`
- user: `trustrail`
- password: `trustrail_local_only`
- port: `5432`

From the repository root, start and stop PostgreSQL with:

```powershell
docker compose -f infra/local/compose.yaml up -d
docker compose -f infra/local/compose.yaml down
```

The named volume `trustrail-postgres-data` keeps local database data between restarts. To remove the database and its data, run `docker compose -f infra/local/compose.yaml down -v`.

The backend reads `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD`. Its local defaults match the Compose service. Do not reuse local credentials in shared or production environments.

## Local mock integration

The mock integration consumes an allowed token and records an `UNKNOWN` execution result with evidence that no adapter was called and no payment was sent. It does not connect to a bank or payment provider.

Set the local-only credentials in the current PowerShell session using values from `backend/README.md`:

```powershell
$env:TRUSTRAIL_LOCAL_ADMIN_PASSWORD = '<local-admin password>'
$env:TRUSTRAIL_LOCAL_INTEGRATION_CLIENT_SECRET = '<local integration client secret>'
```

Start a mock action with the existing local test agent, an active mandate, supplier, and verified bank account:

```powershell
.\infra\local\run-mock-integration.ps1 `
  -Phase Start `
  -AgentId '<agent UUID>' `
  -MandateId '<mandate UUID>' `
  -SupplierId '<supplier UUID>' `
  -BankAccountId '<verified bank account UUID>' `
  -Amount 0.49 `
  -InvoiceReference 'LOCAL-MOCK-INVOICE-001'
```

If policy requires human approval, open the printed approval page and complete the passkey step. Then rerun the script with the printed state-file path:

```powershell
.\infra\local\run-mock-integration.ps1 -Phase Finish -StatePath '<printed state path>'
```

The script replays the same idempotent authorization request, consumes the returned token through the local integration client, and records an `UNKNOWN` mock result. It never invokes a payment adapter.
