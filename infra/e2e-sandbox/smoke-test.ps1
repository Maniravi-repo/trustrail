#!/usr/bin/env pwsh
# Smoke-tests the running TrustRail E2E mTLS sandbox gateway endpoints.
param(
    [string]$GatewayUrl = "https://localhost:8090",
    [string]$ExecToken = "sandbox-exec-token-change-me",
    [string]$RevToken = "sandbox-rev-token-change-me"
)
$ErrorActionPreference = "Stop"
$CertDir = Join-Path $PSScriptRoot "generated"
$ClientP12 = Join-Path $CertDir "gateway-client.p12"
$CaPem = Join-Path $CertDir "ca.pem"
$Pass = "sandbox-only-changeit"

if (-not (Test-Path $ClientP12)) { throw "Run ./generate-certs.ps1 first" }

Write-Host "1. Checking GET /gateway/v1/status over mTLS..."
curl.exe -sf --cacert $CaPem --cert-type P12 --cert "${ClientP12}:${Pass}" `
    -H "X-Gateway-Auth: $ExecToken" "$GatewayUrl/gateway/v1/status" | Write-Output

Write-Host "`n2. Applying valid revocation epoch bump with X-Revocation-Auth + gatewayId..."
curl.exe -sf --cacert $CaPem --cert-type P12 --cert "${ClientP12}:${Pass}" `
    -X POST -H "X-Revocation-Auth: $RevToken" -H "Content-Type: application/json" `
    -d '{"gatewayId":"trustrail-local-integration","tenantId":"tenant-sandbox","mandateId":"","tenantEpoch":2,"mandateEpoch":0}' `
    "$GatewayUrl/gateway/v1/revocations" | Write-Output

Write-Host "`n3. Checking GET /gateway/v1/executions/uncertain..."
curl.exe -sf --cacert $CaPem --cert-type P12 --cert "${ClientP12}:${Pass}" `
    -H "X-Gateway-Auth: $ExecToken" "$GatewayUrl/gateway/v1/executions/uncertain" | Write-Output

Write-Host "`n4. Checking GET /gateway/v1/outbox/dead-letter..."
curl.exe -sf --cacert $CaPem --cert-type P12 --cert "${ClientP12}:${Pass}" `
    -H "X-Gateway-Auth: $ExecToken" "$GatewayUrl/gateway/v1/outbox/dead-letter" | Write-Output

Write-Host "`nSmoke test finished."
