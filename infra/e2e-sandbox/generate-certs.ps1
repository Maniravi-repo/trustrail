#!/usr/bin/env pwsh
# Generates local-only CA + PKCS#12 keystores/truststores for the TrustRail E2E mTLS sandbox.
# NEVER use generated sandbox certificates or passwords in production.
$ErrorActionPreference = "Stop"

$OutDir = Join-Path $PSScriptRoot "generated"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$Keytool = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME "bin\keytool.exe" } else { "keytool" }
$Password = "sandbox-only-changeit"

function Invoke-Keytool([string[]]$ToolArgs) {
    & $Keytool @ToolArgs
    if ($LASTEXITCODE -ne 0) { throw "keytool failed: $($ToolArgs -join ' ')" }
}

function New-SignedPkcs12([string]$Name, [string]$Alias, [string]$Dname, [string]$Ext) {
    $ks = Join-Path $OutDir "$Name.p12"
    $csr = Join-Path $OutDir "$Name.csr"
    $cer = Join-Path $OutDir "$Name.cer"
    Remove-Item -Force -ErrorAction SilentlyContinue $ks, $csr, $cer
    Invoke-Keytool @("-genkeypair","-alias",$Alias,"-keyalg","RSA","-keysize","2048","-validity","30",
        "-dname",$Dname,"-storetype","PKCS12","-keystore",$ks,"-storepass",$Password,"-keypass",$Password)
    Invoke-Keytool @("-certreq","-alias",$Alias,"-keystore",$ks,"-storepass",$Password,"-file",$csr)
    $genArgs = @("-gencert","-alias","ca","-keystore",(Join-Path $OutDir "ca.p12"),
        "-storepass",$Password,"-infile",$csr,"-outfile",$cer,"-validity","30")
    if ($Ext) { $genArgs += @("-ext",$Ext) }
    Invoke-Keytool $genArgs
    Invoke-Keytool @("-importcert","-noprompt","-alias","ca","-file",(Join-Path $OutDir "ca.cer"),
        "-keystore",$ks,"-storepass",$Password)
    Invoke-Keytool @("-importcert","-noprompt","-alias",$Alias,"-file",$cer,
        "-keystore",$ks,"-storepass",$Password)
    Remove-Item -Force -ErrorAction SilentlyContinue $csr, $cer
}

$CaKs = Join-Path $OutDir "ca.p12"
$CaCer = Join-Path $OutDir "ca.cer"
$Trust = Join-Path $OutDir "truststore.p12"
Remove-Item -Force -ErrorAction SilentlyContinue $CaKs, $CaCer, $Trust

Invoke-Keytool @("-genkeypair","-alias","ca","-keyalg","RSA","-keysize","2048","-validity","365",
    "-dname","CN=TrustRail-Sandbox-CA","-ext","bc:c=ca:true",
    "-storetype","PKCS12","-keystore",$CaKs,"-storepass",$Password,"-keypass",$Password)
Invoke-Keytool @("-exportcert","-alias","ca","-keystore",$CaKs,"-storepass",$Password,"-file",$CaCer)
Invoke-Keytool @("-importcert","-noprompt","-alias","sandbox-ca","-file",$CaCer,
    "-storetype","PKCS12","-keystore",$Trust,"-storepass",$Password)

New-SignedPkcs12 "gateway-tls" "gw-tls" "CN=gateway" "san=dns:gateway,dns:localhost,ip:127.0.0.1"
New-SignedPkcs12 "gateway-client" "gw-client" "CN=trustrail-local-integration" "san=dns:trustrail-local-integration,uri:urn:trustrail:gateway:trustrail-local-integration"
New-SignedPkcs12 "sandbox-services" "mock-srv" "CN=mock-bank" "san=dns:mock-bank,dns:mock-kms,dns:localhost,ip:127.0.0.1"

# Also generate a PEM CA/server/client export for Node.js mock-services if openssl is present.
$OpenSsl = Get-Command openssl -ErrorAction SilentlyContinue
if ($OpenSsl) {
    & openssl pkcs12 -in (Join-Path $OutDir "sandbox-services.p12") -passin "pass:$Password" -nodes -nocerts -out (Join-Path $OutDir "sandbox-services-key.pem") 2>$null
    & openssl pkcs12 -in (Join-Path $OutDir "sandbox-services.p12") -passin "pass:$Password" -clcerts -nokeys -out (Join-Path $OutDir "sandbox-services-cert.pem") 2>$null
    & openssl x509 -inform DER -in $CaCer -out (Join-Path $OutDir "ca.pem") 2>$null
}

$EnvFile = Join-Path $OutDir ".env.sandbox"
@"
GATEWAY_AUTH_TOKEN=sandbox-exec-token-change-me
GATEWAY_REVOCATION_AUTH_TOKEN=sandbox-rev-token-change-me
GATEWAY_DB_PASSWORD=trustrail_gw_sandbox_only
GATEWAY_TLS_PASSWORD=$Password
GATEWAY_MTLS_PASSWORD=$Password
SANDBOX_BANK_TOKEN=sandbox-bank-token
SANDBOX_KMS_TOKEN=sandbox-kms-token
SANDBOX_DLQ_WEBHOOK_SECRET=sandbox-dlq-hmac-secret
"@ | Set-Content -Encoding UTF8 $EnvFile

Write-Host "Generated sandbox mTLS stores and .env.sandbox in $OutDir"
