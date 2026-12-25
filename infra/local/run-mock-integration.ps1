param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Start', 'Finish')]
    [string]$Phase,

    [string]$StatePath,
    [string]$AgentId,
    [string]$MandateId,
    [string]$SupplierId,
    [string]$BankAccountId,
    [decimal]$Amount,
    [string]$Currency = 'USD',
    [string]$InvoiceReference,
    [string]$IntegrationId = 'trustrail-local-integration'
)

$ErrorActionPreference = 'Stop'
$tenantId = '7e1e20b3-1ae6-4c7b-817e-d55ddb388801'
$apiBase = 'http://localhost:8081/api/v1'
$issuer = 'http://localhost:8082/realms/trustrail-local'

function Get-LocalToken {
    param(
        [Parameter(Mandatory = $true)][string]$GrantType,
        [Parameter(Mandatory = $true)][string]$ClientId,
        [string]$Username,
        [string]$Password,
        [string]$ClientSecret
    )

    $form = @{
        grant_type = $GrantType
        client_id = $ClientId
    }
    if ($GrantType -eq 'password') {
        $form.username = $Username
        $form.password = $Password
    } else {
        $form.client_secret = $ClientSecret
    }

    $response = Invoke-RestMethod -Method Post `
        -Uri "$issuer/protocol/openid-connect/token" `
        -ContentType 'application/x-www-form-urlencoded' `
        -Body $form
    return $response.access_token
}

function Get-AuthorizationDecision {
    param([Parameter(Mandatory = $true)]$State)

    $password = [Environment]::GetEnvironmentVariable('TRUSTRAIL_LOCAL_ADMIN_PASSWORD')
    if ([string]::IsNullOrWhiteSpace($password)) {
        throw 'Set TRUSTRAIL_LOCAL_ADMIN_PASSWORD to the local-admin password before running this helper.'
    }

    $accessToken = Get-LocalToken -GrantType 'password' -ClientId 'trustrail-local-cli' `
        -Username 'local-admin' -Password $password
    $headers = @{
        Authorization = "Bearer $accessToken"
        'X-Tenant-ID' = $tenantId
        'Idempotency-Key' = $State.idempotencyKey
    }
    $body = $State.request | ConvertTo-Json -Depth 8
    return Invoke-RestMethod -Method Post -Uri "$apiBase/authorization/decisions" `
        -Headers $headers -ContentType 'application/json' -Body $body
}

function Complete-MockExecution {
    param([Parameter(Mandatory = $true)]$Decision)

    $clientSecret = [Environment]::GetEnvironmentVariable('TRUSTRAIL_LOCAL_INTEGRATION_CLIENT_SECRET')
    if ([string]::IsNullOrWhiteSpace($clientSecret)) {
        throw 'Set TRUSTRAIL_LOCAL_INTEGRATION_CLIENT_SECRET to the local integration client secret before finishing.'
    }
    if (-not $Decision.authorizationToken) {
        throw 'The ALLOW response did not include an authorization token.'
    }
    if ([DateTimeOffset]::Parse($Decision.expiresAt) -le [DateTimeOffset]::UtcNow) {
        throw 'The authorization token has expired. Submit a fresh local test action.'
    }

    $serviceToken = Get-LocalToken -GrantType 'client_credentials' `
        -ClientId 'trustrail-local-integration' -ClientSecret $clientSecret
    $suffix = [Guid]::NewGuid().ToString('N')
    $headers = @{
        Authorization = "Bearer $serviceToken"
        'X-Tenant-ID' = $tenantId
        'Idempotency-Key' = "local-mock-consume-$suffix"
    }
    $consumeBody = @{
        authorizationToken = $Decision.authorizationToken
        transactionHash = $Decision.transactionHash
        integrationId = $IntegrationId
    } | ConvertTo-Json -Depth 4
    $consumed = Invoke-RestMethod -Method Post -Uri "$apiBase/executions/consume" `
        -Headers $headers -ContentType 'application/json' -Body $consumeBody

    $confirmHeaders = @{
        Authorization = "Bearer $serviceToken"
        'X-Tenant-ID' = $tenantId
        'Idempotency-Key' = "local-mock-confirm-$suffix"
    }
    $confirmationBody = @{
        decisionId = $Decision.decisionId
        executionReference = "LOCAL-MOCK-NO-PAYMENT-$suffix"
        executionStatus = 'UNKNOWN'
        evidence = @{
            mode = 'local-only-mock'
            downstreamAdapterCalled = $false
            paymentSent = $false
            note = 'No payment was submitted.'
        }
    } | ConvertTo-Json -Depth 6
    $confirmation = Invoke-RestMethod -Method Post -Uri "$apiBase/executions/confirm" `
        -Headers $confirmHeaders -ContentType 'application/json' -Body $confirmationBody

    [PSCustomObject]@{
        decision = $Decision.decision
        decisionId = $Decision.decisionId
        consumedAt = $consumed.consumedAt
        executionReference = $confirmation.executionReference
        executionStatus = $confirmation.executionStatus
        paymentSent = $false
    }
}

if ($Phase -eq 'Start') {
    foreach ($required in @{
        AgentId = $AgentId
        MandateId = $MandateId
        SupplierId = $SupplierId
        BankAccountId = $BankAccountId
        InvoiceReference = $InvoiceReference
    }.GetEnumerator()) {
        if ([string]::IsNullOrWhiteSpace($required.Value)) {
            throw "-$($required.Key) is required during Start."
        }
    }
    if ($Amount -le 0) {
        throw '-Amount must be greater than zero during Start.'
    }

    $suffix = [Guid]::NewGuid().ToString('N')
    if ([string]::IsNullOrWhiteSpace($StatePath)) {
        $StatePath = Join-Path ([IO.Path]::GetTempPath()) "trustrail-local-mock-$suffix.json"
    }
    $state = [PSCustomObject]@{
        idempotencyKey = "local-mock-decision-$suffix"
        request = [PSCustomObject]@{
            agentId = $AgentId
            mandateId = $MandateId
            integrationId = $IntegrationId
            action = [PSCustomObject]@{
                type = 'INVOICE_PAYMENT'
                supplierId = $SupplierId
                bankAccountId = $BankAccountId
                invoiceReference = $InvoiceReference
                amount = $Amount
                currency = $Currency
                businessReference = $InvoiceReference
            }
            context = @{ purpose = 'local mock integration E2E' }
        }
    }
    $decision = Get-AuthorizationDecision -State $state
    if ($decision.decision -eq 'DENY') {
        throw "The local policy denied this action: $($decision.reasonCodes -join ', ')."
    }
    if ($decision.decision -eq 'REQUIRE_APPROVAL') {
        $state | Add-Member -NotePropertyName approvalRequestId -NotePropertyValue $decision.approvalRequestId
        $state | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $StatePath -Encoding utf8
        [PSCustomObject]@{
            decision = $decision.decision
            approvalRequestId = $decision.approvalRequestId
            expiresAt = $decision.expiresAt
            statePath = $StatePath
            approvalPage = 'http://localhost:8081/local-action-approval.html'
            next = "Complete the passkey approval, then rerun with -Phase Finish -StatePath `"$StatePath`"."
        }
        return
    }

    Complete-MockExecution -Decision $decision
    return
}

if ([string]::IsNullOrWhiteSpace($StatePath) -or -not (Test-Path -LiteralPath $StatePath)) {
    throw '-StatePath must name the state file created during Start.'
}
$savedState = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
$finalDecision = Get-AuthorizationDecision -State $savedState
if ($finalDecision.decision -eq 'REQUIRE_APPROVAL') {
    [PSCustomObject]@{
        decision = $finalDecision.decision
        approvalRequestId = $finalDecision.approvalRequestId
        expiresAt = $finalDecision.expiresAt
        next = 'The approval is still pending. Complete the passkey step, then rerun Finish.'
    }
    return
}
if ($finalDecision.decision -ne 'ALLOW') {
    throw "The local policy denied this action: $($finalDecision.reasonCodes -join ', ')."
}

Complete-MockExecution -Decision $finalDecision
