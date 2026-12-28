# Gateway Payment Recovery & Dead-Letter Runbook

> **Golden Rule:** Never blindly re-issue a payment when execution status is `UNKNOWN`, `EXECUTING`, `CONSUMED`, or when a cloud confirmation is `DEAD_LETTER`. Always reconcile with the downstream finance system first.

## 1. Triage an `OUTBOX_DEAD_LETTER` Alert

When `OutboxScheduler` logs `CRITICAL: ... DEAD_LETTER` or fires the HMAC-signed HTTPS webhook (`X-TrustRail-Event: OUTBOX_DEAD_LETTER`):

1. **Verify webhook authenticity** (for receiving relays):
   Compute `HMAC-SHA256(alert-webhook-secret, X-TrustRail-Timestamp + "." + rawBody)` and compare with `X-TrustRail-Signature` (`sha256=<hex>`) in constant time. Reject stale timestamps (> 5 minutes).
2. **List dead-letter confirmation records:**
   ```bash
   curl -H "X-Gateway-Auth: $GATEWAY_AUTH_TOKEN" \
     "https://<gateway>/gateway/v1/outbox/dead-letter?limit=50"
   ```
   Each record shows `jti`, `decisionId`, `executionReference`, `executionStatus`, `idempotencyKey`, `attempts`, and `lastError`.
3. **Confirm root cause is resolved** (e.g., TrustRail Cloud API outage cleared, expired mTLS cert rotated, network ACL restored).
4. **Requeue confirmation ONLY** (this preserves the original `idempotencyKey` and **never** re-executes the bank payment):
   ```bash
   curl -X POST \
     -H "X-Gateway-Auth: $GATEWAY_AUTH_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"operatorId":"<your-id>","reason":"<INC-ticket and verification note>"}' \
     "https://<gateway>/gateway/v1/outbox/dead-letter/<jti>/requeue"
   ```
   - `SENT` and active `PENDING` rows are rejected with HTTP `409`.
   - Missing `operatorId` or `reason` is rejected with HTTP `422`.
5. **Confirm delivery:** verify `GET /gateway/v1/status` shows `deadLetterOutboxCount == 0` and `pendingOutboxCount == 0`.

## 2. Reconcile Uncertain Payments (`UNKNOWN` / `EXECUTING` / `CONSUMED`)

1. **List stuck/uncertain executions** (oldest first):
   ```bash
   curl -H "X-Gateway-Auth: $GATEWAY_AUTH_TOKEN" \
     "https://<gateway>/gateway/v1/executions/uncertain?limit=50"
   ```
2. **Trigger authoritative downstream status query:**
   ```bash
   curl -X POST -H "X-Gateway-Auth: $GATEWAY_AUTH_TOKEN" \
     "https://<gateway>/gateway/v1/executions/<jti>/reconcile"
   ```
   - If the downstream bank/ERP confirms `SUCCEEDED` or `FAILED`, the gateway atomically updates PostgreSQL and enqueues the cloud confirmation outbox row.
   - If the bank still returns `UNKNOWN`, leave the reservation locked — escalate to Treasury/Finance with `executionReference` (`TR-<jti>`) to check the bank portal or statement feed directly.
3. **Cross-check TrustRail Cloud** so bank debits, gateway ledger entries, and cloud execution receipts all match (`MATCHED` vs `UNMATCHED` / `MISMATCHED`).

## 3. Configuration Reference

```yaml
trustrail:
  gateway:
    outbox:
      scheduler-enabled: true
      poll-interval-ms: 5000
      batch-size: 25
      alert-webhook-url: https://pager.example.com/hooks/trustrail-dlq
      alert-webhook-secret: ${GATEWAY_OUTBOX_ALERT_WEBHOOK_SECRET}
      alert-cooldown-seconds: 300
```
