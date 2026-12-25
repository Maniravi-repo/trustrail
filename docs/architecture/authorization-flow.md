# Authorization Flow and State Machines

## Authorization request states
`RECEIVED -> DENIED | PENDING_APPROVAL | AUTHORIZED -> CONSUMED -> EXECUTION_REPORTED`

Terminal/exception states: `EXPIRED`, `CANCELLED`, `EXECUTION_FAILED`, `EXECUTION_UNKNOWN`.

## Approval states
`PENDING -> APPROVED | REJECTED | EXPIRED | CANCELLED`.

Approval is bound to one `authorization_request_id` and `transaction_hash`. Any change to amount, currency, supplier, bank account, invoice, mandate, or agent requires a new request.

## Hard-deny controls
- Unknown, suspended, or revoked agent.
- Missing, inactive, expired, or revoked mandate.
- Agent/action/supplier outside mandate scope.
- Supplier blocked or bank account not verified/active.
- Bank-account fingerprint mismatch.
- Currency mismatch or amount above mandate maximum.
- Invalid request signature or invalid mandate signature.
- Replayed/consumed authorization or idempotency key reused with different payload.

## Approval controls
If all hard controls pass, policy may require approval based on amount threshold, new beneficiary risk, business hours, risk tier, or segregation-of-duties requirements. Approval is never a substitute for failed identity or supplier verification.

## Execution
The trusted finance integration validates receipt signature, expiry, transaction hash, audience, and one-time token state. It consumes authorization atomically before invoking the payment system. It then reports `SUCCEEDED`, `FAILED`, or `UNKNOWN` with an external execution reference. TrustRail does not infer success from an agent callback.
