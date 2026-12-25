# `@trustrail/sdk`

Zero-dependency TypeScript SDK for integrating AI agents and downstream finance adapters with TrustRail v0.1.

## Build & test

```powershell
cd sdk/typescript
npm.cmd install
npm.cmd test
```

## Usage

```ts
import { createPrivateKey } from 'node:crypto';
import { TrustRailClient, createAgentAssertion } from '@trustrail/sdk';

const client = new TrustRailClient({
  baseUrl: 'http://localhost:8081',
  tenantId: '7e1e20b3-1ae6-4c7b-817e-d55ddb388801',
  getAccessToken: () => process.env.TRUSTRAIL_BEARER_TOKEN!,
});

const assertion = createAgentAssertion({
  agentId: '11111111-1111-4111-8111-000000000001',
  keyId: 'agent-k1',
  privateKey: createPrivateKey(process.env.AGENT_ED25519_PRIVATE_KEY_PEM!),
});

const decision = await client.evaluateAction({
  agentId: '11111111-1111-4111-8111-000000000001',
  mandateId: '44444444-4444-4444-8444-000000000001',
  integrationId: 'trustrail-local-integration',
  agentAssertion: assertion,
  action: {
    type: 'INVOICE_PAYMENT',
    supplierId: '22222222-2222-4222-8222-000000000001',
    bankAccountId: '33333333-3333-4333-8333-000000000001',
    invoiceReference: 'INV-2026-1001',
    amount: 1200,
    currency: 'USD',
  },
});

const valid = await client.verifyReceiptOffline(decision.receipt);
```
