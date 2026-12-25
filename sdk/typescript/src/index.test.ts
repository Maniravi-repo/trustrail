import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { test } from 'node:test';
import { createAgentAssertion, verifyReceiptSignature, type DecisionReceipt } from './index.js';

test('createAgentAssertion mints a valid EdDSA JWT accepted by TrustRail verifier rules', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwt = createAgentAssertion({
    agentId: '11111111-1111-4111-8111-000000000001',
    keyId: 'agent-k1',
    privateKey,
    audience: 'trustrail-api',
    lifetimeSeconds: 120,
  });

  const parts = jwt.split('.');
  assert.equal(parts.length, 3);
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));

  assert.equal(header.alg, 'EdDSA');
  assert.equal(header.kid, 'agent-k1');
  assert.equal(claims.sub, '11111111-1111-4111-8111-000000000001');
  assert.equal(claims.iss, '11111111-1111-4111-8111-000000000001');
  assert.equal(claims.aud, 'trustrail-api');
  assert.ok(claims.exp - claims.iat === 120);

  const valid = verify(
    null,
    Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii'),
    publicKey,
    Buffer.from(parts[2], 'base64url'),
  );
  assert.equal(valid, true);
});

test('verifyReceiptSignature validates canonical top-level JSON and rejects tampering', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiBase64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');

  const sortedPayload = {
    decision: 'ALLOW',
    decisionId: '33333333-3333-4333-8333-000000000001',
    policyVersion: 2,
    transactionHash: 'sha256:abc',
  };
  const signature = sign(
    null,
    Buffer.from(JSON.stringify(sortedPayload), 'utf8'),
    privateKey,
  ).toString('base64url');

  // Deliberately unsorted key order to confirm canonicalization works.
  const receipt: DecisionReceipt = {
    receiptId: '99999999-9999-4999-8999-000000000001',
    keyId: 'test-key-v1',
    signature,
    payload: {
      transactionHash: 'sha256:abc',
      policyVersion: 2,
      decision: 'ALLOW',
      decisionId: '33333333-3333-4333-8333-000000000001',
    },
  };

  assert.equal(verifyReceiptSignature(receipt, spkiBase64), true);
  assert.equal(
    verifyReceiptSignature(
      { ...receipt, payload: { ...receipt.payload, decision: 'DENY' } },
      spkiBase64,
    ),
    false,
  );
});
