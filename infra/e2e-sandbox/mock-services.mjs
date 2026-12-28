// Local-only HTTPS/mTLS mock bank, mock KMS Ed25519 signer, and DLQ webhook receiver.
// Uses pure Node.js standard library (zero npm dependencies). NEVER use in production.
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';

const certsDir = process.env.SANDBOX_CERTS_DIR ?? '/certs';
const bankPort = Number(process.env.MOCK_BANK_PORT ?? 8443);
const kmsPort = Number(process.env.MOCK_KMS_PORT ?? 8444);
const dlqSecret = process.env.SANDBOX_DLQ_WEBHOOK_SECRET ?? '';

const tlsOptions = {
  key: fs.readFileSync(path.join(certsDir, 'sandbox-services-key.pem')),
  cert: fs.readFileSync(path.join(certsDir, 'sandbox-services-cert.pem')),
  ca: fs.readFileSync(path.join(certsDir, 'ca.pem')),
  requestCert: true,
  rejectUnauthorized: true,
  minVersion: 'TLSv1.3',
};

const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const publicKeyX509Base64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const bankLedger = new Map();
const dlqAlerts = [];

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

// 1. Mock KMS/HSM Ed25519 signing endpoint (private key stays inside this process).
const kmsServer = https.createServer(tlsOptions, async (req, res) => {
  if (req.method === 'GET' && req.url === '/kms/public-key') {
    return sendJson(res, 200, { keyId: 'sandbox-kms-ed25519-1', publicKeyX509Base64 });
  }
  if (req.method === 'POST' && req.url === '/kms/sign') {
    try {
      const body = JSON.parse(await readBody(req));
      const payload = Buffer.from(body.payloadBase64 ?? '', 'base64');
      const sig = crypto.sign(null, payload, privateKey).toString('base64url');
      return sendJson(res, 200, { keyId: body.keyId, algorithm: 'Ed25519', signatureBase64Url: sig });
    } catch (err) {
      return sendJson(res, 400, { error: String(err) });
    }
  }
  sendJson(res, 404, { error: 'Not found' });
});

// 2. Mock ERP/bank payment connector + DLQ alert receiver.
const bankServer = https.createServer(tlsOptions, async (req, res) => {
  if (req.method === 'POST' && req.url === '/payments') {
    try {
      const raw = await readBody(req);
      const body = JSON.parse(raw);
      const coSignInput = req.headers['x-trustrail-co-sign-input'];
      const coSig = req.headers['x-trustrail-co-signature'];
      const idemKey = String(req.headers['idempotency-key'] ?? body.idempotencyReference ?? '');
      if (!coSignInput || !coSig) {
        return sendJson(res, 403, { status: 'FAILED', detail: 'Missing customer co-signature' });
      }
      const verified = crypto.verify(
        null,
        Buffer.from(String(coSignInput), 'utf8'),
        publicKey,
        Buffer.from(String(coSig), 'base64url'),
      );
      if (!verified) {
        return sendJson(res, 403, { status: 'FAILED', detail: 'Invalid customer co-signature' });
      }
      if (!bankLedger.has(idemKey)) {
        bankLedger.set(idemKey, { status: 'SUCCEEDED', executionReference: idemKey, detail: `Executed ${body.amount} ${body.currency}` });
      }
      return sendJson(res, 200, bankLedger.get(idemKey));
    } catch (err) {
      return sendJson(res, 400, { status: 'FAILED', detail: String(err) });
    }
  }
  if (req.method === 'GET' && req.url?.startsWith('/payments/')) {
    const ref = decodeURIComponent(req.url.slice('/payments/'.length));
    return sendJson(res, 200, bankLedger.get(ref) ?? { status: 'UNKNOWN', executionReference: ref });
  }
  if (req.method === 'POST' && req.url === '/alerts/dlq') {
    const raw = await readBody(req);
    const ts = String(req.headers['x-trustrail-timestamp'] ?? '');
    const sig = String(req.headers['x-trustrail-signature'] ?? '');
    let signatureValid = false;
    if (dlqSecret && sig.startsWith('sha256=')) {
      const expected = 'sha256=' + crypto.createHmac('sha256', dlqSecret).update(`${ts}.${raw}`).digest('hex');
      const a = Buffer.from(sig);
      const b = Buffer.from(expected);
      signatureValid = a.length === b.length && crypto.timingSafeEqual(a, b);
    }
    dlqAlerts.push({ receivedAt: new Date().toISOString(), signatureValid, payload: JSON.parse(raw) });
    return sendJson(res, 202, { accepted: true, signatureValid });
  }
  if (req.method === 'GET' && req.url === '/alerts/dlq') {
    return sendJson(res, 200, dlqAlerts);
  }
  sendJson(res, 404, { error: 'Not found' });
});

kmsServer.listen(kmsPort, '0.0.0.0', () => {
  console.log(`Mock KMS listening on https://0.0.0.0:${kmsPort} (publicKey=${publicKeyX509Base64.slice(0, 16)}...)`);
});
bankServer.listen(bankPort, '0.0.0.0', () => {
  console.log(`Mock Bank + DLQ webhook listening on https://0.0.0.0:${bankPort}`);
});
