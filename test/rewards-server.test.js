const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { loadConfig } = require('../src/config');
const { createJsonStore } = require('../src/store');
const { createApp } = require('../src/app');

function sign(raw, secret) {
  return crypto.createHmac('sha256', secret).update(raw).digest('hex');
}

test('rewards server: promo credits stay non-withdrawable while verified referrals pay real commission', async () => {
  const tmpFile = path.join(os.tmpdir(), `ig-rewards-test-${Date.now()}.json`);
  const config = loadConfig({
    NODE_ENV: 'test',
    ADMIN_API_KEY: 'adm-secret',
    SESSION_SECRET: 'sess-secret',
    SALE_WEBHOOK_SECRET: 'wh-secret',
    COMMISSION_RATE: '0.20',
    MIN_PAYOUT_INR: '100',
    PROMO_CREDIT_MULTIPLIER: '2',
    DATA_FILE: tmpFile,
  });
  const store = createJsonStore(tmpFile);
  const app = createApp(config, store);
  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Partner signs up
    const reg = await fetch(`${base}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Alex Creator', email: 'alex@example.com', password: 'password123' }),
    });
    assert.equal(reg.status, 201);
    const cookie = reg.headers.get('set-cookie').split(';')[0];
    const { partner } = await reg.json();
    assert.match(partner.refCode, /^IG[A-F0-9]{6}$/);

    // 2. Admin grants ₹100 prepaid → ₹200 NON-WITHDRAWABLE promo credits
    const grant = await fetch(`${base}/api/v1/credits/grant`, {
      method: 'POST',
      headers: { Authorization: 'Bearer adm-secret', 'Content-Type': 'application/json' },
      body: JSON.stringify({ partnerId: partner.id, orderId: 'TOPUP1', prepaidInr: 100 }),
    });
    assert.equal(grant.status, 200);
    const gj = await grant.json();
    assert.equal(gj.partner.promoCreditsInr, 200);
    assert.equal(gj.partner.cashBalanceInr, 0);

    // 3. Attempting to withdraw promo credits MUST fail
    const badPayout = await fetch(`${base}/api/partner/payouts`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ amountInr: 100, method: 'upi', destination: 'alex@upi' }),
    });
    assert.equal(badPayout.status, 400);

    // 4. Signed webhook for a real verified ₹500 sale credits 20% = ₹100 cash commission
    const saleBody = JSON.stringify({
      orderId: 'SALE1001',
      refCode: partner.refCode,
      buyerEmail: 'newbuyer@example.com',
      saleAmountInr: 500,
    });
    const wh = await fetch(`${base}/webhooks/sale`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Signature': sign(saleBody, 'wh-secret') },
      body: saleBody,
    });
    assert.equal(wh.status, 200);
    const wj = await wh.json();
    assert.equal(wj.commission.commissionInr, 100);

    // 5. Duplicate webhook is idempotent (does NOT double credit)
    const whDup = await fetch(`${base}/webhooks/sale`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Signature': sign(saleBody, 'wh-secret') },
      body: saleBody,
    });
    assert.equal((await whDup.json()).duplicate, true);

    // 6. Self-referral is blocked
    const selfBody = JSON.stringify({
      orderId: 'SALE1002',
      refCode: partner.refCode,
      buyerEmail: 'alex@example.com',
      saleAmountInr: 500,
    });
    const whSelf = await fetch(`${base}/webhooks/sale`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Signature': sign(selfBody, 'wh-secret') },
      body: selfBody,
    });
    assert.equal((await whSelf.json()).reason, 'SELF_REFERRAL_BLOCKED');

    // 7. Partner can withdraw real ₹100 commission and admin marks it paid
    const po = await fetch(`${base}/api/partner/payouts`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ amountInr: 100, method: 'upi', destination: 'alex@upi' }),
    });
    assert.equal(po.status, 201);
    const { payout } = await po.json();

    const paid = await fetch(`${base}/api/v1/payouts/${payout.id}/status`, {
      method: 'POST',
      headers: { Authorization: 'Bearer adm-secret', 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'paid', adminNote: 'UTR123456' }),
    });
    assert.equal(paid.status, 200);
    assert.equal((await paid.json()).payout.status, 'paid');
  } finally {
    server.close();
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});
