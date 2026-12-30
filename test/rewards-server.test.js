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
  let lastVerifyUrl = '';
  let lastTelegramOtp = '';
  const mockEmail = {
    isConfigured: () => true,
    sendVerificationEmail: async ({ verifyUrl }) => {
      lastVerifyUrl = verifyUrl;
      return { sent: true, id: 'mock-email-1' };
    },
  };
  const mockTelegram = {
    isConfigured: () => true,
    sendMessage: async () => ({ sent: true }),
    sendOtp: async (_chatId, otp) => {
      lastTelegramOtp = otp;
      return { sent: true };
    },
  };
  const store = createJsonStore(tmpFile);
  const app = createApp(config, store, { emailService: mockEmail, telegramService: mockTelegram });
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

    // 3. Attempting to withdraw before email verification MUST return 403
    const unverifiedPo = await fetch(`${base}/api/partner/payouts`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ amountInr: 100, method: 'upi', destination: 'alex@upi' }),
    });
    assert.equal(unverifiedPo.status, 403);

    // 3b. Verify email via token sent to partner
    assert.ok(lastVerifyUrl.includes('token='));
    const verifyResp = await fetch(lastVerifyUrl.replace('https://instagrab-rewards-server.onrender.com', base));
    assert.equal(verifyResp.status, 200);

    // 3c. Even after verifying email, attempting to withdraw promo credits MUST fail (400)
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

    // 7. Verified partner can withdraw real ₹100 commission and admin marks it paid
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

    // 8. Telegram OTP link via bot /start webhook, wrong OTP rejected, right OTP verifies
    const tgHook = await fetch(`${base}/webhooks/telegram`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: { text: `/start ${partner.refCode}`, chat: { id: 987654321 } } }),
    });
    assert.equal(tgHook.status, 200);

    const sendOtp = await fetch(`${base}/api/partner/telegram/send-otp`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(sendOtp.status, 200);
    assert.match(lastTelegramOtp, /^\d{6}$/);

    const badOtp = await fetch(`${base}/api/partner/telegram/verify-otp`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp: lastTelegramOtp === '000000' ? '111111' : '000000' }),
    });
    assert.equal(badOtp.status, 400);

    const goodOtp = await fetch(`${base}/api/partner/telegram/verify-otp`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp: lastTelegramOtp }),
    });
    assert.equal(goodOtp.status, 200);
    assert.equal((await goodOtp.json()).verified, true);
  } finally {
    server.close();
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});
