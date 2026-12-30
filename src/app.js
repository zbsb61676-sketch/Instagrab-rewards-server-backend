const path = require('path');
const express = require('express');
const helmet = require('helmet');
const {
  hashPassword,
  verifyPassword,
  signSession,
  getPartnerId,
  setPartnerCookie,
  clearPartnerCookie,
  verifyHmacSignature,
  requireAdminKey,
} = require('./auth');

function createApp(config, store) {
  const app = express();
  const publicDir = path.join(__dirname, '..', 'public');

  app.set('trust proxy', 1);
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'"],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
        },
      },
    })
  );

  // Capture rawBody for HMAC webhook verification
  app.use(
    express.json({
      limit: '100kb',
      verify: (req, _res, buf) => {
        req.rawBody = buf.toString('utf8');
      },
    })
  );
  app.use('/static', express.static(publicDir));

  // Public health check
  app.get('/health', (_req, res) => {
    res.json({
      service: 'instagrab-rewards-server',
      status: 'ok',
      timestamp: new Date().toISOString(),
      commissionRate: config.commissionRate,
      minPayoutInr: config.minPayoutInr,
      promoCreditMultiplier: config.promoCreditMultiplier,
      webhookConfigured: Boolean(config.saleWebhookSecret),
    });
  });

  // Web UI
  app.get('/', (_req, res) => res.sendFile(path.join(publicDir, 'index.html')));

  // Public referral click tracker
  app.post('/api/ref/click', async (req, res) => {
    const code = String(req.body?.refCode || '').trim().toUpperCase();
    if (!code) return res.status(400).json({ ok: false });
    const tracked = await store.trackClick(code);
    return res.json({ ok: tracked });
  });

  // Partner Auth
  app.post('/api/auth/register', async (req, res, next) => {
    try {
      const name = String(req.body?.name || '').trim();
      const email = String(req.body?.email || '').trim().toLowerCase();
      const password = String(req.body?.password || '');
      if (name.length < 2) return res.status(400).json({ error: 'INVALID_NAME', message: 'Enter your name.' });
      if (!email.includes('@') || !email.includes('.')) {
        return res.status(400).json({ error: 'INVALID_EMAIL', message: 'Enter a valid email.' });
      }
      if (password.length < 6) {
        return res.status(400).json({ error: 'WEAK_PASSWORD', message: 'Password must be at least 6 characters.' });
      }
      const partner = await store.createPartner({
        name,
        email,
        passwordHash: hashPassword(password),
      });
      setPartnerCookie(res, signSession(partner.id, config.sessionSecret, config.sessionTtlMs), config);
      return res.status(201).json({ partner });
    } catch (err) {
      if (err.status) return res.status(err.status).json({ error: 'CONFLICT', message: err.message });
      return next(err);
    }
  });

  app.post('/api/auth/login', async (req, res, next) => {
    try {
      const email = String(req.body?.email || '').trim().toLowerCase();
      const password = String(req.body?.password || '');
      const record = await store.findPartnerByEmail(email);
      if (!record || !verifyPassword(password, record.passwordHash)) {
        return res.status(401).json({ error: 'INVALID_CREDENTIALS', message: 'Invalid email or password.' });
      }
      setPartnerCookie(res, signSession(record.id, config.sessionSecret, config.sessionTtlMs), config);
      const partner = await store.getPartner(record.id);
      return res.json({ partner });
    } catch (err) {
      return next(err);
    }
  });

  app.post('/api/auth/logout', (_req, res) => {
    clearPartnerCookie(res, config);
    res.json({ ok: true });
  });

  // Authenticated Partner routes
  app.get('/api/partner/me', async (req, res) => {
    const pid = getPartnerId(req, config);
    if (!pid) return res.status(401).json({ error: 'UNAUTHORIZED' });
    const partner = await store.getPartner(pid);
    if (!partner) return res.status(401).json({ error: 'UNAUTHORIZED' });
    const history = await store.getPartnerHistory(pid);
    return res.json({
      partner,
      referralLink: `${config.publicSiteUrl}/?ref=${partner.refCode}`,
      rules: {
        commissionRate: config.commissionRate,
        minPayoutInr: config.minPayoutInr,
        promoCreditMultiplier: config.promoCreditMultiplier,
      },
      history,
    });
  });

  // Request real cash payout from VERIFIED earned commission only
  app.post('/api/partner/payouts', async (req, res) => {
    const pid = getPartnerId(req, config);
    if (!pid) return res.status(401).json({ error: 'UNAUTHORIZED' });
    try {
      const method = String(req.body?.method || 'upi').toLowerCase();
      if (method !== 'upi' && method !== 'usdt') {
        return res.status(400).json({ error: 'INVALID_METHOD', message: 'Method must be upi or usdt.' });
      }
      const destination = String(req.body?.destination || '').trim();
      if (destination.length < 5) {
        return res.status(400).json({ error: 'INVALID_DESTINATION', message: 'Enter a valid UPI ID or USDT wallet address.' });
      }
      const result = await store.requestPayout({
        partnerId: pid,
        amountInr: req.body?.amountInr,
        method,
        destination,
        minPayoutInr: config.minPayoutInr,
      });
      return res.status(201).json(result);
    } catch (err) {
      return res.status(err.status || 400).json({ error: 'PAYOUT_ERROR', message: err.message });
    }
  });

  // Signed webhook from instagrab-backend / usdt-payment-verifier on VERIFIED PAID SALE
  app.post('/webhooks/sale', async (req, res, next) => {
    try {
      if (!config.saleWebhookSecret) {
        return res.status(503).json({ error: 'WEBHOOK_NOT_CONFIGURED' });
      }
      const sig = req.get('x-signature') || req.get('x-hub-signature-256') || '';
      if (!verifyHmacSignature(req.rawBody || '', sig, config.saleWebhookSecret)) {
        return res.status(401).json({ error: 'INVALID_SIGNATURE' });
      }
      const { orderId, refCode, buyerEmail, saleAmountInr } = req.body || {};
      if (!orderId || !refCode) {
        return res.status(400).json({ error: 'MISSING_FIELDS', message: 'orderId and refCode are required.' });
      }
      const result = await store.recordVerifiedSaleCommission({
        orderId: String(orderId),
        refCode: String(refCode),
        buyerEmail: buyerEmail ? String(buyerEmail) : '',
        saleAmountInr: Number(saleAmountInr || 0),
        commissionRate: config.commissionRate,
      });
      return res.json(result);
    } catch (err) {
      return next(err);
    }
  });

  // Protected Admin API (/api/v1/*)
  const admin = express.Router();
  admin.use(requireAdminKey(config));

  admin.get('/overview', async (_req, res) => {
    res.json({ stats: await store.getOverview() });
  });

  admin.get('/partners', async (_req, res) => {
    res.json({ partners: await store.listPartners() });
  });

  admin.get('/payouts', async (_req, res) => {
    res.json({ payouts: await store.listPayouts() });
  });

  // Admin marks a real payout request as paid or rejected (rejected refunds balance)
  admin.post('/payouts/:id/status', async (req, res) => {
    try {
      const status = String(req.body?.status || '').toLowerCase();
      if (status !== 'paid' && status !== 'rejected') {
        return res.status(400).json({ error: 'INVALID_STATUS', message: 'Status must be paid or rejected.' });
      }
      const payout = await store.updatePayoutStatus({
        payoutId: req.params.id,
        status,
        adminNote: req.body?.adminNote || '',
      });
      return res.json({ payout });
    } catch (err) {
      return res.status(err.status || 400).json({ error: 'UPDATE_FAILED', message: err.message });
    }
  });

  // Admin grants NON-WITHDRAWABLE promotional credits (e.g., prepaid ₹100 → ₹200 InstaGrab credits)
  admin.post('/credits/grant', async (req, res) => {
    try {
      const { partnerId, orderId, prepaidInr, note } = req.body || {};
      if (!partnerId || !prepaidInr) {
        return res.status(400).json({ error: 'MISSING_FIELDS', message: 'partnerId and prepaidInr are required.' });
      }
      const result = await store.grantPromoCredits({
        partnerId: String(partnerId),
        orderId: orderId ? String(orderId) : null,
        prepaidInr: Number(prepaidInr),
        multiplier: config.promoCreditMultiplier,
        note: note ? String(note) : undefined,
      });
      return res.json(result);
    } catch (err) {
      return res.status(err.status || 400).json({ error: 'GRANT_FAILED', message: err.message });
    }
  });

  app.use('/api/v1', admin);

  app.use((_req, res) => res.status(404).json({ error: 'NOT_FOUND' }));
  app.use((err, _req, res, _next) => {
    console.error('[rewards-server]', err.message);
    res.status(500).json({ error: 'INTERNAL_ERROR' });
  });

  return app;
}

module.exports = { createApp };
