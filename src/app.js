const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const {
  safeEqual,
  hashPassword,
  verifyPassword,
  signSession,
  getPartnerId,
  setPartnerCookie,
  clearPartnerCookie,
  verifyHmacSignature,
  requireAdminKey,
} = require('./auth');
const { createEmailService } = require('./email');
const { generateOtp, hashOtp, createTelegramService } = require('./telegram');

function createApp(config, store, { emailService = null, telegramService = null } = {}) {
  const effectiveEmail = emailService || createEmailService(config);
  const effectiveTelegram = telegramService || createTelegramService(config);
  const app = express();
  const publicDir = path.join(__dirname, '..', 'public');

  async function issueAndSendVerification(partner) {
    const token = crypto.randomBytes(24).toString('hex');
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    await store.setVerificationToken(partner.id, token, expiresAt);
    const verifyUrl = `${config.publicRewardsUrl}/api/auth/verify-email?token=${encodeURIComponent(token)}`;
    return effectiveEmail.sendVerificationEmail({
      to: partner.email,
      name: partner.name,
      verifyUrl,
      idempotencyKey: `partner-verify-${partner.id}-${Date.now()}`,
    });
  }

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
      emailConfigured: effectiveEmail.isConfigured(),
      telegramConfigured: effectiveTelegram.isConfigured(),
      telegramStarsPrice: config.telegramStarsPrice,
      telegramStarsIssueConfigured: Boolean(config.instagrabBackendApiKey),
      storage: store.kind || 'json',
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
      const emailStatus = await issueAndSendVerification(partner).catch((e) => ({ sent: false, error: e.message }));
      return res.status(201).json({ partner, emailVerification: emailStatus });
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

  app.get('/api/auth/verify-email', async (req, res) => {
    const token = String(req.query?.token || '').trim();
    const result = await store.verifyEmailByToken(token);
    const ok = Boolean(result.ok);
    const heading = ok ? 'Email Verified' : 'Verification Link Invalid';
    const message = ok
      ? 'Your InstaGrab Partner email is confirmed. You can now request real commission payouts.'
      : 'This link is invalid or expired. Sign in to resend a new verification email.';
    res.status(ok ? 200 : 400).type('html').send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${heading} — InstaGrab Partners</title>
<link rel="stylesheet" href="/static/rewards.css"></head>
<body><div class="auth-wrap"><div class="auth-card">
<h1>${heading}</h1>
<p class="muted note-top">${message}</p>
<a href="/" class="btn-secondary-link">Open Partner Dashboard</a>
</div></div></body></html>`);
  });

  app.post('/api/partner/resend-verification', async (req, res) => {
    const pid = getPartnerId(req, config);
    if (!pid) return res.status(401).json({ error: 'UNAUTHORIZED' });
    const partner = await store.getPartner(pid);
    if (!partner) return res.status(401).json({ error: 'UNAUTHORIZED' });
    if (partner.emailVerified) {
      return res.json({ sent: false, message: 'Email is already verified.' });
    }
    const emailRes = await issueAndSendVerification(partner).catch((e) => ({ sent: false, error: e.message }));
    if (!emailRes.sent) {
      return res.status(503).json({ error: 'EMAIL_SEND_FAILED', message: emailRes.error || 'Email service not configured yet.' });
    }
    return res.json({ sent: true, message: 'Verification email sent! Check your inbox.' });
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
      telegram: {
        configured: effectiveTelegram.isConfigured(),
        botUsername: config.telegramBotUsername || null,
        deepLink: config.telegramBotUsername
          ? `https://t.me/${config.telegramBotUsername}?start=${encodeURIComponent(partner.refCode)}`
          : null,
      },
      history,
    });
  });

  async function notifyAdminTelegram(text) {
    if (!config.telegramAdminChatId || !effectiveTelegram.isConfigured()) return false;
    const res = await effectiveTelegram.sendMessage(config.telegramAdminChatId, text).catch(() => ({ sent: false }));
    return Boolean(res && res.sent);
  }

  // Telegram Bot webhook — auto-links partner chat_id on `/start IGXXXXXX`, replies to `/myid`
  app.post('/webhooks/telegram', async (req, res) => {
    if (config.telegramWebhookSecret) {
      const got = req.get('x-telegram-bot-api-secret-token') || '';
      if (!safeEqual(got, config.telegramWebhookSecret)) {
        return res.status(401).json({ ok: false });
      }
    }
    try {
      // 1. Native Telegram Stars pre-checkout approval
      if (req.body?.pre_checkout_query?.id) {
        const pcq = req.body.pre_checkout_query;
        const ok = Boolean(config.instagrabBackendApiKey);
        await effectiveTelegram.answerPreCheckoutQuery(
          pcq.id,
          ok,
          ok ? '' : 'License issuer is temporarily unavailable. Please use UPI or USDT checkout.'
        ).catch(() => {});
        return res.json({ ok: true });
      }

      // 2. Inline button callback for Stars checkout
      if (req.body?.callback_query) {
        const cb = req.body.callback_query;
        const chatId = cb?.message?.chat?.id;
        const data = String(cb?.data || '');
        if (chatId && data.startsWith('buy_stars')) {
          const refCode = data.includes(':') ? data.split(':')[1].toUpperCase() : '';
          await effectiveTelegram.sendStarsInvoice({
            chatId,
            title: 'InstaGrab PRO (Lifetime)',
            description: 'Lifetime license for 2 devices (PC extension + Android app). Delivered instantly in chat.',
            payload: `igpro_stars:${refCode || 'DIRECT'}:${Date.now()}`,
            stars: config.telegramStarsPrice,
          }).catch(() => {});
        }
        return res.json({ ok: true });
      }

      const msg = req.body?.message;
      const text = String(msg?.text || '').trim();
      const chatId = msg?.chat?.id;

      // 3. Successful Telegram Stars payment → mint real IGPRO key & deliver in chat!
      if (chatId && msg?.successful_payment) {
        const sp = msg.successful_payment;
        const chargeId = String(sp.telegram_payment_charge_id || `tgstars_${Date.now()}`);
        const starsPaid = Number(sp.total_amount || config.telegramStarsPrice);
        const payloadParts = String(sp.invoice_payload || '').split(':');
        const refCode = payloadParts[1] && payloadParts[1] !== 'DIRECT' ? payloadParts[1].toUpperCase() : '';
        let licenseKey = null;

        if (config.instagrabBackendApiKey) {
          try {
            const issueRes = await fetch(`${config.instagrabBackendUrl}/api/v1/licenses/issue`, {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${config.instagrabBackendApiKey}`,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({
                invoiceId: `TGSTARS_${chargeId.slice(0, 24)}`,
                source: 'telegram_stars',
                paymentNetwork: 'TELEGRAM_STARS',
                paymentAmount: `${starsPaid} XTR`,
                note: `Telegram Stars payment by chat ${chatId}${refCode ? ` (ref ${refCode})` : ''}`,
              }),
            });
            const issueData = await issueRes.json().catch(() => ({}));
            licenseKey = issueData?.license?.license_key || issueData?.license?.key || issueData?.key || null;
          } catch {}
        }

        if (licenseKey) {
          await effectiveTelegram.sendMessage(
            chatId,
            `Payment received (${starsPaid} Stars)!\n\nYour InstaGrab PRO Lifetime Key:\n${licenseKey}\n\nActivate it inside the InstaGrab extension or Android app (PRO tab). Valid on 2 devices!`
          ).catch(() => {});
          notifyAdminTelegram(
            `⭐ New Telegram Stars Sale!\nCharge: ${chargeId}\nAmount: ${starsPaid} XTR\nKey: ${licenseKey}${refCode ? `\nRef: ${refCode}` : ''}`
          ).catch(() => {});
        } else {
          await effectiveTelegram.sendMessage(
            chatId,
            `Payment received (${starsPaid} Stars, ID: ${chargeId}). Our system is issuing your key—if it does not arrive shortly, contact support with that ID.`
          ).catch(() => {});
        }
        return res.json({ ok: true });
      }

      if (chatId && /^\/stars(?:\s+(IG[A-Z0-9]{4,12}))?$/i.test(text)) {
        const refMatch = text.match(/^\/stars\s+(IG[A-Z0-9]{4,12})$/i);
        const refCode = refMatch ? refMatch[1].toUpperCase() : '';
        if (!config.instagrabBackendApiKey) {
          await effectiveTelegram.sendMessage(
            chatId,
            'Telegram Stars checkout is almost ready—please use UPI or USDT checkout for now via /buy.'
          ).catch(() => {});
          return res.json({ ok: true });
        }
        await effectiveTelegram.sendStarsInvoice({
          chatId,
          title: 'InstaGrab PRO (Lifetime)',
          description: 'Lifetime license for 2 devices (PC extension + Android app). Delivered instantly in chat.',
          payload: `igpro_stars:${refCode || 'DIRECT'}:${Date.now()}`,
          stars: config.telegramStarsPrice,
        }).catch(() => {});
        return res.json({ ok: true });
      }

      if (chatId && /^\/buy(?:\s+(IG[A-Z0-9]{4,12}))?$/i.test(text)) {
        const refMatch = text.match(/^\/buy\s+(IG[A-Z0-9]{4,12})$/i);
        const refCode = refMatch ? refMatch[1].toUpperCase() : '';
        const refQs = refCode ? `?ref=${encodeURIComponent(refCode)}` : '';
        const upiUrl = `${config.publicSiteUrl}/zapupi/pay${refQs}`;
        const usdtUrl = 'https://usdt-payment-verifier.onrender.com/buy/instagrab-pro';
        const apkUrl = `${config.publicSiteUrl}/download/android`;
        const starsRow = config.instagrabBackendApiKey
          ? [[{ text: `Pay ${config.telegramStarsPrice} Stars (In-Chat)`, callback_data: refCode ? `buy_stars:${refCode}` : 'buy_stars' }]]
          : [];
        await effectiveTelegram.sendMessage(
          chatId,
          `InstaGrab PRO — Lifetime License (₹499, 2 devices)\n\n` +
            `Pay right inside Telegram (Mini App or Stars). Your IGPRO key unlocks immediately after payment:` +
            (refCode ? `\n(Referral applied: ${refCode})` : ''),
          {
            inline_keyboard: [
              ...starsRow,
              [{ text: 'Pay ₹499 via UPI (Mini App)', web_app: { url: upiUrl } }],
              [{ text: 'Pay with USDT (Mini App)', web_app: { url: usdtUrl } }],
              [{ text: 'Download Android APK (v1.3.0)', url: apkUrl }],
            ],
          }
        ).catch(() => {});
        return res.json({ ok: true });
      }
      if (chatId && (/^\/start$/i.test(text) || /^\/help(@\w+)?$/i.test(text))) {
        await effectiveTelegram.sendMessage(
          chatId,
          `Welcome to InstaGrab!\n\n` +
            `• /buy — Pay inside Telegram (Mini App: UPI / USDT)\n` +
            `• /stars — Pay with Telegram Stars (1-tap in-chat)\n` +
            `• /buy IGXXXXXX — Buy with a partner referral code\n` +
            `• /myid — Get your numeric Telegram Chat ID`,
          {
            inline_keyboard: [
              [{ text: 'Pay ₹499 via UPI (Mini App)', web_app: { url: `${config.publicSiteUrl}/zapupi/pay` } }],
              [{ text: 'Pay with USDT (Mini App)', web_app: { url: 'https://usdt-payment-verifier.onrender.com/buy/instagrab-pro' } }],
              [{ text: 'Partner Portal (Earn 20%)', url: config.publicRewardsUrl }],
            ],
          }
        ).catch(() => {});
        return res.json({ ok: true });
      }
      if (chatId && /^\/myid(@\w+)?$/i.test(text)) {
        await effectiveTelegram.sendMessage(
          chatId,
          `Your Telegram Chat ID is: ${chatId}\n\nSet TELEGRAM_ADMIN_CHAT_ID=${chatId} on Render to receive instant sale & payout alerts!`
        ).catch(() => {});
        return res.json({ ok: true });
      }
      const match = text.match(/^\/start\s+(IG[A-Z0-9]{4,12})$/i);
      if (match && chatId) {
        const linked = await store.linkTelegramByRefCode(match[1].toUpperCase(), chatId);
        if (linked) {
          await effectiveTelegram.sendMessage(
            chatId,
            `Linked to InstaGrab Partner account (${linked.email})! Go back to the portal and click "Send 6-Digit OTP".`
          ).catch(() => {});
        }
      }
    } catch {}
    return res.json({ ok: true });
  });

  // Partner Telegram OTP endpoints
  app.post('/api/partner/telegram/send-otp', async (req, res) => {
    const pid = getPartnerId(req, config);
    if (!pid) return res.status(401).json({ error: 'UNAUTHORIZED' });
    if (!effectiveTelegram.isConfigured()) {
      return res.status(503).json({
        error: 'TELEGRAM_NOT_CONFIGURED',
        message: 'Telegram Bot is not configured on the server yet.',
      });
    }
    let partner = await store.getPartner(pid);
    if (!partner) return res.status(401).json({ error: 'UNAUTHORIZED' });

    const providedChatId = String(req.body?.chatId || '').trim();
    if (providedChatId) {
      if (!/^-?\d{5,20}$/.test(providedChatId)) {
        return res.status(400).json({ error: 'INVALID_CHAT_ID', message: 'Enter a valid numeric Telegram Chat ID.' });
      }
      partner = await store.setTelegramChatId(pid, providedChatId);
    }
    if (!partner.telegramChatId) {
      return res.status(400).json({
        error: 'MISSING_CHAT_ID',
        message: 'Link the Telegram bot or enter your numeric Chat ID first.',
      });
    }

    const otp = generateOtp();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    await store.setTelegramOtp(pid, hashOtp(otp, config.sessionSecret), expiresAt);
    const sendRes = await effectiveTelegram.sendOtp(partner.telegramChatId, otp).catch((e) => ({ sent: false, error: e.message }));
    if (!sendRes.sent) {
      return res.status(502).json({
        error: 'TELEGRAM_SEND_FAILED',
        message: sendRes.error || 'Could not send Telegram OTP. Make sure you pressed Start on the bot first.',
      });
    }
    return res.json({ sent: true, message: '6-digit OTP sent to your Telegram!' });
  });

  app.post('/api/partner/telegram/verify-otp', async (req, res) => {
    const pid = getPartnerId(req, config);
    if (!pid) return res.status(401).json({ error: 'UNAUTHORIZED' });
    const otp = String(req.body?.otp || '').trim();
    if (!/^\d{6}$/.test(otp)) {
      return res.status(400).json({ error: 'INVALID_OTP', message: 'Enter the 6-digit code from Telegram.' });
    }
    const result = await store.verifyTelegramOtp(pid, hashOtp(otp, config.sessionSecret), {
      safeEqualFn: safeEqual,
    });
    if (!result.ok) {
      const messages = {
        NO_OTP_REQUESTED: 'Request a new OTP first.',
        OTP_EXPIRED: 'OTP expired. Please request a new code.',
        TOO_MANY_ATTEMPTS: 'Too many wrong attempts. Request a new OTP.',
        INVALID_OTP: `Wrong code. ${result.attemptsLeft ?? 0} attempts left.`,
      };
      return res.status(400).json({ error: result.reason, message: messages[result.reason] || 'Invalid OTP.' });
    }
    return res.json({ verified: true, partner: result.partner, message: 'Telegram verified!' });
  });

  // Request real cash payout from VERIFIED earned commission only
  app.post('/api/partner/payouts', async (req, res) => {
    const pid = getPartnerId(req, config);
    if (!pid) return res.status(401).json({ error: 'UNAUTHORIZED' });
    const partner = await store.getPartner(pid);
    if (!partner) return res.status(401).json({ error: 'UNAUTHORIZED' });
    if (!partner.emailVerified) {
      return res.status(403).json({
        error: 'EMAIL_NOT_VERIFIED',
        message: 'Please verify your email address first before requesting a payout.',
      });
    }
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
      notifyAdminTelegram(
        `💸 New Payout Request!\nPartner: ${partner.email} (${partner.refCode})\nAmount: ₹${result.payout.amountInr}\nMethod: ${method.toUpperCase()}\nTo: ${destination}\n\nApprove in Admin Command Center.`
      ).catch(() => {});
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
      if (!result.duplicate && !result.skipped && result.commission) {
        notifyAdminTelegram(
          `🎉 New Referral Sale!\nOrder: ${orderId}\nSale: ₹${result.commission.saleAmountInr}\nPartner: ${result.commission.refCode}\nCommission: ₹${result.commission.commissionInr}`
        ).catch(() => {});
      }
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
