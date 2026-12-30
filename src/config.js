const crypto = require('crypto');
const path = require('path');

function loadConfig(env = process.env) {
  return {
    port: Number(env.PORT || 8000),
    nodeEnv: env.NODE_ENV || 'development',
    isProduction: (env.NODE_ENV || 'development') === 'production',
    adminApiKey: (env.ADMIN_API_KEY || '').trim(),
    sessionSecret: (env.SESSION_SECRET || crypto.randomBytes(32).toString('hex')).trim(),
    saleWebhookSecret: (env.SALE_WEBHOOK_SECRET || '').trim(),
    commissionRate: Math.max(0.01, Math.min(0.5, Number(env.COMMISSION_RATE || 0.2))),
    minPayoutInr: Math.max(1, Number(env.MIN_PAYOUT_INR || 100)),
    promoCreditMultiplier: Math.max(1, Math.min(3, Number(env.PROMO_CREDIT_MULTIPLIER || 2))),
    publicSiteUrl: (env.PUBLIC_SITE_URL || 'https://instagrab.whatsaapapiservice.in').replace(/\/+$/, ''),
    publicRewardsUrl: (env.PUBLIC_REWARDS_URL || 'https://instagrab-rewards-server.onrender.com').replace(/\/+$/, ''),
    resendApiKey: (env.RESEND_API_KEY || '').trim(),
    emailFrom: (env.EMAIL_FROM || 'InstaGrab Partners <noreply@whatsaapapiservice.in>').trim(),
    emailReplyTo: (env.EMAIL_REPLY_TO || 'zbsb61676@gmail.com').trim(),
    telegramBotToken: (env.TELEGRAM_BOT_TOKEN || '').trim(),
    telegramBotUsername: (env.TELEGRAM_BOT_USERNAME || '').trim().replace(/^@/, ''),
    telegramWebhookSecret: (env.TELEGRAM_WEBHOOK_SECRET || '').trim(),
    telegramAdminChatId: (env.TELEGRAM_ADMIN_CHAT_ID || '').trim(),
    telegramStarsPrice: Math.max(1, Math.round(Number(env.TELEGRAM_STARS_PRICE || 350))),
    instagrabBackendUrl: (env.INSTAGRAB_BACKEND_URL || 'https://instagrab.whatsaapapiservice.in').replace(/\/+$/, ''),
    instagrabBackendApiKey: (env.INSTAGRAB_BACKEND_API_KEY || '').trim(),
    sessionTtlMs: Number(env.SESSION_TTL_MS || 7 * 24 * 60 * 60 * 1000),
    dataFile: env.DATA_FILE || path.join(__dirname, '..', 'data', 'rewards-store.json'),
    databaseUrl: (env.DATABASE_URL || '').trim(),
  };
}

module.exports = { loadConfig };
