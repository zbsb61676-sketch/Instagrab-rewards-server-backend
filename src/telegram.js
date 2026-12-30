const crypto = require('crypto');

function generateOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

function hashOtp(otp, secret) {
  return crypto
    .createHash('sha256')
    .update(`${String(secret || '')}:${String(otp || '').trim()}`)
    .digest('hex');
}

function createTelegramService(config, { fetchImpl = fetch } = {}) {
  function isConfigured() {
    return Boolean(config.telegramBotToken);
  }

  async function sendMessage(chatId, text, replyMarkup = null) {
    if (!isConfigured()) {
      return { sent: false, reason: 'TELEGRAM_NOT_CONFIGURED' };
    }
    const url = `https://api.telegram.org/bot${config.telegramBotToken}/sendMessage`;
    const body = {
      chat_id: String(chatId),
      text: String(text),
    };
    if (replyMarkup) body.reply_markup = replyMarkup;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
      return { sent: false, status: res.status, error: data.description || `HTTP ${res.status}` };
    }
    return { sent: true, messageId: data.result?.message_id || null };
  }

  async function sendOtp(chatId, otp) {
    return sendMessage(
      chatId,
      `InstaGrab Partners verification code: ${otp}\n\nThis code expires in 10 minutes. Never share it with anyone.`
    );
  }

  async function sendStarsInvoice({ chatId, title, description, payload, stars }) {
    if (!isConfigured()) {
      return { sent: false, reason: 'TELEGRAM_NOT_CONFIGURED' };
    }
    const url = `https://api.telegram.org/bot${config.telegramBotToken}/sendInvoice`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: String(chatId),
        title,
        description,
        payload,
        currency: 'XTR',
        prices: [{ label: title, amount: Number(stars) }],
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
      return { sent: false, status: res.status, error: data.description || `HTTP ${res.status}` };
    }
    return { sent: true, messageId: data.result?.message_id || null };
  }

  async function answerPreCheckoutQuery(preCheckoutQueryId, ok = true, errorMessage = '') {
    if (!isConfigured()) return { ok: false };
    const url = `https://api.telegram.org/bot${config.telegramBotToken}/answerPreCheckoutQuery`;
    const body = { pre_checkout_query_id: String(preCheckoutQueryId), ok: Boolean(ok) };
    if (!ok && errorMessage) body.error_message = errorMessage;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    return res.json().catch(() => ({ ok: false }));
  }

  return { isConfigured, sendMessage, sendOtp, sendStarsInvoice, answerPreCheckoutQuery };
}

module.exports = { generateOtp, hashOtp, createTelegramService };
