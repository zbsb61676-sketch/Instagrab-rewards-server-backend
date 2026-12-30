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

  async function sendMessage(chatId, text) {
    if (!isConfigured()) {
      return { sent: false, reason: 'TELEGRAM_NOT_CONFIGURED' };
    }
    const url = `https://api.telegram.org/bot${config.telegramBotToken}/sendMessage`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: String(chatId),
        text: String(text),
      }),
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

  return { isConfigured, sendMessage, sendOtp };
}

module.exports = { generateOtp, hashOtp, createTelegramService };
