function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function createEmailService(config, { fetchImpl = fetch } = {}) {
  function isConfigured() {
    return Boolean(config.resendApiKey && config.emailFrom);
  }

  async function sendVerificationEmail({ to, name, verifyUrl, idempotencyKey }) {
    if (!isConfigured()) {
      return { sent: false, reason: 'EMAIL_NOT_CONFIGURED' };
    }
    const safeName = escapeHtml(name || 'Partner');
    const safeUrl = escapeHtml(verifyUrl);
    const html = `
      <div style="font-family:Inter,-apple-system,Segoe UI,Roboto,sans-serif;max-width:520px;margin:0 auto;padding:24px;color:#0f172a;background:#f8fafc;">
        <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:28px;">
          <h2 style="margin:0 0 10px;font-size:20px;">Verify your InstaGrab Partner email</h2>
          <p style="margin:0 0 18px;color:#475569;font-size:14px;line-height:1.5;">
            Hi ${safeName}, confirm your email address to activate real commission payouts and protect your InstaGrab Partner account.
          </p>
          <a href="${safeUrl}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;padding:12px 20px;border-radius:8px;">
            Verify Email Address
          </a>
          <p style="margin:18px 0 0;color:#64748b;font-size:12px;line-height:1.5;">
            This link expires in 24 hours. If you didn't sign up for InstaGrab Partners, you can safely ignore this email.
          </p>
        </div>
      </div>
    `;

    const headers = {
      Authorization: `Bearer ${config.resendApiKey}`,
      'Content-Type': 'application/json',
    };
    if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;

    const payload = {
      from: config.emailFrom,
      to: [to],
      subject: 'Verify your InstaGrab Partner email',
      html,
      text: `Hi ${name || 'Partner'}, verify your InstaGrab Partner email here (expires in 24h): ${verifyUrl}`,
    };
    if (config.emailReplyTo) payload.reply_to = config.emailReplyTo;

    const res = await fetchImpl('https://api.resend.com/emails', {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { sent: false, status: res.status, error: data.message || `HTTP ${res.status}` };
    }
    return { sent: true, id: data.id || null };
  }

  return { isConfigured, sendVerificationEmail };
}

module.exports = { createEmailService, escapeHtml };
