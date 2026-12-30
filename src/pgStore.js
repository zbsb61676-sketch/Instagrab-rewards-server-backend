const crypto = require('crypto');
const { Pool } = require('pg');

function makeRefCode() {
  return 'IG' + crypto.randomBytes(3).toString('hex').toUpperCase();
}

function mapPartner(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    emailVerified: Boolean(row.email_verified),
    verifiedAt: row.verified_at || null,
    telegramChatId: row.telegram_chat_id || null,
    telegramVerified: Boolean(row.telegram_verified),
    refCode: row.ref_code,
    cashBalanceInr: Number(row.cash_balance_inr || 0),
    totalEarnedInr: Number(row.total_earned_inr || 0),
    totalWithdrawnInr: Number(row.total_withdrawn_inr || 0),
    promoCreditsInr: Number(row.promo_credits_inr || 0),
    salesCount: Number(row.sales_count || 0),
    clicks: Number(row.clicks || 0),
    createdAt: row.created_at,
  };
}

function mapCommission(row) {
  return {
    id: row.id,
    orderId: row.order_id,
    partnerId: row.partner_id,
    refCode: row.ref_code,
    saleAmountInr: Number(row.sale_amount_inr || 0),
    commissionRate: Number(row.commission_rate || 0),
    commissionInr: Number(row.commission_inr || 0),
    createdAt: row.created_at,
  };
}

function mapCredit(row) {
  return {
    id: row.id,
    partnerId: row.partner_id,
    orderId: row.order_id || null,
    type: row.type,
    prepaidInr: Number(row.prepaid_inr || 0),
    creditsInr: Number(row.credits_inr || 0),
    withdrawable: Boolean(row.withdrawable),
    note: row.note,
    createdAt: row.created_at,
  };
}

function mapPayout(row) {
  return {
    id: row.id,
    partnerId: row.partner_id,
    partnerEmail: row.partner_email,
    refCode: row.ref_code,
    amountInr: Number(row.amount_inr || 0),
    method: row.method,
    destination: row.destination,
    status: row.status,
    adminNote: row.admin_note || '',
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function createPgStore(databaseUrl) {
  const pool = new Pool({
    connectionString: databaseUrl,
    ssl: { rejectUnauthorized: false },
    max: 5,
  });

  return {
    kind: 'postgres',

    async createPartner({ name, email, passwordHash }) {
      const normEmail = email.trim().toLowerCase();
      const exists = await pool.query('SELECT id FROM rewards.partners WHERE email = $1', [normEmail]);
      if (exists.rowCount > 0) {
        const err = new Error('An account with this email already exists.');
        err.status = 409;
        throw err;
      }
      const id = crypto.randomUUID();
      const refCode = makeRefCode();
      const now = new Date().toISOString();
      const res = await pool.query(
        `INSERT INTO rewards.partners (id, name, email, password_hash, ref_code, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING *`,
        [id, name.trim().slice(0, 80), normEmail, passwordHash, refCode, now]
      );
      return mapPartner(res.rows[0]);
    },

    async setVerificationToken(partnerId, token, expiresAtIso) {
      const res = await pool.query(
        `UPDATE rewards.partners SET verification_token = $2, verification_expires_at = $3
         WHERE id = $1 RETURNING *`,
        [partnerId, token, expiresAtIso]
      );
      return mapPartner(res.rows[0]);
    },

    async verifyEmailByToken(token) {
      if (!token) return { ok: false, reason: 'MISSING_TOKEN' };
      const res = await pool.query('SELECT * FROM rewards.partners WHERE verification_token = $1', [token]);
      if (res.rowCount === 0) return { ok: false, reason: 'INVALID_TOKEN' };
      const row = res.rows[0];
      if (row.verification_expires_at && new Date(row.verification_expires_at).getTime() < Date.now()) {
        return { ok: false, reason: 'TOKEN_EXPIRED' };
      }
      const now = new Date().toISOString();
      const upd = await pool.query(
        `UPDATE rewards.partners
         SET email_verified = TRUE, verification_token = NULL, verification_expires_at = NULL, verified_at = $2
         WHERE id = $1 RETURNING *`,
        [row.id, now]
      );
      return { ok: true, partner: mapPartner(upd.rows[0]) };
    },

    async linkTelegramByRefCode(refCode, chatId) {
      const norm = String(refCode || '').trim().toUpperCase();
      const res = await pool.query(
        `UPDATE rewards.partners SET telegram_chat_id = $2 WHERE ref_code = $1 RETURNING *`,
        [norm, String(chatId).trim()]
      );
      return mapPartner(res.rows[0]);
    },

    async setTelegramChatId(partnerId, chatId) {
      const next = String(chatId).trim();
      const res = await pool.query(
        `UPDATE rewards.partners
         SET telegram_verified = CASE WHEN telegram_chat_id IS DISTINCT FROM $2 THEN FALSE ELSE telegram_verified END,
             telegram_chat_id = $2
         WHERE id = $1 RETURNING *`,
        [partnerId, next]
      );
      return mapPartner(res.rows[0]);
    },

    async setTelegramOtp(partnerId, otpHash, expiresAtIso) {
      const res = await pool.query(
        `UPDATE rewards.partners
         SET telegram_otp_hash = $2, telegram_otp_expires_at = $3, telegram_otp_attempts = 0
         WHERE id = $1 RETURNING *`,
        [partnerId, otpHash, expiresAtIso]
      );
      return mapPartner(res.rows[0]);
    },

    async verifyTelegramOtp(partnerId, otpHash, { safeEqualFn }) {
      const res = await pool.query('SELECT * FROM rewards.partners WHERE id = $1', [partnerId]);
      if (res.rowCount === 0) return { ok: false, reason: 'NO_OTP_REQUESTED' };
      const p = res.rows[0];
      if (!p.telegram_otp_hash) return { ok: false, reason: 'NO_OTP_REQUESTED' };
      if (p.telegram_otp_expires_at && new Date(p.telegram_otp_expires_at).getTime() < Date.now()) {
        await pool.query(
          'UPDATE rewards.partners SET telegram_otp_hash = NULL, telegram_otp_expires_at = NULL WHERE id = $1',
          [partnerId]
        );
        return { ok: false, reason: 'OTP_EXPIRED' };
      }
      const attempts = Number(p.telegram_otp_attempts || 0);
      if (attempts >= 5) {
        await pool.query('UPDATE rewards.partners SET telegram_otp_hash = NULL WHERE id = $1', [partnerId]);
        return { ok: false, reason: 'TOO_MANY_ATTEMPTS' };
      }
      if (!safeEqualFn(otpHash, p.telegram_otp_hash)) {
        const nextAttempts = attempts + 1;
        await pool.query('UPDATE rewards.partners SET telegram_otp_attempts = $2 WHERE id = $1', [partnerId, nextAttempts]);
        return { ok: false, reason: 'INVALID_OTP', attemptsLeft: Math.max(0, 5 - nextAttempts) };
      }
      const upd = await pool.query(
        `UPDATE rewards.partners
         SET telegram_verified = TRUE, telegram_otp_hash = NULL, telegram_otp_expires_at = NULL, telegram_otp_attempts = 0
         WHERE id = $1 RETURNING *`,
        [partnerId]
      );
      return { ok: true, partner: mapPartner(upd.rows[0]) };
    },

    async findPartnerByEmail(email) {
      const norm = String(email || '').trim().toLowerCase();
      const res = await pool.query('SELECT * FROM rewards.partners WHERE email = $1', [norm]);
      if (res.rowCount === 0) return null;
      const r = res.rows[0];
      return { ...mapPartner(r), passwordHash: r.password_hash };
    },

    async getPartner(id) {
      const res = await pool.query('SELECT * FROM rewards.partners WHERE id = $1', [id]);
      return mapPartner(res.rows[0]);
    },

    async findPartnerByRef(refCode) {
      const norm = String(refCode || '').trim().toUpperCase();
      const res = await pool.query('SELECT * FROM rewards.partners WHERE ref_code = $1', [norm]);
      return mapPartner(res.rows[0]);
    },

    async trackClick(refCode) {
      const norm = String(refCode || '').trim().toUpperCase();
      const res = await pool.query(
        'UPDATE rewards.partners SET clicks = clicks + 1 WHERE ref_code = $1 RETURNING id',
        [norm]
      );
      return res.rowCount > 0;
    },

    async recordVerifiedSaleCommission({ orderId, refCode, buyerEmail, saleAmountInr, commissionRate }) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const dup = await client.query('SELECT * FROM rewards.commissions WHERE order_id = $1', [orderId]);
        if (dup.rowCount > 0) {
          await client.query('COMMIT');
          return { duplicate: true, commission: mapCommission(dup.rows[0]) };
        }
        const normRef = String(refCode || '').trim().toUpperCase();
        const pRes = await client.query('SELECT * FROM rewards.partners WHERE ref_code = $1 FOR UPDATE', [normRef]);
        if (pRes.rowCount === 0) {
          await client.query('COMMIT');
          return { skipped: true, reason: 'REF_CODE_NOT_FOUND' };
        }
        const partner = pRes.rows[0];
        if (buyerEmail && String(buyerEmail).trim().toLowerCase() === partner.email) {
          await client.query('COMMIT');
          return { skipped: true, reason: 'SELF_REFERRAL_BLOCKED' };
        }
        const sale = Math.max(0, Number(saleAmountInr || 0));
        const amount = Math.round(sale * commissionRate * 100) / 100;
        if (amount <= 0) {
          await client.query('COMMIT');
          return { skipped: true, reason: 'ZERO_AMOUNT' };
        }
        const id = crypto.randomUUID();
        const now = new Date().toISOString();
        const cRes = await client.query(
          `INSERT INTO rewards.commissions (id, order_id, partner_id, ref_code, sale_amount_inr, commission_rate, commission_inr, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
          [id, orderId, partner.id, partner.ref_code, sale, commissionRate, amount, now]
        );
        const upd = await client.query(
          `UPDATE rewards.partners
           SET cash_balance_inr = cash_balance_inr + $2,
               total_earned_inr = total_earned_inr + $2,
               sales_count = sales_count + 1
           WHERE id = $1 RETURNING *`,
          [partner.id, amount]
        );
        await client.query('COMMIT');
        return { duplicate: false, commission: mapCommission(cRes.rows[0]), partner: mapPartner(upd.rows[0]) };
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async grantPromoCredits({ partnerId, orderId, prepaidInr, multiplier, note }) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        if (orderId) {
          const dup = await client.query('SELECT * FROM rewards.credit_ledger WHERE order_id = $1', [orderId]);
          if (dup.rowCount > 0) {
            await client.query('COMMIT');
            return { duplicate: true, entry: mapCredit(dup.rows[0]) };
          }
        }
        const pRes = await client.query('SELECT * FROM rewards.partners WHERE id = $1 FOR UPDATE', [partnerId]);
        if (pRes.rowCount === 0) {
          const err = new Error('Partner not found.');
          err.status = 404;
          throw err;
        }
        const prepaid = Math.max(0, Number(prepaidInr || 0));
        const creditsAdded = Math.round(prepaid * multiplier * 100) / 100;
        const id = crypto.randomUUID();
        const now = new Date().toISOString();
        const finalNote = note || `Prepaid ₹${prepaid} → ₹${creditsAdded} non-withdrawable InstaGrab credits`;
        const eRes = await client.query(
          `INSERT INTO rewards.credit_ledger (id, partner_id, order_id, type, prepaid_inr, credits_inr, withdrawable, note, created_at)
           VALUES ($1, $2, $3, 'promo_topup', $4, $5, FALSE, $6, $7) RETURNING *`,
          [id, partnerId, orderId || null, prepaid, creditsAdded, finalNote, now]
        );
        const upd = await client.query(
          `UPDATE rewards.partners SET promo_credits_inr = promo_credits_inr + $2 WHERE id = $1 RETURNING *`,
          [partnerId, creditsAdded]
        );
        await client.query('COMMIT');
        return { duplicate: false, entry: mapCredit(eRes.rows[0]), partner: mapPartner(upd.rows[0]) };
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async requestPayout({ partnerId, amountInr, method, destination, minPayoutInr }) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const pRes = await client.query('SELECT * FROM rewards.partners WHERE id = $1 FOR UPDATE', [partnerId]);
        if (pRes.rowCount === 0) {
          const err = new Error('Partner not found.');
          err.status = 404;
          throw err;
        }
        const partner = pRes.rows[0];
        const amount = Math.round(Number(amountInr || 0) * 100) / 100;
        if (!Number.isFinite(amount) || amount < minPayoutInr) {
          const err = new Error(`Minimum payout is ₹${minPayoutInr}.`);
          err.status = 400;
          throw err;
        }
        if (amount > Number(partner.cash_balance_inr)) {
          const err = new Error('Insufficient withdrawable commission balance (promo credits cannot be withdrawn).');
          err.status = 400;
          throw err;
        }
        const id = crypto.randomUUID();
        const now = new Date().toISOString();
        const poRes = await client.query(
          `INSERT INTO rewards.payouts (id, partner_id, partner_email, ref_code, amount_inr, method, destination, status, admin_note, created_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', '', $8, $8) RETURNING *`,
          [id, partner.id, partner.email, partner.ref_code, amount, method, destination.trim().slice(0, 120), now]
        );
        const upd = await client.query(
          `UPDATE rewards.partners SET cash_balance_inr = cash_balance_inr - $2 WHERE id = $1 RETURNING *`,
          [partner.id, amount]
        );
        await client.query('COMMIT');
        return { payout: mapPayout(poRes.rows[0]), partner: mapPartner(upd.rows[0]) };
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async updatePayoutStatus({ payoutId, status, adminNote }) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const poRes = await client.query('SELECT * FROM rewards.payouts WHERE id = $1 FOR UPDATE', [payoutId]);
        if (poRes.rowCount === 0) {
          const err = new Error('Payout request not found.');
          err.status = 404;
          throw err;
        }
        const payout = poRes.rows[0];
        if (payout.status !== 'pending') {
          const err = new Error(`Payout is already ${payout.status}.`);
          err.status = 409;
          throw err;
        }
        const now = new Date().toISOString();
        const updPo = await client.query(
          `UPDATE rewards.payouts SET status = $2, admin_note = $3, updated_at = $4 WHERE id = $1 RETURNING *`,
          [payoutId, status, (adminNote || '').slice(0, 200), now]
        );
        if (status === 'paid') {
          await client.query(
            `UPDATE rewards.partners SET total_withdrawn_inr = total_withdrawn_inr + $2 WHERE id = $1`,
            [payout.partner_id, payout.amount_inr]
          );
        } else if (status === 'rejected') {
          await client.query(
            `UPDATE rewards.partners SET cash_balance_inr = cash_balance_inr + $2 WHERE id = $1`,
            [payout.partner_id, payout.amount_inr]
          );
        }
        await client.query('COMMIT');
        return mapPayout(updPo.rows[0]);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    },

    async getPartnerHistory(partnerId) {
      const [c, cr, po] = await Promise.all([
        pool.query('SELECT * FROM rewards.commissions WHERE partner_id = $1 ORDER BY created_at DESC LIMIT 50', [partnerId]),
        pool.query('SELECT * FROM rewards.credit_ledger WHERE partner_id = $1 ORDER BY created_at DESC LIMIT 50', [partnerId]),
        pool.query('SELECT * FROM rewards.payouts WHERE partner_id = $1 ORDER BY created_at DESC LIMIT 50', [partnerId]),
      ]);
      return {
        commissions: c.rows.map(mapCommission),
        credits: cr.rows.map(mapCredit),
        payouts: po.rows.map(mapPayout),
      };
    },

    async getOverview() {
      const [p, c, cr, po] = await Promise.all([
        pool.query('SELECT COUNT(*)::int AS cnt FROM rewards.partners'),
        pool.query('SELECT COUNT(*)::int AS cnt, COALESCE(SUM(commission_inr),0)::float AS sum FROM rewards.commissions'),
        pool.query('SELECT COALESCE(SUM(credits_inr),0)::float AS sum FROM rewards.credit_ledger'),
        pool.query("SELECT COUNT(*)::int AS cnt, COALESCE(SUM(amount_inr),0)::float AS sum FROM rewards.payouts WHERE status = 'pending'"),
      ]);
      return {
        totalPartners: p.rows[0].cnt,
        totalSalesAttributed: c.rows[0].cnt,
        totalCommissionsInr: Math.round(c.rows[0].sum * 100) / 100,
        totalPromoCreditsIssuedInr: Math.round(cr.rows[0].sum * 100) / 100,
        pendingPayoutCount: po.rows[0].cnt,
        pendingPayoutInr: Math.round(po.rows[0].sum * 100) / 100,
      };
    },

    async listPartners() {
      const res = await pool.query('SELECT * FROM rewards.partners ORDER BY created_at DESC LIMIT 200');
      return res.rows.map(mapPartner);
    },

    async listPayouts() {
      const res = await pool.query('SELECT * FROM rewards.payouts ORDER BY created_at DESC LIMIT 100');
      return res.rows.map(mapPayout);
    },
  };
}

module.exports = { createPgStore };
