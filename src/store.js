const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function makeRefCode() {
  return 'IG' + crypto.randomBytes(3).toString('hex').toUpperCase();
}

function createJsonStore(filePath) {
  function ensureLoaded() {
    if (!fs.existsSync(filePath)) {
      return { partners: [], commissions: [], creditLedger: [], payouts: [] };
    }
    try {
      return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch {
      return { partners: [], commissions: [], creditLedger: [], payouts: [] };
    }
  }

  let state = ensureLoaded();

  function persist() {
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(filePath, JSON.stringify(state, null, 2), 'utf8');
  }

  function sanitizePartner(p) {
    if (!p) return null;
    const {
      passwordHash,
      verificationToken,
      verificationExpiresAt,
      telegramOtpHash,
      telegramOtpExpiresAt,
      telegramOtpAttempts,
      ...safe
    } = p;
    return {
      ...safe,
      emailVerified: Boolean(safe.emailVerified),
      telegramVerified: Boolean(safe.telegramVerified),
      telegramChatId: safe.telegramChatId || null,
    };
  }

  return {
    async createPartner({ name, email, passwordHash }) {
      const normEmail = email.trim().toLowerCase();
      if (state.partners.some((p) => p.email === normEmail)) {
        const err = new Error('An account with this email already exists.');
        err.status = 409;
        throw err;
      }
      let refCode = makeRefCode();
      while (state.partners.some((p) => p.refCode === refCode)) refCode = makeRefCode();
      const partner = {
        id: crypto.randomUUID(),
        name: name.trim().slice(0, 80),
        email: normEmail,
        passwordHash,
        emailVerified: false,
        verificationToken: null,
        verificationExpiresAt: null,
        telegramChatId: null,
        telegramVerified: false,
        telegramOtpHash: null,
        telegramOtpExpiresAt: null,
        telegramOtpAttempts: 0,
        refCode,
        // Strictly separated ledgers:
        // 1) cashBalanceInr: real earned commission from verified sales (WITHDRAWABLE)
        // 2) promoCreditsInr: prepaid + bonus credits (NON-WITHDRAWABLE, InstaGrab use only)
        cashBalanceInr: 0,
        totalEarnedInr: 0,
        totalWithdrawnInr: 0,
        promoCreditsInr: 0,
        salesCount: 0,
        clicks: 0,
        createdAt: new Date().toISOString(),
      };
      state.partners.push(partner);
      persist();
      return sanitizePartner(partner);
    },

    async setVerificationToken(partnerId, token, expiresAtIso) {
      const p = state.partners.find((x) => x.id === partnerId);
      if (!p) return null;
      p.verificationToken = token;
      p.verificationExpiresAt = expiresAtIso;
      persist();
      return sanitizePartner(p);
    },

    async verifyEmailByToken(token) {
      if (!token) return { ok: false, reason: 'MISSING_TOKEN' };
      const p = state.partners.find((x) => x.verificationToken === token);
      if (!p) return { ok: false, reason: 'INVALID_TOKEN' };
      if (p.verificationExpiresAt && new Date(p.verificationExpiresAt).getTime() < Date.now()) {
        return { ok: false, reason: 'TOKEN_EXPIRED' };
      }
      p.emailVerified = true;
      p.verificationToken = null;
      p.verificationExpiresAt = null;
      p.verifiedAt = new Date().toISOString();
      persist();
      return { ok: true, partner: sanitizePartner(p) };
    },

    async linkTelegramByRefCode(refCode, chatId) {
      const norm = String(refCode || '').trim().toUpperCase();
      const p = state.partners.find((x) => x.refCode === norm);
      if (!p) return null;
      p.telegramChatId = String(chatId).trim();
      persist();
      return sanitizePartner(p);
    },

    async setTelegramChatId(partnerId, chatId) {
      const p = state.partners.find((x) => x.id === partnerId);
      if (!p) return null;
      const next = String(chatId).trim();
      if (p.telegramChatId !== next) p.telegramVerified = false;
      p.telegramChatId = next;
      persist();
      return sanitizePartner(p);
    },

    async setTelegramOtp(partnerId, otpHash, expiresAtIso) {
      const p = state.partners.find((x) => x.id === partnerId);
      if (!p) return null;
      p.telegramOtpHash = otpHash;
      p.telegramOtpExpiresAt = expiresAtIso;
      p.telegramOtpAttempts = 0;
      persist();
      return sanitizePartner(p);
    },

    async verifyTelegramOtp(partnerId, otpHash, { safeEqualFn }) {
      const p = state.partners.find((x) => x.id === partnerId);
      if (!p || !p.telegramOtpHash) return { ok: false, reason: 'NO_OTP_REQUESTED' };
      if (p.telegramOtpExpiresAt && new Date(p.telegramOtpExpiresAt).getTime() < Date.now()) {
        p.telegramOtpHash = null;
        p.telegramOtpExpiresAt = null;
        persist();
        return { ok: false, reason: 'OTP_EXPIRED' };
      }
      if ((p.telegramOtpAttempts || 0) >= 5) {
        p.telegramOtpHash = null;
        persist();
        return { ok: false, reason: 'TOO_MANY_ATTEMPTS' };
      }
      if (!safeEqualFn(otpHash, p.telegramOtpHash)) {
        p.telegramOtpAttempts = (p.telegramOtpAttempts || 0) + 1;
        persist();
        return { ok: false, reason: 'INVALID_OTP', attemptsLeft: Math.max(0, 5 - p.telegramOtpAttempts) };
      }
      p.telegramVerified = true;
      p.telegramOtpHash = null;
      p.telegramOtpExpiresAt = null;
      p.telegramOtpAttempts = 0;
      persist();
      return { ok: true, partner: sanitizePartner(p) };
    },

    async findPartnerByEmail(email) {
      const norm = String(email || '').trim().toLowerCase();
      return state.partners.find((p) => p.email === norm) || null;
    },

    async getPartner(id) {
      return sanitizePartner(state.partners.find((p) => p.id === id) || null);
    },

    async findPartnerByRef(refCode) {
      const norm = String(refCode || '').trim().toUpperCase();
      return sanitizePartner(state.partners.find((p) => p.refCode === norm) || null);
    },

    async trackClick(refCode) {
      const norm = String(refCode || '').trim().toUpperCase();
      const p = state.partners.find((x) => x.refCode === norm);
      if (!p) return false;
      p.clicks += 1;
      persist();
      return true;
    },

    async recordVerifiedSaleCommission({ orderId, refCode, buyerEmail, saleAmountInr, commissionRate }) {
      if (state.commissions.some((c) => c.orderId === orderId)) {
        return { duplicate: true, commission: state.commissions.find((c) => c.orderId === orderId) };
      }
      const normRef = String(refCode || '').trim().toUpperCase();
      const partner = state.partners.find((p) => p.refCode === normRef);
      if (!partner) {
        return { skipped: true, reason: 'REF_CODE_NOT_FOUND' };
      }
      if (buyerEmail && String(buyerEmail).trim().toLowerCase() === partner.email) {
        return { skipped: true, reason: 'SELF_REFERRAL_BLOCKED' };
      }
      const sale = Math.max(0, Number(saleAmountInr || 0));
      const amount = Math.round(sale * commissionRate * 100) / 100;
      if (amount <= 0) {
        return { skipped: true, reason: 'ZERO_AMOUNT' };
      }
      const entry = {
        id: crypto.randomUUID(),
        orderId,
        partnerId: partner.id,
        refCode: partner.refCode,
        saleAmountInr: sale,
        commissionRate,
        commissionInr: amount,
        createdAt: new Date().toISOString(),
      };
      partner.cashBalanceInr = Math.round((partner.cashBalanceInr + amount) * 100) / 100;
      partner.totalEarnedInr = Math.round((partner.totalEarnedInr + amount) * 100) / 100;
      partner.salesCount += 1;
      state.commissions.unshift(entry);
      persist();
      return { duplicate: false, commission: entry, partner: sanitizePartner(partner) };
    },

    async grantPromoCredits({ partnerId, orderId, prepaidInr, multiplier, note }) {
      if (orderId && state.creditLedger.some((c) => c.orderId === orderId)) {
        return { duplicate: true, entry: state.creditLedger.find((c) => c.orderId === orderId) };
      }
      const partner = state.partners.find((p) => p.id === partnerId);
      if (!partner) {
        const err = new Error('Partner not found.');
        err.status = 404;
        throw err;
      }
      const prepaid = Math.max(0, Number(prepaidInr || 0));
      const creditsAdded = Math.round(prepaid * multiplier * 100) / 100;
      const entry = {
        id: crypto.randomUUID(),
        partnerId,
        orderId: orderId || null,
        type: 'promo_topup',
        prepaidInr: prepaid,
        creditsInr: creditsAdded,
        withdrawable: false,
        note: note || `Prepaid ₹${prepaid} → ₹${creditsAdded} non-withdrawable InstaGrab credits`,
        createdAt: new Date().toISOString(),
      };
      partner.promoCreditsInr = Math.round((partner.promoCreditsInr + creditsAdded) * 100) / 100;
      state.creditLedger.unshift(entry);
      persist();
      return { duplicate: false, entry, partner: sanitizePartner(partner) };
    },

    async requestPayout({ partnerId, amountInr, method, destination, minPayoutInr }) {
      const partner = state.partners.find((p) => p.id === partnerId);
      if (!partner) {
        const err = new Error('Partner not found.');
        err.status = 404;
        throw err;
      }
      const amount = Math.round(Number(amountInr || 0) * 100) / 100;
      if (!Number.isFinite(amount) || amount < minPayoutInr) {
        const err = new Error(`Minimum payout is ₹${minPayoutInr}.`);
        err.status = 400;
        throw err;
      }
      if (amount > partner.cashBalanceInr) {
        const err = new Error('Insufficient withdrawable commission balance (promo credits cannot be withdrawn).');
        err.status = 400;
        throw err;
      }
      const payout = {
        id: crypto.randomUUID(),
        partnerId,
        partnerEmail: partner.email,
        refCode: partner.refCode,
        amountInr: amount,
        method,
        destination: destination.trim().slice(0, 120),
        status: 'pending',
        adminNote: '',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      partner.cashBalanceInr = Math.round((partner.cashBalanceInr - amount) * 100) / 100;
      state.payouts.unshift(payout);
      persist();
      return { payout, partner: sanitizePartner(partner) };
    },

    async updatePayoutStatus({ payoutId, status, adminNote }) {
      const payout = state.payouts.find((p) => p.id === payoutId);
      if (!payout) {
        const err = new Error('Payout request not found.');
        err.status = 404;
        throw err;
      }
      if (payout.status !== 'pending') {
        const err = new Error(`Payout is already ${payout.status}.`);
        err.status = 409;
        throw err;
      }
      const partner = state.partners.find((p) => p.id === payout.partnerId);
      payout.status = status;
      payout.adminNote = (adminNote || '').slice(0, 200);
      payout.updatedAt = new Date().toISOString();
      if (partner) {
        if (status === 'paid') {
          partner.totalWithdrawnInr = Math.round((partner.totalWithdrawnInr + payout.amountInr) * 100) / 100;
        } else if (status === 'rejected') {
          // Refund back to partner's withdrawable commission balance
          partner.cashBalanceInr = Math.round((partner.cashBalanceInr + payout.amountInr) * 100) / 100;
        }
      }
      persist();
      return payout;
    },

    async getPartnerHistory(partnerId) {
      return {
        commissions: state.commissions.filter((c) => c.partnerId === partnerId).slice(0, 50),
        credits: state.creditLedger.filter((c) => c.partnerId === partnerId).slice(0, 50),
        payouts: state.payouts.filter((p) => p.partnerId === partnerId).slice(0, 50),
      };
    },

    async getOverview() {
      const pendingPayouts = state.payouts.filter((p) => p.status === 'pending');
      return {
        totalPartners: state.partners.length,
        totalSalesAttributed: state.commissions.length,
        totalCommissionsInr: Math.round(state.commissions.reduce((s, c) => s + c.commissionInr, 0) * 100) / 100,
        totalPromoCreditsIssuedInr: Math.round(state.creditLedger.reduce((s, c) => s + c.creditsInr, 0) * 100) / 100,
        pendingPayoutCount: pendingPayouts.length,
        pendingPayoutInr: Math.round(pendingPayouts.reduce((s, p) => s + p.amountInr, 0) * 100) / 100,
      };
    },

    async listPartners() {
      return state.partners.map(sanitizePartner);
    },

    async listPayouts() {
      return state.payouts.slice(0, 100);
    },
  };
}

module.exports = { createJsonStore };
