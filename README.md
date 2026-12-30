# InstaGrab Rewards & Affiliate Server

Standalone **6th microservice** combining two strictly separated, legitimate growth programs:

1. **Promotional Credits (Non-Withdrawable)** — Users prepay e.g. **₹100** and receive **₹200 in InstaGrab credits** (2× multiplier), strictly usable only for InstaGrab PRO licenses / add-ons. **Cannot be withdrawn as cash.**
2. **Real Affiliate Commissions (Withdrawable Cash)** — Every partner receives a unique `?ref=CODE` link. When a new buyer completes a **verified paid sale** (delivered via HMAC-SHA256 `POST /webhooks/sale`), the partner earns a **real 20% commission** (e.g. **₹100 on a ₹499 sale**). Partners can request real UPI/USDT payouts once balance reaches **₹100**, approved manually via the Admin API.

## Anti-fraud safeguards
- HMAC-SHA256 verified sale webhook (`X-Signature`)
- Idempotent `orderId` (duplicate webhooks never double-credit)
- Self-referral blocked (`buyerEmail === partnerEmail`)
- Strict ledger separation: `promoCreditsInr` can **never** be withdrawn
- Manual admin payout review (`paid` / `rejected` refunds balance)

## Run & Test
```powershell
npm.cmd install
npm.cmd test
npm.cmd start
```
