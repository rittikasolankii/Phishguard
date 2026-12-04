# API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | none | Is the server up? |
| POST | `/api/scan` | none, rate limited | Scan a message or link |
| POST | `/api/report` | none, rate limited | Report a link |
| GET | `/api/stats` | admin (Basic) | Totals and top dangerous sites |
| POST | `/webhook/whatsapp` | Twilio signature | Incoming WhatsApp message |

```bash
curl -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"text": "Update KYC now http://sbi-kyc-update.xyz/login"}'
```

Response fields: `score`, `verdict` (`LOW_RISK`, `SUSPICIOUS`, `DANGEROUS`), `urls`
(each with `url`, `domain`, `score`, `verdict`, `reasons`, `final_url`, `trusted`),
`message_reasons`, `skipped_urls`, `notes`.

Errors: 400 bad input, 429 too many requests.
