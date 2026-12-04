# Connect to real WhatsApp (Twilio Sandbox)

The Sandbox is for testing only, not production. Trial accounts have message limits and
Sandbox messages may be billed from your credit, so check Twilio's current pricing.
Console menu names change from time to time.

1. Create a Twilio account.
2. Open the WhatsApp Sandbox ("Try it out" / "Try WhatsApp"). Twilio's docs have noted
   that Sandbox settings may only appear in the **legacy Console**.
3. From your phone, send `join <your-code>` to the Sandbox number shown. Every tester must
   do this.
4. Start the app: `python run.py`.
5. In a second terminal, expose it: `ngrok http 5000` (install ngrok first).
6. In `.env` set:
   ```
   TWILIO_AUTH_TOKEN=<from your Twilio console>
   PUBLIC_BASE_URL=https://<your-id>.ngrok-free.app
   ALLOW_UNSIGNED_WEBHOOK=false
   ```
7. In Sandbox settings, set **When a message comes in** to
   `https://<your-id>.ngrok-free.app/webhook/whatsapp`, method **POST**.
8. Restart the app and send `help` on WhatsApp.

## Troubleshooting
| Problem | Check |
|---|---|
| No reply | Is ngrok running? Is the webhook URL exact? |
| 403 in the server log | Auth token correct? `PUBLIC_BASE_URL` matches the webhook URL? |
| Stopped working later | Send the `join` message again; free ngrok addresses can change |

## Deploying
```bash
docker build -t phishguard .
docker run -p 8000:8000 --env-file .env -v phishguard-data:/app/data phishguard
```
Put it behind HTTPS. Behind a proxy, all web visitors may share one IP address for rate
limiting; configure Werkzeug `ProxyFix` for your host.

Never commit `.env` to GitHub.
