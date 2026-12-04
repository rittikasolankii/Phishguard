# PhishGuard: WhatsApp Phishing and Malicious URL Threat Scanner

Forward a suspicious WhatsApp message to the bot. It replies with a verdict
(**Low risk / Suspicious / Dangerous**), a score out of 100 and plain-language reasons.
The same engine is available on a web page and a JSON API.

## Features
- WhatsApp bot (Twilio), web scanner, REST API
- Explainable URL checks: look-alike spelling, fake brand domains, `@` trick, raw IPs,
  short links, APK downloads, risky endings and more
- Scam-wording checks in English and some Hindi/Hinglish
- Safe short-link expansion with SSRF protection
- Optional Google Safe Browsing lookup and optional Random Forest model
- Community reports, admin review, blocklist and allowlist, dashboard
- Privacy: message text is not stored, phone numbers are hashed, link query values are hidden

## Run it (Python 3.10+)

```bash
cd phishguard
python -m venv .venv
# Windows:      .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
python scripts/setup_env.py      # creates .env and prints your dashboard password
python run.py
```

- Scanner: http://127.0.0.1:5000
- Dashboard: http://127.0.0.1:5000/admin
- Tests: `python -m pytest`

### Try the bot without a phone
Set `ALLOW_UNSIGNED_WEBHOOK=true` in `.env` (only needed while `TWILIO_AUTH_TOKEN` is empty),
restart, then in a second terminal run `python scripts/simulate_whatsapp.py`.
Set it back to `false` before exposing the server to the internet.

To connect real WhatsApp, see [docs/SETUP_WHATSAPP.md](docs/SETUP_WHATSAPP.md).

## Folder structure

```
phishguard/
├── run.py                  start the server
├── config.py               settings from .env
├── app/
│   ├── __init__.py         application factory, security headers
│   ├── models.py           database tables
│   ├── security.py         rate limit, admin login, CSRF
│   ├── detector/           pure detection logic (no web or database code)
│   │   ├── extractor.py    find and parse links
│   │   ├── knowledge.py    brands, shorteners, risky endings
│   │   ├── url_rules.py    link checks
│   │   ├── message_rules.py wording checks
│   │   ├── features.py     ML features
│   │   ├── ml_model.py     load the trained model
│   │   └── engine.py       combine into score and verdict
│   ├── services/           network and database work
│   ├── routes/             web, API, WhatsApp webhook
│   ├── templates/  static/ web interface
├── database/schema.sql     SQL schema
├── scripts/                setup, simulator, training, schema export
├── tests/                  automated tests
├── docs/                   architecture, database, API, setup, viva notes
├── Dockerfile
└── requirements.txt
```

## Optional: machine-learning model
**No trained model is included**, and the app works without one. To train it, get a
labelled phishing-URL dataset (check its licence), save it as `data/urls.csv` with
columns `url,label` (1 = phishing, 0 = legitimate; convert if the source uses the
opposite), then:

```bash
python scripts/train_model.py data/urls.csv
```

Report only the numbers *your* run prints. If accuracy looks near perfect, suspect the
data: for example, all legitimate rows being bare home pages while phishing rows have
long paths.

## Optional: Google Safe Browsing
Put a key in `SAFE_BROWSING_API_KEY`. Notes:
- For **non-commercial use only**; commercial products must use Google Web Risk.
- Checked links are sent to Google.
- This integration is tested only against a fake response, **not with a real key**.
  Google's documentation is inconsistent on whether v5 answers in JSON or protobuf.
  The app asks for JSON; if that fails you will see "threat database was unreachable"
  and local checks still work.

## Limitations
- It is rule-based. A brand-new, plain-looking phishing domain can score **Low risk**.
- False positives happen, e.g. `apple.stackexchange.com` is flagged for using "apple".
- The brand list and domain-suffix list are small; extend `knowledge.py`.
- Page content, domain age and certificates are not inspected.
- The bot cannot read images, QR codes or files.
- It only sees messages people send to it. It cannot monitor anyone's WhatsApp chats.
- Rate limits are kept in memory, so run a single server process.

## Future work
Domain age through RDAP, QR code scanning, more Indian languages, Redis rate limiting,
database migrations.
