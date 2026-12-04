# Architecture

```mermaid
flowchart LR
    U[WhatsApp user] --> T[Twilio] -->|signed POST| W[Webhook]
    B[Browser] --> P[Web pages]
    C[API client] --> A[REST API]
    W & P & A --> S[Scan service]
    S --> E[Detection engine]
    S --> DB[(SQLite / PostgreSQL)]
    S -.optional.-> G[Google Safe Browsing]
    E -.short links only.-> X[Safe expander]
    E -.optional.-> M[ML model]
```

## Layers
| Layer | Folder | Rule |
|---|---|---|
| Routes | `app/routes` | HTTP only: validate input, call a service |
| Services | `app/services` | Database, network, bot replies |
| Detector | `app/detector` | Pure logic, easy to test |
| Data | `app/models.py` | Table definitions |

## One WhatsApp message, step by step
1. Twilio sends the message to `/webhook/whatsapp`.
2. The signature is verified; forged requests get 403.
3. The sender is rate limited.
4. Up to 5 links are extracted.
5. Blocklist, allowlist and (optionally) Safe Browsing are consulted.
6. Short links are expanded; each address in the chain is scored.
7. Message wording is scored.
8. The result is saved and a reply is returned as TwiML (XML).

## Scoring
- Each rule adds points; a link's score is capped at 100.
- Model (if present, probability >= 0.7): score = max(rules, 0.6 x rules + 0.4 x probability x 100).
- Overall = highest link score + 0.6 x message score (0.3 if every link is official).
- No link: overall = message score.
- 0-29 Low risk, 30-59 Suspicious, 60-100 Dangerous.
- Blocklist or Safe Browsing match = 100.

The weights were chosen by hand. They are not learned or statistically validated.

## Security design
| Threat | Defence |
|---|---|
| Fake webhook calls | Twilio signature check |
| SSRF through link expansion | Shorteners only, public IPs only, IP pinning, HEAD, limits |
| Cross-site scripting | Jinja escaping, Content-Security-Policy |
| Cross-site request forgery | CSRF token on forms |
| Password guessing | 5 failures per minute per address |
| Accidental taps | Links are shown defanged (`hxxp://a[.]com`) |
| Data leaks | No message text, hashed phone numbers, redacted query values |

Use HTTPS in any real deployment, because the admin login uses HTTP Basic authentication.
Link paths are stored and may still contain personal data.
