# Database design

```mermaid
erDiagram
    USERS o|--o{ SCANS : makes
    SCANS ||--o{ SCANNED_URLS : contains
    USERS o|--o{ REPORTS : files
    USERS {
        int id PK
        string phone_hash UK
        datetime first_seen
        datetime last_seen
        int scan_count
    }
    SCANS {
        int id PK
        int user_id FK
        string source
        string verdict
        int score
        json message_flags
        datetime created_at
    }
    SCANNED_URLS {
        int id PK
        int scan_id FK
        string url
        string domain
        string verdict
        int score
        json reasons
        string final_url
    }
    DOMAIN_LISTS {
        int id PK
        string domain UK
        string list_type
        string reason
        datetime created_at
    }
    REPORTS {
        int id PK
        int user_id FK
        string url
        string domain
        string status
        datetime created_at
    }
```

- **users**: WhatsApp senders only. Web and API scans have no user.
- **scans**: one per checked message.
- **scanned_urls**: one per link, so one scan has many.
- **domain_lists**: admin blocklist and allowlist.
- **reports**: `pending` then `confirmed` or `rejected`. Confirming adds the website to the
  blocklist, except for shared or official sites.

Normalisation: links are in their own table (1NF). `reasons` and `message_flags` are JSON
lists kept for display only; for reason-level statistics, move them to a separate table.

Changing `SECRET_KEY` changes phone hashes, so returning users look new.
The app creates missing tables but does not alter existing ones. After changing a model in
development, delete `data/phishguard.db`.
