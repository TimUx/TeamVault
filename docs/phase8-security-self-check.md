# Phase 8 – Clients / OpenAPI Security Self-Check

| # | Check | Status |
|---|--------|--------|
| 1 ZK | CLI nutzt nur `internal/cryptocore` | OK |
| Duplikat | Keine eigene Kryptografie in der CLI | OK |
| API-Keys | Bearer `tvk_…`; Hash in Config; gebunden an User/Tenant; Scopes `read`/`vault`/`admin`; Revoke wirkt | OK |
| OpenAPI | `docs/openapi.yaml` + `GET /openapi.yaml` | OK |
| CLI | Master-Passwort nur lokal (Prompt); Session-Cookie 0600 | OK |
