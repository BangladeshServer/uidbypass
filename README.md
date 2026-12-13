# UID License Auth — Render-ready

FastAPI + PostgreSQL (Render) / SQLite (local development).

## Deploy to Render

1. Extract this ZIP and upload the files to a GitHub repository.
2. In Render, choose **New → Blueprint** and connect that repository.
3. Render reads `render.yaml`, creates the web service and PostgreSQL database.
4. After deployment, open the service URL and test `/health` and `/docs`.
5. In Render Dashboard → service → Environment, keep `ADMIN_TOKEN` secret. The Blueprint generates one automatically; rotate it to a strong private value if needed.

### Render settings (if creating a Web Service manually)

- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
- Environment variables:
  - `ADMIN_TOKEN`: long random secret
  - `DATABASE_URL`: Internal Database URL from the Render PostgreSQL service

The included Blueprint uses a Free web service and Free PostgreSQL database. Render's Free PostgreSQL expires after 30 days; upgrade the database before that if you need durable long-term license storage. Free web services can spin down after inactivity.

## API

### Health
`GET /health`

### Create UID (admin only)
`POST /api/v1/admin/licenses`
Header: `X-Admin-Token: YOUR_ADMIN_TOKEN`

Body:
```json
{"expires_at": null}
```
Optional expiry must be ISO-8601 with timezone, e.g. `2027-01-01T00:00:00+00:00`.
The raw UID is returned once. Store it securely; the database stores only its SHA-256 hash.

### Verify UID
`POST /api/v1/client/verify`

Body:
```json
{"uid":"YOUR_UID","hwid":"CLIENT_HARDWARE_ID"}
```
First successful verification binds the UID to that HWID.

### Change license status
`POST /api/v1/admin/licenses/{uid}/status?status=PAUSED`
Header: `X-Admin-Token: YOUR_ADMIN_TOKEN`

Allowed values: `ACTIVE`, `PAUSED`, `REVOKED`.

## Local Windows CMD

```bat
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
set ADMIN_TOKEN=replace_with_a_long_random_secret
set DATABASE_URL=sqlite:///./licenses.db
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

Open `http://127.0.0.1:8000/docs`.

## Security notes

- Use HTTPS (Render provides managed TLS).
- Never embed `ADMIN_TOKEN` in a desktop client. Keep it only in Render's environment.
- HWID is a client-provided identifier and can be spoofed; it is not cryptographic proof of a physical device.
- Add rate limiting, audit logs, monitoring, and backups before production.
