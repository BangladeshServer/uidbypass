import os
import hmac
import hashlib
import secrets
from datetime import datetime, timezone

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, text

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./licenses.db")
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")

# Render provides postgres:// on some configurations; SQLAlchemy expects postgresql://.
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)

app = FastAPI(title="UID License Auth API", version="1.1.0")


def now_utc():
    return datetime.now(timezone.utc)


def digest(value: str) -> str:
    return hashlib.sha256(value.strip().encode("utf-8")).hexdigest()


def init_db():
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE IF NOT EXISTS licenses (
                id INTEGER PRIMARY KEY,
                uid_hash VARCHAR(64) NOT NULL UNIQUE,
                hwid_hash VARCHAR(64),
                status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
                expires_at VARCHAR(64),
                created_at VARCHAR(64) NOT NULL
            )
        """))


@app.on_event("startup")
def startup():
    if not ADMIN_TOKEN:
        raise RuntimeError("ADMIN_TOKEN environment variable is required")
    init_db()


class VerifyRequest(BaseModel):
    uid: str = Field(min_length=8, max_length=256)
    hwid: str = Field(min_length=8, max_length=256)


class CreateLicenseRequest(BaseModel):
    expires_at: str | None = None


def require_admin(token: str | None):
    if not token or not hmac.compare_digest(token, ADMIN_TOKEN):
        raise HTTPException(status_code=401, detail="ADMIN_UNAUTHORIZED")


@app.get("/health")
def health():
    return {"ok": True, "service": "uid-auth"}


@app.post("/api/v1/client/verify")
def verify_license(payload: VerifyRequest):
    uid_hash = digest(payload.uid)
    hwid_hash = digest(payload.hwid)

    with engine.begin() as conn:
        row = conn.execute(
            text("SELECT id, hwid_hash, status, expires_at FROM licenses WHERE uid_hash = :uid_hash"),
            {"uid_hash": uid_hash},
        ).mappings().first()

        if row is None:
            return {"allowed": False, "status": "NOT_FOUND"}

        if row["status"] != "ACTIVE":
            return {"allowed": False, "status": row["status"]}

        if row["expires_at"]:
            try:
                expiry = datetime.fromisoformat(row["expires_at"])
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                if now_utc() >= expiry:
                    conn.execute(
                        text("UPDATE licenses SET status = 'EXPIRED' WHERE id = :id"),
                        {"id": row["id"]},
                    )
                    return {"allowed": False, "status": "EXPIRED"}
            except ValueError:
                return {"allowed": False, "status": "INVALID_EXPIRY"}

        if row["hwid_hash"] is None:
            conn.execute(
                text("UPDATE licenses SET hwid_hash = :hwid_hash WHERE id = :id AND hwid_hash IS NULL"),
                {"hwid_hash": hwid_hash, "id": row["id"]},
            )
            bound = conn.execute(
                text("SELECT hwid_hash FROM licenses WHERE id = :id"),
                {"id": row["id"]},
            ).scalar_one()
            if not hmac.compare_digest(bound, hwid_hash):
                return {"allowed": False, "status": "HWID_MISMATCH"}
        elif not hmac.compare_digest(row["hwid_hash"], hwid_hash):
            return {"allowed": False, "status": "HWID_MISMATCH"}

    return {"allowed": True, "status": "ACTIVE"}


@app.post("/api/v1/admin/licenses")
def create_license(
    payload: CreateLicenseRequest,
    x_admin_token: str | None = Header(default=None),
):
    require_admin(x_admin_token)

    if payload.expires_at:
        try:
            expiry = datetime.fromisoformat(payload.expires_at)
            if expiry.tzinfo is None:
                raise ValueError("Timezone required")
        except ValueError:
            raise HTTPException(status_code=400, detail="expires_at must be ISO-8601 with timezone")

    uid = secrets.token_urlsafe(32)
    try:
        with engine.begin() as conn:
            conn.execute(
                text("""INSERT INTO licenses
                    (uid_hash, status, expires_at, created_at)
                    VALUES (:uid_hash, 'ACTIVE', :expires_at, :created_at)"""),
                {
                    "uid_hash": digest(uid),
                    "expires_at": payload.expires_at,
                    "created_at": now_utc().isoformat(),
                },
            )
    except Exception as exc:
        # Avoid exposing database internals to API callers.
        raise HTTPException(status_code=500, detail="LICENSE_CREATE_FAILED") from exc

    return {"uid": uid, "status": "ACTIVE", "expires_at": payload.expires_at}


@app.post("/api/v1/admin/licenses/{uid}/status")
def set_license_status(
    uid: str,
    status: str,
    x_admin_token: str | None = Header(default=None),
):
    require_admin(x_admin_token)
    status = status.upper()
    if status not in {"ACTIVE", "PAUSED", "REVOKED"}:
        raise HTTPException(status_code=400, detail="INVALID_STATUS")

    with engine.begin() as conn:
        result = conn.execute(
            text("UPDATE licenses SET status = :status WHERE uid_hash = :uid_hash"),
            {"status": status, "uid_hash": digest(uid)},
        )
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="LICENSE_NOT_FOUND")

    return {"ok": True, "status": status}
