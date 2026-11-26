import json
from asyncio import to_thread
from base64 import b64decode
from contextlib import asynccontextmanager
from os import environ

import httpx
from fastapi import APIRouter, FastAPI
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException

from app.api.v1.admin import router as admin_router
from app.api.v1.auth import router as auth_router
from app.api.v1.customer import router as customer_router
from app.api.v1.demo import router as demo_router
from app.api.v1.errors import install_errors
from app.api.v1.google import router as google_router
from app.api.v1.mfa import router as mfa_router
from app.api.v1.security import router as security_router
from app.api.v1.sessions import router as session_router
from app.api.v1.staff import router as staff_router
from app.api.v1.step_up import router as step_up_router
from app.deployment import deployed, ingress_required, secret, validate_proxy_networks
from app.integrations.crypto.signing import LocalSigning, PersistentSigning
from app.integrations.crypto.totp import LocalTotpCipher
from app.integrations.database.session import Database, database_url
from app.integrations.emailjs.mailer import EmailJsMailer
from app.integrations.google.oidc import Google
from app.integrations.redis.connection import connection
from app.integrations.redis.sessions import SessionStore
from app.modules.authentication.limits import RateLimit
from app.modules.authentication.service import Authentication
from app.modules.email_verification.challenges import EMAIL_OTP, RESET
from app.modules.identity.models import (
    AuditOutbox,
    EmailChallenge,
    MailJob,
    MfaRecoveryCode,
    SecurityEvent,
)
from app.modules.mfa.service import Mfa
from app.modules.sessions.service import Sessions
from app.modules.sessions.tokens import KEY_ID, Tokens


def mfa_key():
    backend = environ.get("MFA_SECRET_BACKEND")
    if backend in (None, ""):
        return None
    if backend == "local":
        value = secret("MFA_LOCAL_KEY")
        if value:
            return bytes.fromhex(value)
    raise RuntimeError("Invalid MFA secret backend for this environment")


async def session_tokens():
    backend = environ.get("SESSION_SIGNING_BACKEND")
    if not backend:
        return None
    kid = environ["SESSION_ACTIVE_KID"]
    if not KEY_ID.fullmatch(kid):
        raise ValueError("Invalid session signing key ID")
    if backend == "persistent":
        pem = secret("SESSION_PRIVATE_KEY")
        encoded = environ.get("SESSION_PRIVATE_KEY_B64")
        if bool(pem) == bool(encoded):
            raise ValueError("Configure exactly one private session key source")
        keys = json.loads(environ.get("SESSION_RETIRED_PUBLIC_KEYS") or "{}")
        signer = await to_thread(PersistentSigning, kid, pem.encode() if pem else b64decode(encoded, validate=True), keys)
    elif backend == "local" and not deployed():
        signer = await to_thread(LocalSigning, kid)
    else:
        raise RuntimeError("Invalid session signing backend for this environment")
    return Tokens(signer, environ["SESSION_ISSUER"], environ["SESSION_AUDIENCE"])


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_proxy_networks()
    if ingress_required() and len(secret("INGRESS_SERVICE_KEY") or "") < 32:
        raise RuntimeError("Configure INGRESS_SERVICE_KEY")
    url = database_url()
    app.state.database = Database(url) if url else None
    app.state.google = None
    app.state.auth = None
    app.state.mfa = None
    app.state.sessions = None
    app.state.redis = None
    redis = None
    client = None
    try:
        token_key = secret("AUTH_TOKEN_KEY")
        if token_key:
            key = bytes.fromhex(token_key)
            if len(key) < 32 or not app.state.database:
                raise RuntimeError("Authentication requires a database and at least 32 bytes of key material")
            redis = connection()
            app.state.redis = redis
            client = httpx.AsyncClient(timeout=6, follow_redirects=False, trust_env=False)
            app.state.auth = Authentication(
                app.state.database, RateLimit(redis, key), EmailJsMailer(redis, client), key,
            )
            totp_key = mfa_key()
            if totp_key is not None:
                recovery_key = bytes.fromhex(secret("MFA_RECOVERY_KEY") or "")
                if len(recovery_key) != 32 or len({key, totp_key, recovery_key}) != 3:
                    raise RuntimeError("Authentication, TOTP and recovery require separate keys")
                app.state.mfa = Mfa(app.state.auth, LocalTotpCipher(totp_key, environ.get("MFA_KEY_VERSION", "local-v1"),
                    {name: bytes.fromhex(value) for name, value in json.loads(secret("MFA_RETIRED_KEYS") or "{}").items()}), recovery_key,
                    environ.get("MFA_RECOVERY_KEY_VERSION", "local-v1"),
                    {name: bytes.fromhex(value) for name, value in json.loads(secret("MFA_RETIRED_RECOVERY_KEYS") or "{}").items()})
                tokens = await session_tokens()
                if tokens is not None:
                    app.state.sessions = Sessions(app.state.mfa, tokens, SessionStore(redis))
        if environ.get("SESSION_SIGNING_BACKEND") and app.state.sessions is None:
            raise RuntimeError("Session signing requires configured authentication and MFA")
        if deployed() and (
            not app.state.sessions or not all(app.state.auth.mailer.ready(purpose) for purpose in (EMAIL_OTP, RESET))
        ):
            raise RuntimeError("Deployment requires authentication, MFA, sessions and email configuration")
        google_enabled = environ.get("GOOGLE_OIDC_ENABLED", "false")
        if google_enabled not in ("true", "false"):
            raise RuntimeError("GOOGLE_OIDC_ENABLED must be true or false")
        if google_enabled == "true":
            if not environ.get("GOOGLE_CLIENT_ID"):
                raise RuntimeError("Configure the Google client ID before enabling OIDC")
            if not secret("GOOGLE_CLIENT_SECRET") or not environ.get("GOOGLE_REDIRECT_URI"):
                raise RuntimeError("Configure all Google OIDC settings")
            app.state.google = Google(environ["GOOGLE_CLIENT_ID"], secret("GOOGLE_CLIENT_SECRET"),
                                      environ["GOOGLE_REDIRECT_URI"], local=not deployed())
        yield
    finally:
        if client is not None:
            await client.aclose()
        if redis is not None:
            await redis.aclose()
        if app.state.database is not None:
            await app.state.database.close()


app = FastAPI(lifespan=lifespan, docs_url=None if deployed() else "/docs",
              redoc_url=None if deployed() else "/redoc", openapi_url=None if deployed() else "/openapi.json")
install_errors(app)
v1 = APIRouter(prefix="/v1")


@app.get("/health/live")
async def live():
    return {"status": "ok"}


@app.get("/health/ready", include_in_schema=False)
async def ready():
    if app.state.sessions is None:
        raise HTTPException(503)
    try:
        async with app.state.database.transaction() as db:
            await db.execute(select(AuditOutbox.payload).limit(0))
            await db.execute(select(EmailChallenge.binding).limit(0))
            await db.execute(select(SecurityEvent.subject_id).limit(0))
            await db.execute(select(MailJob.ciphertext).limit(0))
            await db.execute(select(MailJob.lease_id).limit(0))
            await db.execute(select(AuditOutbox.retention_mode).limit(0))
            await db.execute(select(MfaRecoveryCode.key_version).limit(0))
        await app.state.redis.ping()
    except (SQLAlchemyError, RedisError, OSError):
        raise HTTPException(503) from None
    return {"status": "ready"}


@v1.get("/health/live")
async def versioned_live():
    return {"data": await live()}


v1.include_router(auth_router)
v1.include_router(mfa_router)
v1.include_router(session_router)
v1.include_router(customer_router)
v1.include_router(staff_router)
v1.include_router(security_router)
v1.include_router(admin_router)
v1.include_router(step_up_router)
v1.include_router(google_router)
v1.include_router(demo_router)
app.include_router(v1)
