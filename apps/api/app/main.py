import json
from asyncio import to_thread
from contextlib import asynccontextmanager
from os import environ

import httpx
from fastapi import APIRouter, FastAPI
from redis.asyncio import Redis

from app.api.v1.admin import router as admin_router
from app.api.v1.auth import router as auth_router
from app.api.v1.customer import router as customer_router
from app.api.v1.errors import install_errors
from app.api.v1.mfa import router as mfa_router
from app.api.v1.security import router as security_router
from app.api.v1.sessions import router as session_router
from app.api.v1.staff import router as staff_router
from app.integrations.database.session import Database
from app.integrations.emailjs.mailer import EmailJsMailer
from app.integrations.kms.signing import KmsSigning, LocalSigning
from app.integrations.kms.totp import KmsTotpCipher, LocalTotpCipher
from app.integrations.redis.sessions import SessionStore
from app.modules.authentication.limits import RateLimit
from app.modules.authentication.service import Authentication
from app.modules.mfa.service import Mfa
from app.modules.sessions.service import Sessions
from app.modules.sessions.tokens import KEY_ID, Tokens


def mfa_cipher(region):
    backend = environ.get("MFA_SECRET_BACKEND")
    if backend in (None, ""):
        return None
    if backend == "kms":
        return KmsTotpCipher(environ["MFA_KMS_KEY_ARN"], region)
    if backend == "local" and environ.get("APP_ENV") in ("local", "test"):
        return LocalTotpCipher(bytes.fromhex(environ["MFA_LOCAL_KEY"]))
    raise RuntimeError("Invalid MFA secret backend for this environment")


async def session_tokens(region):
    backend = environ.get("SESSION_SIGNING_BACKEND")
    if not backend:
        return None
    kid = environ["SESSION_ACTIVE_KID"]
    if not KEY_ID.fullmatch(kid):
        raise ValueError("Invalid session signing key ID")
    if backend == "kms":
        keys = json.loads(environ["SESSION_KMS_KEYS"])
        if not isinstance(keys, dict) or kid not in keys or not all(KEY_ID.fullmatch(name) for name in keys):
            raise ValueError("Configure a map of trusted session signing keys containing the active ID")
        signer = KmsSigning(kid, keys, region)
        await to_thread(signer.load)
    elif backend == "local" and environ.get("APP_ENV") in ("local", "test"):
        signer = await to_thread(LocalSigning, kid)
    else:
        raise RuntimeError("Invalid session signing backend for this environment")
    return Tokens(signer, environ["SESSION_ISSUER"], environ["SESSION_AUDIENCE"])


@asynccontextmanager
async def lifespan(app: FastAPI):
    url = environ.get("DATABASE_URL")
    app.state.database = Database(url) if url else None
    app.state.auth = None
    app.state.mfa = None
    app.state.sessions = None
    redis = None
    client = None
    try:
        token_key = environ.get("AUTH_TOKEN_KEY")
        if token_key:
            key = bytes.fromhex(token_key)
            if len(key) < 32 or not app.state.database:
                raise RuntimeError("Authentication requires a database and at least 32 bytes of key material")
            region = environ.get("AWS_REGION", "")
            redis = Redis.from_url(environ["REDIS_URL"], socket_connect_timeout=2, socket_timeout=2)
            client = httpx.AsyncClient(timeout=6, follow_redirects=False)
            app.state.auth = Authentication(
                app.state.database, RateLimit(redis, key), EmailJsMailer(redis, client), key,
            )
            cipher = mfa_cipher(region)
            if cipher is not None:
                recovery_key = bytes.fromhex(environ["MFA_RECOVERY_KEY"])
                if len(recovery_key) != 32 or recovery_key == key:
                    raise RuntimeError("MFA recovery requires its own 32-byte key")
                app.state.mfa = Mfa(app.state.auth, cipher, recovery_key)
                tokens = await session_tokens(region)
                if tokens is not None:
                    app.state.sessions = Sessions(app.state.mfa, tokens, SessionStore(redis))
        if environ.get("SESSION_SIGNING_BACKEND") and app.state.sessions is None:
            raise RuntimeError("Session signing requires configured authentication and MFA")
        yield
    finally:
        if client is not None:
            await client.aclose()
        if redis is not None:
            await redis.aclose()
        if app.state.database is not None:
            await app.state.database.close()


app = FastAPI(lifespan=lifespan)
install_errors(app)
v1 = APIRouter(prefix="/v1")


@app.get("/health/live")
async def live():
    return {"status": "ok"}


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
app.include_router(v1)
