from contextlib import asynccontextmanager
from os import environ

from fastapi import APIRouter, FastAPI
from redis.asyncio import Redis

from app.api.v1.auth import router as auth_router
from app.api.v1.errors import install_errors
from app.api.v1.mfa import router as mfa_router
from app.integrations.database.session import Database
from app.integrations.kms.totp import KmsTotpCipher, LocalTotpCipher
from app.integrations.ses.mailer import SesMailer
from app.modules.authentication.limits import RateLimit
from app.modules.authentication.service import Authentication
from app.modules.mfa.service import Mfa


def mfa_cipher(region):
    backend = environ.get("MFA_SECRET_BACKEND")
    if backend in (None, ""):
        return None
    if backend == "kms":
        return KmsTotpCipher(environ["MFA_KMS_KEY_ARN"], region)
    if backend == "local" and environ.get("APP_ENV") in ("local", "test"):
        return LocalTotpCipher(bytes.fromhex(environ["MFA_LOCAL_KEY"]))
    raise RuntimeError("Invalid MFA secret backend for this environment")


@asynccontextmanager
async def lifespan(app: FastAPI):
    url = environ.get("DATABASE_URL")
    app.state.database = Database(url) if url else None
    app.state.auth = None
    app.state.mfa = None
    redis = None
    try:
        token_key = environ.get("AUTH_TOKEN_KEY")
        if token_key:
            key = bytes.fromhex(token_key)
            if len(key) < 32 or not app.state.database:
                raise RuntimeError("Authentication requires a database and at least 32 bytes of key material")
            sender, region = environ["SES_FROM_EMAIL"], environ["AWS_REGION"]
            if not sender or not region:
                raise RuntimeError("Authentication requires an SES sender and region")
            redis = Redis.from_url(environ["REDIS_URL"], socket_connect_timeout=2, socket_timeout=2)
            app.state.auth = Authentication(
                app.state.database, RateLimit(redis, key), SesMailer(sender, region), key,
            )
            cipher = mfa_cipher(region)
            if cipher is not None:
                recovery_key = bytes.fromhex(environ["MFA_RECOVERY_KEY"])
                if len(recovery_key) != 32 or recovery_key == key:
                    raise RuntimeError("MFA recovery requires its own 32-byte key")
                app.state.mfa = Mfa(app.state.auth, cipher, recovery_key)
        yield
    finally:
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
app.include_router(v1)
