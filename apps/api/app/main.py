from contextlib import asynccontextmanager
from os import environ

from fastapi import APIRouter, FastAPI

from app.api.v1.errors import install_errors
from app.integrations.database.session import Database


@asynccontextmanager
async def lifespan(app: FastAPI):
    url = environ.get("DATABASE_URL")
    app.state.database = Database(url) if url else None
    try:
        yield
    finally:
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


app.include_router(v1)
