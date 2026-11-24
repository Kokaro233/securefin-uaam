import asyncio
import logging
import ssl
from base64 import b64decode
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from os import environ
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from uuid import uuid4

import httpx
import uvicorn
from anyio import fail_after
from fastapi import FastAPI, Request, Response

from app.api.v1.errors import error_response
from app.deployment import secret
from app.modules.security.body import MAX_BODY, JsonBody

HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
               "transfer-encoding", "upgrade", "host", "content-length", "content-encoding"}
log = logging.getLogger("securefin.gateway")


@asynccontextmanager
async def lifespan(app):
    key = secret("INGRESS_SERVICE_KEY")
    if len(key or "") < 32:
        raise ValueError("Configure the private ingress service key")
    app.state.key = key
    app.state.sources = OrderedDict()
    async with httpx.AsyncClient(base_url="http://172.30.241.3:8080", timeout=10, trust_env=False,
                                 follow_redirects=False, limits=httpx.Limits(max_connections=32)) as client:
        app.state.client = client
        yield


gateway = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
gateway.add_middleware(JsonBody, reject=error_response)


@gateway.middleware("http")
async def boundary(request, call_next):
    request.state.request_id = uuid4()
    peer = request.client.host if request.client else "unknown"
    sources, now = request.app.state.sources, monotonic()
    requests = sources.pop(peer, deque())
    while requests and requests[0] <= now - 60:
        requests.popleft()
    sources[peer] = requests
    while len(sources) > 4096:
        sources.popitem(last=False)
    if len(requests) >= 60:
        response = error_response(request, 429, {"Retry-After": "60"})
    else:
        requests.append(now)
        try:
            response = await call_next(request)
        except Exception as exc:  # noqa: BLE001 - keep internal gateway failures out of public responses
            log.error("Gateway request %s failed (%s)", request.state.request_id, type(exc).__name__)
            response = error_response(request, 503)
    response.headers.setdefault("X-Request-ID", str(request.state.request_id))
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@gateway.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def forward(path: str, request: Request):
    if any(segment in (".", "..") for segment in path.split("/")) or "\\" in path or "%" in path:
        return error_response(request, 400)
    if not (path.startswith("v1/") or path in ("health/live", "health/ready")):
        return error_response(request, 404)
    body = bytearray()
    try:
        with fail_after(10):
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY:
                    return error_response(request, 413)
                body.extend(chunk)
    except TimeoutError:
        return error_response(request, 408)
    connection_headers = {value.strip().lower() for value in request.headers.get("connection", "").split(",")}
    headers = [(name, value) for name, value in request.headers.items()
               if name.lower() not in HOP_HEADERS | connection_headers | {
                   "x-securefin-service-key", "x-real-ip", "forwarded", "accept-encoding",
               } and not name.lower().startswith("x-forwarded-")]
    headers += [("x-securefin-service-key", request.app.state.key),
                ("x-real-ip", request.client.host if request.client else "unknown"), ("accept-encoding", "identity")]
    try:
        upstream = await request.app.state.client.request(
            request.method, "/" + path, params=request.query_params.multi_items(), headers=headers, content=bytes(body),
        )
    except httpx.HTTPError as exc:
        log.warning("Gateway upstream unavailable for request %s (%s)", request.state.request_id, type(exc).__name__)
        return error_response(request, 503)
    returned = {key: value for key, value in upstream.headers.items() if key.lower() not in HOP_HEADERS}
    return Response(upstream.content, status_code=upstream.status_code, headers=returned)


async def main():
    with TemporaryDirectory(prefix="securefin-gateway-") as directory:
        certificate, key = Path(directory) / "certificate.pem", Path(directory) / "key.pem"
        for path, variable in ((certificate, "INGRESS_CERT_B64"), (key, "INGRESS_PRIVATE_KEY_B64")):
            path.touch(mode=0o600)
            path.write_bytes(b64decode(environ[variable], validate=True))
        # I bind to 0.0.0.0 inside the container, but it is only published on the host's loopback, so it stays local.
        config = uvicorn.Config(gateway, host="0.0.0.0", port=8443, workers=1, proxy_headers=False,  # nosec B104
                                access_log=False, ssl_certfile=str(certificate), ssl_keyfile=str(key),
                                limit_concurrency=32, timeout_keep_alive=5)
        config.load()
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
        config.ssl.maximum_version = ssl.TLSVersion.TLSv1_3
        await uvicorn.Server(config).serve()


if __name__ == "__main__":
    asyncio.run(main())
