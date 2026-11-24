import logging
from os import environ
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException

from app.api.v1.schemas import ApiError, ErrorResponse
from app.deployment import cloud, gateway_trace
from app.modules.audit.service import record
from app.modules.security.body import JsonBody

log = logging.getLogger("securefin.api")
gateway_log = logging.getLogger("uvicorn.error")

MESSAGES = {
    400: ("BAD_REQUEST", "The request could not be processed."),
    401: ("UNAUTHENTICATED", "Sign in to continue."),
    403: ("ACCESS_DENIED", "Access denied."),
    404: ("NOT_FOUND", "The requested resource was not found."),
    405: ("METHOD_NOT_ALLOWED", "This method is not allowed."),
    409: ("CONFLICT", "The request conflicts with the current state."),
    413: ("PAYLOAD_TOO_LARGE", "The request body is too large."),
    415: ("UNSUPPORTED_MEDIA_TYPE", "Send an uncompressed JSON request body."),
    422: ("INVALID_INPUT", "Check the request fields and try again."),
    429: ("RATE_LIMITED", "Too many requests. Try again later."),
    500: ("INTERNAL_ERROR", "The service could not complete the request."),
    503: ("SERVICE_UNAVAILABLE", "The service is temporarily unavailable."),
}


def error_response(request, status, headers=None):
    code, message = MESSAGES.get(status, ("REQUEST_FAILED", "The request could not be completed."))
    request_id = request.state.request_id
    body = ErrorResponse(error=ApiError(code=code, message=message, request_id=request_id))
    response = JSONResponse(body.model_dump(mode="json"), status_code=status, headers=headers)
    response.headers["X-Request-ID"] = str(request_id)
    return response


async def record_denial(request, status):
    database = getattr(request.app.state, "database", None)
    if database is None or not request.scope["path"].startswith("/v1/"):
        return
    operation = getattr(request.scope.get("route"), "name", "unknown")
    denied = (
        status in (401, 403)
        or (status == 400 and operation in ("verify_otp", "confirm_reset"))
        or (status == 404 and operation in ("account_by_id", "revoke_session"))
    )
    if not denied:
        return
    request_id = request.state.request_id
    try:
        async with database.transaction() as session:
            await record(session, request_id, "ACCESS_DENIED", getattr(request.state, "actor_id", None),
                         result="DENIED", operation=operation)
    except SQLAlchemyError as exc:
        log.error("Could not audit denied request %s (%s)", request_id, type(exc).__name__)


def install_errors(app: FastAPI):
    app.add_middleware(JsonBody, reject=error_response)

    @app.middleware("http")
    async def request_id(request: Request, call_next):
        request.state.request_id = uuid4()
        trace = None
        if cloud():
            # Private gateway integrations may include the stage in the origin path.
            stage = "/" + environ["APP_ENV"]
            if request.scope["path"].startswith(stage + "/v1/"):
                request.scope["path"] = request.scope["path"][len(stage):]
                if request.scope.get("raw_path", b"").startswith(stage.encode("ascii") + b"/"):
                    request.scope["raw_path"] = request.scope["raw_path"][len(stage):]
            if request.scope["path"].startswith("/v1/"):
                trace = gateway_trace(request)
        try:
            if cloud() and request.scope["path"].startswith("/v1/") and trace is None:
                response = error_response(request, 403)
            else:
                response = await call_next(request)
        except Exception as exc:  # noqa: BLE001 - redact unexpected failures at the HTTP boundary
            log.error("Request %s failed (%s)", request.state.request_id, type(exc).__name__)
            response = error_response(request, 500)
        response.headers["X-Request-ID"] = str(request.state.request_id)
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.scope["path"].startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store"
        if trace is not None:
            gateway_log.info("Gateway %s request %s HTTP %s", trace, request.state.request_id, response.status_code)
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        return error_response(request, 422)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        await record_denial(request, exc.status_code)
        return error_response(request, exc.status_code, exc.headers)
