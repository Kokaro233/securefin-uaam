import hmac
import logging
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException

from app.api.v1.schemas import ApiError, ErrorResponse
from app.deployment import ingress_required, secret, source_ip
from app.integrations.redis.sessions import SessionUnavailable
from app.modules.audit.service import record
from app.modules.security.body import JsonBody

log = logging.getLogger("securefin.api")

MESSAGES = {
    400: ("BAD_REQUEST", "The request could not be processed."),
    401: ("UNAUTHENTICATED", "Sign in to continue."),
    403: ("ACCESS_DENIED", "Access denied."),
    404: ("NOT_FOUND", "The requested resource was not found."),
    405: ("METHOD_NOT_ALLOWED", "This method is not allowed."),
    408: ("REQUEST_TIMEOUT", "The request timed out."),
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
    if status == 401:
        response.headers["WWW-Authenticate"] = "Bearer"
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
    auth = getattr(request.app.state, "auth", None)
    if auth and getattr(request.state, "actor_id", None) is None:
        try:
            await auth.limiter.check("anonymous-audit", source_ip(request), source_ip(request))
        except HTTPException:
            log.warning("Anonymous denial audit aggregated for request %s", request_id)
            return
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
        try:
            denied = False
            if ingress_required() and request.scope["path"].startswith("/v1/"):
                expected = secret("INGRESS_SERVICE_KEY")
                received = request.headers.getlist("x-securefin-service-key")
                if not expected or len(received) != 1 or not hmac.compare_digest(expected, received[0]):
                    denied = True
            response = error_response(request, 403) if denied else await call_next(request)
        except Exception as exc:  # noqa: BLE001 - redact unexpected failures at the HTTP boundary
            log.error("Request %s failed (%s)", request.state.request_id, type(exc).__name__)
            response = error_response(request, 500)
        response.headers["X-Request-ID"] = str(request.state.request_id)
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.scope["path"].startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(SQLAlchemyError)
    async def database_error(request: Request, exc: SQLAlchemyError):
        log.error("Database unavailable for request %s (%s)", request.state.request_id, type(exc).__name__)
        return error_response(request, 503)

    @app.exception_handler(SessionUnavailable)
    async def session_unavailable(request: Request, exc: SessionUnavailable):
        log.warning("Session storage unavailable for request %s", request.state.request_id)
        return error_response(request, 503)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        return error_response(request, 422)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        await record_denial(request, exc.status_code)
        return error_response(request, exc.status_code, exc.headers)
