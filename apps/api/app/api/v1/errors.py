import logging
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from app.api.v1.schemas import ApiError, ErrorResponse
from app.modules.security.body import JsonBody

log = logging.getLogger("securefin.api")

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


def install_errors(app: FastAPI):
    app.add_middleware(JsonBody, reject=error_response)

    @app.middleware("http")
    async def request_id(request: Request, call_next):
        request.state.request_id = uuid4()
        try:
            response = await call_next(request)
        except Exception as exc:  # noqa: BLE001 - redact unexpected failures at the HTTP boundary
            log.error("Request %s failed (%s)", request.state.request_id, type(exc).__name__)
            response = error_response(request, 500)
        response.headers["X-Request-ID"] = str(request.state.request_id)
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.scope["path"].startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        return error_response(request, 422)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return error_response(request, exc.status_code, exc.headers)
