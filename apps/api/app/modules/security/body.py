from time import monotonic

from anyio import fail_after
from starlette.datastructures import Headers
from starlette.requests import Request

MAX_BODY = 16 * 1024


class JsonBody:
    def __init__(self, app, reject):
        self.app = app
        self.reject = reject

    async def __call__(self, scope, receive, send):
        if (scope["type"] != "http" or not scope["path"].startswith("/v1/")
                or scope["method"] not in ("POST", "PUT", "PATCH", "DELETE")):
            await self.app(scope, receive, send)
            return

        async def fail(status):
            await self.reject(Request(scope), status)(scope, receive, send)

        headers = Headers(scope=scope)
        lengths = headers.getlist("content-length")
        length = None
        if lengths:
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
                await fail(400)
                return
            digits = lengths[0].lstrip("0") or "0"
            if len(digits) > len(str(MAX_BODY)) or int(digits) > MAX_BODY:
                await fail(413)
                return
            length = int(digits)

        types = headers.getlist("content-type")
        encodings = headers.getlist("content-encoding")
        json_body = len(types) == 1 and types[0].split(";", 1)[0].strip().lower() == "application/json"
        plain_body = not encodings or len(encodings) == 1 and encodings[0].lower() == "identity"
        supported = json_body and plain_body
        if length and not supported:
            await fail(415)
            return

        body = bytearray()
        deadline = monotonic() + 10
        while True:
            try:
                with fail_after(max(0, deadline - monotonic())):
                    message = await receive()
            except TimeoutError:
                await fail(408)
                return
            if message["type"] == "http.disconnect":
                await fail(400)
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > MAX_BODY:
                await fail(413)
                return
            if chunk and not supported:
                await fail(415)
                return
            body.extend(chunk)
            if not message.get("more_body"):
                break

        if length is not None and len(body) != length:
            await fail(400)
            return

        async def replay():
            nonlocal body
            if body is None:
                return await receive()
            message = {"type": "http.request", "body": bytes(body), "more_body": False}
            body = None
            return message

        await self.app(scope, replay, send)
