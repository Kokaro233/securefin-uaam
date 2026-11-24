import re
from os import environ

TRACE = re.compile(r"[A-Za-z0-9_+/=-]{4,100}")


def cloud():
    return environ.get("APP_ENV") in ("staging", "production")


def gateway_trace(request):
    values = request.headers.getlist("x-securefin-gateway-id")
    if len(values) == 1 and TRACE.fullmatch(values[0]):
        return values[0]
    return None


def source_ip(request):
    if cloud():
        values = request.headers.getlist("x-securefin-gateway-source")
        return values[0] if len(values) == 1 else "unknown"
    return request.client.host if request.client else "unknown"
