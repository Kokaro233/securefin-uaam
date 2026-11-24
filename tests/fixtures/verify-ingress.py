import json
import socket
import ssl
from os import environ
from pathlib import Path

import httpx

root = Path(__file__).resolve().parents[2]
context = ssl.create_default_context(cafile=str(root / ".secrets/ingress-ca.pem"))


def handshake(settings, hostname="localhost"):
    with socket.create_connection(("127.0.0.1", 8443), timeout=5) as raw, settings.wrap_socket(raw, server_hostname=hostname) as tls:
        return tls.version()


assert handshake(context) == "TLSv1.3"
old = ssl.create_default_context(cafile=str(root / ".secrets/ingress-ca.pem"))
old.maximum_version = ssl.TLSVersion.TLSv1_2
for settings, name in ((old, "localhost"), (ssl.create_default_context(), "localhost"), (context, "wrong.invalid")):
    try:
        handshake(settings, name)
    except ssl.SSLError:
        pass
    else:
        raise AssertionError("An invalid TLS configuration connected")

responses = []
with httpx.Client(verify=context, trust_env=False, base_url="https://localhost:8443", timeout=10) as client:
    for method, path, data, expected in (
        ("GET", "/health/ready", {}, 200),
        ("GET", "/v1/me", {"headers": {"X-SecureFin-Service-Key": "forged", "X-Real-IP": "8.8.8.8"}}, 401),
        ("POST", "/v1/auth/login/password", {"json": {}}, 422),
        ("POST", "/v1/auth/login/password", {"content": b"x" * 16385, "headers": {"Content-Type": "application/json"}}, 413),
        ("POST", "/v1/auth/login/password", {"content": b"{}", "headers": {"Content-Type": "text/plain"}}, 415),
    ):
        reply = client.request(method, path, **data)
        assert reply.status_code == expected, (path, reply.status_code, reply.text)
        assert reply.headers["cache-control"] == "no-store"
        assert reply.headers["strict-transport-security"] == "max-age=31536000"
        assert reply.headers["x-content-type-options"] == "nosniff"
        if expected >= 400:
            assert reply.json()["error"]["request_id"] == reply.headers["x-request-id"]
        responses.append({"path": path, "status": expected, "request_id": reply.headers["x-request-id"]})
    limited = [client.get("/v1/health/live").status_code for _ in range(61)]
    assert limited[0] == 200 and limited[-1] == 429
    assert set(limited) <= {200, 429}

evidence = {"tls": "TLSv1.3", "tls12_rejected": True, "untrusted_ca_rejected": True,
            "wrong_hostname_rejected": True, "responses": responses,
            "gateway_rate_limit_enforced": True}
Path(environ.get("INGRESS_EVIDENCE", "/private/tmp/securefin-ingress-acceptance.json")).write_text(
    json.dumps(evidence, indent=2) + "\n")
print("HTTPS ingress acceptance passed: certificate, TLS 1.3, errors, body limit and rate limit.")
