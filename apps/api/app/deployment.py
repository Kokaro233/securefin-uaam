from os import environ
from pathlib import Path


def deployed():
    value = environ.get("APP_ENV", "local")
    if value not in ("local", "test", "staging", "production"):
        raise ValueError("Invalid APP_ENV")
    return value in ("staging", "production")


def ingress_required():
    value = environ.get("REQUIRE_INGRESS", "false")
    if value not in ("true", "false"):
        raise ValueError("REQUIRE_INGRESS must be true or false")
    return deployed() or value == "true"


def secret(name):
    value, path = environ.get(name), environ.get(name + "_FILE")
    if value and path:
        raise ValueError(f"Configure only one source for {name}")
    return Path(path).read_text().strip() if path else value


def source_ip(request):
    from ipaddress import ip_address, ip_network

    peer = request.client.host if request.client else "unknown"
    try:
        address = ip_address(peer)
        networks = [ip_network(value.strip()) for value in environ.get("TRUSTED_PROXY_CIDRS", "").split(",") if value.strip()]
        if any(address in network for network in networks):
            values = request.headers.getlist("x-real-ip")
            if len(values) == 1:
                return str(ip_address(values[0]))
        return str(address)
    except ValueError:
        return "unknown"


def validate_proxy_networks():
    from ipaddress import ip_network

    for value in environ.get("TRUSTED_PROXY_CIDRS", "").split(","):
        if value.strip():
            network = ip_network(value.strip())
            if network.prefixlen == 0:
                raise ValueError("TRUSTED_PROXY_CIDRS cannot trust every address")
