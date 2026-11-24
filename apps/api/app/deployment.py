from os import environ
from pathlib import Path


def deployed():
    return environ.get("APP_ENV") in ("staging", "production")


def secret(name):
    value, path = environ.get(name), environ.get(name + "_FILE")
    if value and path:
        raise ValueError(f"Configure only one source for {name}")
    return Path(path).read_text().strip() if path else value
