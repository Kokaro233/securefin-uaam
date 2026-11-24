import sys
from os import O_CREAT, O_NOFOLLOW, O_TRUNC, O_WRONLY, fdopen, getuid
from os import open as open_file
from pathlib import Path
from stat import S_ISDIR
from tempfile import gettempdir
from time import time


def directory():
    path = Path(gettempdir()) / f"securefin-workers-{getuid()}"
    path.mkdir(mode=0o700, exist_ok=True)
    status = path.lstat()
    if not S_ISDIR(status.st_mode) or status.st_uid != getuid() or status.st_mode & 0o077:
        raise ValueError("Worker health directory must be private")
    return path


def heartbeat(worker):
    path = directory() / worker
    with fdopen(open_file(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600), "w") as file:
        file.write(str(time()))


def healthy(worker):
    try:
        age = time() - float((directory() / worker).read_text())
        return 0 <= age < 120
    except (OSError, ValueError):
        return False


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("audit", "mail"):
        raise SystemExit(1)
    raise SystemExit(0 if healthy(sys.argv[1]) else 1)
