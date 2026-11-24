import os
import stat
import tempfile
from base64 import b64encode
from pathlib import Path
from secrets import token_hex

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

root = Path(__file__).resolve().parents[1]
folder = root / ".secrets"
folder.mkdir(mode=0o700, exist_ok=True)

def check_private(path, *, directory=False):
    info = path.lstat()
    expected_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not expected_type or path.is_symlink() or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise SystemExit("Restrict local secret permissions before continuing")

check_private(folder, directory=True)
keyfile = folder / "session.pem"
if not keyfile.exists():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with os.fdopen(os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    keyfile.chmod(0o600)

check_private(keyfile)
target = root / ".env.runtime"
if target.exists() or target.is_symlink():
    check_private(target)
    raise SystemExit("Existing local configuration retained")
mail = {}
source = root / ".env"
if not source.exists():
    raise SystemExit("Copy .env.example to .env and configure EmailJS before preparing the local environment")
for line in source.read_text().splitlines():
    name, sep, value = line.partition("=")
    if sep and name.startswith("EMAILJS_"):
        mail[name] = value
values = {
    "POSTGRES_PASSWORD": token_hex(24), "API_DB_PASSWORD": token_hex(24),
    "AUDIT_DB_PASSWORD": token_hex(24), "MIGRATION_DB_PASSWORD": token_hex(24),
    "MAINTENANCE_DB_PASSWORD": token_hex(24),
    "AUTH_TOKEN_KEY": token_hex(32), "MFA_LOCAL_KEY": token_hex(32),
    "MFA_RECOVERY_KEY": token_hex(32), "REDIS_PASSWORD": token_hex(24),
    "SESSION_PRIVATE_KEY_B64": b64encode(keyfile.read_bytes()).decode("ascii"), **mail,
}
fd, temporary = tempfile.mkstemp(prefix=".runtime-", dir=folder)
try:
    with os.fdopen(fd, "w") as stream:
        for name, value in values.items():
            stream.write(name + "=" + value + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.link(temporary, target)
finally:
    os.unlink(temporary)
target.chmod(0o600)
print("Local configuration prepared")
