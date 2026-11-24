from base64 import b64encode
from pathlib import Path
from secrets import token_hex

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

root = Path(__file__).resolve().parents[1]
folder = root / ".secrets"
folder.mkdir(mode=0o700, exist_ok=True)
keyfile = folder / "session.pem"
if not keyfile.exists():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with keyfile.open("xb") as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    keyfile.chmod(0o600)

target = root / ".env.runtime"
if target.exists():
    raise SystemExit("Existing local configuration retained")
mail = {}
for line in (root / ".env").read_text().splitlines():
    name, sep, value = line.partition("=")
    if sep and name.startswith("EMAILJS_"):
        mail[name] = value
values = {
    "POSTGRES_PASSWORD": token_hex(24), "API_DB_PASSWORD": token_hex(24),
    "AUDIT_DB_PASSWORD": token_hex(24), "MIGRATION_DB_PASSWORD": token_hex(24),
    "AUTH_TOKEN_KEY": token_hex(32), "MFA_LOCAL_KEY": token_hex(32),
    "MFA_RECOVERY_KEY": token_hex(32), "REDIS_PASSWORD": token_hex(24),
    "SESSION_PRIVATE_KEY_B64": b64encode(keyfile.read_bytes()).decode("ascii"), **mail,
}
with target.open("x") as stream:
    for name, value in values.items():
        stream.write(name + "=" + value + "\n")
target.chmod(0o600)
print("Local configuration prepared")
