import argparse
from base64 import b64encode
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from os import open as open_file
from pathlib import Path
from secrets import token_urlsafe
from tempfile import NamedTemporaryFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("--renew-local-certificate", action="store_true")
parser.add_argument("--server-name", help="extra gateway hostname used inside a server deployment")
options = parser.parse_args()
output = root / ".env.ingress"
trust = root / ".secrets" / "ingress-ca.pem"
if (output.exists() or trust.exists()) and not options.renew_local_certificate:
    raise SystemExit("Existing ingress configuration preserved")
existing = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
trust.parent.mkdir(mode=0o700, exist_ok=True)
now = datetime.now(UTC)
authority, key = (rsa.generate_private_key(public_exponent=65537, key_size=3072) for _ in range(2))
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureFin local acceptance CA")])
ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(authority.public_key())
      .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
      .not_valid_after(now + timedelta(days=30)).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
      .add_extension(x509.SubjectKeyIdentifier.from_public_key(authority.public_key()), critical=False)
      .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(authority.public_key()), critical=False)
      .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
      .sign(authority, hashes.SHA256()))
cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=30 if options.server_name else 7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(authority.public_key()), critical=False)
        .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ip_address("127.0.0.1")),
                                                        *([x509.DNSName(options.server_name)] if options.server_name else [])]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False).sign(authority, hashes.SHA256()))
values = {"INGRESS_SERVICE_KEY": existing.get("INGRESS_SERVICE_KEY") or token_urlsafe(32),
          "INGRESS_CERT_B64": b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode(),
          "INGRESS_PRIVATE_KEY_B64": b64encode(key.private_bytes(serialization.Encoding.PEM,
              serialization.PrivateFormat.PKCS8, serialization.NoEncryption())).decode()}
# I use exclusive creation so existing credentials are never overwritten, and I never save the local CA private key.
for path, content in ((output, "".join(name + "=" + value + "\n" for name, value in values.items())),
                      (trust, ca.public_bytes(serialization.Encoding.PEM).decode())):
    if options.renew_local_certificate:
        with NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
            file.write(content)
            temporary = Path(file.name)
        temporary.replace(path)
    else:
        with open(path, "x", opener=lambda target, flags: open_file(target, flags, 0o600)) as file:
            file.write(content)
print("Local ingress configured; verify HTTPS with .secrets/ingress-ca.pem. No system trust settings changed.")
