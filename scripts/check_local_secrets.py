import json
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
values = {}
for filename in (".env", ".env.runtime", ".env.b2", ".env.ingress"):
    path = root / filename
    if not path.is_file():
        continue
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        value = value.strip().strip("\"'")
        if (len(value) >= 16 and any(word in name.upper() for word in ("KEY", "TOKEN", "PASSWORD", "SECRET"))
                and "PUBLIC" not in name.upper()):
            values[name] = value.encode()
files = subprocess.check_output(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root).split(b"\0")
findings = []
for name in set(files):
    if not name:
        continue
    path = root / name.decode()
    if not path.is_file() or path.is_symlink():
        continue
    content = path.read_bytes()
    findings.extend({"file": name.decode(), "variable": key} for key, value in values.items() if value in content)
print(json.dumps({"local_credential_matches": findings, "files_checked": len(set(files)) - 1,
                  "scope": "current tracked and non-ignored files; exact configured credential values"}))
raise SystemExit(bool(findings))
