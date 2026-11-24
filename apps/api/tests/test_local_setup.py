import stat
import subprocess
import sys
from pathlib import Path
from shutil import copyfile


def test_setup_preserves_existing_keys_and_rejects_loose_permissions(tmp_path):
    source = Path(__file__).resolve().parents[3] / "scripts/prepare_local.py"
    script = tmp_path / "scripts/prepare_local.py"
    script.parent.mkdir()
    copyfile(source, script)

    def run():
        return subprocess.run([sys.executable, str(script)], capture_output=True, text=True, check=False)

    missing = run()
    assert missing.returncode != 0 and "Copy .env.example" in missing.stderr
    (tmp_path / ".env").write_text("EMAILJS_SERVICE_ID=fixture-only\n")
    assert run().returncode == 0
    config, key = tmp_path / ".env.runtime", tmp_path / ".secrets/session.pem"
    originals = config.read_bytes(), key.read_bytes()
    for path in (config, key):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key.parent.stat().st_mode) == 0o700
    repeated = run()
    assert repeated.returncode != 0 and "retained" in repeated.stderr
    assert (config.read_bytes(), key.read_bytes()) == originals
    config.chmod(0o644)
    insecure = run()
    assert insecure.returncode != 0 and "permissions" in insecure.stderr
    assert (config.read_bytes(), key.read_bytes()) == originals
    config.chmod(0o600)
