"""Prepare local file secrets without replacing existing credentials."""
import csv
import io
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SECRET_NAMES = ("elastic_password", "kibana_password", "security_key", "saved_objects_key", "reporting_key")


def secure_directory(path):
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        identity = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], text=True)
        sid = next(csv.reader(io.StringIO(identity.strip())))[1]
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r",
                        f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
                       check=True, stdout=subprocess.DEVNULL)
    else:
        path.chmod(0o700)


def prepare(base):
    base = Path(base)
    directory = base / "secrets"
    secure_directory(directory)
    for name in SECRET_NAMES:
        path = directory / f"{name}.txt"
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            if not re.fullmatch(r"[a-f0-9]{64}\n?", path.read_text(encoding="utf-8")):
                raise ValueError(f"Invalid existing secret file: {path.name}; no credentials were replaced")
        else:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(secrets.token_hex(32) + "\n")
        if os.name != "nt":
            path.chmod(0o600)
    env = base / ".env"
    if not env.exists():
        # Config contains no secrets. Never replace operator settings.
        shutil.copyfile(base / ".env.example", env)


if __name__ == "__main__":
    prepare(ROOT / "infra" / "local")
    print("Local settings and protected file secrets prepared. Credentials were not printed.")
