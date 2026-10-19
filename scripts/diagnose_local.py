"""Bounded lab diagnostics with known local secret values removed."""
from pathlib import Path
import subprocess

LOCAL = Path(__file__).resolve().parents[1] / "infra/local"
command = ["docker", "compose", "--env-file", str(LOCAL / ".env"), "-f", str(LOCAL / "compose.yaml")]
secret_values = [p.read_text().strip() for p in (LOCAL / "secrets").glob("*.txt")]


def redact(text):
    for secret in secret_values:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


if __name__ == "__main__":
    for args in (("ps", "-a"), ("logs", "--no-color", "--tail", "80")):
        result = subprocess.run(command + list(args), capture_output=True, text=True, timeout=30)
        print(redact(result.stdout + result.stderr)[-24000:])
