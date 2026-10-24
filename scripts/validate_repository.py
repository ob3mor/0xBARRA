"""Static guardrails for the project contracts and secure Compose defaults."""
import json
from pathlib import Path
import re
import subprocess
import yaml

ROOT = Path(__file__).resolve().parents[1]


def validate_tasks(tasks):
    by_id = {task["id"]: task for task in tasks}
    if len(by_id) != len(tasks):
        raise ValueError("Duplicate task IDs")
    visited, active = set(), set()

    def visit(task_id):
        if task_id not in by_id:
            raise ValueError(f"Unknown dependency: {task_id}")
        if task_id in active:
            raise ValueError("Dependency cycle")
        if task_id in visited:
            return
        task = by_id[task_id]
        if task["priority"] not in ("P0", "P1", "P2"):
            raise ValueError("Invalid task priority")
        active.add(task_id)
        for dependency in task["dependencies"]:
            visit(dependency)
        active.remove(task_id)
        visited.add(task_id)

    for task_id in by_id:
        visit(task_id)


def validate_compose(config):
    services = config["services"]
    es, kibana = services["elasticsearch"], services["kibana"]
    for service in (es, kibana):
        if any(not p.startswith("127.0.0.1:") for p in service["ports"]):
            raise ValueError("Non-loopback published port")
        if "${STACK_VERSION:" not in service["image"]:
            raise ValueError("Unpinned or mismatched image version source")
    env = es["environment"]
    if env.get("xpack.license.self_generated.type") != "basic":
        raise ValueError("License must be Basic")
    for field in ("xpack.security.enabled", "xpack.security.http.ssl.enabled", "xpack.security.transport.ssl.enabled"):
        if env.get(field) != "true":
            raise ValueError(f"Required security setting: {field}")
    if kibana["environment"].get("SERVER_SSL_ENABLED") != "true":
        raise ValueError("Kibana TLS required")
    if "ELASTIC_PASSWORD" in env or "ELASTICSEARCH_PASSWORD" in kibana["environment"]:
        raise ValueError("Inline password must not appear in Compose")
    for definition in config["secrets"].values():
        if not definition["file"].startswith("./secrets/"):
            raise ValueError("Secret outside local secret directory")
    for name in ("elasticsearch", "credentials", "kibana"):
        if services[name].get("secrets"):
            raise ValueError("Non-root consumers must use staged runtime secrets, not host file mounts")
        if "runtime_secrets:/run/commandshield-secrets:ro" not in services[name]["volumes"]:
            raise ValueError("Missing read-only runtime secret volume")
    if services["certificates"].get("user") != "0":
        raise ValueError("Secret staging requires root in the isolated setup container")


def scan_tracked_files():
    patterns = [r"gh[pousr]_[A-Za-z0-9]{20,}", r"github_pat_[A-Za-z0-9_]{30,}",
                r"AKIA[A-Z0-9]{16}", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"]
    files = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT, text=True).splitlines()
    for filename in files:
        path = Path(filename)
        if path.name.startswith(".env") and path.name != ".env.example":
            raise ValueError(f"Environment file selected for Git: {filename}")
        if "secrets" in path.parts or path.suffix in (".key", ".pem", ".p12", ".pfx", ".evtx"):
            raise ValueError(f"Sensitive artifact selected for Git: {filename}")
        text = (ROOT / path).read_text(encoding="utf-8", errors="replace")
        if any(re.search(pattern, text) for pattern in patterns):
            raise ValueError(f"Possible credential in {filename}; inspect privately")


if __name__ == "__main__":
    validate_compose(yaml.safe_load((ROOT / "infra/local/compose.yaml").read_text()))
    validate_tasks(json.loads((ROOT / ".github/project/tasks.json").read_text()))
    scan_tracked_files()
    print("PASS: static Compose security defaults, task dependency graph and tracked-file secret patterns.")
    print("This is a limited pattern scan, not a guarantee that all secrets are absent.")
