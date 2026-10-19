"""Opt-in authenticated TLS smoke test for the local lab only."""
import base64
import json
from pathlib import Path
import ssl
import subprocess
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / "infra" / "local"


def compose(*args):
    return subprocess.run(["docker", "compose", "--env-file", str(LOCAL / ".env"),
                           "-f", str(LOCAL / "compose.yaml"), *args], check=True, capture_output=True)


def main():
    directory = LOCAL / "certs"
    directory.mkdir(exist_ok=True)
    # Only public CA is exported. Private keys remain in the Docker volume.
    compose("cp", "elasticsearch:/usr/share/elasticsearch/config/certs/ca/ca.crt", str(directory / "ca.crt"))
    context = ssl.create_default_context(cafile=str(directory / "ca.crt"))
    password = (LOCAL / "secrets" / "elastic_password.txt").read_text().strip()
    authorization = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()

    def request(path, method="GET", body=None, port=9200):
        payload = None if body is None else json.dumps(body).encode()
        headers = {"Authorization": authorization, "Content-Type": "application/json", "kbn-xsrf": "commandshield-smoke"}
        req = urllib.request.Request(f"https://localhost:{port}{path}", data=payload, headers=headers, method=method)
        with urllib.request.urlopen(req, context=context, timeout=30) as response:
            return json.load(response)

    # Authentication must be required even though ports are bound to loopback.
    try:
        urllib.request.urlopen("https://localhost:9200", context=context, timeout=10)
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise RuntimeError("Unexpected unauthenticated HTTP status") from error
    else:
        raise RuntimeError("Elasticsearch accepted an unauthenticated request")
    license_info = request("/_license")["license"]
    if license_info["type"] != "basic" or license_info["status"] != "active":
        raise RuntimeError("Expected active Basic license")
    health = request("/_cluster/health?wait_for_status=yellow&timeout=30s")
    if health["status"] not in ("yellow", "green") or health.get("timed_out"):
        raise RuntimeError("Cluster not ready")
    status = request("/api/status", port=5601)
    if status["status"]["overall"]["level"] != "available":
        raise RuntimeError("Kibana not available")
    index = "commandshield-smoke-" + uuid.uuid4().hex
    created = False
    try:
        request(f"/{index}", "PUT", {"settings": {"number_of_replicas": 0}})
        created = True
        document = {"@timestamp": "2026-01-01T00:00:00Z", "message": "Synthetic smoke marker", "commandshield": {"synthetic": True}}
        request(f"/{index}/_doc/marker?refresh=wait_for", "PUT", document)
        result = request(f"/{index}/_search", "POST", {"query": {"term": {"commandshield.synthetic": True}}})
        if result["hits"]["total"]["value"] != 1:
            raise RuntimeError("Synthetic round trip failed")
    finally:
        if created:
            # Deletes only the uniquely generated smoke index, never project data.
            request(f"/{index}", "DELETE")
    print("PASS: TLS, authentication required, active Basic license, cluster health, Kibana and synthetic index/search cleanup.")
    print("NOT TESTED: Windows delivery, policies, detection rules, dashboards, outage recovery or teammate access.")


if __name__ == "__main__":
    main()
