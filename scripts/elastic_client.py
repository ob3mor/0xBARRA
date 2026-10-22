"""Loopback-only verified-TLS client; API response bodies never enter exceptions."""
import base64
import json
from pathlib import Path
import ssl
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


class ApiError(RuntimeError):
    def __init__(self, status):
        self.status = status
        super().__init__(f'Elastic/Kibana API returned HTTP {status}')


class Client:
    def __init__(self, authorization, ca=None, prefix=''):
        self.authorization = authorization
        self.context = ssl.create_default_context(cafile=str(ca or ROOT / 'infra/local/certs/ca.crt'))
        self.prefix = prefix

    @classmethod
    def admin(cls):
        password = (ROOT / 'infra/local/secrets/elastic_password.txt').read_text().strip()
        return cls('Basic ' + base64.b64encode(f'elastic:{password}'.encode()).decode())

    def as_user(self, username, password):
        client = object.__new__(Client)
        client.authorization = 'Basic ' + base64.b64encode(f'{username}:{password}'.encode()).decode()
        client.context, client.prefix = self.context, self.prefix
        return client

    def request(self, path, method='GET', body=None, kibana=False, raw=False, headers=None):
        if not path.startswith('/') or path.startswith('//'):
            raise ValueError('Expected an absolute local API path')
        payload = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
        request_headers = {'Authorization': self.authorization, 'Content-Type': 'application/json', 'kbn-xsrf': 'commandshield-lab'}
        request_headers.update(headers or {})
        req = urllib.request.Request(f'https://localhost:{5601 if kibana else 9200}{self.prefix if kibana else ""}{path}',
                                     data=payload, headers=request_headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self.context, timeout=60) as response:
                data = response.read()
                return data if raw else json.loads(data) if data else None
        except urllib.error.HTTPError as error:
            raise ApiError(error.code) from None


def multipart_file(data, name='objects.ndjson'):
    # Fixed controlled filename, fresh random boundary, no shell or remote file reads.
    import uuid
    boundary = 'CommandShield' + uuid.uuid4().hex
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
            'Content-Type: application/ndjson\r\n\r\n').encode() + data + f'\r\n--{boundary}--\r\n'.encode()
    return body, {'Content-Type': f'multipart/form-data; boundary={boundary}'}
