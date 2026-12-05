"""Tiny demo service used by scripts/quickstart_azure.py (clean: passes the security gates)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests

STATUS_URL = os.environ.get("STATUS_URL", "https://status.dev.azure.com/_apis/status/health")


def greeting(name: str) -> dict:
    return {"message": f"Hello, {name or 'world'}!"}


def upstream_status() -> int:
    return requests.get(STATUS_URL, timeout=5).status_code


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = json.dumps(greeting(self.path.strip("/"))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
