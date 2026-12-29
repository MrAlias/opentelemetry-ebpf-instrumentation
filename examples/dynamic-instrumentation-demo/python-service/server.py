# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import recommendations


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/healthz":
            self.send_response(204)
            self.end_headers()
            return
        if url.path != "/recommendations":
            self.send_error(404)
            return
        query = parse_qs(url.query)
        try:
            sku = query["sku"][0]
            limit = int(query.get("limit", ["2"])[0])
        except (KeyError, ValueError):
            self.send_error(400)
            return
        self.respond({"recommendations": recommendations.recommend(sku, limit)})

    def respond(self, content):
        body = json.dumps(content).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "18089"))
    print(f"Python recommendations service listening on {port}", flush=True)
    ThreadingHTTPServer(("", port), Handler).serve_forever()
