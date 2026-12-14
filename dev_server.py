from http.server import SimpleHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "api"))
from audit import handler as AuditHandler  # noqa: E402


class LocalDevHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/audit"):
            AuditHandler.do_GET(self)
            return
        super().do_GET()

    def _send_json(self, status, payload):
        AuditHandler._send_json(self, status, payload)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8770"))
    print(f"PyAudit local dev server running at http://127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), LocalDevHandler).serve_forever()
