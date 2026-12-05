import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from classifier import analyze_incident, redact_sensitive_text
from report_export import export_incident_report

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"
MAX_BODY_BYTES = 32_768  # 32 KB
ACCESS_TOKEN = os.getenv("WARROOM_ACCESS_TOKEN", "").strip()

host = os.getenv("WARROOM_HOST", "0.0.0.0")
port = int(os.getenv("PORT", os.getenv("WARROOM_PORT", "8000")))

class WarRoomHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        # Avoid logging full query strings or sensitive request bodies to stdout
        print(f"[HTTP] {self.address_string()} - {format % args}")

    def _set_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")

    def _send_bytes(self, body: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._set_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(body, "application/json; charset=utf-8", status=status)

    def _authorized(self) -> bool:
        if not ACCESS_TOKEN:
            return True
        provided = self.headers.get("X-WarRoom-Token", "").strip()
        return bool(provided) and hmac.compare_digest(provided, ACCESS_TOKEN)

    def _read_json_body(self) -> tuple[dict | None, str | None, int]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, "Invalid Content-Length header", 400

        if length <= 0:
            return None, "Request body is required", 400
        if length > MAX_BODY_BYTES:
            return None, "Payload exceeds maximum allowed size", 413

        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, "Malformed JSON payload", 400

        if not isinstance(data, dict):
            return None, "JSON body must be an object", 400
        return data, None, 200

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            if not INDEX_FILE.exists():
                self._send_json({"error": "Frontend file not found"}, status=404)
                return
            html_bytes = INDEX_FILE.read_bytes()
            self._send_bytes(html_bytes, "text/html; charset=utf-8", status=200)
            return

        if path == "/health":
            self._send_json({"status": "ok"}, status=200)
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/api/triage", "/api/export") and not self._authorized():
            self._send_json({"error": "Unauthorized"}, status=401)
            return

        payload, err, status = self._read_json_body()
        if err:
            self._send_json({"error": err}, status=status)
            return

        try:
            if path == "/api/triage":
                description = str(payload.get("description") or "").strip()
                anonymize = bool(payload.get("anonymize", True))
                if not description:
                    self._send_json({"error": "description is required"}, status=400)
                    return
                incident = analyze_incident(description[:4000], anonymize=anonymize)
                self._send_json(incident, status=200)
                return

            if path == "/api/export":
                incident = payload.get("incident") if isinstance(payload.get("incident"), dict) else payload
                anonymize = bool(payload.get("anonymize", True))
                sanitized_incident = dict(incident)
                if anonymize:
                    for key in ("title", "summary", "victim", "perpetrator", "cause"):
                        if isinstance(sanitized_incident.get(key), str):
                            sanitized_incident[key] = redact_sensitive_text(sanitized_incident[key])
                    if isinstance(sanitized_incident.get("notes"), list):
                        sanitized_incident["notes"] = [
                            redact_sensitive_text(str(n)) for n in sanitized_incident["notes"]
                        ]

                report_md, sha256_hash = export_incident_report(sanitized_incident)
                self._send_json(
                    {
                        "report_md": report_md,
                        "sha256": sha256_hash,
                        "anonymized": anonymize,
                    },
                    status=200,
                )
                return

            self._send_json({"error": "Endpoint not found"}, status=404)
        except Exception:
            self._send_json({"error": "Internal server error"}, status=500)


if __name__ == "__main__":
    host = os.getenv("WARROOM_HOST", "127.0.0.1")
    port = int(os.getenv("WARROOM_PORT", "8000"))
    server = ThreadingHTTPServer((host, port), WarRoomHandler)
    print(f"War Room listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down War Room server...")
    finally:
        server.server_close()