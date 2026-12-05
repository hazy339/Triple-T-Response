from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from classifier import analyze_incident
from report_export import export_incident_report

HTML_FILE = Path(__file__).with_name("index.html")


class WarRoomHandler(BaseHTTPRequestHandler):
    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path in {"/", "/index.html"}:
            html = HTML_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
        else:
            self.send_error(404, "Not Found")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        data = json.loads(raw)

        if self.path == "/api/triage":
            result = analyze_incident(data.get("description", ""))
            result.setdefault("victim", "Reported Endpoint / User")
            result.setdefault("cause", f"Detected {result.get('category', 'Security')} indicator")
            result.setdefault("perpetrator", "Unverified Threat Actor")
            self._send_json(result)
        elif self.path == "/api/export":
            md_report, sha256_hash = export_incident_report(data)
            self._send_json({"markdown": md_report, "sha256": sha256_hash})
        else:
            self.send_error(404, "Not Found")


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), WarRoomHandler)
    print("War Room live at http://127.0.0.1:8000")
    server.serve_forever()