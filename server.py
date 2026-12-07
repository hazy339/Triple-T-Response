import hmac
import json
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from classifier import analyze_incident, redact_sensitive_text
from report_export import export_incident_report

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"
MAX_BODY_BYTES = 32_768  # 32 KB
ACCESS_TOKEN = os.getenv("WARROOM_ACCESS_TOKEN", "").strip()

# Configurable usage caps (override via environment variables on Render/Fly.io)
WINDOW_SECONDS = int(os.getenv("RATE_WINDOW_SECONDS", "60"))
MAX_PER_IP_PER_WINDOW = int(os.getenv("MAX_PER_IP_PER_WINDOW", "10"))
MAX_PER_IP_PER_DAY = int(os.getenv("MAX_PER_IP_PER_DAY", "25"))
MAX_GLOBAL_LLM_PER_DAY = int(os.getenv("MAX_GLOBAL_LLM_PER_DAY", "150"))

IST = timezone(timedelta(hours=5, minutes=30))
_USAGE_LOCK = threading.Lock()
_IP_WINDOW_HITS: dict[str, deque[float]] = defaultdict(deque)
_IP_DAILY_HITS: dict[tuple[str, str], int] = defaultdict(int)
_GLOBAL_LLM_DAILY: dict[str, int] = defaultdict(int)


def _today_ist() -> str:
    return datetime.now(IST).strftime("%Y-%m-%d")


def _check_and_record_quota(client_ip: str) -> tuple[bool, int, bool]:
    """
    Returns (allowed, retry_after_seconds, allow_llm).
    Enforces per-IP burst + daily limits, and caps total daily LLM calls.
    """
    now = time.monotonic()
    day_key = _today_ist()

    with _USAGE_LOCK:
        # 1. Sliding window per IP
        hits = _IP_WINDOW_HITS[client_ip]
        while hits and (now - hits[0]) > WINDOW_SECONDS:
            hits.popleft()

        if len(hits) >= MAX_PER_IP_PER_WINDOW:
            retry_after = max(1, int(WINDOW_SECONDS - (now - hits[0])))
            return False, retry_after, False

        # 2. Daily cap per IP
        ip_day_key = (day_key, client_ip)
        if _IP_DAILY_HITS[ip_day_key] >= MAX_PER_IP_PER_DAY:
            return False, 3600, False

        hits.append(now)
        _IP_DAILY_HITS[ip_day_key] += 1

        # 3. Global daily LLM call cap (falls back to rule_fallback if exceeded)
        if _GLOBAL_LLM_DAILY[day_key] < MAX_GLOBAL_LLM_PER_DAY:
            _GLOBAL_LLM_DAILY[day_key] += 1
            allow_llm = True
        else:
            allow_llm = False

        return True, 0, allow_llm


class WarRoomHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        print(f"[HTTP] {self._client_ip()} - {format % args}")

    def _client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "").strip()
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0]

    def _set_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")

    def _send_bytes(
        self,
        body: bytes,
        content_type: str,
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._set_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        payload: dict,
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(body, "application/json; charset=utf-8", status=status, extra_headers=extra_headers)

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
            self._send_bytes(INDEX_FILE.read_bytes(), "text/html; charset=utf-8", status=200)
            return

        if path == "/health":
            with _USAGE_LOCK:
                used_today = _GLOBAL_LLM_DAILY[_today_ist()]
            self._send_json(
                {
                    "status": "ok",
                    "llm_quota_remaining_today": max(0, MAX_GLOBAL_LLM_PER_DAY - used_today),
                },
                status=200,
            )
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
                allowed, retry_after, allow_llm = _check_and_record_quota(self._client_ip())
                if not allowed:
                    self._send_json(
                        {"error": "API usage cap reached. Please try again later."},
                        status=429,
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                    return

                description = str(payload.get("description") or "").strip()
                anonymize = bool(payload.get("anonymize", True))
                if not description:
                    self._send_json({"error": "description is required"}, status=400)
                    return

                incident = analyze_incident(description[:4000], anonymize=anonymize, allow_llm=allow_llm)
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
    host = os.getenv("WARROOM_HOST", "0.0.0.0")
    port = int(os.getenv("PORT", os.getenv("WARROOM_PORT", "8000")))
    server = ThreadingHTTPServer((host, port), WarRoomHandler)
    print(f"War Room listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down War Room server...")
    finally:
        server.server_close()