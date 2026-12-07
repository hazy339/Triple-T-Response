import json
import os
import re
import time
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))

_SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"), "[REDACTED_EMAIL]"),
    (re.compile(r"(?<!\w)(?:\+?\d[\d\s\-]{7,}\d)(?!\w)"), "[REDACTED_PHONE]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IP]"),
    (
        re.compile(r"\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z\-_]{20,}|AQ\.[0-9A-Za-z\-_]{20,})\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|bearer)\b\s*[:=]\s*\S+"),
        r"\1=[REDACTED]",
    ),
]


def redact_sensitive_text(text: str) -> str:
    """Masks emails, phone numbers, IPv4 addresses, API keys, and secret assignments."""
    if not text:
        return ""
    cleaned = text
    for pattern, replacement in _SENSITIVE_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def _now_ist_iso() -> str:
    return datetime.now(IST).isoformat(timespec="seconds")


def _fallback_classify(description: str, anonymize: bool = True) -> dict:
    source_text = redact_sensitive_text(description) if anonymize else description
    text = source_text.lower()
    inc_id = "INC-" + datetime.now(IST).strftime("%Y%m%d-%H%M%S")

    if any(k in text for k in ["ransomware", "encrypted", "locked files", "ransom"]):
        category = "Ransomware"
        severity = "Critical"
        steps = [
            "Disconnect affected hosts from Wi-Fi and Ethernet immediately",
            "Preserve volatile memory, active process list, and ransom note",
            "Disable compromised accounts and revoke active session tokens",
            "Restore clean files from verified offline/immutable backups",
        ]
    elif any(k in text for k in ["phish", "credential", "login", "otp", "password"]):
        category = "Phishing / Credential Compromise"
        severity = "High"
        steps = [
            "Force password reset and revoke sessions for affected accounts",
            "Block sender domain, malicious URLs, and reported sender addresses",
            "Check email forwarding rules and recent OAuth/app authorizations",
            "Notify affected users and monitor for anomalous sign-ins",
        ]
    elif any(k in text for k in ["api key", "leak", "exposed", "s3", "bucket", "dump", "exfil"]):
        category = "Data Leak / Exposed Secret"
        severity = "High"
        steps = [
            "Revoke and rotate exposed API keys, tokens, or credentials immediately",
            "Restrict public access or revoke unauthorized storage/database permissions",
            "Inspect access logs to identify what data may have been read or copied",
            "Record affected systems and prepare incident/compliance notification",
        ]
    else:
        category = "Unauthorized Access / Anomaly"
        severity = "Medium"
        steps = [
            "Isolate or restrict access to the suspicious host or service",
            "Capture relevant logs, source IPs, and exact event timestamps",
            "Rotate credentials or keys tied to the affected account/service",
            "Verify system integrity before returning service to normal operation",
        ]

    clean_snippet = re.sub(r"\s+", " ", source_text.strip())[:180]
    actions = [
        {
            "id": f"ACT-{i + 1}",
            "step": step,
            "done": False,
            "completed_at_ist": None,
        }
        for i, step in enumerate(steps)
    ]

    return {
        "incident_id": inc_id,
        "title": clean_snippet or "Reported Security Incident",
        "severity": severity,
        "category": category,
        "summary": f"Classified as {category} ({severity}) based on reported telemetry: {clean_snippet}",
        "created_at_ist": _now_ist_iso(),
        "source": "rule_fallback",
        "actions": actions,
        "notes": [],
    }


def _call_llm_json(description: str, anonymize: bool = True) -> dict | None:
    """Calls Gemini to return structured incident classification and response steps."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None

    prompt_input = redact_sensitive_text(description) if anonymize else description

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        prompt = (
            "You are a cybersecurity incident response assistant. "
            "Analyze the reported security incident and return ONLY valid JSON with keys: "
            "'title' (short string), "
            "'severity' (one of: Low, Medium, High, Critical), "
            "'category' (short string), "
            "'summary' (2-3 sentence overview), and "
            "'steps' (array of 4-5 concrete, prioritized response actions).\n\n"
            f"Incident report:\n{prompt_input}"
        )

        response = None
        for attempt in range(3):
            try:
                response = client.models.generate_content(
                    model="gemini-3.5-flash-lite",
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                    ),
                )
                break
            except Exception as exc:
                msg = str(exc)
                if ("503" in msg or "UNAVAILABLE" in msg) and attempt < 2:
                    time.sleep(1 + attempt)
                    continue
                raise

        raw_text = (response.text or "").strip() if response else ""
        if not raw_text:
            return None

        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text, flags=re.IGNORECASE).strip()
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        print("LLM error:", type(exc).__name__, exc)
        return None


def analyze_incident(description: str, anonymize: bool = True, allow_llm: bool = True) -> dict:
    if not description or not description.strip():
        return _fallback_classify("Empty or unverified security alert", anonymize=anonymize)

    llm_data = _call_llm_json(description, anonymize=anonymize) if allow_llm else None
    if not llm_data:
        return _fallback_classify(description, anonymize=anonymize)

    base = _fallback_classify(description, anonymize=anonymize)
    severity = llm_data.get("severity", base["severity"])
    if severity not in {"Low", "Medium", "High", "Critical"}:
        severity = base["severity"]

    raw_steps = llm_data.get("steps")
    if isinstance(raw_steps, list) and raw_steps:
        actions = [
            {
                "id": f"ACT-{i + 1}",
                "step": redact_sensitive_text(str(s).strip()) if anonymize else str(s).strip(),
                "done": False,
                "completed_at_ist": None,
            }
            for i, s in enumerate(raw_steps[:6])
            if str(s).strip()
        ]
    else:
        actions = base["actions"]

    title = str(llm_data.get("title") or base["title"]).strip()
    category = str(llm_data.get("category") or base["category"]).strip()
    summary = str(llm_data.get("summary") or base["summary"]).strip()
    if anonymize:
        title = redact_sensitive_text(title)
        category = redact_sensitive_text(category)
        summary = redact_sensitive_text(summary)

    return {
        "incident_id": base["incident_id"],
        "title": title,
        "severity": severity,
        "category": category,
        "summary": summary,
        "created_at_ist": base["created_at_ist"],
        "source": "llm",
        "actions": actions,
        "notes": [],
    }


if __name__ == "__main__":
    sample = "Ransomware alert: files on shared lab drive suddenly renamed with .locked extension"
    print(json.dumps(analyze_incident(sample), indent=2))