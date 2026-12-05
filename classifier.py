import json
import os
import re
from datetime import datetime, timezone, timedelta

IST = timezone(timedelta(hours=5, minutes=30))


def _now_ist_iso() -> str:
    return datetime.now(IST).isoformat(timespec="seconds")


def _fallback_classify(description: str) -> dict:
    text = description.lower()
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

    clean_snippet = re.sub(r"\s+", " ", description.strip())[:180]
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


def _call_llm_json(description: str) -> dict | None:
    """Calls Gemini to return structured incident classification and response steps."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None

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
            f"Incident report:\n{description}"
        )

        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
            ),
        )

        raw_text = (response.text or "").strip()
        if not raw_text:
            return None

        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, dict) else None
    except Exception as exc:
        print("LLM error:", type(exc).__name__, exc)
        return None


def analyze_incident(description: str) -> dict:
    if not description or not description.strip():
        return _fallback_classify("Empty or unverified security alert")

    llm_data = _call_llm_json(description)
    if not llm_data:
        return _fallback_classify(description)

    base = _fallback_classify(description)
    severity = llm_data.get("severity", base["severity"])
    if severity not in {"Low", "Medium", "High", "Critical"}:
        severity = base["severity"]

    raw_steps = llm_data.get("steps")
    if isinstance(raw_steps, list) and raw_steps:
        actions = [
            {
                "id": f"ACT-{i + 1}",
                "step": str(s).strip(),
                "done": False,
                "completed_at_ist": None,
            }
            for i, s in enumerate(raw_steps[:6])
            if str(s).strip()
        ]
    else:
        actions = base["actions"]

    return {
        "incident_id": base["incident_id"],
        "title": str(llm_data.get("title") or base["title"]).strip(),
        "severity": severity,
        "category": str(llm_data.get("category") or base["category"]).strip(),
        "summary": str(llm_data.get("summary") or base["summary"]).strip(),
        "created_at_ist": base["created_at_ist"],
        "source": "llm",
        "actions": actions,
        "notes": [],
    }


if __name__ == "__main__":
    sample = "Ransomware alert: files on shared lab drive suddenly renamed with .locked extension"
    print(json.dumps(analyze_incident(sample), indent=2))