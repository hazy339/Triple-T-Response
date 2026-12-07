import hashlib
import json
from typing import Any
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

try:
    IST = ZoneInfo("Asia/Kolkata")
except ZoneInfoNotFoundError:
    IST = timezone(timedelta(hours=5, minutes=30))


def _now_ist_str() -> str:
    return datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S IST")


def _ensure_defaults(incident: dict[str, Any]) -> dict[str, Any]:
    incident.setdefault("actions", [])
    incident.setdefault("notes", [])
    return incident


def mark_action_done(
    incident: dict[str, Any],
    action_id: str,
    done: bool = True,
) -> dict[str, Any]:
    """Mark an action item in incident['actions'] as done/undone with an IST timestamp."""
    _ensure_defaults(incident)
    timestamp = _now_ist_str() if done else None

    for action in incident["actions"]:
        if action.get("id") == action_id:
            action["done"] = done
            action["completed_at_ist"] = timestamp
            break

    return incident


def add_note(
    incident: dict[str, Any],
    text: str,
    author: str = "Responder",
) -> dict[str, Any]:
    """Append a timestamped field note entry to incident['notes']."""
    _ensure_defaults(incident)
    clean_text = text.strip()
    if not clean_text:
        return incident

    incident["notes"].append(
        {
            "timestamp_ist": _now_ist_str(),
            "author": author,
            "text": clean_text,
        }
    )
    return incident


def _build_executive_summary(incident: dict[str, Any], exported_at_ist: str) -> str:
    actions = incident.get("actions", [])
    notes = incident.get("notes", [])
    completed_count = sum(1 for a in actions if a.get("done"))
    total_count = len(actions)

    base_overview = incident.get("summary") or "No initial summary recorded."
    return (
        f"Incident {incident.get('incident_id', 'UNKNOWN')} "
        f"(\"{incident.get('title', 'Untitled Incident')}\") is classified as "
        f"{incident.get('severity', 'Unspecified')} severity under "
        f"{incident.get('category', 'General')}. {base_overview} "
        f"Response progress stands at {completed_count}/{total_count} checklist actions "
        f"completed and {len(notes)} field note(s) logged as of {exported_at_ist}."
    )


def _format_timeline_ist(incident: dict[str, Any]) -> list[str]:
    events: list[tuple[str, str]] = []

    for action in incident.get("actions", []):
        if action.get("done") and action.get("completed_at_ist"):
            ts = str(action["completed_at_ist"])
            events.append(
                (ts,
                 f"- `{ts}` — Action completed: **[{action.get('id')}]** {action.get('step')}")
            )

    for note in incident.get("notes", []):
        if isinstance(note, dict):
            ts = str(note.get("timestamp_ist") or _now_ist_str())
            author = note.get("author") or "Responder"
            text = note.get("text") or ""
            events.append((ts, f"- `{ts}` — Note ({author}): {text}"))
        else:
            ts = _now_ist_str()
            events.append((ts, f"- `{ts}` — Note: {note}"))

    # Sort chronologically by IST timestamp string ("YYYY-MM-DD HH:MM:SS IST")
    events.sort(key=lambda pair: pair[0])
    return [line for _, line in events]


def _compute_canonical_sha256(incident: dict[str, Any], executive_summary: str, exported_at_ist: str) -> str:
    payload = {
        "exported_at_ist": exported_at_ist,
        "incident": incident,
        "executive_summary": executive_summary,
    }
    canonical_json = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def export_incident_report(incident: dict[str, Any]) -> tuple[str, str]:
    """
    Format the IST timeline, build an executive summary, and compute a SHA-256
    integrity hash over the canonical incident record.

    Returns:
        (markdown_report, sha256_hex_digest)
    """
    _ensure_defaults(incident)
    exported_at_ist = _now_ist_str()
    executive_summary = _build_executive_summary(incident, exported_at_ist)
    sha256_hash = _compute_canonical_sha256(
        incident, executive_summary, exported_at_ist)

    lines: list[str] = [
        f"# Incident Report: {incident.get('incident_id', 'UNKNOWN')} — {incident.get('title', 'Untitled')}",
        "",
        f"- **Severity:** {incident.get('severity', 'N/A')}",
        f"- **Category:** {incident.get('category', 'N/A')}",
        f"- **Exported (IST):** {exported_at_ist}",
        f"- **SHA-256 Integrity Hash:** `{sha256_hash}`",
        "",
        "## Executive Summary",
        executive_summary,
        "",
        "## Response Checklist",
    ]

    actions = incident.get("actions", [])
    if not actions:
        lines.append("_No checklist actions defined._")
    else:
        for action in actions:
            checkbox = "x" if action.get("done") else " "
            done_ts = f" *(Completed: {action['completed_at_ist']})*" if action.get(
                "completed_at_ist") else ""
            lines.append(
                f"- [{checkbox}] **[{action.get('id', '')}]** {action.get('step', '')}{done_ts}"
            )

    lines.extend(["", "## Chronological Timeline (IST)"])
    timeline_lines = _format_timeline_ist(incident)
    if not timeline_lines:
        lines.append("_No timestamped completions or notes recorded yet._")
    else:
        lines.extend(timeline_lines)

    markdown_report = "\n".join(lines)
    return markdown_report, sha256_hash


if __name__ == "__main__":
    sample_incident = {
        "incident_id": "INC-2026-1205-01",
        "title": "Suspicious Outbound Traffic & Failed SSH Burst",
        "severity": "High",
        "category": "Unauthorized Access",
        "summary": "Short 2-3 sentence overview of what happened.",
        "actions": [
            {
                "id": "ACT-1",
                "step": "Isolate affected host from network",
                "done": False,
                "completed_at_ist": None,
            },
            {
                "id": "ACT-2",
                "step": "Rotate SSH keys and block offending source IPs",
                "done": False,
                "completed_at_ist": None,
            },
        ],
        "notes": [],
    }

    add_note(sample_incident,
             "Observed repeated root login attempts from external IP.", author="SOC Analyst")
    mark_action_done(sample_incident, "ACT-1", done=True)
    add_note(sample_incident, "Host quarantined on VLAN 99.", author="NetOps")

    report_md, digest = export_incident_report(sample_incident)
    print(report_md)
    print("\nSHA-256:", digest)
