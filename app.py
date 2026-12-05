from classifier import analyze_incident
from report_export import add_note, export_incident_report, mark_action_done


def main() -> None:
    user_input = (
        input("Describe the incident: ").strip()
        or "Unauthorized SSH login from unknown IP"
    )

    incident = analyze_incident(user_input)
    mark_action_done(incident, "ACT-1", done=True)
    add_note(incident, "Isolated host from lab subnet.", author="Analyst")

    markdown_report, sha256_hash = export_incident_report(incident)
    print("SHA-256:", sha256_hash)
    print(markdown_report)


if __name__ == "__main__":
    main()