import subprocess
import time
import xml.etree.ElementTree as ET

LOG_NAME = "Microsoft-Windows-PrintService/Operational"
MONITORED_EVENT_IDS = {307, 316, 800}

EVENT_LABELS = {
    307: ("INFO", "Document printed successfully"),
    316: ("HIGH", "Printer driver installation attempted"),
    800: ("MEDIUM", "New network printer connection"),
}

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def fetch_recent_events(max_events: int = 10) -> list[dict]:
    """Query Microsoft-Windows-PrintService/Operational via wevtutil and parse XML."""
    query = "*[System[(" + " or ".join(f"EventID={eid}" for eid in sorted(MONITORED_EVENT_IDS)) + ")]]"
    cmd = [
        "wevtutil", "qe", LOG_NAME,
        f"/q:{query}",
        f"/c:{max_events}",
        "/rd:true",
        "/f:xml",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0 or not result.stdout.strip():
        return []

    wrapped = f"<Events>{result.stdout}</Events>"
    root = ET.fromstring(wrapped)
    parsed = []
    for event_el in root.findall("e:Event", NS):
        sys_el = event_el.find("e:System", NS)
        if sys_el is None:
            continue
        eid_text = sys_el.findtext("e:EventID", default="", namespaces=NS)
        rec_text = sys_el.findtext("e:EventRecordID", default="", namespaces=NS)
        time_el = sys_el.find("e:TimeCreated", NS)
        ts = time_el.attrib.get("SystemTime", "") if time_el is not None else ""
        if not eid_text.isdigit() or not rec_text.isdigit():
            continue
        parsed.append({
            "event_id": int(eid_text),
            "record_id": int(rec_text),
            "timestamp": ts,
        })
    return parsed


def monitor_print_spooler(poll_interval: int = 5) -> None:
    print(f"[*] SecurePrintGuard monitoring '{LOG_NAME}' for Event IDs {sorted(MONITORED_EVENT_IDS)}...")
    seen_records = set()
    try:
        while True:
            for ev in reversed(fetch_recent_events()):
                rec_id = ev["record_id"]
                if rec_id in seen_records:
                    continue
                seen_records.add(rec_id)
                severity, description = EVENT_LABELS[ev["event_id"]]
                print(
                    f"[{severity}] Event ID {ev['event_id']} ({description}) | "
                    f"Record #{rec_id} | Time: {ev['timestamp']}"
                )
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\n[*] Stopping SecurePrintGuard monitor.")


if __name__ == "__main__":
    monitor_print_spooler()
