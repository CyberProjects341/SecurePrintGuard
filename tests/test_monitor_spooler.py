import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import scripts.monitor_spooler as monitor


SAMPLE_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>800</EventID>
    <EventRecordID>1001</EventRecordID>
    <TimeCreated SystemTime="2026-12-28T14:27:05.0000000Z" />
  </System>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>316</EventID>
    <EventRecordID>1002</EventRecordID>
    <TimeCreated SystemTime="2026-12-28T14:25:42.0000000Z" />
  </System>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>307</EventID>
    <EventRecordID>1003</EventRecordID>
    <TimeCreated SystemTime="2026-12-28T14:22:10.0000000Z" />
  </System>
</Event>
"""


def test_fetch_recent_events_parses_307_316_800():
    fake_proc = subprocess.CompletedProcess(
        args=["wevtutil"], returncode=0, stdout=SAMPLE_XML, stderr=""
    )
    with patch("scripts.monitor_spooler.subprocess.run", return_value=fake_proc) as run_mock:
        events = monitor.fetch_recent_events(max_events=10)

    run_mock.assert_called_once()
    assert [e["event_id"] for e in events] == [800, 316, 307]
    assert [e["record_id"] for e in events] == [1001, 1002, 1003]
    assert all(e["timestamp"].endswith("Z") for e in events)


def test_fetch_recent_events_handles_nonzero_exit_and_empty_output():
    fake_proc = subprocess.CompletedProcess(
        args=["wevtutil"], returncode=1, stdout="", stderr="Access is denied."
    )
    with patch("scripts.monitor_spooler.subprocess.run", return_value=fake_proc):
        assert monitor.fetch_recent_events() == []


def test_event_labels_cover_monitored_ids():
    assert set(monitor.EVENT_LABELS.keys()) == monitor.MONITORED_EVENT_IDS
    assert monitor.EVENT_LABELS[307][0] == "INFO"
    assert monitor.EVENT_LABELS[316][0] == "HIGH"
    assert monitor.EVENT_LABELS[800][0] == "MEDIUM"


def test_sample_alerts_fixture_event_ids():
    fixture_path = Path(__file__).resolve().parent.parent / "logs" / "sample_alerts.json"
    if not fixture_path.exists():
        return
    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    ids = {item["event_id"] for item in data}
    assert {307, 316, 800}.issubset(ids)
