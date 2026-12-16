import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.database import Base, get_db
from app.main import app


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(tmp_path / "evidence"))
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


FORMAT_CASES = [
    ("syslog", "syslog", "Oct 30 10:01:00 host sshd[1]: Failed password for invalid user u1 from 192.0.2.1"),
    ("auth", "syslog", "Oct 30 10:01:00 host sshd[1]: Accepted password for ubuntu from 192.0.2.2 ssh2"),
    ("firewall", "syslog", "Jan  1 00:00:00 host firewall: action=DENY proto=TCP src=203.0.113.5 sport=1234 dst=10.0.0.9 dport=443 msg=blocked"),
    ("json", "json", '{"timestamp":"2024-06-01T08:00:00Z","host":"host-01","source":"sshd","event_type":"login","severity":"medium","user":"admin","src_ip":"203.0.113.6","action":"login","status":"ok","message":"session opened","event_id":"evt-1"}'),
    ("jsonl", "json", '{"timestamp":"2024-06-01T08:00:00Z","host":"host-01","source":"sshd","event_type":"login","severity":"medium","user":"admin","src_ip":"203.0.113.6","action":"login","status":"ok","message":"session opened","event_id":"evt-1"}'),
    ("csv", "csv", "2024-06-01T08:00:00Z,host-01,sshd,medium,admin,203.0.113.6,login,ok,session opened,evt-1"),
    ("cef", "generic", "CEF:0|VigilanceDemo|Generator|1.0|auth|login|5|src=203.0.113.7 suser=admin outcome=ok msg=session opened"),
    ("logfmt", "generic", 'ts="2024-06-01T08:00:00Z" host=host-01 app=sshd level=medium user=admin src_ip=203.0.113.8 action=login status=ok msg="session opened" event_id=evt-1'),
    ("apache", "apache", '203.0.113.9 - - [01/Jun/2024:08:00:00 +0000] "GET /admin HTTP/1.1" 401 232'),
    ("windows_xml", "windows_event", '<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><TimeCreated SystemTime="2024-06-01T08:00:00Z"/><Channel>Security</Channel><Computer>WIN-DC01</Computer></System><EventData><Data Name="TargetUserName">admin</Data><Data Name="IpAddress">203.0.113.9</Data></EventData></Event>'),
    ("windows_json", "windows_event", '{"Event":{"EventID":4625,"Provider":{"Name":"Microsoft-Windows-Security-Auditing"},"Channel":"Security","ComputerName":"WIN-DC01","TimeCreated":{"SystemTime":"2024-06-01T08:00:00Z"},"EventData":{"TargetUserName":"admin","IpAddress":"203.0.113.9"}}}'),
]


@pytest.mark.parametrize("format_key,format_hint,raw", FORMAT_CASES)
def test_each_generator_format_pushes_and_parses(api_client, format_key, format_hint, raw):
    investigation = api_client.post("/api/investigations", json={"name": "Format Push Case"})
    assert investigation.status_code == 201
    investigation_id = investigation.json()["id"]

    payload = {
        "investigation_id": investigation_id,
        "source_name": f"{format_key}-feed",
        "format_hint": format_hint,
        "records": [{"raw": raw, "event_id": "evt-1", "source": f"{format_key}-feed", "format": format_key}],
        "timezone_hint": "UTC",
        "reference_year": 2024,
        "clock_skew_seconds": 0,
    }
    if format_key == "csv":
        payload["csv_header"] = "timestamp,host,source,severity,user,src_ip,action,status,message,event_id"

    pushed = api_client.post("/api/live/push", json=payload)
    assert pushed.status_code == 201, pushed.text
    assert pushed.json()["records_received"] == 1
    assert pushed.json()["detected_format"] == format_hint

    events = api_client.get(f"/api/investigations/{investigation_id}/events")
    assert events.status_code == 200
    assert len(events.json()["events"]) >= 1


def test_tamper_check_matches_exact_original_bytes(api_client):
    investigation = api_client.post("/api/investigations", json={"name": "Tamper Match Case"})
    investigation_id = investigation.json()["id"]

    raw = "Oct 30 10:01:00 host sshd: accepted\n"
    expected_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    response = api_client.post("/api/live/tamper-check", json={
        "investigation_id": investigation_id,
        "source_name": "tamper feed",
        "modified_raw": raw,
        "expected_original_hash": expected_hash,
        "format_hint": "syslog",
        "timezone_hint": "UTC",
        "reference_year": 2024,
        "clock_skew_seconds": 0,
    })
    assert response.status_code == 201
    assert response.json()["result"] == "MATCH"
    assert response.json()["recalculated_hash"] == expected_hash
