"""Format coverage tests for the common log formats VIGILANCE must ingest.

Each of the formats named in the ingestion requirements is exercised through
the same two-stage path used in production:

    detect_file_format(content) -> parser_registry.get(format) -> parse_stream()

The tests assert both that the right parser is selected and that the parser
recovers the forensic fields (timestamp, username, source IP, event type,
category, severity) rather than merely returning a non-empty result.
"""

import io

import pytest

from app.services.ingestion.ingestor import detect_file_format
from app.services.parsing.registry import parser_registry


def _parse(content: str, filename: str = "sample.log"):
    """Detect the format, select the parser, and return (format, parser, records)."""
    detected = detect_file_format(content, filename)
    parser = parser_registry.get(detected)
    records = list(parser.parse_stream(io.StringIO(content)))
    return detected, parser, records


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------

JSON_OBJECT = (
    '{"timestamp": "2024-06-01T08:00:00Z", "user": {"name": "admin", "id": 42}, '
    '"src_ip": "203.0.113.42", "action": "login", "success": false}'
)

JSON_NDJSON = (
    '{"timestamp": "2024-06-01T08:00:00Z", "event": "login", "src_ip": "203.0.113.42"}\n'
    '{"timestamp": "2024-06-01T08:00:05Z", "event": "logout", "src_ip": "203.0.113.43"}'
)

JSON_ARRAY = (
    '[{"timestamp": "2024-06-01T08:00:00Z", "event": "login", "src_ip": "203.0.113.42"}]'
)


def test_json_object_preserves_typed_and_nested_fields():
    detected, parser, records = _parse(JSON_OBJECT)
    assert detected == "json"
    assert len(records) == 1
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.original_timestamp == "2024-06-01T08:00:00Z"
    # Nested identity objects must resolve to the scalar username.
    assert record.username == "admin"
    assert record.source_ip == "203.0.113.42"
    assert record.event_type == "login"


def test_json_ndjson_yields_one_record_per_line():
    detected, _parser, records = _parse(JSON_NDJSON)
    assert detected == "json"
    assert len(records) == 2
    assert all(r.parsing_status == "OK" for r in records)
    assert [r.source_ip for r in records] == ["203.0.113.42", "203.0.113.43"]


def test_json_array_is_supported():
    detected, _parser, records = _parse(JSON_ARRAY)
    assert detected == "json"
    assert len(records) == 1
    assert records[0].source_ip == "203.0.113.42"


def test_json_malformed_line_is_accounted_as_failed_not_dropped():
    payload = (
        '{"timestamp": "2024-06-01T08:00:00Z", "msg": "ok"}\n'
        "not valid json\n"
        '{"timestamp": "2024-06-01T08:00:05Z", "msg": "ok2"}\n'
    )
    detected, _parser, records = _parse(payload)
    assert detected == "json"
    assert len(records) == 3
    statuses = [r.parsing_status for r in records]
    assert statuses.count("OK") == 2
    assert statuses.count("FAILED") == 1
    assert records[1].raw_record == "not valid json"


# --------------------------------------------------------------------------
# Syslog
# --------------------------------------------------------------------------

SYSLOG_RFC3164 = (
    "Jun  1 08:00:00 web01 sshd[1234]: Failed password for invalid user admin "
    "from 203.0.113.42 port 22 ssh2"
)

SYSLOG_RFC5424 = (
    '<34>1 2024-06-01T08:00:00Z web01 su 1234 ID47 [exampleSDID@32473 iut="3"] '
    "su root failed for lonvick"
)


def test_syslog_rfc3164_extracts_login_failure_artifacts():
    detected, parser, records = _parse(SYSLOG_RFC3164)
    assert detected == "syslog"
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.username == "admin"
    assert record.source_ip == "203.0.113.42"
    assert record.event_type == "sshd_failed_password"
    assert record.event_category == "LOGIN_FAILURE"


def test_syslog_rfc5424_full_frame_parses_timestamp_and_severity():
    detected, parser, records = _parse(SYSLOG_RFC5424)
    assert detected == "syslog"
    record = records[0]
    assert record.parsing_status == "OK"
    # The RFC 5424 header must survive: timestamp, hostname, app-name, msgid.
    assert record.original_timestamp == "2024-06-01T08:00:00Z"
    assert record.source_system == "web01"
    assert record.extra_fields["syslog_msgid"] == "ID47"
    assert record.extra_fields["syslog_pri"] == "34"
    # PRI 34 => facility 4 (auth), severity 2 (crit).
    assert record.extra_fields["syslog_facility"] == "security"
    assert record.severity == "MEDIUM"
    # Structured data parameters must be captured.
    assert record.extra_fields["structured_data"]["iut"] == "3"


def test_syslog_rfc5424_structured_data_supplies_identity():
    line = (
        '<34>1 2024-06-01T08:00:00Z web01 sshd 1234 ID47 '
        '[meta@123 src="203.0.113.42" user="admin"] Failed password'
    )
    _detected, _parser, records = _parse(line)
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.source_ip == "203.0.113.42"
    assert record.username == "admin"


# --------------------------------------------------------------------------
# CEF
# --------------------------------------------------------------------------

CEF_LINE = (
    "CEF:0|Acme|WebGateway|1.2|auth_fail|Authentication Failure|5|"
    "src=203.0.113.42 suser=admin dvchost=web01 rt=Jun 01 2024 08:00:00"
)


def test_cef_header_and_extensions_are_parsed():
    detected, parser, records = _parse(CEF_LINE)
    assert detected == "generic"
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.extra_fields["cef_vendor"] == "Acme"
    assert record.extra_fields["cef_product"] == "WebGateway"
    assert record.extra_fields["cef_signature_id"] == "auth_fail"
    assert record.extra_fields["cef_severity"] == "5"
    assert record.username == "admin"
    assert record.source_ip == "203.0.113.42"


# --------------------------------------------------------------------------
# Windows Event Logs
# --------------------------------------------------------------------------

WINDOWS_XML = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
    "<System>"
    '<Provider Name="Microsoft-Windows-Security-Auditing"/>'
    "<EventID>4625</EventID><Level>0</Level>"
    '<TimeCreated SystemTime="2024-06-01T08:00:00.0000000Z"/>'
    "<EventRecordID>42</EventRecordID>"
    "<Channel>Security</Channel><Computer>WIN-DC01</Computer>"
    "</System>"
    "<EventData>"
    '<Data Name="TargetUserName">admin</Data>'
    '<Data Name="IpAddress">203.0.113.42</Data>'
    '<Data Name="Status">0xC000006D</Data>'
    "</EventData></Event>"
)

WINDOWS_JSON = (
    '{"EventID":4625,"Provider":"Microsoft-Windows-Security-Auditing",'
    '"Channel":"Security","ComputerName":"WIN-DC01",'
    '"TimeCreated":"2024-06-01T08:00:00Z",'
    '"EventData":{"TargetUserName":"admin","IpAddress":"203.0.113.42"}}'
)

WINDOWS_JSON_NESTED = (
    '{"Event":{'
    '"EventID":4625,"Provider":{"Name":"Microsoft-Windows-Security-Auditing"},'
    '"Channel":"Security","ComputerName":"WIN-DC01",'
    '"TimeCreated":{"SystemTime":"2024-06-01T08:00:00Z"},'
    '"EventData":{"TargetUserName":"admin","IpAddress":"203.0.113.42"}}}'
)

WINDOWS_ECS = (
    '{"@timestamp":"2024-06-01T08:00:00Z","winlog":{'
    '"event_id":"4625","provider_name":"Microsoft-Windows-Security-Auditing",'
    '"computer_name":"WIN-DC01","event_data":'
    '{"TargetUserName":"admin","IpAddress":"203.0.113.42"}}}'
)


@pytest.mark.parametrize(
    "payload",
    [WINDOWS_XML, WINDOWS_JSON, WINDOWS_JSON_NESTED, WINDOWS_ECS],
    ids=["xml", "json", "nested-json", "ecs"],
)
def test_windows_event_log_renderings_are_parsed(payload):
    detected, parser, records = _parse(payload)
    assert detected == "windows_event"
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.username == "admin"
    assert record.source_ip == "203.0.113.42"
    assert record.event_type == "windows_logon_failure"
    assert record.event_category == "LOGIN_FAILURE"
    assert record.source_system == "WIN-DC01"


def test_windows_event_log_id_mappings_cover_audit_events():
    from app.services.parsing.windows_event_parser import WindowsEventParser

    parser = WindowsEventParser()
    expected = {
        "4624": ("windows_logon_success", "LOGIN_SUCCESS"),
        "4625": ("windows_logon_failure", "LOGIN_FAILURE"),
        "4672": ("windows_special_privileges_assigned", "PRIVILEGE_CHANGE"),
        "4720": ("windows_user_account_created", "ACCOUNT_CHANGE"),
        "4732": ("windows_group_membership_added", "ACCOUNT_CHANGE"),
        "1102": ("windows_audit_log_cleared", "SYSTEM_EVENT"),
    }
    for event_id, (event_type, category) in expected.items():
        payload = (
            f'{{"EventID":{event_id},"Provider":"Microsoft-Windows-Security-Auditing",'
            f'"Channel":"Security","TimeCreated":"2024-06-01T08:00:00Z",'
            f'"EventData":{{"TargetUserName":"admin"}}}}'
        )
        record = parser.parse_line(payload)
        assert record.event_type == event_type, event_id
        assert record.event_category == category, event_id


def test_windows_event_log_xml_preserves_event_data_fields():
    _detected, _parser, records = _parse(WINDOWS_XML)
    extra = records[0].extra_fields
    assert extra["windows_event_id"] == 4625
    assert extra["windows_channel"] == "Security"
    assert extra["windows_provider"] == "Microsoft-Windows-Security-Auditing"
    assert extra["Status"] == "0xC000006D"


# --------------------------------------------------------------------------
# CLF (Common Log Format)
# --------------------------------------------------------------------------

CLF_LINE = '203.0.113.42 - - [01/Jun/2024:08:00:00 +0000] "GET /admin HTTP/1.1" 401 232'


def test_clf_is_parsed_with_request_and_status():
    detected, parser, records = _parse(CLF_LINE)
    assert detected == "apache"
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.source_ip == "203.0.113.42"
    assert record.original_timestamp == "01/Jun/2024:08:00:00 +0000"
    assert record.extra_fields["method"] == "GET"
    assert record.extra_fields["path"] == "/admin"
    assert record.extra_fields["status"] == 401
    # 401 is an authentication failure, not a server error.
    assert record.severity == "MEDIUM"


# --------------------------------------------------------------------------
# ELF / W3C Extended Log Format
# --------------------------------------------------------------------------

ELF_SAMPLE = (
    "#Software: Microsoft IIS 10.0\n"
    "#Version: 1.0\n"
    "#Date: 2024-06-01 08:00:00\n"
    "#Fields: date time c-ip cs-method cs-uri-stem cs-username sc-status sc-bytes cs(User-Agent)\n"
    "2024-06-01 08:00:00 203.0.113.42 GET /admin admin 401 232 Mozilla/5.0\n"
    "2024-06-01 08:00:05 203.0.113.43 POST /login bob 200 88 curl/8.0\n"
)


def test_elf_fields_directive_drives_column_mapping():
    detected, parser, records = _parse(ELF_SAMPLE)
    assert detected == "elf"
    # Only the two data lines are events; the directives are metadata.
    assert len(records) == 2
    first = records[0]
    assert first.parsing_status == "OK"
    assert first.source_ip == "203.0.113.42"
    assert first.username == "admin"
    assert first.original_timestamp == "2024-06-01 08:00:00"
    assert first.extra_fields["method"] == "GET"
    assert first.extra_fields["path"] == "/admin"
    assert first.extra_fields["status"] == 401
    assert first.extra_fields["user_agent"] == "Mozilla/5.0"
    assert first.extra_fields["elf_version"] == "1.0"


def test_elf_missing_column_count_is_partial_not_dropped():
    payload = (
        "#Fields: date time c-ip cs-method cs-uri-stem\n"
        "2024-06-01 08:00:00 203.0.113.42 GET\n"
    )
    _detected, _parser, records = _parse(payload)
    assert len(records) == 1
    assert records[0].parsing_status == "PARTIAL"
    assert records[0].extra_fields["error"] == "FIELD_COUNT_MISMATCH"


# --------------------------------------------------------------------------
# CSV / TSV / key-value
# --------------------------------------------------------------------------

CSV_SAMPLE = (
    "timestamp,username,source_ip,event_type,severity\n"
    "2024-06-01T08:00:00Z,admin,203.0.113.42,login_failure,HIGH\n"
)

TSV_SAMPLE = (
    "timestamp\tusername\tsource_ip\tevent_type\n"
    "2024-06-01T08:00:00Z\tadmin\t203.0.113.42\tlogin_failure\n"
)

LOGFMT_SAMPLE = (
    'ts=2024-06-01T08:00:00Z user=admin src=203.0.113.42 level=error msg="failed login"'
)


def test_csv_is_parsed():
    detected, _parser, records = _parse(CSV_SAMPLE)
    assert detected == "csv"
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.username == "admin"
    assert record.source_ip == "203.0.113.42"
    assert record.original_timestamp == "2024-06-01T08:00:00Z"


def test_tsv_is_parsed():
    detected, _parser, records = _parse(TSV_SAMPLE)
    assert detected == "csv"
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.username == "admin"
    assert record.source_ip == "203.0.113.42"


def test_logfmt_key_value_pairs_are_parsed():
    detected, _parser, records = _parse(LOGFMT_SAMPLE)
    assert detected == "generic"
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.username == "admin"
    assert record.source_ip == "203.0.113.42"
    assert record.original_timestamp == "2024-06-01T08:00:00Z"


# --------------------------------------------------------------------------
# GELF
# --------------------------------------------------------------------------

GELF_SAMPLE = (
    '{"version":"1.1","host":"web01","short_message":"failed login",'
    '"timestamp":1717238400.123,"level":3,"_src_ip":"203.0.113.42","_user":"admin"}'
)


def test_gelf_envelope_is_parsed_with_additional_fields():
    detected, parser, records = _parse(GELF_SAMPLE)
    assert detected == "gelf"
    record = records[0]
    assert record.parsing_status == "OK"
    assert record.source_system == "web01"
    assert record.username == "admin"
    assert record.source_ip == "203.0.113.42"
    assert record.original_timestamp == "1717238400.123"
    # GELF level 3 is 'err' on the syslog scale.
    assert record.severity == "HIGH"
    assert record.extra_fields["gelf_level_name"] == "err"


def test_gelf_chunks_are_reassembled_into_one_event():
    # GELF chunking: each fragment names its predecessor. The first fragment
    # points at the previous *message*; later fragments point at the chunk
    # before them.
    payload = (
        '{"version":"1.1","host":"web01","short_message":"part one ",'
        '"timestamp":1717238400.0,"level":3,"CHUNK":"1/2","previous-chunk":"abc"}\n'
        '{"version":"1.1","host":"web01","short_message":"part two",'
        '"timestamp":1717238400.0,"level":3,"CHUNK":"2/2","previous-chunk":"1"}\n'
    )
    _detected, _parser, records = _parse(payload)
    assert len(records) == 1
    assert records[0].parsing_status == "OK"
    assert records[0].description == "part one part two"


def test_gelf_incomplete_chunk_set_is_not_silently_dropped():
    # A chunk whose siblings never arrived must still be reported as evidence.
    payload = (
        '{"version":"1.1","host":"web01","short_message":"part one ",'
        '"timestamp":1717238400.0,"level":3,"CHUNK":"1/3","previous-chunk":"abc"}\n'
    )
    _detected, _parser, records = _parse(payload)
    assert len(records) == 1
    assert records[0].parsing_status == "OK"
    assert records[0].description.strip() == "part one"


def test_gelf_epoch_timestamp_normalizes_to_utc():
    from app.services.normalization.timestamp_normalizer import normalize_timestamp

    result = normalize_timestamp("1717238400.123")
    assert result["status"] == "UNIX_TIMESTAMP"
    assert result["normalized_utc"] is not None
    assert result["normalized_utc"].year == 2024


# --------------------------------------------------------------------------
# Registry / detection contract
# --------------------------------------------------------------------------

EXPECTED_FORMATS = {
    "json",
    "csv",
    "syslog",
    "apache",
    "generic",
    "elf",
    "windows_event",
    "gelf",
}


def test_every_required_format_has_a_registered_parser():
    assert EXPECTED_FORMATS.issubset(set(parser_registry.formats()))


@pytest.mark.parametrize(
    "alias,expected",
    [
        ("jsonl", "json"),
        ("ndjson", "json"),
        ("evtx", "windows_event"),
        ("winlog", "windows_event"),
        ("w3c", "elf"),
        ("iis", "elf"),
        ("clf", "apache"),
        ("graylog", "gelf"),
        ("cef", "generic"),
        ("logfmt", "generic"),
        ("rfc5424", "syslog"),
    ],
)
def test_parser_aliases_resolve_to_the_right_parser(alias, expected):
    assert parser_registry.get(alias).__class__ is parser_registry.get(expected).__class__
