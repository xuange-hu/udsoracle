import json
import subprocess
import sys

from udsoracle import SERVICE_NAMES, infer, parse_trace, render_text


def test_service_table():
    assert SERVICE_NAMES[0x10] == "SessionControl"
    assert SERVICE_NAMES[0x27] == "SecurityAccess"
    assert SERVICE_NAMES[0x2E] == "WriteDataByIdentifier"


def test_parse_trace_hex_frames():
    frames = parse_trace("0.1|TX|10 03\n0.2|RX|50 03\nbad line\n", "t")
    assert len(frames) == 2
    assert frames[0].data == b"\x10\x03"
    assert frames[0].service == 0x10
    assert frames[1].service is None  # RX has no service


def test_session_transition():
    res = infer(parse_trace("0|TX|10 03\n0|RX|50 03\n"))
    assert res.final_session == "extended"
    assert any(e.kind == "session_change" for e in res.events)


def test_seed_key_unlock():
    trace = "0|TX|27 01\n0|RX|67 01 AA BB\n0|TX|27 02 CC DD\n0|RX|67 02\n"
    res = infer(parse_trace(trace))
    assert res.final_security_level == 2
    assert any(e.kind == "key" for e in res.events)
    assert res.findings == []


def test_write_before_unlock_is_critical():
    res = infer(parse_trace("0|TX|2E F1 90 01\n"))
    assert any(f.rule == "UO001" and f.severity == "critical" for f in res.findings)


def test_write_after_unlock_allowed():
    trace = "0|TX|27 01\n0|TX|27 02 11\n0|TX|2E F1 90 01\n"
    res = infer(parse_trace(trace))
    assert not any(f.rule == "UO001" for f in res.findings)


def test_mismatched_key_flagged():
    res = infer(parse_trace("0|TX|27 01\n0|TX|27 04 11\n"))
    assert any(f.rule == "UO003" for f in res.findings)


def test_empty_trace_honest_note():
    res = infer([])
    assert res.findings == []
    assert "no state violation found" in " ".join(res.notes)


def test_two_formats_same_conclusion(tmp_path):
    t = tmp_path / "t.trace"
    t.write_text("0|TX|10 03\n0|TX|2E F1 90 01\n", encoding="utf-8")
    res = infer(parse_trace(t.read_text(encoding="utf-8")))
    text = render_text(res)
    data = res.as_dict()
    assert str(data["frames_parsed"]) in text
    for f in data["findings"]:
        assert f["rule"] in text and f["evidence"] in text


def test_cli_demo_formats(tmp_path):
    out = tmp_path / "demo"
    base = [sys.executable, "-m", "udsoracle", "demo", "--dir", str(out)]
    t = subprocess.run(base + ["--format", "text"], capture_output=True, text=True)
    j = subprocess.run(base + ["--format", "json"], capture_output=True, text=True)
    assert t.returncode == j.returncode == 0
    payload = json.loads(j.stdout)
    assert payload["frames_parsed"] >= 8
    # ISO 14229: switching back to the default session locks security again,
    # so the trailing WriteDataByIdentifier must be flagged as UO001.
    assert payload["final_security_level"] == 0
    assert any(f["rule"] == "UO001" and f["severity"] == "critical" for f in payload["findings"])

def test_session_change_resets_security_level():
    trace = "0|TX|10 03\n0|TX|27 01\n0|TX|27 02 11\n0|TX|10 01\n0|TX|2E F1 90 01\n"
    res = infer(parse_trace(trace))
    assert res.final_security_level == 0
    assert any(f.rule == "UO001" for f in res.findings)
