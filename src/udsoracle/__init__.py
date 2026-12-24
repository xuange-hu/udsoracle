"""udsoracle - infer an ECU UDS session state machine from diagnostic traces.

Input: lines "ts|dir|hex-bytes" (dir = TX request / RX response). Reconstructs
SessionControl (0x10), SecurityAccess (0x27), and detects state violations such
as writing data before reaching the required security level. Zero dependencies.
Evidence-based: every transition cites the trace line number and raw bytes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


SERVICE_NAMES = {
    0x10: "SessionControl", 0x11: "ECUReset", 0x27: "SecurityAccess",
    0x22: "ReadDataByIdentifier", 0x2E: "WriteDataByIdentifier",
    0x14: "ClearDTC", 0x19: "ReadDTC", 0x29: "Authentication",
    0x28: "CommunicationControl", 0x31: "RoutineControl",
    0x34: "RequestDownload", 0x37: "RequestTransferExit",
}

SESSIONS = {0x01: "default", 0x02: "programming", 0x03: "extended"}
NEGATIVE_RESPONSE = 0x7F


@dataclass(frozen=True)
class Frame:
    source: str       # trace file label
    line: int
    ts: float
    direction: str    # "TX" (tester->ECU) or "RX"
    data: bytes

    @property
    def service(self) -> int | None:
        if self.direction != "TX" or not self.data:
            return None
        return self.data[0]

    @property
    def service_name(self) -> str:
        s = self.service
        return SERVICE_NAMES.get(s, f"0x{s:02X}") if s is not None else "response"


@dataclass(frozen=True)
class Event:
    frame: Frame
    kind: str          # session_change / seed / key / write / violation
    detail: str


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    line: int
    detail: str
    evidence: str


@dataclass
class TraceResult:
    events: list[Event] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    final_session: str = "default"
    final_security_level: int = 0
    frames_parsed: int = 0
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "final_session": self.final_session,
            "final_security_level": self.final_security_level,
            "frames_parsed": self.frames_parsed,
            "events": [
                {"kind": e.kind, "detail": e.detail, "line": e.frame.line,
                 "direction": e.frame.direction, "service": e.frame.service_name,
                 "raw": e.frame.data.hex().upper(),
                 "source": e.frame.source} for e in self.events
            ],
            "findings": [
                {"rule": f.rule, "severity": f.severity, "line": f.line,
                 "detail": f.detail, "evidence": f.evidence} for f in self.findings
            ],
            "notes": self.notes,
        }


LINE_RE = re.compile(r"^\s*(?P<ts>[0-9]+(?:\.[0-9]+)?)\s*\|\s*(?P<dir>TX|RX)\s*\|\s*(?P<hex>(?:[0-9a-fA-F]{2}\s*)+)\s*$")


def parse_trace(text: str, source: str = "trace") -> list[Frame]:
    """Parse "ts|DIR|hex bytes" lines. Bad lines are skipped with an explicit finding upstream."""
    frames: list[Frame] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = LINE_RE.match(line)
        if not m:
            continue
        frames.append(Frame(source=source, line=lineno, ts=float(m.group("ts")),
                            direction=m.group("dir"),
                            data=bytes.fromhex(m.group("hex"))))
    return frames


def infer(frames: list[Frame]) -> TraceResult:
    """Replay frames through a minimal UDS session/security state machine."""
    out = TraceResult(frames_parsed=len(frames))
    session = 0x01
    sec_level = 0
    pending_seed: int | None = None
    for fr in frames:
        svc = fr.service
        if svc == 0x10 and len(fr.data) >= 2:
            sub = fr.data[1] & 0x7F
            session = sub if sub in SESSIONS else session
            # ISO 14229: a session transition resets the security level to locked.
            sec_level = 0
            pending_seed = None
            out.events.append(Event(fr, "session_change",
                                    f"-> {SESSIONS.get(session, f'0x{session:02X}')} (security reset)"))
        elif svc == 0x27 and fr.data:
            sub = fr.data[1] if len(fr.data) >= 2 else 0
            if sub % 2 == 1:  # requestSeed
                pending_seed = sub
                out.events.append(Event(fr, "seed", f"requestSeed level 0x{sub:02X}"))
            else:  # sendKey
                if pending_seed is not None and sub == pending_seed + 1:
                    sec_level = sub
                    out.events.append(Event(fr, "key", f"sendKey -> unlocked 0x{sub:02X}"))
                    pending_seed = None
                else:
                    out.findings.append(Finding(
                        "UO003", "high", fr.line,
                        f"sendKey 0x{sub:02X} without matching requestSeed",
                        fr.data.hex().upper()))
        elif svc == 0x2E:
            out.events.append(Event(fr, "write", "WriteDataByIdentifier"))
            if sec_level == 0:
                out.findings.append(Finding(
                    "UO001", "critical", fr.line,
                    "write attempted in default session with no security access",
                    fr.data.hex().upper()))
        elif svc == 0x2F and fr.data:
            out.events.append(Event(fr, "input_output_control", "InputOutputControlByIdentifier"))
            if sec_level == 0:
                out.findings.append(Finding(
                    "UO007", "medium", fr.line,
                    "InputOutputControl attempted without security access",
                    fr.data.hex().upper()))
        elif svc == 0x14 and sec_level == 0:
            out.findings.append(Finding(
                "UO002", "medium", fr.line,
                "ClearDTC attempted without security access",
                fr.data.hex().upper()))
    out.final_session = SESSIONS.get(session, f"0x{session:02X}")
    out.final_security_level = sec_level
    if not out.findings:
        out.notes.append("no state violation found; trace replay is stateful and order-dependent")
    else:
        out.notes.append("state machine inferred from observed frames only; unobserved branches are unknown")
    return out


def render_text(res: TraceResult) -> str:
    lines = [
        "udsoracle report",
        f"  frames parsed       : {res.frames_parsed}",
        f"  final session       : {res.final_session}",
        f"  final security lvl  : {res.final_security_level}",
        f"  state events        : {len(res.events)}",
        f"  findings            : {len(res.findings)}",
    ]
    for e in res.events:
        lines.append(f"  [{e.kind:<14}] L{e.frame.line} {e.frame.service_name} {e.detail}  raw={e.frame.data.hex().upper()}")
    for f in res.findings:
        lines.append(f"  [{f.severity:<8}] {f.rule} L{f.line} {f.detail}  raw={f.evidence}")
    for n in res.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)
