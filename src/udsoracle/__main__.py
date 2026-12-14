"""CLI for udsoracle."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import infer, parse_trace, render_text


DEMO_TRACE = """0.000|TX|10 03
0.010|RX|50 03
0.020|TX|27 01
0.030|RX|67 01 11 22 33 44
0.040|TX|27 02 12 34 56 78
0.050|RX|67 02
0.060|TX|2E F1 90 01 02
0.070|RX|6E F1 90
1.000|TX|10 01
1.010|RX|50 01
1.020|TX|2E F1 90 DE AD
1.030|RX|7F 2E 70
"""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="udsoracle", description="Infer ECU UDS state machine from traces")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("replay")
    s.add_argument("trace")
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="none")
    d = sub.add_parser("demo")
    d.add_argument("--dir", required=True)
    d.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        os.makedirs(args.dir, exist_ok=True)
        target = os.path.join(args.dir, "session.trace")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(DEMO_TRACE)
        args.trace = target

    try:
        with open(args.trace, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = infer(parse_trace(text))
    if args.format == "json":
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_text(result))

    if getattr(args, "fail_on", "none") != "none":
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        threshold = rank[args.fail_on]
        if any(rank[f.severity] <= threshold for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
