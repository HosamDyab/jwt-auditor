"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from pathlib import Path

from . import __version__
from .audit import SEVERITIES, Finding, audit
from .token import Token, TokenError, parse


def read_wordlist(path: Path) -> Iterator[str]:
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            yield line.rstrip("\r\n")


def render(token: Token, findings: list[Finding]) -> str:
    # json.dumps escapes control characters, so token content cannot drive the terminal.
    lines = [f"Header   {json.dumps(token.header)}", f"Claims   {json.dumps(sorted(token.payload))}", ""]
    for f in findings:
        cwe = f"  (CWE-{f.cwe})" if f.cwe else ""
        lines += [f"{f.severity.upper():<6} {f.rule_id}  {f.title}{cwe}",
                  f"       {json.dumps(f.detail, ensure_ascii=False)[1:-1]}",
                  f"       fix: {f.remediation}", ""]
    if not findings:
        lines.append("No findings.")
    return "\n".join(lines).rstrip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="jwt-auditor",
        description="Offline audit of a JSON Web Token. The token is read from a file or stdin.",
        epilog="Exit codes: 0 clean, 1 finding at or above --fail-on, 2 invalid input.")
    parser.add_argument("file", nargs="?", default="-", help="file with the token, '-' for stdin")
    parser.add_argument("-w", "--wordlist", type=Path, help="extra HMAC secrets to test, one per line")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--fail-on", choices=SEVERITIES[1:])
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    try:
        raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        token = parse(raw)
        findings = audit(token, read_wordlist(args.wordlist) if args.wordlist else ())
    except (OSError, TokenError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"header": token.header, "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        print(render(token, findings))

    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        return int(any(SEVERITIES.index(f.severity) >= threshold for f in findings))
    return 0
