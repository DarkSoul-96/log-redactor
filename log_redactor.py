#!/usr/bin/env python3
"""Redact sensitive values from logs before you share them.

Offline, dependency-free. Reads a file or stdin and writes a cleaned copy
where emails, IP addresses, tokens, passwords, card numbers and similar
values are replaced with readable placeholders such as ``[REDACTED:email]``.
The original is never modified unless you explicitly write over it with
``-o`` pointing at the same path.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter
from pathlib import Path

# --- patterns (applied in order; earlier = more specific) -------------------

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}")
_KNOWN_TOKEN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}"                      # AWS access key id
    r"|gh[pousr]_[A-Za-z0-9]{20,}"                # GitHub classic tokens
    r"|github_pat_[A-Za-z0-9_]{20,}"              # GitHub fine-grained PAT
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"              # Slack tokens
    r"|sk-[A-Za-z0-9]{20,})\b"                    # OpenAI-style keys
)
_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"auth[_-]?token|client[_-]?secret)\b(\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;\"'&]+)"
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(
    r"\b(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}\b"
    r"|\b[0-9A-Fa-f:]*::[0-9A-Fa-f:]*[0-9A-Fa-f]\b"
)
_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_HOME_PATH = re.compile(r"(/home/|/Users/|[A-Za-z]:\\Users\\)[^/\\\s:'\"]+")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def redact(text: str, *, keep_emails: bool = False,
           keep_ips: bool = False) -> tuple[str, Counter]:
    """Return (cleaned text, counts of each redacted kind)."""
    counts: Counter = Counter()

    def sub(pattern: re.Pattern, kind: str, s: str,
            repl: str | None = None) -> str:
        def _replace(m: re.Match) -> str:
            counts[kind] += 1
            return repl if repl is not None else f"[REDACTED:{kind}]"
        return pattern.sub(_replace, s)

    text = sub(_PRIVATE_KEY, "private-key", text)
    text = sub(_JWT, "jwt", text)
    text = _BEARER.sub(
        lambda m: (counts.update(["bearer-token"]),
                   f"{m.group(1)} [REDACTED:bearer-token]")[1], text)
    text = sub(_KNOWN_TOKEN, "token", text)

    def _assignment(m: re.Match) -> str:
        counts["secret"] += 1
        return f"{m.group(1)}{m.group(2)}[REDACTED:secret]"
    text = _ASSIGNMENT.sub(_assignment, text)

    if not keep_emails:
        text = sub(_EMAIL, "email", text)

    def _card(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            counts["card"] += 1
            return "[REDACTED:card]"
        return m.group(0)
    text = _CARD_CANDIDATE.sub(_card, text)

    if not keep_ips:
        def _ipv4(m: re.Match) -> str:
            if all(int(part) <= 255 for part in m.group(0).split(".")):
                counts["ipv4"] += 1
                return "[REDACTED:ipv4]"
            return m.group(0)
        text = _IPV4.sub(_ipv4, text)
        def _ipv6(m: re.Match) -> str:
            try:
                ipaddress.IPv6Address(m.group(0))
            except ValueError:
                return m.group(0)
            counts["ipv6"] += 1
            return "[REDACTED:ipv6]"
        text = _IPV6.sub(_ipv6, text)

    text = sub(_MAC, "mac", text)
    text = _HOME_PATH.sub(
        lambda m: (counts.update(["username"]),
                   f"{m.group(1)}[REDACTED:username]")[1], text)
    return text, counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Redact emails, IPs, tokens, passwords and card numbers "
                    "from a log before you share it. Runs fully offline.")
    parser.add_argument("file", nargs="?",
                        help="log file to clean (default: read stdin)")
    parser.add_argument("-o", "--output",
                        help="write the cleaned log here (default: stdout)")
    parser.add_argument("--keep-emails", action="store_true",
                        help="do not redact email addresses")
    parser.add_argument("--keep-ips", action="store_true",
                        help="do not redact IP addresses")
    parser.add_argument("--report", action="store_true",
                        help="print a JSON count of redactions to stderr")
    parser.add_argument("--check", action="store_true",
                        help="print nothing; exit 1 if anything would be "
                             "redacted (useful in CI)")
    args = parser.parse_args(argv)

    try:
        raw = (Path(args.file).read_text(encoding="utf-8", errors="replace")
               if args.file else sys.stdin.read())
    except OSError as exc:
        print(f"error: cannot read {args.file}: {exc.strerror}",
              file=sys.stderr)
        return 2

    cleaned, counts = redact(raw, keep_emails=args.keep_emails,
                              keep_ips=args.keep_ips)
    if args.report:
        print(json.dumps(dict(sorted(counts.items()))), file=sys.stderr)
    if args.check:
        return 1 if counts else 0
    if args.output:
        try:
            Path(args.output).write_text(cleaned, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc.strerror}",
                  file=sys.stderr)
            return 2
    else:
        sys.stdout.write(cleaned)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
