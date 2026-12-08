#!/usr/bin/env python3
"""Redact integration artifacts and apply a deterministic byte bound."""

from __future__ import annotations

import argparse
import base64
import re
from pathlib import Path

SENSITIVE_KEY = re.compile(
    r"(?i)(join[-_]?token|encryption[-_]?key|web[-_]?admin[-_]?password|"
    r"authorization|password|secret|token)"
)
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
URL_SECRET = re.compile(r"(?i)([?&](?:token|password|secret)=)[^&\s]+")
INLINE_SECRET = re.compile(
    r"(?i)(\b(?:join[-_]?token|encryption[-_]?key|web[-_]?admin[-_]?password|"
    r"authorization|password|secret|token)\s*[=:]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;}\]&]+)"
)
PRIVATE_VALUE = re.compile(
    r"^\s*(joinToken|encryptionKey|webAdminPassword):\s*[\"']?([^\"'\s]+)",
    re.IGNORECASE,
)


def secret_forms(values_path: Path | None) -> set[str]:
    if values_path is None or not values_path.exists():
        return set()
    forms: set[str] = set()
    for line in values_path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = PRIVATE_VALUE.match(line)
        if match is None:
            continue
        value = match.group(2)
        if not value:
            continue
        forms.add(value)
        forms.add(base64.b64encode(value.encode()).decode())
    return forms


def redact_line(line: str, known_secrets: set[str]) -> str:
    for secret in known_secrets:
        line = line.replace(secret, "<redacted>")
    line = BEARER.sub("Bearer <redacted>", line)
    line = URL_SECRET.sub(r"\1<redacted>", line)
    line = INLINE_SECRET.sub(r"\1<redacted>", line)

    separator = line.find(":")
    equals = line.find("=")
    positions = [position for position in (separator, equals) if position >= 0]
    if positions:
        position = min(positions)
        key = line[:position]
        if SENSITIVE_KEY.search(key):
            suffix = "\n" if line.endswith("\n") else ""
            return f"{line[: position + 1]} <redacted>{suffix}"
    return line


def redact(data: bytes, known_secrets: set[str], limit: int) -> tuple[bytes, bool]:
    text = data.decode("utf-8", errors="replace")
    redacted = "".join(redact_line(line, known_secrets) for line in text.splitlines(keepends=True))
    encoded = redacted.encode()
    if len(encoded) <= limit:
        return encoded, False
    marker = f"[truncated: retained final {limit} bytes]\n".encode()
    retained = encoded[-limit:]
    return marker + retained, True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--values", type=Path)
    parser.add_argument("--limit", type=int, required=True)
    args = parser.parse_args()
    if args.limit <= 0:
        parser.error("--limit must be positive")

    output, truncated = redact(args.input.read_bytes(), secret_forms(args.values), args.limit)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_name(args.output.name + ".tmp")
    temporary.write_bytes(output)
    temporary.replace(args.output)
    return 3 if truncated else 0


if __name__ == "__main__":
    raise SystemExit(main())
