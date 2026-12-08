#!/usr/bin/env python3
"""Deterministic calculations for Kubernetes integration measurements."""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from pathlib import Path

SIZE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?i?b)$", re.IGNORECASE)
UNITS = {
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "tb": 1000**4,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
    "tib": 1024**4,
}


def parse_size(value: str) -> int:
    match = SIZE.match(value.strip())
    if match is None:
        raise ValueError(f"unsupported size: {value}")
    return round(float(match.group(1)) * UNITS[match.group(2).lower()])


def memory_total(lines: list[str]) -> int:
    total = 0
    for line in lines:
        usage = line.split("/", maxsplit=1)[0].strip()
        if usage:
            total += parse_size(usage)
    return total

def peak_incremental(samples: list[int]) -> int:
    if not samples:
        return 0
    return max(0, max(samples) - samples[0])


def summarize(provider: str, results: list[dict[str, object]]) -> dict[str, object]:
    if not results:
        raise ValueError("at least one measurement result is required")
    samples = []
    for result in results:
        metrics = result["metrics"]
        assert isinstance(metrics, dict)
        samples.append(
            {
                "runId": result["runId"],
                "readyMs": metrics["readyMs"],
                "scenarioMs": metrics["scenarioMs"],
                "peakIncrementalBytes": metrics["peakIncrementalBytes"],
                "images": result["images"],
            }
        )
    return {
        "schemaVersion": 1,
        "provider": provider,
        "samples": samples,
        "median": {
            "readyMs": statistics.median_low(sample["readyMs"] for sample in samples),
            "scenarioMs": statistics.median_low(sample["scenarioMs"] for sample in samples),
            "peakIncrementalBytes": statistics.median_low(
                sample["peakIncrementalBytes"] for sample in samples
            ),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("memory-total")
    subparsers.add_parser("peak-incremental")
    summary = subparsers.add_parser("summarize")
    summary.add_argument("--provider", required=True, choices=("k3d", "kind"))
    summary.add_argument("--output", type=Path, required=True)
    summary.add_argument("results", nargs="+", type=Path)
    args = parser.parse_args()

    if args.command == "memory-total":
        print(memory_total(sys.stdin.read().splitlines()))
        return 0
    if args.command == "peak-incremental":
        samples = [
            json.loads(line)["totalBytes"]
            for line in sys.stdin.read().splitlines()
            if line.strip()
        ]
        print(peak_incremental(samples))
        return 0

    results = [json.loads(path.read_text(encoding="utf-8")) for path in args.results]
    document = summarize(args.provider, results)
    temporary = args.output.with_name(args.output.name + ".tmp")
    temporary.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    temporary.replace(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
