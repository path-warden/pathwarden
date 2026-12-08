#!/usr/bin/env python3
"""Focused contract tests for the fixed WP7 recording producer."""
import os
from pathlib import Path
import pty
import select
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "wp7-recording-producer.c"


def build(directory: Path) -> Path:
    binary = directory / "wp7-recording-producer"
    subprocess.run(
        ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-s", str(SOURCE), "-o", str(binary)],
        check=True,
    )
    return binary

def read_until(stream, marker: bytes, timeout: float = 3.0) -> bytes:
    output = bytearray()
    deadline = __import__("time").monotonic() + timeout
    while marker not in output:
        remaining = deadline - __import__("time").monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            raise AssertionError(f"producer did not emit {marker!r}")
        chunk = os.read(stream.fileno(), 8192)
        if not chunk:
            raise AssertionError(f"producer closed before {marker!r}")
        output.extend(chunk)
    return bytes(output)


def expected_records(nonce: str, phase: int) -> bytes:
    first = 0 if phase == 1 else 2048
    return b"".join(
        f"WP7 nonce={nonce} phase={phase} seq={first + i:04d} "
        "payload=0123456789abcdef0123456789abcdef0123456789abcdef\n".encode()
        for i in range(2048)
    )


def run_valid(binary: Path, nonce: str) -> bytes:
    process = subprocess.Popen([str(binary), "-c", nonce], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert process.stdin is not None and process.stdout is not None
    process.stdin.write(b"phase1\n")
    process.stdin.flush()
    first = read_until(process.stdout, f"WP7-PHASE1-DONE nonce={nonce}\n".encode())
    assert first == expected_records(nonce, 1) + f"WP7-PHASE1-DONE nonce={nonce}\n".encode()
    assert process.poll() is None
    process.stdin.write(b"phase2\n")
    process.stdin.flush()
    second = read_until(process.stdout, f"WP7-BARRIER nonce={nonce}\n".encode())
    assert second == expected_records(nonce, 2) + f"WP7-BARRIER nonce={nonce}\n".encode()
    assert process.poll() is None, "barrier must hold the SSH exec open"
    process.stdin.write(b"release\n")
    process.stdin.close()
    tail = process.stdout.read()
    assert process.wait(timeout=3) == 0
    assert tail == f"WP7-RELEASE nonce={nonce}\n".encode()
    return first + second + tail


def assert_invalid(binary: Path, args: list[str], signal: bytes = b"") -> None:
    process = subprocess.Popen([str(binary), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout, _ = process.communicate(signal, timeout=3)
    assert process.returncode != 0, (args, signal)
    assert b"WP7-RELEASE" not in stdout

def assert_pty_rejected(binary: Path) -> None:
    master, slave = pty.openpty()
    process = subprocess.Popen([str(binary), "-c", "pty"], stdin=slave, stdout=slave, stderr=subprocess.DEVNULL)
    os.close(slave)
    assert process.wait(timeout=3) == 64
    os.close(master)

def main() -> None:
    with tempfile.TemporaryDirectory(prefix="wp7-producer-") as temp:
        binary = build(Path(temp))
        first = run_valid(binary, "run-01_A")
        second = run_valid(binary, "run-01_A")
        assert first == second, "same nonce and signals must produce identical bytes"
        assert len(first) > 4 * 65536, len(first)
        assert_invalid(binary, ["-c", "bad nonce"])
        assert_invalid(binary, ["-c", "bad;nonce"])
        assert_invalid(binary, ["-c"])
        assert_invalid(binary, ["-x", "run-01_A"])
        for signal in (b"phase2\n", b"phase1\nnope\n", b"phase1", b"phase1\n" + b"x" * 64 + b"\n", b"phase1\nnope\x00\n"):
            assert_invalid(binary, ["-c", "invalid-test"], signal)
        assert_pty_rejected(binary)
        process = subprocess.Popen([str(binary), "-c", "disconnect"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert process.stdin is not None and process.stdout is not None
        process.stdin.write(b"phase1\n")
        process.stdin.flush()
        read_until(process.stdout, b"WP7-PHASE1-DONE nonce=disconnect\n")
        process.stdin.close()
        process.stdout.read()
        assert process.wait(timeout=3) != 0
    print("PASS wp7-recording-producer: static build, deterministic multi-chunk bursts, exact barrier/hold/release, invalid argv/signals/NUL/PTY, disconnect")


if __name__ == "__main__":
    main()
