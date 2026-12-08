#!/usr/bin/env python3
"""Inject SIGKILL at a hash-pinned, runtime-selected durable journal boundary.

An injected fault is NOT reconciliation or release qualification. The caller owns
confinement, workload generation, restart, resource inventory and quota assertions.
Only the selected inferior is killed; children require caller-owned cleanup.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
BOUNDARIES = {
    "host": ("crates/pathways-remote/src/journal.rs", {
        "before": "        self.poisoned = true;",
        "after": "        self.apply(event)?;",
    }),
    "source": ("services/pathways/src/record/operation.rs", {
        "before": "        let receipt = self",
        "after": "        operation.revision = receipt.committed_revision;",
    }),
}

# Executed by GDB's Python interpreter, not the inferior. No inferior calls,
# production hooks, arbitrary expressions, or target output used as evidence.
DRIVER = r'''
import gdb, json, os, re, select, signal
plan = PLAN
result_path = RESULT_PATH
observed = None
failure = None

def dereference(value):
    while value.type.code in (gdb.TYPE_CODE_REF, gdb.TYPE_CODE_PTR):
        value = value.dereference()
    return value

def byte_vector(value):
    value = dereference(value)
    length = int(value['len'])
    if length < 0 or length > 1048576:
        raise RuntimeError('unsupported vector length')
    def pointers(node, depth=0):
        if depth > 12:
            raise RuntimeError('unsupported pointer layout')
        if node.type.code == gdb.TYPE_CODE_PTR:
            return [int(node)]
        if node.type.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
            return []
        found = []
        for field in node.type.fields():
            if field.name:
                found.extend(pointers(node[field.name], depth + 1))
        return found
    addresses = pointers(value['buf'])
    if len(addresses) != 1:
        raise RuntimeError('unsupported vector pointer layout')
    return bytes(gdb.selected_inferior().read_memory(addresses[0], length))

def rust_string(value):
    return byte_vector(dereference(value)['vec']).decode('utf-8')

def variant(value):
    text = str(value)
    match = re.fullmatch(r'(?:[A-Za-z_][A-Za-z_0-9]*::)*([A-Za-z_][A-Za-z_0-9]*)', text)
    if not match:
        raise RuntimeError('unsupported enum debug representation')
    return match.group(1)

def host_selector():
    event = json.loads(byte_vector(gdb.selected_frame().read_var('bytes')))
    kind = event['kind']
    if kind != plan['event']:
        return None
    selected = {'event': kind}
    if kind in ('Trust', 'Generation'):
        return selected
    if kind == 'Reconciled':
        selected['operation_id'] = event['operation_id']
    else:
        record = event.get('record')
        if record is None:
            # Bind this journal to an actually opened inferior FD, not an
            # unrelated file containing a convenient Accepted event.
            journal = plan['journal']
            expected = os.stat(journal)
            pid = gdb.selected_inferior().pid
            bound = False
            for fd in os.listdir('/proc/%s/fd' % pid):
                try:
                    actual = os.stat('/proc/%s/fd/%s' % (pid, fd))
                    bound |= (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino)
                except OSError:
                    pass
            if not bound:
                raise RuntimeError('journal is not opened by inferior')
            with open(journal, 'rb') as stream:
                total = 0
                while True:
                    header = stream.read(4)
                    if not header:
                        break
                    if len(header) != 4:
                        raise RuntimeError('incomplete preceding journal frame')
                    length = int.from_bytes(header, 'big')
                    total += length + 4
                    if length > 1048576 or total > 67108864:
                        raise RuntimeError('journal exceeds frame limits')
                    raw = stream.read(length)
                    if len(raw) != length:
                        raise RuntimeError('incomplete preceding journal body')
                    prior = json.loads(raw)
                    if prior.get('kind') == 'Accepted' and prior.get('key') == event['key']:
                        record = prior['record']
            if record is None:
                raise RuntimeError('event has no original accepted operation')
        selected['operation_id'] = record['identity']['operation_id']
        selected['action'] = record['action']
    return selected if all(selected.get(k) == plan.get(k) for k in ('operation_id', 'action') if k in selected) else None

def source_selector():
    operation = dereference(gdb.selected_frame().read_var('operation'))
    selected = {'operation_id': rust_string(operation['id']),
                'phase': variant(operation['phase']),
                'action': variant(operation['kind'])}
    return selected if all(selected[k] == plan[k] for k in selected) else None

class Boundary(gdb.Breakpoint):
    def stop(self):
        global observed, failure
        try:
            selected = host_selector() if plan['target'] == 'host' else source_selector()
            if selected is None:
                return False
            frame = gdb.selected_frame()
            location = frame.find_sal()
            if location.line != plan['line']:
                raise RuntimeError('breakpoint relocated to another line')
            observed = dict(selected, pid=gdb.selected_inferior().pid,
                            line=location.line, function=frame.name())
        except Exception as error:
            failure = type(error).__name__ + ': ' + str(error)
        return True

result = {'status': 'failed'}
try:
    gdb.execute('set pagination off')
    gdb.execute('set confirm off')
    gdb.execute('set debuginfod enabled off')
    gdb.execute('set startup-with-shell off')
    gdb.execute('set print thread-events off')
    Boundary(plan['source'] + ':' + str(plan['line']))
    gdb.execute('run', to_string=True)
    if failure:
        result['error'] = failure
    elif observed:
        # Pin the stopped inferior's identity before sending the fatal signal.
        inferior = gdb.selected_inferior()
        if not all(thread.is_stopped() for thread in inferior.threads()):
            raise RuntimeError('inferior threads are not all stopped')
        pidfd = os.pidfd_open(observed['pid'])
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            try:
                gdb.execute('continue', to_string=True)
            except gdb.error:
                # GDB can race a killed Tokio thread while reading registers.
                # Kernel pidfd readiness, not debugger wording, proves exit.
                pass
            try:
                gdb.execute('kill', to_string=True)
            except gdb.error:
                pass
            if not select.select([pidfd], [], [], 5)[0]:
                raise RuntimeError('inferior exit after SIGKILL not observed')
        finally:
            os.close(pidfd)
        result = {'status': 'injected', 'observed': observed, 'signal': 'SIGKILL',
                  'termination': 'pidfd_exit_after_sigkill'}
    else:
        result['error'] = 'inferior exited or stopped before selected boundary'
except Exception as error:
    result['error'] = type(error).__name__ + ': ' + str(error)
finally:
    if gdb.selected_inferior().pid:
        try:
            gdb.execute('kill', to_string=True)
        except gdb.error:
            pass
    with open(result_path, 'w') as output:
        json.dump(result, output)
'''


def sha256(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def publish(path, evidence):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name)
    try:
        with os.fdopen(fd, 'w') as output:
            json.dump(evidence, output, sort_keys=True)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', required=True, type=Path)
    parser.add_argument('--evidence', required=True, type=Path)
    parser.add_argument('binary', type=Path)
    parser.add_argument('args', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    evidence = {'schema_version': 1, 'status': 'failed', 'qualification': 'unqualified'}
    started = time.monotonic()
    try:
        if args.plan.stat().st_size > 65536:
            raise ValueError('plan too large')
        plan = json.loads(args.plan.read_text())
        target, boundary = plan['target'], plan['boundary']
        source, anchors = BOUNDARIES[target]
        lines = (ROOT / source).read_text().splitlines()
        matches = [i + 1 for i, line in enumerate(lines) if line == anchors[boundary]]
        if len(matches) != 1:
            raise ValueError('unsupported or ambiguous source layout')
        binary = args.binary.resolve(strict=True)
        for path, key in ((binary, 'executable_sha256'), (ROOT / source, 'source_sha256')):
            if sha256(path) != plan[key]:
                raise ValueError(key + ' mismatch')
        timeout = plan.get('timeout_seconds', 60)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 300:
            raise ValueError('timeout must be in (0, 300]')
        if target == 'host':
            if plan['event'] not in ('Trust', 'Generation', 'Accepted', 'Sequence', 'Outcome', 'Reconciled'):
                raise ValueError('unsupported host event')
            if plan['event'] in ('Sequence', 'Outcome'):
                plan['journal'] = str(Path(plan['journal']).resolve(strict=True))
            required = [] if plan['event'] in ('Trust', 'Generation') else ['operation_id']
            if plan['event'] in ('Accepted', 'Sequence', 'Outcome'):
                required.append('action')
        else:
            required = ['phase', 'action', 'operation_id']
        for key in required:
            if not isinstance(plan.get(key), str) or not plan[key] or len(plan[key]) > 256:
                raise ValueError('missing or invalid runtime selector: ' + key)
        plan.update(source=source, line=matches[0])
        evidence.update({key: plan[key] for key in ('target', 'boundary', 'source', 'line', 'executable_sha256', 'source_sha256')})
        with tempfile.TemporaryDirectory(prefix='pathways-fault-') as directory:
            driver, result = Path(directory) / 'driver.py', Path(directory) / 'result.json'
            driver.write_text(DRIVER.replace('PLAN', repr(plan), 1).replace('RESULT_PATH', repr(str(result)), 1))
            process = subprocess.Popen(['gdb', '--batch', '-nx', '-iex', 'set debuginfod enabled off',
                                        '-x', str(driver), '--args', str(binary), *args.args],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True, cwd=ROOT)
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise RuntimeError('debugger deadline exceeded; caller must reconcile owned children')
            if not result.exists():
                raise RuntimeError('debugger failed before producing an observation')
            evidence.update(json.loads(result.read_text()))
            if process.returncode != 0:
                evidence.update(status='failed', error='debugger exited unsuccessfully')
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        evidence.update(status='failed', error=str(error))
    evidence['duration_ms'] = round((time.monotonic() - started) * 1000)
    publish(args.evidence, evidence)
    return 0 if evidence['status'] == 'injected' else 2


if __name__ == '__main__':
    raise SystemExit(main())
