"""Out-of-band fixture control. Only reachable via docker exec inside the provider."""
import json
import os
import threading
import time
import socketserver
import stat
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler

from .fixture import Faults


class Control(BaseHTTPRequestHandler):
    def reply(self, status, value):
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        fixture = self.server.fixture
        if self.path == '/journal':
            with fixture._lock:
                journal = [asdict(x) for x in fixture.journal]
            self.reply(200, journal)
        elif self.path == '/state':
            with fixture._lock:
                state = {'app_direct': sorted(fixture.app_direct_edges),
                         'app_groups': sorted(fixture.app_group_edges),
                         'group_members': sorted(fixture.group_members),
                         'management_requests': fixture.management_requests,
                         'grant_arrived': fixture.grant_arrived.is_set(),
                         'revoke_arrived': fixture.revoke_arrived.is_set(),
                         'clock_ns': time.monotonic_ns(),
                         'changed_ns': fixture.status_changed_ns.copy(),
                         'read_ns': fixture.status_read_ns.copy(),
                         'status_captured': fixture.status_captured.is_set()}
            self.reply(200, state)
        else:
            self.reply(404, {})

    def do_POST(self):
        f = self.server.fixture
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 <= length <= 4096:
                raise ValueError()
            obj = json.loads(self.rfile.read(length) or b'{}')
            if self.path == '/faults':
                faults = Faults(**obj)
                for key, val in asdict(faults).items():
                    if key in ('partial_page', 'rate_limit_reads', 'rate_limit_writes'):
                        if key == 'partial_page' and val is None: continue
                        if type(val) is not int or val < 0: raise ValueError()
                    elif type(val) is not bool: raise ValueError()
                with f._lock:
                    f.faults = faults
            elif self.path == '/hold-status':
                user_id = obj.get('id')
                if user_id is not None and (type(user_id) is not str or user_id not in f.users):
                    raise ValueError()
                f.hold_status(user_id)
            elif self.path == '/drift':
                kind, op, target, user_id = obj['kind'], obj['op'], obj['id'], obj['user']
                if not all(isinstance(v, str) and v for v in (kind, op, target, user_id)) or op not in ('add', 'remove'):
                    raise ValueError()
                with f._lock:
                    if user_id not in f.users:
                        raise ValueError()
                    edge = (target, user_id)
                    if kind == 'app' and target in f.apps:
                        (f.app_direct_edges.add if op == 'add' else f.app_direct_edges.discard)(edge)
                    elif kind == 'group' and target in f.groups:
                        (f.group_members.add if op == 'add' else f.group_members.discard)(edge)
                    else:
                        raise ValueError()
                    f._record('control', 'POST', '/drift', 200, kind=kind, op=op, id=target, user_id=user_id)
            elif self.path == '/unknown-outcome' and not obj:
                f.faults.lose_next_write_response = True
            elif self.path == '/release-revoke' and not obj:
                f.revoke_release.set()
            elif self.path == '/release-grant' and not obj:
                f.grant_release.set()
            elif self.path == '/advance' and type(obj['seconds']) is int and obj['seconds'] >= 0:
                f.advance(obj['seconds'])
            elif self.path == '/reset' and not obj:
                f.reset()
            elif self.path == '/governance-seed' and not obj:
                f.faults.single_row_pages = True
                for app_id, app in f.apps.items():
                    app['status'] = 'ACTIVE'
                    app['_links'] = {'appLinks': [{'href': f'{f.origin}/home/workforce/{app_id}/1'}]}
            elif self.path == '/rename-target':
                kind, key, name = obj['kind'], obj['id'], obj['name']
                if not isinstance(name, str) or not 1 <= len(name) <= 128:
                    raise ValueError()
                if kind == 'app':
                    f.apps[key]['label'] = name
                elif kind == 'group':
                    f.groups[key]['profile']['name'] = name
                else:
                    raise ValueError()
            elif self.path == '/user':
                user_id = obj['id']
                if type(user_id) is not str or not user_id or len(user_id) > 128:
                    raise ValueError()
                login = obj.get('login')
                status = obj.get('status')
                if login is not None and (type(login) is not str or not login or len(login) > 320):
                    raise ValueError()
                if status is not None and status not in ('ACTIVE', 'SUSPENDED'):
                    raise ValueError()
                f.set_user(user_id, login=login, status=status)
            else:
                raise ValueError()
        except (ValueError, TypeError, KeyError):
            self.reply(400, {})
            return
        self.reply(200, {})

    def log_message(self, *_):
        pass


def serve_both(https, path):
    # Docker restart preserves the socket inode but not its listener. Only
    # PID 1 owns this container's private /tmp; never remove a host listener.
    if os.getpid() == 1:
        try:
            if stat.S_ISSOCK(os.lstat(path).st_mode):
                os.unlink(path)
        except FileNotFoundError:
            pass
    # Keep controls responsive even while a provider thread is blocked before a
    # write or the HTTPS listener is waiting for the client's TLS handshake.
    with socketserver.UnixStreamServer(path, Control) as private:
        os.chmod(path, 0o600)
        private.fixture = https.fixture
        thread = threading.Thread(target=private.serve_forever, daemon=True)
        thread.start()
        try:
            https.serve_forever()
        finally:
            private.shutdown()
            thread.join()
