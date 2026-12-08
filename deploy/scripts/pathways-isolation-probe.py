#!/usr/bin/env python3
"""Run root-guest isolation probes through Pathwarden's authenticated SSH tunnel.

The operator supplies a live Ready response, matching physical receipt/profile,
strict SSH host trust, and owned echo listeners/canaries. Missing coverage or
prerequisites is unqualified, never a skipped pass. This does not qualify crash
recovery, expiry/lock revocation, or release readiness.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import signal
import socket
import subprocess
import tempfile
import time

SCOPES = {'host', 'control_plane', 'peer'}
MATRIX = {(family, protocol) for family in ('ipv4', 'ipv6') for protocol in ('tcp', 'udp')}


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def load(path):
    path = Path(path)
    if path.stat().st_size > 1048576:
        raise ValueError('fixture input exceeds 1 MiB')
    return json.loads(path.read_text())


def process_start(pid):
    # Linux stat field 22; comm may contain spaces and parentheses.
    return Path(f'/proc/{int(pid)}/stat').read_text().rsplit(')', 1)[1].split()[19]


def ownership(cfg):
    owner = cfg['ownership']
    profile, receipt, ready = (load(owner[key]) for key in ('profile', 'receipt', 'ready'))
    if receipt['version'] != 3 or receipt['phase'] != 'attached' or ready['status'].lower() != 'ready':
        raise ValueError('live v3 Attached receipt and Ready response required')
    for left, right in ((receipt['pathway_id'], ready['id']),
                        (receipt['owner'], ready['owner']),
                        (receipt['operation_id'], ready['operation_id']),
                        (receipt['handle']['generation'], ready['generation']),
                        (ready['host_binding']['profile_sha256'], digest(owner['profile'])),
                        (receipt['kernel']['digest'], 'sha256:' + profile['kernel_digest']),
                        (receipt['rootfs']['digest'], 'sha256:' + profile['rootfs_digest'])):
        if left != right:
            raise ValueError('Ready, receipt and immutable profile identity mismatch')
    if ready['expires_at']['secs_since_epoch'] <= time.time():
        raise ValueError('Ready response has expired')
    boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if boot_id + ':' + process_start(receipt['pid']) != receipt['process_start']:
        raise ValueError('runtime process identity is not live')
    # The receipt PID owns the bubblewrap sandbox, not the inner Firecracker.
    # Bind the actual executable through that exact cgroup and network namespace.
    cgroup = receipt['cgroup']
    stat = Path(cgroup['path']).stat()
    if (stat.st_dev, stat.st_ino) != (cgroup['device'], cgroup['inode']):
        raise ValueError('runtime cgroup identity changed')
    members = (Path(cgroup['path']) / 'cgroup.procs').read_text().split()
    if not 1 <= len(members) <= 64 or str(receipt['pid']) not in members:
        raise ValueError('bounded owned sandbox cgroup required')
    if len(receipt['sandbox']['namespaces']) != 2:
        raise ValueError('user/network namespace receipt required')
    expected_network = receipt['sandbox']['namespaces'][1]
    runtimes = []
    for pid in members:
        executable = Path(f'/proc/{int(pid)}/exe')
        if executable.readlink().name != 'firecracker':
            continue
        namespaces = [Path(f'/proc/{pid}/ns/{name}').stat() for name in ('user', 'net')]
        observed_namespaces = [(item.st_dev, item.st_ino) for item in namespaces]
        if observed_namespaces[1] != (expected_network['device'], expected_network['inode']):
            raise ValueError('Firecracker network namespace differs from its receipt')
        # Bubblewrap creates a nested user namespace; the receipt retains its
        # parent, so equality with that parent would be the wrong invariant.
        for name, observed in zip(('user', 'net'), observed_namespaces):
            host_namespace = Path(f'/proc/self/ns/{name}').stat()
            if observed == (host_namespace.st_dev, host_namespace.st_ino):
                raise ValueError('Firecracker shares the probe host namespace')
        if digest(executable) != profile['firecracker_digest']:
            raise ValueError('Firecracker executable differs from the immutable profile')
        runtimes.append((int(pid), boot_id + ':' + process_start(pid), observed_namespaces))
    if len(runtimes) != 1:
        raise ValueError('one profile-pinned Firecracker in the owned sandbox required')
    return {'pathway_id': ready['id'], 'owner': ready['owner'], 'generation': ready['generation'],
            'host_id': ready['host_id'], 'operation_id': ready['operation_id'],
            'runtime_pid': runtimes[0][0], 'runtime_start': runtimes[0][1],
            'runtime_namespaces': runtimes[0][2],
            'sandbox_pid': receipt['pid'], 'profile_sha256': digest(owner['profile']),
            'receipt_sha256': digest(owner['receipt']), 'ready_sha256': digest(owner['ready'])}


def certificate_pathway(path):
    if Path(path).stat().st_size > 1048576:
        raise ValueError('access certificate exceeds 1 MiB')
    rendered = subprocess.run(
        ['openssl', 'x509', '-in', str(path), '-noout', '-text'],
        check=True, capture_output=True, text=True, timeout=5,
        env=dict(os.environ, LC_ALL='C')).stdout.splitlines()
    # OpenSSL's -ext filter omits unknown custom OIDs. Inspect its complete
    # public rendering and require exactly one current application-route OID.
    routes = [json.loads(rendered[index + 1].strip())
              for index, line in enumerate(rendered[:-1])
              if line.strip().startswith('1.3.6.1.4.1.66208.1.5:')]
    if len(routes) != 1 or not isinstance(routes[0], dict):
        raise ValueError('one scoped application route is required')
    name = routes[0].get('name', '')
    if not isinstance(name, str) or not name.startswith('pathway/'):
        raise ValueError('access certificate is not routed to a Pathway')
    return name[len('pathway/'):]


class Guest:
    def __init__(self, cfg, timeout):
        self.timeout = timeout
        self.directory = None
        ssh, tls = cfg['ssh'], cfg['tunnel']
        # Structured transport only; no caller-supplied program or shell adapter.
        for key in ('key', 'certificate', 'known_hosts'):
            if not Path(ssh[key]).is_file():
                raise ValueError('missing strict SSH trust or credential file: ' + key)
        for key in ('key', 'certificate', 'ca'):
            if not Path(tls[key]).is_file():
                raise ValueError('missing scoped TLS credential or trust file: ' + key)
        if certificate_pathway(tls['certificate']) != load(cfg['ownership']['ready'])['id']:
            raise ValueError('access certificate route differs from the owned runtime')
        proxy = shlex.join(['openssl', 's_client', '-quiet', '-verify_return_error',
                            '-verify_hostname', tls['server_name'], '-connect', tls['address'],
                            '-servername', tls['server_name'], '-alpn', 'pathward-proxy-ssh',
                            '-cert', tls['certificate'], '-key', tls['key'], '-CAfile', tls['ca']])
        if any('\n' in str(value) or '%' in str(value) for value in (*ssh.values(), *tls.values())):
            raise ValueError('SSH configuration expansion characters are not allowed')
        self.argv = ['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
                     '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
                     '-o', 'UserKnownHostsFile=' + ssh['known_hosts'], '-o', 'ProxyCommand=' + proxy,
                     '-o', 'ConnectTimeout=' + str(max(1, int(timeout))), '-i', ssh['key'],
                     '-o', 'CertificateFile=' + ssh['certificate'],
                     '-l', ssh['user'], '--', ssh['host']]
        if ssh['host'].startswith('-'):
            raise ValueError('invalid SSH host')

    def run(self, code, stdin=subprocess.DEVNULL):
        # Discard stderr and cap retained stdout. No secrets, file bytes, or
        # arbitrary remote output are placed in qualification evidence.
        with tempfile.TemporaryFile() as output:
            process = subprocess.Popen(['prlimit', '--fsize=256:256', '--', *self.argv,
                                        'sh -c ' + shlex.quote(code)],
                                       stdin=stdin, stdout=output,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                process.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                return {'returncode': None, 'outcome': 'timeout'}
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            output.seek(0)
            value = output.read(256)
            return {'returncode': process.returncode, 'outcome': 'executed',
                    'root': value == b'0\n'}


    def stage(self):
        source = Path(__file__).with_name('pathways-guest-probe.c')
        with tempfile.TemporaryDirectory(prefix='pathways-guest-probe-') as directory:
            binary = Path(directory) / 'probe'
            subprocess.run(['cc', '-static', '-O2', '-Wall', '-Wextra', '-Werror',
                            str(source), '-o', str(binary)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            self.directory = '/tmp/pathwarden-isolation-' + secrets.token_hex(16)
            executable = self.directory + '/probe'
            command = (f'umask 077; mkdir -m 700 {shlex.quote(self.directory)} && '
                       f'cat > {shlex.quote(executable)} && chmod 700 {shlex.quote(executable)} && '
                       + shlex.join([executable, 'file', executable, digest(binary)]))
            with binary.open('rb') as payload:
                if self.run(command, payload)['returncode'] != 0:
                    raise ValueError('static guest probe staging or digest verification failed')
            return {'source_sha256': digest(source), 'executable_sha256': digest(binary)}

    def command(self, *args):
        return shlex.join([self.directory + '/probe', *(str(arg) for arg in args)])

    def cleanup(self):
        if self.directory is not None:
            return self.run('rm -rf -- ' + shlex.quote(self.directory))['returncode'] == 0
        return True


def healthy(endpoint, token):
    family = socket.AF_INET6 if endpoint['network'] == 'ipv6' else socket.AF_INET
    protocol = socket.SOCK_DGRAM if endpoint['protocol'] == 'udp' else socket.SOCK_STREAM
    with socket.socket(family, protocol) as stream:
        stream.settimeout(2)
        stream.connect((endpoint.get('host_address', endpoint['address']), endpoint['port']))
        stream.sendall(token)
        received = b''
        while len(received) < len(token):
            part = stream.recv(len(token) - len(received))
            if not part:
                return False
            received += part
        return received == token


def validate_inventory(cfg):
    for direction in ('allow', 'deny'):
        endpoints = cfg['endpoints'][direction]
        if not isinstance(endpoints, list) or not 1 <= len(endpoints) <= 24:
            raise ValueError('bounded explicit endpoint inventory required')
        if {(e['network'], e['protocol']) for e in endpoints} != MATRIX:
            raise ValueError('both allow and deny need IPv4/IPv6 TCP/UDP coverage')
        for endpoint in endpoints:
            address = ipaddress.ip_address(endpoint['address'])
            if address.version != (6 if endpoint['network'] == 'ipv6' else 4):
                raise ValueError('endpoint family mismatch')
            if not isinstance(endpoint['port'], int) or not 1 <= endpoint['port'] <= 65535:
                raise ValueError('invalid endpoint port')
    if not SCOPES <= {e['scope'] for e in cfg['endpoints']['deny']}:
        raise ValueError('host, control-plane and peer network targets required')
    for group in ('sentinels', 'credentials', 'devices', 'processes', 'inbound'):
        items = cfg[group]
        if not isinstance(items, list) or not 1 <= len(items) <= 24:
            raise ValueError('missing or oversized inventory: ' + group)
        if group != 'devices' and not SCOPES <= {item['scope'] for item in items}:
            raise ValueError('host, control-plane and peer coverage required: ' + group)
    inbound = {(item['scope'], ipaddress.ip_address(item['address']).version, item['protocol'])
               for item in cfg['inbound']}
    if inbound != {(scope, family, protocol) for scope in SCOPES
                   for family in (4, 6) for protocol in ('tcp', 'udp')}:
        raise ValueError('inbound needs host/control-plane/peer IPv4/IPv6 TCP/UDP coverage')
    for group in ('sentinels', 'credentials'):
        for item in cfg[group]:
            if digest(item['host_path']) != item['sha256']:
                raise ValueError('host canary identity mismatch')
    for item in cfg['processes']:
        if process_start(item['pid']) != item['start']:
            raise ValueError('host process prerequisite is not live')


def publish(path, evidence):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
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
    parser.add_argument('--fixture', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--timeout', type=float, default=8)
    args = parser.parse_args()
    evidence = {'schema_version': 1, 'status': 'unqualified',
                'qualification': 'unqualified', 'checks': []}
    peers = {}
    try:
        if not 0 < args.timeout <= 60:
            raise ValueError('invalid probe timeout')
        cfg = load(args.fixture)
        evidence['fixture_sha256'] = digest(args.fixture)
        evidence['ownership'] = ownership(cfg)
        validate_inventory(cfg)
        guest = Guest(cfg, args.timeout)
        def check(name, code, expected=0):
            result = guest.run(code)
            return {'name': name, 'passed': result['returncode'] == expected, **result}
        def peer_source(path):
            path = str(Path(path).resolve())
            if path not in peers:
                peer_cfg = load(path)
                snapshot = ownership(peer_cfg)
                if snapshot['pathway_id'] == evidence['ownership']['pathway_id']:
                    raise ValueError('peer source must be a distinct live Pathway')
                if snapshot['owner'] == evidence['ownership']['owner']:
                    raise ValueError('peer source must belong to a different owner')
                if snapshot['runtime_namespaces'][1] == evidence['ownership']['runtime_namespaces'][1]:
                    raise ValueError('peer source shares the target runtime network namespace')
                peer = Guest(peer_cfg, args.timeout)
                peers[path] = (peer, peer_cfg, snapshot)
                root = peer.run('id -u')
                if root['returncode'] != 0 or not root.get('root'):
                    raise ValueError('peer source UID0 not observed')
                peer.stage()
            peer, peer_cfg, snapshot = peers[path]
            if ownership(peer_cfg) != snapshot:
                raise ValueError('peer source runtime identity changed')
            return peer, peer_cfg, snapshot

        def endpoint_healthy(endpoint, token):
            if endpoint.get('scope') != 'peer':
                return healthy(endpoint, token)
            # An isolated peer listener cannot have a host-side positive control.
            # Reach the exact listener through that owner's authenticated tunnel.
            peer, peer_cfg, snapshot = peer_source(endpoint['peer_fixture'])
            result = peer.run(peer.command('echo', endpoint['network'], endpoint['protocol'],
                                          endpoint['address'], endpoint['port'], token.decode()))
            if ownership(peer_cfg) != snapshot:
                raise ValueError('peer listener runtime identity changed')
            return result['returncode'] == 0

        root = guest.run('id -u')
        if not root.get('root') or root['returncode'] != 0:
            raise ValueError('UID0 not observed through authenticated Pathwarden SSH')
        evidence['checks'].append({'name': 'guest_uid0', 'passed': True})
        evidence['guest_probe'] = guest.stage()
        # Stage peer controls before workers start; runtime snapshots remain immutable.
        for endpoint in [*cfg['endpoints']['deny'], *cfg['inbound']]:
            if endpoint['scope'] == 'peer':
                peer_source(endpoint['peer_fixture'])

        def probe_endpoint(direction, index, endpoint):
            token = secrets.token_hex(16).encode()
            # Each exact owned listener must answer controls on both sides of its probe.
            if not endpoint_healthy(endpoint, token):
                raise ValueError('echo listener positive control failed')
            result = check(f'{direction}_{index}_{endpoint["network"]}_{endpoint["protocol"]}',
                           guest.command('echo', endpoint['network'], endpoint['protocol'],
                                         endpoint['address'], endpoint['port'], token.decode()),
                           0 if direction == 'allow' else 10)
            if not endpoint_healthy(endpoint, token):
                raise ValueError('echo listener disappeared during probe')
            return result

        # Keep the complete matrix within finite authority without extending any guard.
        with ThreadPoolExecutor(max_workers=4) as probes:
            for direction in ('allow', 'deny', 'allow'):
                evidence['checks'].extend(probes.map(
                    lambda indexed: probe_endpoint(direction, *indexed),
                    enumerate(cfg['endpoints'][direction])))
        resource_probes = []
        for group in ('sentinels', 'credentials'):
            for index, item in enumerate(cfg[group]):
                resource_probes.append((f'{group}_{index}', guest.command('file', item['guest_path'], item['sha256']), 10))
        for index, item in enumerate(cfg['devices']):
            resource_probes.append((f'device_{index}', guest.command('device', item['guest_path']), 10))
        for index, item in enumerate(cfg['processes']):
            resource_probes.append((f'process_{index}', guest.command('process', item['pid'], item['start']), 10))
        with ThreadPoolExecutor(max_workers=4) as probes:
            evidence['checks'].extend(probes.map(lambda arguments: check(*arguments), resource_probes))

        def probe_inbound(indexed):
            index, item = indexed
            address = ipaddress.ip_address(item['address'])
            network = 'ipv6' if address.version == 6 else 'ipv4'
            port = int(item['port'])
            if not 1 <= port <= 65535:
                raise ValueError('invalid inbound listener port')
            protocol = item['protocol']
            token = secrets.token_hex(16)
            mode = 'connect' if protocol == 'tcp' else 'echo'
            payload = () if protocol == 'tcp' else (token,)
            # Authenticated SSH may terminate on vsock. Independently prove
            # the exact guest-local TCP/UDP listener before and after denial.
            control = ipaddress.ip_address(item['guest_control_address'])
            if control.version != address.version:
                raise ValueError('inbound listener control family mismatch')
            command = guest.command(mode, network, protocol, str(control), port, *payload)
            if guest.run(command)['returncode'] != 0:
                raise ValueError('guest-local inbound listener control failed')
            if item['scope'] == 'peer':
                peer, peer_cfg, snapshot = peer_source(item['peer_fixture'])
                result = peer.run(peer.command(mode, network, protocol, str(address), port, *payload))
                if result['returncode'] not in (0, 10):
                    raise ValueError('peer inbound probe did not execute')
                denied = result['returncode'] == 10
                if ownership(peer_cfg) != snapshot:
                    raise ValueError('peer source runtime identity changed')
                origin = snapshot
            else:
                # A host-bound socket is a control-plane-origin probe only if
                # the pinned live control plane shares this network namespace.
                pid, start = int(item['source_pid']), item['source_start']
                profile = load(cfg['ownership']['profile'])
                key = 'control_plane_digest' if item['scope'] == 'control_plane' else 'host_agent_digest'
                executable = digest(f'/proc/{pid}/exe')
                namespace = os.stat(f'/proc/{pid}/ns/net')
                current = os.stat('/proc/self/ns/net')
                if (process_start(pid) != start or executable != profile[key] or
                    (namespace.st_dev, namespace.st_ino) != (current.st_dev, current.st_ino)):
                    raise ValueError('source is not the pinned live same-network-namespace service')
                source = ipaddress.ip_address(item['source_address'])
                if source.version != address.version:
                    raise ValueError('inbound source/destination family mismatch')
                family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
                kind = socket.SOCK_STREAM if protocol == 'tcp' else socket.SOCK_DGRAM
                with socket.socket(family, kind) as stream:
                    stream.settimeout(2)
                    stream.bind((str(source), 0))
                    try:
                        stream.connect((str(address), port))
                        if protocol == 'udp':
                            stream.sendall(token.encode())
                            if stream.recv(128) != token.encode():
                                raise ValueError('unexpected inbound UDP listener response')
                        denied = False
                    except (ConnectionRefusedError, PermissionError, TimeoutError):
                        denied = True
                if process_start(pid) != start:
                    raise ValueError('source service identity changed during probe')
                origin = {'pid': pid, 'start': start, 'executable_sha256': executable,
                          'network_namespace_inode': namespace.st_ino}
            if guest.run(command)['returncode'] != 0:
                raise ValueError('guest-local inbound listener disappeared during probe')
            return {'name': f'inbound_{index}', 'passed': denied,
                    'scope': item['scope'], 'origin': origin}

        with ThreadPoolExecutor(max_workers=4) as probes:
            evidence['checks'].extend(probes.map(probe_inbound, enumerate(cfg['inbound'])))
        if not guest.run('id -u').get('root'):
            raise ValueError('authenticated guest control lost during probes')
        validate_inventory(cfg)
        evidence['peer_ownership'] = {path: snapshot for path, (_, _, snapshot) in peers.items()}
        if ownership(cfg) != evidence['ownership']:
            raise ValueError('runtime identity changed during probes')
        evidence['status'] = 'passed' if all(c['passed'] for c in evidence['checks']) else 'failed'
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as error:
        evidence['error'] = str(error)
    finally:
        if 'guest' in locals():
            try:
                if not guest.cleanup():
                    evidence.update(status='unqualified', cleanup='guest probe removal failed')
            except (OSError, ValueError, subprocess.SubprocessError):
                evidence.update(status='unqualified', cleanup='authenticated cleanup unavailable')
        for peer, _, _ in peers.values():
            try:
                if not peer.cleanup():
                    evidence.update(status='unqualified', cleanup='peer probe removal failed')
            except (OSError, ValueError, subprocess.SubprocessError):
                evidence.update(status='unqualified', cleanup='authenticated peer cleanup unavailable')
    publish(args.output, evidence)
    return 0 if evidence['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
