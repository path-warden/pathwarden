#!/usr/bin/env python3
"""Assemble an unsigned x86_64 WP7 candidate offline. Never mounts a filesystem or uses KVM."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
KERNEL = '00ea8490cea8adfa9f39a73e4b5415daf74d4c64d8e74d7ffe934e01d746d511'
FIRECRACKER = '99ad0f5cd0514a88aad0e9ae8cfdb3cc3b4ab9d190e1194602406c786b5de7a5'
SHELL = '/usr/local/bin/wp7-recording-producer'
AGENT = '/usr/local/bin/pathway-agent'
EPOCH = 1704067200
# Pinned kernel mounts devtmpfs and configures eth0 from the host's boot arguments.
INIT = b'''#!/usr/bin/bash
set -eu
umask 077
/usr/bin/mount -n -t proc -o nosuid,nodev,noexec proc /proc
/usr/bin/mount -n -t tmpfs -o mode=0755,nosuid,nodev,noexec tmpfs /run
/usr/bin/ip link set lo up
/usr/bin/ip route replace 169.254.169.254/32 dev eth0
exec /usr/local/bin/pathway-agent --record
'''
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'TZ': 'UTC'}


def digest(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


class HashedInput:
    """Record precisely the bytes that tarfile copies into the guest."""
    def __init__(self, source):
        self.source = source
        self.hash = hashlib.sha256()

    def read(self, size):
        data = self.source.read(size)
        self.hash.update(data)
        return data


def elf_files(binary):
    """Resolve trusted native release inputs; include only their system ELF dependencies."""
    info = subprocess.check_output(['readelf', '-lW', binary], env=ENV, text=True)
    interp = re.search(r'Requesting program interpreter: (\S+)\]', info)
    if not interp:
        return {}
    loader = interp[1]
    if loader != '/lib64/ld-linux-x86-64.so.2':
        raise ValueError(f'unexpected ELF interpreter: {loader}')
    lines = subprocess.check_output([loader, '--list', binary], env=ENV, text=True)
    libs = {loader: Path(loader)}
    for line in lines.splitlines():
        dep = line.strip().split(' => ')[-1].split(' (')[0]
        if dep == 'linux-vdso.so.1':
            continue
        path = Path(dep)
        if not path.is_absolute() or not any(path.resolve().is_relative_to(base) for base in ('/usr/lib', '/usr/lib64', '/lib', '/lib64')):
            raise ValueError(f'non-system ELF dependency: {line}')
        libs[dep] = path
    return libs


def build(args, work):
    release = args.release_dir.resolve()
    bins = {name: release / name for name in ('pathward-server', 'pathways-host', 'pathway-agent')}
    artifacts = {name: digest(path) for name, path in {**bins, 'vmlinux': args.kernel, 'firecracker': args.firecracker}.items()}
    for name, pin in [('vmlinux', KERNEL), ('firecracker', FIRECRACKER)]:
        if artifacts[name] != pin:
            raise ValueError(f'{name} does not match pinned candidate')
    if args.expect:
        expected = json.loads(args.expect.read_text())
        if expected['artifacts'] != artifacts:
            raise ValueError('candidate inputs differ from retained manifest')

    producer = work / 'producer'
    cc = ['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-static', '-s', '-Wl,--build-id=none']
    subprocess.run([*cc, HERE / 'wp7-recording-producer.c', '-o', producer], check=True, env=ENV)
    files = {f'/usr/bin/{name}': Path('/usr/bin') / name for name in ('bash', 'env', 'setpriv', 'setsid', 'mount', 'ip')}
    files.update({SHELL: producer, AGENT: bins['pathway-agent']})
    for executable in list(files.values()):
        files.update(elf_files(executable))
    # Do not copy the host's passwd, resolver settings, shell, home, keys or image layers.
    literals = {'/sbin/init': INIT, '/etc/passwd': f'wp7:x:1000:1000:WP7:/home/wp7:{SHELL}\n'.encode(),
                '/etc/group': b'wp7:x:1000:\n', '/etc/nsswitch.conf': b'passwd: files\ngroup: files\nhosts: files\n'}
    dirs = {'/dev', '/proc', '/run', '/home/wp7'}
    for name in [*files, *literals, *dirs]:
        dirs.update(str(p) for p in Path(name).parents if p != Path('/'))
    tar = work / 'root.tar'
    guest = {}
    with tarfile.open(tar, 'w', format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(dirs | files.keys() | literals.keys()):
            entry = tarfile.TarInfo(name.lstrip('/'))
            entry.mtime = EPOCH
            if name in dirs:
                entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(entry)
                continue
            entry.mode = 0o444 if name.startswith('/etc/') else 0o555
            if name in literals:
                data = literals[name]
                guest[name] = hashlib.sha256(data).hexdigest()
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            else:
                with files[name].open('rb') as source:
                    entry.size = os.fstat(source.fileno()).st_size
                    stream = HashedInput(source)
                    archive.addfile(entry, stream)
                    guest[name] = stream.hash.hexdigest()
    if guest[AGENT] != artifacts['pathway-agent']:
        raise ValueError('agent changed during image assembly')
    image = work / 'rootfs.ext4'
    # Explicit format/seed, sorted numeric-owner tar and fake clock; no random journal.
    config = work / 'mke2fs.conf'
    config.write_text('[fs_types]\n ext4 = {\n  features = extent\n }\n')
    mkfs_env = {**ENV, 'E2FSPROGS_FAKE_TIME': str(EPOCH), 'MKE2FS_CONFIG': str(config)}
    subprocess.run(['mke2fs', '-q', '-t', 'ext4', '-T', 'ext4', '-F', '-b', '4096', '-I', '256', '-N', '1024', '-m', '0',
                    '-O', 'none,extent,filetype,sparse_super,large_file', '-E', 'hash_seed=8865fc39-7420-4af6-8d68-c89c76b04314,lazy_itable_init=0',
                    '-U', '71b8482b-787c-4b1b-9a2a-2da277d95d66', '-L', 'wp7-guest', '-d', tar, image,
                    f'{tar.stat().st_size // (1024 * 1024) + 16}M'], check=True, env=mkfs_env)
    manifest = {'format': 1, 'architecture': 'x86_64', 'artifacts': artifacts, 'guest_files': guest,
                'kernel_bytes': args.kernel.stat().st_size,
                'rootfs': {'bytes': image.stat().st_size, 'sha256': digest(image)},
                'recipe': {p.name: digest(p) for p in (Path(__file__), HERE / 'wp7-recording-producer.c')},
                'compiler': subprocess.check_output(['cc', '--version'], env=ENV, text=True).splitlines()[0],
                'mke2fs': subprocess.check_output(['mke2fs', '-V'], stderr=subprocess.STDOUT, env=ENV, text=True).splitlines()[0]}
    if args.expect and manifest != expected:
        raise ValueError('guest contents, toolchain, recipe or image differ from retained manifest')
    (work / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n')
    args.out.mkdir(mode=0o700)  # Fresh output only, including on replay.
    for name in ('rootfs.ext4', 'manifest.json'):
        shutil.move(work / name, args.out / name)
    print(f'Unsigned candidate: {args.out / "manifest.json"}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('release-dir', 'kernel', 'firecracker', 'out'):
        parser.add_argument('--' + flag, type=Path, required=True)
    parser.add_argument('--expect', type=Path, help='rebuild and require equality with this entire manifest')
    options = parser.parse_args()
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        parser.error('requires native Linux x86_64')
    try:
        with tempfile.TemporaryDirectory(dir=options.out.parent) as scratch:
            build(options, Path(scratch))
    except (OSError, ValueError, subprocess.CalledProcessError, KeyError) as err:
        parser.exit(1, f'{parser.prog}: {err}\n')
