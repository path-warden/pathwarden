#!/usr/bin/env python3
"""Offline acceptance using real --release-dir, --kernel, --firecracker inputs (no mounts)."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tempfile

BUILD = Path(__file__).resolve().parents[1] / 'build-wp7-recording-guest.py'


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def extract(image, root):
    """Check on-disk types/modes/ownership, not the permissions of host copies."""
    pending = [Path('/')]
    while pending:
        directory = pending.pop()
        listing = subprocess.check_output(['debugfs', '-R', f'ls -p {directory}', image], text=True, stderr=subprocess.PIPE)
        for row in listing.splitlines():
            if not row:
                continue
            _, inode, octal, uid, gid, name, _, _ = row.split('/')
            if inode == '0':  # Free directory slot, e.g. reserved space in lost+found.
                continue
            assert uid == gid == '0'
            if name in ('.', '..'):
                continue
            assert name and '"' not in name and '\n' not in name
            path = directory / name
            local = root / path.relative_to('/')
            mode = int(octal, 8)
            assert not (mode & 0o7022), (path, octal)
            if stat.S_ISDIR(mode):
                local.mkdir()
                pending.append(path)
            else:
                assert stat.S_ISREG(mode)
                subprocess.run(['debugfs', '-R', f'dump "{path}" "{local}"', image], check=True, stderr=subprocess.PIPE)
                local.chmod(mode & 0o777)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('release-dir', 'kernel', 'firecracker', 'candidate'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    manifest = args.candidate / 'manifest.json'
    record = json.loads(manifest.read_text())
    image = args.candidate / 'rootfs.ext4'
    assert record['rootfs'] == {'sha256': sha(image), 'bytes': image.stat().st_size}
    subprocess.run(['e2fsck', '-fn', image], check=True)
    with tempfile.TemporaryDirectory(prefix='wp7-image-test-') as tmp:
        scratch = Path(tmp)
        base = [BUILD, '--release-dir', args.release_dir, '--kernel', args.kernel, '--firecracker', args.firecracker]
        replay = scratch / 'replay'
        subprocess.run([*base, '--expect', manifest, '--out', replay], check=True)
        assert sha(replay / 'rootfs.ext4') == sha(image)
        assert (replay / 'manifest.json').read_bytes() == manifest.read_bytes()
        root = scratch / 'root'
        root.mkdir()
        extract(image, root)
        guest = {f'/{p.relative_to(root)}': sha(p) for p in root.rglob('*') if p.is_file()}
        assert guest == record['guest_files']
        assert guest['/usr/local/bin/pathway-agent'] == sha(args.release_dir / 'pathway-agent')
        assert {p for p in guest if p.startswith('/etc/')} == {'/etc/passwd', '/etc/group', '/etc/nsswitch.conf'}
        assert (root / 'etc/passwd').read_text().splitlines() == ['wp7:x:1000:1000:WP7:/home/wp7:/usr/local/bin/wp7-recording-producer']
        producer = root / 'usr/local/bin/wp7-recording-producer'
        proc = subprocess.run([producer, '-c', 'image-run'], input=b'phase1\nphase2\nrelease\n', capture_output=True, check=True, timeout=5)
        assert proc.stdout.endswith(b'WP7-BARRIER nonce=image-run\nWP7-RELEASE nonce=image-run\n')
        assert subprocess.run([producer, '-c', 'id;whoami'], capture_output=True, timeout=2).returncode != 0
        wrong = scratch / 'wrong.json'
        for section, field in [('artifacts', 'pathways-host'), ('rootfs', 'sha256')]:
            changed = json.loads(manifest.read_text())
            changed[section][field] = '0' * 64
            wrong.write_text(json.dumps(changed))
            out = scratch / 'bad'
            assert subprocess.run([*base, '--expect', wrong, '--out', out], capture_output=True).returncode != 0
            assert not out.exists()
        for flag in ('--kernel', '--firecracker'):
            wrong_inputs = list(base)
            wrong_inputs[wrong_inputs.index(flag) + 1] = manifest
            assert subprocess.run([*wrong_inputs, '--out', scratch / 'bad'], capture_output=True).returncode != 0
            assert not (scratch / 'bad').exists()
    print('WP7 guest image: reproducible ext4, complete contents, fixed login, artifact pins and mismatch rejection passed')


if __name__ == '__main__':
    main()
