#!/usr/bin/env python3
"""Package only the operator charts with the released image index digests."""
import argparse
import gzip
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

CHARTS = (("pathwarden-cluster", "pathward-server", "standalone.yaml"),
          ("pathwarden-kube-agent", "relay", "pathwarden-values.yaml"),
          ("pathwarden-connector", "connector", "standalone.yaml"))
IMAGE = re.compile(r"^(image:\n  ref: )[^\n]+", re.M)


def deterministic_package(source, dest):
    # Helm records the packaging time in each member. Content-equivalent retries
    # must produce the same OCI layer without replacing an existing chart.
    with tarfile.open(source, "r:gz") as src, dest.open("xb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|") as dst:
                for member in sorted(src, key=lambda m: m.name):
                    if not member.isfile():
                        raise ValueError(f"unexpected Helm package entry: {member.name}")
                    member.mtime = 0
                    member.pax_headers = {}
                    dst.addfile(member, src.extractfile(member))


def package(args, work, name, binary, example, digest):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError(f"invalid digest for {binary}")
    image = f"ghcr.io/path-warden/{binary}@{digest}"
    chart = work / name
    shutil.copytree(args.source_root / "deploy" / "helm" / name, chart)
    metadata = (chart / "Chart.yaml").read_text()
    if not re.search(rf'''^appVersion: *(?:{re.escape(args.version)}|"{re.escape(args.version)}"|'{re.escape(args.version)}') *$''', metadata, re.M):
        raise ValueError(f"{name}: appVersion does not match {args.version}")
    example = chart / "examples" / example
    values_files = (chart / "values.yaml", example)
    for path in values_files:
        text, count = IMAGE.subn(rf"\g<1>{image}", path.read_text())
        if count != 1:
            raise ValueError(f"expected one image.ref in {path}")
        path.write_text(text)
    # Test the packaged chart twice: the shipped example AND the actual default
    # without that example's explicit image override. Neither may select an old tag.
    defaults = work / f"{name}-default.yaml"
    defaults.write_text(re.sub(r"^image:\n(?:  [^\n]*\n)+", "", example.read_text(), flags=re.M))
    subprocess.run([args.helm, "lint", "--strict", str(chart), "-f", str(example)], check=True)
    subprocess.run([args.helm, "package", str(chart), "--destination", str(work)], check=True)
    [archive] = work.glob(f"{name}-*.tgz")
    dest = args.output_dir / archive.name
    deterministic_package(archive, dest)
    for values in (defaults, example):
        manifests = subprocess.check_output([args.helm, "template", "release", str(dest), "-f", str(values)], text=True)
        images = re.findall(r'^\s+image: "([^"\n]+)"$', manifests, re.M)
        if not images or set(images) != {image}:
            raise ValueError(f"{name}: expected only {image}, rendered {images}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--server-digest", required=True)
    parser.add_argument("--relay-digest", required=True)
    parser.add_argument("--connector-digest", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--helm", default="helm")
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for chart, digest in zip(CHARTS, (args.server_digest, args.relay_digest, args.connector_digest), strict=True):
            package(args, Path(tmp), *chart, digest)
