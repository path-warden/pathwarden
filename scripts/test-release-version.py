#!/usr/bin/env python3
"""Offline tag/version contract for GitHub and OCI publication."""
import runpy
import tempfile
import unittest
from pathlib import Path

release = runpy.run_path(str(Path(__file__).with_name("release-version.py")))


class ReleaseVersionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def manifests(self, version):
        (self.root / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{version}"\n')
        for name in release["CHARTS"]:
            chart = self.root / "deploy" / "helm" / name / "Chart.yaml"
            chart.parent.mkdir(parents=True, exist_ok=True)
            chart.write_text(f'version: 1.0.0\nappVersion: "{version}"\n')

    def test_future_versions_alias_and_prerelease(self):
        for version in ("0.1.0", "2.20.1", "10.3.0-rc.2", "1.0.0-01a"):
            self.manifests(version)
            for tag in (version, f"v{version}"):
                with self.subTest(tag=tag):
                    self.assertEqual(release["checked_version"](tag, self.root), version)

    def test_nonrelease_tags_and_oci_collisions(self):
        self.manifests("1.2.3")
        for tag in ("main", "v", "1.2", "01.2.3", "1.2.3+build.2", "1.2.3-rc.01", "1.2.3-rc..2", "1.2.3-" + "x" * 123):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "OCI-compatible"):
                release["checked_version"](tag, self.root)

    def test_workspace_and_chart_drift(self):
        self.manifests("1.2.3")
        with self.assertRaisesRegex(ValueError, "workspace"):
            release["checked_version"]("1.2.4", self.root)
        name = release["CHARTS"][-1]
        chart = self.root / "deploy" / "helm" / name / "Chart.yaml"
        chart.write_text('version: 1.2.3\nappVersion: "1.2.2"\n')
        with self.assertRaisesRegex(ValueError, name):
            release["checked_version"]("1.2.3", self.root)


if __name__ == "__main__":
    unittest.main()
