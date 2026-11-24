"""Checks for the preflight used before starting any Okta fixture containers."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("okta_isolation", Path(__file__).with_name("okta-isolation.py"))
isolation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(isolation)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.config = {
            "networks": {"lab": {"internal": True}},
            "services": {"reader": {"networks": {"lab": {}}, "image": "test-image"}},
        }
        self.reader = self.config["services"]["reader"]

    def check_config(self):
        isolation.check(self.config, [Path(__file__).parent.resolve()])

    def test_isolated_service_can_run(self):
        self.check_config()

    def test_second_routable_network_blocks_launch(self):
        self.config["networks"]["other"] = {}
        self.reader["networks"]["other"] = {}
        with self.assertRaises(ValueError):
            self.check_config()

    def test_implicit_default_network_blocks_launch(self):
        del self.reader["networks"]
        with self.assertRaises(ValueError):
            self.check_config()

    def test_host_socket_mount_blocks_launch(self):
        self.reader["volumes"] = [{"type": "bind", "source": "/var/run/docker.sock", "target": "/socket"}]
        with self.assertRaises(ValueError):
            self.check_config()

    def test_preexisting_volume_cannot_supply_credentials(self):
        self.config["volumes"] = {"keys": {"external": True}}
        self.reader["volumes"] = [{"type": "volume", "source": "keys", "target": "/keys"}]
        with self.assertRaises(ValueError):
            self.check_config()

    def test_published_port_blocks_launch(self):
        self.reader["ports"] = [{"published": "8443", "target": 8443}]
        with self.assertRaises(ValueError):
            self.check_config()


if __name__ == "__main__":
    unittest.main()
