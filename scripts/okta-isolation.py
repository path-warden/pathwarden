"""Reject a rendered Docker Compose topology that escapes the disposable Okta lab."""
import json
from pathlib import Path
import sys


def check(config, allowed_inputs):
    networks = config.get("networks", {})
    volumes = config.get("volumes", {})
    for name, network in networks.items():
        if (network.get("internal") is not True or network.get("external")
                or network.get("driver", "bridge") != "bridge" or network.get("driver_opts")):
            raise ValueError(f"network {name} must be a project-private internal bridge")
    for name, volume in volumes.items():
        if volume.get("external") or volume.get("driver_opts") or volume.get("driver", "local") != "local":
            raise ValueError(f"volume {name} must be disposable local state")
    if not config.get("services"):
        raise ValueError("no fixture services configured")
    for name, service in config["services"].items():
        attached = service.get("networks", {})
        if not attached or any(net not in networks for net in attached):
            raise ValueError(f"{name}: each service must explicitly join an isolated network")
        for key in ("network_mode", "privileged", "ports", "devices", "volumes_from", "extra_hosts", "external_links", "cap_add"):
            if service.get(key):
                raise ValueError(f"{name}: {key} is not allowed in the offline fixture")
        for mount in service.get("volumes", []):
            if mount["type"] == "bind":
                source = Path(mount["source"]).resolve()
                if not any(source == root or root in source.parents for root in allowed_inputs):
                    raise ValueError(f"{name}: bind mount outside the declared fixture inputs")
                if not source.exists() or source.is_socket() or mount.get("read_only") is not True:
                    raise ValueError(f"{name}: fixture bind mounts must exist and be read-only files or directories")
            elif mount["type"] == "volume":
                if mount.get("source") not in volumes:
                    raise ValueError(f"{name}: undeclared volume")
            elif mount["type"] != "tmpfs":
                raise ValueError(f"{name}: unsupported mount type")


if __name__ == "__main__":
    try:
        check(json.load(sys.stdin), [Path(p).resolve(strict=True) for p in sys.argv[1:]])
    except (KeyError, OSError, ValueError) as error:
        sys.exit(f"OKTA-INTEGRATION: BLOCKED: {error}")
