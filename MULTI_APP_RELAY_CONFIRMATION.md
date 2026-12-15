# Multi-Application Relay Resilience Confirmation

## Conclusion

The Pathwarden core runtime supports more than one application through the same relay and connector. An unavailable application does not terminate or restart the relay, server, or connector, and another application remains accessible through the existing data-plane processes.

This runtime scenario predated the external relay ConfigMap interface and therefore used live multi-application configuration overrides. The current chart now mounts operator-owned multi-application YAML without flattening it into single-app values.

## Scenario

A real k3d deployment used one server, one relay, and one connector. The relay and connector were configured with two TCP applications:

| Application | Relay target | Connector forward | State |
|---|---|---|---|
| `echo` | `127.0.0.1:9000` | `127.0.0.1:9100` | Available |
| `dead` | `127.0.0.1:9001` | `127.0.0.1:9101` | Unavailable |

The relay reported two applications on one tunnel:

```text
relay joined; opening tunnel node=multi-relay apps=2
relay tunnel registered relay=multi-relay targets=["echo", "dead"]
```

The single connector issued credentials and opened a listener for each application:

```text
app credentials written app=echo
app credentials written app=dead
forward listener up app=echo listen=0.0.0.0:9100
forward listener up app=dead listen=0.0.0.0:9101
```

## End-to-End Results

### Healthy application before the failure

A correlated HTTP request traversed the connector, server, relay, and healthy target successfully:

```json
{
  "correlationId": "shared-before",
  "requestDigest": "d47bdc636a76efacbadcf3a524bf14271ed3077db0b8237c5de88aa6a76f2483"
}
```

### Unavailable application

A request through the second connector forward reached the route whose target was unavailable and failed as expected:

```text
curl: (52) Empty reply from server
```

### Healthy application after the failure

A new request through the same connector and relay to the healthy application succeeded immediately afterward:

```json
{
  "correlationId": "shared-after",
  "requestDigest": "e377e55ab6650f32f65611be8c34ce968db07f6f523059122bec60520e297d16"
}
```

## Process Stability

Pod identity, restart count, and readiness were captured before and after the failed request.

| Component | Pod UID unchanged | Restart count | Readiness after failure |
|---|---:|---:|---:|
| Connector | Yes | 0 | 2/2 containers |
| Relay | Yes | 0 | 2/2 containers |
| Server | Yes | 0 | 1/1 container |

All three deployments remained at one ready and available replica with no unavailable replicas.

## Implementation Evidence

The observed behavior follows the runtime structure:

- `crates/config/src/relay.rs` defines and validates relay applications as a list shared by the relay runtime and `pathwardctl`.
- `bins/connector/src/main.rs:197-215` issues credentials independently for every configured application; a per-application failure is logged and skipped.
- `bins/connector/src/main.rs:271-290` starts a separate forward listener for each configured application.
- `bins/connector/src/main.rs:293-329` handles every accepted connection in its own task; a bridge error ends only that connection.
- `crates/tunnel/src/relay.rs:119-133` handles every relay channel in its own task; a channel handler error does not end the tunnel session.
- `services/app/src/relay.rs:96-119` selects and dials only the requested application's target, keeping an upstream dial failure local to that channel.

## Helm Packaging Status

The former single-app `relay.appName` / `relay.appUri` interface has been removed. The chart now
requires `relay.config.existingConfigMap` and `relay.config.key`, mounts the selected key read-only as
`/etc/pathwarden/relay.yaml`, and passes that same file to both the relay runtime and the optional
provisioning init container. Multi-application documents therefore cross the Helm boundary intact.

The external ConfigMap is deliberately not chart-owned. Operators use immutable/versioned ConfigMap
names and update `existingConfigMap` for rollout; content-only changes are not watched.

## Scope

This confirmation covers two TCP applications, one persistently unavailable upstream, one relay process, one connector process, and one server process in k3d. It demonstrates per-application failure isolation for the exercised upstream connection failure. The test cluster was removed after the scenario.
