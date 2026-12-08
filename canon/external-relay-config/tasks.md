---
schema_version: 1
id: OKF-1XKNRA2QSXRS
type: roadmap
---

# External Relay Configuration Implementation Plan

## Outcomes

- The Pathwarden chart mounts but does not author relay configuration.
- Relay startup and automatic registration consume one validated YAML source.
- The Helm-owned integration topology continues to prove real multi-application traffic.

## Initiatives

- [x] Move the relay YAML schema, loader, resolver, validation, and tests into a dedicated module in `pw-config`; migrate the relay binary to the shared interface. Covers REQ-007 and REQ-009.
- [x] Add mutually exclusive `pathwardctl relay create --config` support that derives the node name and complete application list from the shared resolved configuration. Covers REQ-006 through REQ-009.
- [x] Replace scalar relay Helm values with required `relay.config.existingConfigMap` and `relay.config.key` values; delete the chart-owned relay ConfigMap template. Covers REQ-001, REQ-002, REQ-004, and REQ-005.
- [x] Mount the selected external ConfigMap key read-only at `/etc/pathwarden/relay.yaml` in the relay Deployment while preserving Secret-backed join-token and security settings. Covers REQ-003, REQ-010 through REQ-012, and REQ-014.
- [x] Mount the same external configuration in the role-setup relay-provision init container and invoke `pathwardctl relay create --config`. Covers REQ-006 and REQ-014.
- [x] Add an integration-only Helm fixture that owns a multi-application ConfigMap, and update the k3d harness to install and remove that fixture through Helm. Covers REQ-013 and `OKF-7WG4WXYFMBFN` REQ-004.
- [x] Update deployment documentation and examples to describe operator ownership, immutable ConfigMap rollout, multi-application YAML, automatic development registration, and external production provisioning. Covers REQ-001 through REQ-013.
- [x] Verify shared configuration and CLI behavior with focused Rust tests, verify rendered Helm ownership/mount/failure behavior, run the correlated k3d scenario, run workspace tests and Clippy, then run Pyra gate and relationship validation. Covers REQ-004, REQ-007 through REQ-015.

## Success Measures

TODO

## Assumptions

TODO

## Risks

TODO

## Related Requirements

- OKF-7WG4WXYFMBFN
- OKF-Q0G2YJMGWPPW

## Related Designs

- OKF-3QY5N5RBE80Z

