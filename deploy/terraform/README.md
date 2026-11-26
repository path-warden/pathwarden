# Terraform connector resource

This directory contains a native Terraform SDK provider for the real `pathwardctl`
SSO lifecycle. The resource stores only `file_path`, connector name, and public
revision/status attributes; connector JSON and mTLS credentials remain in
owner-controlled files and are never read into Terraform state.

There is no published registry binary in this recipe. From this module, build a filesystem mirror and initialize an owner-controlled Terraform directory:

```sh
mirror=$(mktemp -d)
platform="$(go env GOOS)_$(go env GOARCH)"
plugin="$mirror/registry.terraform.io/pathwarden/pathwarden/0.1.0/$platform"
mkdir -p "$plugin"
go build -o "$plugin/terraform-provider-pathwarden_v0.1.0" .
cp main.tf.example "$TF_WORK/main.tf"
terraform -chdir="$TF_WORK" init -plugin-dir="$mirror"
```

Configure `PATHWARDCTL_BIN`,
`PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`, `PATHWARDCTL_KEY`, and
`PATHWARDCTL_TRUST` from the deployment owner. The executable is invoked for every
read, plan, draft, publish, import, and delete, so Terraform does not implement a
second API or fake status.

Apply without `activate_candidate_revision` to stage a candidate. Complete the
real human browser callback outside Terraform, then set `activate_candidate_revision`
to the exact candidate revision returned by `sso plan`/`sso status` and set
`tested_by` to that human operator. The provider refuses to overwrite an existing
candidate, rejects a pin that does not exactly match the candidate, and never
selects the latest revision automatically. Delete uses the server CAS tombstone.

Import with `terraform import pathwarden_sso_connector.this NAME`. Import fetches public status, not the operator's local file path or activation request. Review the first plan, then apply matching local configuration; the server revision must remain unchanged. An already-deleted and recreated name is not the same resource: explicitly import it again rather than letting an old state file delete it. Do not use `-refresh=false` to resolve a CAS conflict.

Run `./acceptance.sh` only against an authorized live service. It performs draft,
read/plan, import, drift-visible plan, and delete checks. For the real fixture
driver, provide `PATHWARDCTL_BIN`, `PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`,
`PATHWARDCTL_KEY`, `PATHWARDCTL_TRUST`, `CONNECTOR_FILE`, `CONNECTOR_NAME`, and
`CALLBACK_DRIVER` (an executable receiving the exact candidate revision as its
only argument). `MODE=fresh ACTIVATE=1 ALLOW_DELETE=1 DRIFT_FILE=/path/changed.json`
enables the complete lifecycle; `TESTED_BY` identifies the human callback actor.
The runner builds with the module's Go toolchain and uses `TERRAFORM_BIN` when set.

For the disposable Docker/Keycloak lane, run `./run-fixture.sh SERVER_IMAGE /path/to/pathward /path/to/pathwardctl`. It builds the provider locally, initializes a temporary filesystem mirror, drives Terraform with private local state, and lets the fixture perform both browser callbacks. `TERRAFORM_BIN` may select a local Terraform executable. No tenant configuration or registry release is assumed.
