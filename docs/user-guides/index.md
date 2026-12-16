<!-- doc: landing -->
# User Guides

Everyday tasks for the clients people and operators actually use. Each guide describes Pathwarden on its own terms; no knowledge of any other access system is assumed.

## For people using a cluster

- [Install clients](install-clients.md) — put `pathward` on a workstation and give it the authority it needs to verify a cluster.
- [Log in](log-in.md) — obtain a short-lived certificate and prove the cluster accepts it.
- [Access applications](access-applications.md) — reach an HTTP or TCP application, as a person or through a connector.
- [Access SSH hosts](access-ssh.md) — request a certificate, then connect with ordinary OpenSSH.
- [Access Kubernetes](access-kubernetes.md) — run the local bridge and use `kubectl` through it.

## For operators

- [Use the admin console](admin-console.md) — roles, relays, recordings and federation in the browser.
- [pathwardctl for operators](pathwardctl-for-operators.md) — the same operations from the command line.

## When something is wrong

- [Troubleshooting](troubleshooting.md) — symptoms, causes and what to check, including the four results that look like success but are not.

Coming from Teleport and looking for the equivalent command? That mapping lives in [Client workflow mapping](../reference/teleport-compatibility/client-mapping.md), so these guides stay readable without it.
