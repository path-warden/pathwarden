<!-- doc: guide -->
# Log in

Sign in to a cluster and obtain a short-lived certificate, then confirm the cluster actually accepts it.

## How it works

Logging in opens a browser, completes authentication against the connector you name, and writes a certificate, a private key and a signed trust document into your profile directory.

Two things that look like success are not:

- **`whoami` reads a local certificate.** It does not contact the server, so it proves files were written, not that the cluster accepts them.
- **Reaching the login page proves nothing.** An ordinary HTTPS request for `/web/login` returns a public document whether or not you are authenticated.

Proving a login worked means performing an operation the server has to authorize.

Your principal comes from the connector, the issuer and the verified subject. Email equality never links accounts, and `--identifier` is a routing hint rather than proof of identity. A different connector is a different namespace, so the same person arriving through two connectors is two principals.

## Prerequisites

- `pathward` installed and the cluster authority in place, from [Install clients](install-clients.md), with `$P`, `$CLUSTER` and `$CA` set.
- The name of the connector to use. Your operator will tell you; `local` explicitly selects the recovery login.
- A browser profile you are willing to authenticate in.

Never load credentials, roots or cookies from another access system into a Pathwarden profile.

## Step 1 Sign in

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" login --browser --auth okta --ca "$CA"
```

Open the URL printed **during** the login, complete authentication, and let the command finish on its own. The URL is single-use; one assembled by hand or reused is refused.

Omitting `--auth` follows the cluster's ordinary connector selection. Passing `--auth local` selects the recovery login explicitly.

## Step 2 Check what was written

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" whoami
```

This prints the identity from the stored certificate. Treat it as confirmation that the three files landed together, not as an access decision.

Keep `$HOME/.pathward/keys/$CLUSTER/` private. It holds `tls-cert.pem`, `tls-key.pem` and `trust.json`.

## Step 3 Re-authenticate before expiry

Certificates are short-lived. Log in again before yours expires; a trust refresh is not a new grant, and an expired credential cannot keep an existing forward alive or open a new one.

## Verify

A login is proven by an operation the server authorizes, and by an unauthorized one being refused.

### Allowed

Request something your role grants. For an application, ask for a credential and then reach the upstream, checking for a response that could only have come from it — a known body, header or banner:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" app --name web
```

A returned credential proves the server accepted your certificate and your role permits that application.

### Denied

Request an application your role does not grant:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" app --name restricted
```

Issuance is refused. The pair matters: the same credential, against the same cluster, with the outcome differing only by the access decision.

Note what this does **not** prove. Receiving an application credential is not the same as a browser tab reaching that application's route, and a browser cookie is not evidence of native access either. Those are separate paths, checked in [Access applications](access-applications.md).

## Revocation and evidence

Removing a role, withdrawing an assignment or disabling a connector changes what will be issued next. None of them invalidates a credential already in your hands.

To prove revocation works, have a separate operator revoke the account or apply a principal lock **while an authorized stream is passing traffic**, then require **both**:

1. the existing connection stops, and
2. a fresh attempt with the still-unexpired credential fails.

Checking only the first can pass while the credential still opens new connections. Checking only the second can pass because the credential simply expired.

Record the subject, target, time, denial and audit reference. Never record tokens, provider response bodies, authorization codes, client secrets, assertions or private keys.

Only after both halves are observed should local credentials be removed:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" logout
```

`logout` and `profile cleanup` delete local state. **Neither revokes a copied credential**, which is why they come last rather than first.

## Troubleshooting

**The browser opens but the login never completes.** Use the URL printed by the command, in full, once. Let the command finish rather than closing the terminal.

**Login succeeds but everything is refused.** Authentication and authorization are separate. Your group may not be mapped to a role, or the claim the mapping reads may not be released by the connector. Ask your operator to check the trait allowlist first; it is the more common cause.

**`whoami` works but protected operations fail.** The profile probably mixes files from different logins. Log in again so the certificate, key and trust document are replaced together.

**Two identities interfere with each other.** Use separate OS home directories. Do not invent a second cluster name.

**A credential stopped working earlier than expected.** The effective session lifetime is the minimum across all your roles and the global cap, so a role you gained recently may have shortened it.

## Next steps

- [Access applications](access-applications.md), [Access SSH](access-ssh.md), [Access Kubernetes](access-kubernetes.md).
- [Sessions and revocation](../core-concepts/sessions-and-revocation.md) — why expiry and revocation differ.
- [Troubleshooting](troubleshooting.md) — symptoms across all the clients.
