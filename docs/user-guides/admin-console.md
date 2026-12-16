<!-- doc: guide -->
# Use the admin console

Sign in to the browser console and perform operator tasks from it.

## How it works

The console is served by the proxy on the same single TLS port as everything else, over ordinary HTTPS. It covers roles, relays, recordings and federation, and it shares its command cores with `pathwardctl` — one implementation behind two front doors, so the two cannot drift apart in what they authorize.

Browser sessions are an ES256 token **plus** a server-side record. The pairing is what makes revocation work: a self-contained token could not be withdrawn, so the server-side record is consulted and locks take effect on the next request.

One distinction decides how you read every result here. `GET /web/login` returns a **public** document. Fetching it successfully, and receiving HTTP 200, is not evidence of an authenticated session. With the admin API disabled, its paths may also return that same public HTML shell. Check the response **content type and authenticated JSON payload**, never a 200 alone.

## Prerequisites

- The cluster's advertised DNS name, and a browser.
- An account with an operator role, or the local administrator password for recovery.
- A browser profile you are willing to authenticate in. Use a separate profile for a recovery administrator.

Browser HTTPS uses the ordinary web certificate for the DNS name, not the cluster's own authority. Verifying one says nothing about the other.

## Step 1 Open the login page

Navigate to `/web/login` on the cluster's public address. The page loads for anyone; that is expected and means nothing about your access.

## Step 2 Authenticate

Select the named connector you intend to use. Do **not** change the cluster default in order to test a connector — publish it and sign in by name instead.

For the recovery path, local authentication posts a username and password and returns 204 with a session cookie set. It does not redirect, so a lack of redirect is not a failure.

## Step 3 Confirm the session is real

The gated bootstrap is the authenticated session endpoint. A successful authenticated JSON response is what establishes you have a session, as opposed to having loaded a public page.

In practice: if the console shows you data that could only come from the cluster — the role list, the relay list — the session is real.

## Step 4 Do the work

The console covers roles, relays, recordings and federation. Adding a relay mints a scoped, single-use, time-limited join token through the same provisioning core `pathwardctl relay create` uses, and records a relay definition alongside it.

Session recording is a configuration section rather than a console toggle. Once enabled, recordings persist to the backend and replay from the console.

## Step 5 Log out

Logging out returns 204 and **revokes the server-side session**, so it is a real revocation rather than a local cookie deletion.

## Verify

The console is only trustworthy if an unauthorized session is actually refused.

### Allowed

Signed in as an operator, load the role list. It returns authenticated JSON naming roles that exist in the cluster.

Confirm the response is JSON with the expected content type, and that it contains cluster data. That is the check that distinguishes a session from a public page.

### Denied

In a fresh browser profile with no session, request the same gated endpoint. It must not return cluster data.

Expect either a refusal or the public HTML shell, depending on whether the admin API is enabled. **The HTML shell with a 200 status is the trap**: it looks like success to anything checking status codes. Confirm the content type and the absence of an authenticated JSON payload.

Then, as a separate operator, lock the account you were using and confirm the next console request is refused. Because sessions have a server-side record, the lock takes effect on the next request rather than at token expiry.

## Troubleshooting

**A 200 from `/web/login` looks like you are signed in.** That document is public. Check for an authenticated JSON payload instead.

**Gated API paths return HTML.** The admin API is disabled, and its paths fall through to the public shell. Check the content type.

**Logout did not end access elsewhere.** Logout revokes the server-side session for that session. A credential held by a different client is revoked by a lock, not by your logout.

**A pre-cutover cookie still works after a remediation migration.** During the first activation of a session-generation fence, every pre-cutover cookie must be denied before fresh logins are accepted. A restart that preserves a browser session is not cutover evidence.

**Recording playback is empty.** Recording is a configuration section and is off unless enabled. Recording is also best-effort unless strict recording is explicitly enabled, so its absence is not a session-revocation problem.

## Next steps

- [pathwardctl for operators](pathwardctl-for-operators.md) — the same operations from the command line.
- [Server configuration](../installation/configuration/server.md) — enabling recording and the session policy.
- [Troubleshooting](troubleshooting.md).
