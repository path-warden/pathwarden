<!-- doc: landing -->
# Audit and recording

What Pathwarden records, and what each record is good for.

- [Audit events](audit-events.md) — the durable decision record, including refused requests.
- [Session recording](session-recording.md) — capturing and replaying what happened inside a session.

## Audit and recording are different guarantees

They are often spoken about together and they are not equivalent.

**Audit** records that a decision was made. It is the stronger guarantee: administrative actions such as logout, account deletion, lockout and remediation invalidation require authoritative session state **and accepted security audit evidence** before they report success.

**Recording** captures content. It is best-effort unless strict recording is explicitly enabled, and a process kill can lose buffered, uncommitted output.

So an administrative action can succeed on accepted audit evidence while the recording of that same session is incomplete. If the question is "did this happen and was it authorized", audit answers it. If the question is "what exactly was typed", recording answers it, with the caveats on its page.

Federation spans both: correlating the root and leaf audit records is part of qualifying it. See [Federation](../federation.md).
