<!-- doc: reference -->
# Monitoring

The control plane exposes health, readiness, metrics and a runtime log-level control on a debug service bound to **localhost only**.

## The endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/healthz` | GET | Aggregates the registered health checks. Returns 200 when all pass, or 503 with reasons. |
| `/readyz` | GET | Readiness. 200 only when the registered checks pass. |
| `/metrics` | GET | Prometheus-format metrics, when a metrics source is attached. |
| `/log-level` | PUT | Adjusts the log level at runtime. |

The service listens on localhost. It is not reachable through the public ingress, and it is not multiplexed onto the single TLS port. Scraping it means running the scraper on the same host or pod, or forwarding the port deliberately.

## Why the diagnostics are split

`/healthz` carries reasons; the public readiness response does not. A failing `/readyz` returns no certificate, lock, provider, error text or metrics — that detail is available locally through `/healthz` instead.

The split is deliberate. Readiness is consumed by orchestrators and load balancers, which are not trusted with the cluster's internal state, so the response is a status and nothing more.

## What readiness does and does not mean

`/readyz` returns 200 only when the registered authority and maintenance checks pass.

A timeout or a failed handshake is **not** Ready. Neither is Ready a synthetic application login: it does not establish that a caller can reach an application, because it does not evaluate any role or traverse any relay.

So a Ready control plane with a Ready relay pod still proves nothing about access. Access is proven by a response from the upstream and a refusal for an unauthorized identity.

## Scraping metrics

`/metrics` serves a snapshot in Prometheus format when a metrics source is attached to the debug service. Without a source attached, the endpoint exists but has nothing to report, which is a configuration state rather than a failure.

Because the service is localhost-bound, the usual arrangement in Kubernetes is a sidecar or a pod-local scrape rather than a Service. Do not expose it through the ingress to make scraping easier; it carries internal diagnostics that the public readiness response deliberately withholds.

## Adjusting the log level at runtime

`PUT /log-level` changes the level without a restart, which matters because restarting the control plane to raise logging destroys the state you were trying to observe.

It is reachable only from localhost, so it cannot be driven remotely by anything that has not already reached the host.

## What to alert on

Readiness and health cover the control plane's own view of itself. Two things worth watching that they do not cover:

- **Relay registration.** A relay that stops holding its tunnel disappears from service while the control plane stays Ready. The relay listing is the signal.
- **Audit continuity.** The audit log lives in the backend. A gap in events is as informative as an error, and it will not appear as a failed health check.

Authority watch loss is handled by refusal rather than by degradation: if continuity is lost, dependent admissions become unavailable immediately rather than serving cached decisions. One-second heartbeats and a three-second dead-peer deadline detect monitor loss. An outage therefore shows up as denials, not as stale permissiveness, which is worth knowing before interpreting a spike in refusals as an attack.

## Related

- [Availability](availability.md) — what readiness testing has actually qualified.
- [Storage backends](../storage-backends.md) — why authority watch loss fails closed.
- [Load testing](load-testing.md) — the harness and the measurements it records.
- [Review audit](../../get-started/5-review-audit.md) — reading the audit log.
