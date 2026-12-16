<!-- doc: guide capability -->
# CI/CD pipelines

> **Status:** Available · [Evidence](../../crates/identity/)

Give a pipeline job a bounded identity instead of a long-lived token in a secret store.

## How it works

A pipeline is a machine consumer like any other: it holds a bot identity, obtains short-lived credentials for the applications it needs, and renews them while it runs.

What makes CI different is lifetime and multiplicity. Jobs are short, numerous and concurrent, which cuts both ways:

- Short-lived credentials fit naturally. A job that runs for ten minutes never needs a credential that lasts longer.
- Many concurrent instances means **each needs its own credential directory**. Sharing one defeats the per-instance theft marker, and in CI the temptation to share a cached directory between jobs is strong.

On Kubernetes-hosted runners, the [ServiceAccount join](kubernetes-serviceaccount-join.md) removes the operator step of placing a secret anywhere: the pod presents the credential its platform already issues. That is the preferred shape where it is available.

Where it is not available, the pipeline uses a join token from its platform's secret store. That is bearer material, so it is scoped to one identity, expiring and single-use.

> [!IMPORTANT]
> Without scoped bot authority for a given pipeline, do not move that pipeline. A job that has to borrow a broader identity to work is worse than the long-lived token it replaced.

## Prerequisites

- A workload identity and a bot provisioned against the pipeline's binding, from [Bot identities](bot-identities.md).
- A private, durable credential directory **per concurrent job**, not per pipeline.
- The join token injected from the platform's secret store, never committed and never in a configuration file.
- For Kubernetes runners, the namespace and service account on the cluster's allowlist.
- A recognizable response marker from whatever the pipeline reaches.

## Step 1 Provision a bot for the pipeline

```sh
pathwardctl workload bot provision --name ci-deployer --binding ci --role app
```

Grant the narrowest role set the pipeline actually needs. A deploy job rarely needs read access to everything the platform can reach.

## Step 2 Give each job an isolated directory

Use a per-job directory at mode `0700`, created by the job and removed with it. Do not cache it between runs: a cached credential directory is a shared identity, and the renewal generation counter will diverge in ways that look like theft.

## Step 3 Inject the token from the secret store

Supply the join token through the environment from the platform's secret store, not from a file in the repository and not from a configuration document.

On Kubernetes runners, prefer the ServiceAccount join and skip the token entirely.

## Step 4 Obtain credentials and run the job

The connector obtains per-application credentials and renews them for the job's duration. The job connects to a local port or reads a socket; it needs no awareness of Pathwarden.

## Step 5 Clean up at job end

Remove the credential directory when the job finishes. The credential expires on its own in minutes, but leaving it behind on a shared runner widens the window for no benefit.

## Verify

### Allowed

The job reaches its intended application and gets the expected response marker:

```sh
pathwardctl workload diagnostics audit --correlation ci-deployer-run-1
```

The claim event appears for that run. Check the response body from the upstream, not merely that a credential was issued.

Confirm a long job still works **after** a renewal interval.

### Denied

1. A job requesting an **application its role does not grant** is refused.
2. A job presenting an **expired** credential cannot open a new connection or keep an existing forward alive.
3. A **reused token** fails: join tokens are single-use.
4. On Kubernetes runners, a pod with an **unlisted namespace or service account** is refused, fail-closed.

## Roll back

Lock the pipeline's bot to stop issuance now:

```sh
pathwardctl workload bot lock --name ci-deployer --reason "pipeline withdrawn"
```

For one compromised runner rather than the whole pipeline, revoke that instance:

```sh
pathwardctl workload bot revoke --name ci-deployer --binding ci --instance-id 01HV0000000000000000000000
```

Jobs already holding credentials finish their short lifetime. There is no mechanism that reaches into a running job's established connection.

## Troubleshooting

**Concurrent jobs interfere with each other.** They are sharing a credential directory. Give each job its own; a cached directory between runs is the usual cause.

**The theft-lock condition fires on a healthy pipeline.** Same cause. Two jobs using one identity directory look exactly like a copied credential.

**A long job fails partway through.** Renewal is not happening, or a terminal condition stopped the supervisor. Revocation, a lock, a generation mismatch, an authorization denial, a malformed success response and an identity mismatch are all terminal and not retried.

**A retried job fails to enrol.** Join tokens are single-use. Mint a new one, or use the ServiceAccount join where available.

**The pipeline needs an identity broader than its task.** That is the signal not to migrate it yet. Narrow the application's requirements or leave the pipeline where it is.

**A token ended up in a log.** Treat it as compromised: revoke the instance, lock if necessary, and mint a new token. Never record tokens in job output.

## Next steps

- [Bot identities](bot-identities.md) — enrolment, theft-lock and re-enrolment.
- [Kubernetes ServiceAccount join](kubernetes-serviceaccount-join.md) — the secretless alternative.
- [Workload API sidecar](workload-api-sidecar.md) — socket delivery for a long-running service.
