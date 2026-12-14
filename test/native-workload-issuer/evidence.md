### Policy changes during signing — not qualified

`qualify-bindings.py --lane policy` exited **1** on the post-lock Auth image `localhost/wi11-pathward-server:1.lock-7803c31c3609` (OCI index `sha256:5463445685524e4b463682e7fa5d0ae94d1cbf49076fd0d7736dd2ecfbb78ae6`). The run used connector `1.fecc9aew`, probe `1.lock-040f6d629218`, PostgreSQL 16 and two Auth replicas. Only the policy lane ran.

| Policy changed | Credential | Observation |
| --- | --- | --- |
| Definition | X.509 | Definition revision `1188` → `1320`. HTTP 200; one accepted release event and one stored result for the operation. No signed intent matched revision `1188`. |
| Definition | JWT | Not reached. |
| Role | X.509 | Not reached. |
| Role | JWT | Not reached. |

Without the old-revision witness, the accepted operation does **not** establish that a stale credential escaped. It also does not meet the required stale denial with zero events and zero results. The lane stopped before the fresh request on the other replica. The role fixture now retains the old grant for the stale request and requires a newly enrolled pod and delegated issuer to succeed after the change; this run did not exercise that control.

**Release decision: hold.** Post-lock refresh and issuer-role denial passed on this Auth candidate. Earlier rotation/retirement, stream reauthorization, verifier expiry, pod replacement, drain/recovery and TCP failover evidence does not qualify this image. Neither pre- nor post-release-commit Auth loss was tested here. WI11 remains open for both profiles; keep issuance disabled.
