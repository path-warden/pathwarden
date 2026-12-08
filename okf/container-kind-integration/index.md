# Container Kind Integration

## Concepts (4)

- [[code-review-feedback-2026-06-29-09-03-22]] · README, container, kind, integration, code, review, feedback
  - Hardened pod security throughout: runAsNonRoot + numeric UID, readOnlyRootFilesystem, allowPrivilegeEscalation: false, dropped capabilities, seccomp RuntimeDefault, and an emptyDir + fsGroup for...

- [[design]] · Concept, container, kind, integration, design, document, overview
  This feature packages the three deployable pathwarden components as container images and provides a scripted, Helm-configured kind (Kubernetes-in-Docker) environment for local integration testing of...

- [[tasks]] · Documentation Page, container, kind, integration, tasks, implementation, plan
  Tasks are ordered so each builds on the previous: images first (the only artifacts pods consume), then the kind cluster, then the Helm chart bottom-up (helpers → secret → workloads), then the...

- [[requirements]] · Concept, container, kind, integration, requirements, document, introduction
  This feature delivers reproducible container images for the three deployable components and a scripted, Helm-configured Kubernetes-in-Docker (kind) integration environment that stands the whole...

