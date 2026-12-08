{{/*
Chart name.
*/}}
{{- define "pathwarden.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fully qualified app name — defaults to the release name so resource names are short and predictable.
*/}}
{{- define "pathwarden.fullname" -}}
{{- default .Release.Name .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels applied to every object.
*/}}
{{- define "pathwarden.labels" -}}
app.kubernetes.io/name: {{ include "pathwarden.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/*
Per-component selector labels. Call with a dict: (dict "ctx" . "component" "server").
*/}}
{{- define "pathwarden.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pathwarden.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/*
The Secret name holding join-token / encryption-key / web-admin-password.
*/}}
{{- define "pathwarden.secretName" -}}
{{ include "pathwarden.fullname" . }}-secrets
{{- end -}}

{{/*
The control-plane Service / Deployment name. This is also the canonical proxy hostname used as the
proxy public address, the relay/connector dial host, and the relay SNI — they MUST all match the
CA-issued proxy server certificate identity, so it is defined here exactly once.
*/}}
{{- define "pathwarden.serverName" -}}
{{ include "pathwarden.fullname" . }}-server
{{- end -}}

{{/*
Canonical proxy host (the in-cluster Service short name).
*/}}
{{- define "pathwarden.proxyHost" -}}
{{ include "pathwarden.serverName" . }}
{{- end -}}

{{/*
Canonical proxy host:port used by clients and the public address.
*/}}
{{- define "pathwarden.proxyHostPort" -}}
{{ include "pathwarden.serverName" . }}:{{ .Values.server.proxyPort }}
{{- end -}}
