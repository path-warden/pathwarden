{{- define "pathwarden-cluster.fullname" -}}{{ .Release.Name }}{{- end -}}
{{- define "pathwarden-cluster.labels" -}}app.kubernetes.io/name: pathwarden-cluster
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}{{- end -}}
{{- define "pathwarden-cluster.selector" -}}app.kubernetes.io/name: pathwarden-cluster
app.kubernetes.io/instance: {{ .Release.Name }}
pathwarden.io/role: app{{- end -}}
