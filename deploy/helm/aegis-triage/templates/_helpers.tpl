{{/* Chart name for labels */}}
{{- define "aegis.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fullname. Follows the standard Helm convention of not repeating the chart name
when the release name already contains it: `helm install aegis-triage ./aegis-triage`
produced `aegis-triage-aegis-triage`, while the Terraform Workload Identity
binding in deploy/terraform/main.tf targets `<namespace>/<var.name>` -
`security/aegis-triage`. The names never matched, so the binding pointed at a
ServiceAccount that did not exist and Workload Identity silently never worked.
*/}}
{{- define "aegis.fullname" -}}
{{- $name := include "aegis.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "aegis.labels" -}}
app.kubernetes.io/name: {{ include "aegis.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{- define "aegis.image" -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
