{{- define "limnium.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "limnium.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "limnium.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "limnium.labels" -}}
app.kubernetes.io/name: {{ include "limnium.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "limnium.selectorLabels" -}}
app.kubernetes.io/name: {{ include "limnium.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "limnium.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "limnium.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "limnium.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}

{{- define "limnium.vaultClaim" -}}
{{- if .Values.persistence.existingClaim -}}
{{- .Values.persistence.existingClaim -}}
{{- else -}}
{{- include "limnium.fullname" . -}}
{{- end -}}
{{- end -}}
